package gmm

import (
	stdcontext "context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	gmm_common "github.com/free5gc/amf/internal/gmm/common"
	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/internal/uepolicy"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	"github.com/free5gc/openapi/models"
)

type comparisonBarrier struct {
	match            string
	exact            bool
	started, release chan struct{}
	once             sync.Once
}

func (h *comparisonBarrier) Levels() []logrus.Level {
	return []logrus.Level{logrus.InfoLevel, logrus.DebugLevel}
}

func (h *comparisonBarrier) Fire(e *logrus.Entry) error {
	if strings.Contains(e.Message, h.match) && (!h.exact || e.Message == h.match) {
		h.once.Do(func() {
			close(h.started)
			select {
			case <-h.release:
			case <-time.After(5 * time.Second):
			}
		})
	}
	return nil
}

func comparisonWait(t *testing.T, c <-chan struct{}) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(5 * time.Second):
		t.Fatal("barrier timeout")
	}
}

type comparisonConsumer struct {
	registrationIntegrationConsumer
	deleted []string
}

func (a *comparisonConsumer) UEPolicyControlCreate(_ stdcontext.Context, _ context.UePolicyPCF,
	r models.Pcf_UEPolCtrl_PolicyAssociationRequest,
) consumer.UePolicyCreateResponse {
	a.mu.Lock()
	a.create++
	a.request = r
	id := fmt.Sprintf("p%d", a.create)
	a.mu.Unlock()
	return consumer.UePolicyCreateResponse{Result: context.UePolicyCreateResult{
		Outcome: context.UePolicyCreateSucceeded, Association: context.UePolicyAssociationRef{
			ID: id, URI: "https://pcf.example/npcf-ue-policy-control/v1/policies/" + id,
		},
	}}
}

func (a *comparisonConsumer) UEPolicyControlDelete(_ stdcontext.Context, _ context.UePolicyPCF,
	r context.UePolicyAssociationRef,
) consumer.UePolicyDeleteResponse {
	a.mu.Lock()
	a.remove++
	a.deleted = append(a.deleted, r.ID)
	a.mu.Unlock()
	return consumer.UePolicyDeleteResponse{Outcome: consumer.UePolicyDeleteConfirmedDeleted}
}

func comparisonObservation(t *testing.T, phase string, ue *context.AmfUe,
	c *uepolicy.Coordinator, a *comparisonConsumer,
) {
	t.Helper()
	s := ue.UePolicyAssociationSnapshot()
	demand, ready := context.UePolicyAccessMask(0), context.UePolicyAccessMask(0)
	for _, v := range c.Status() {
		if v.Owner == ue {
			demand = v.Demand
			ready = v.Ready
		}
	}
	ran := ue.GetRanUe(models.AccessType_3_GPP_ACCESS)
	blocked := false
	if ran != nil {
		blocked = ran.UEPolicyDeliveryBlocked()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	t.Logf("phase=%s state=%s demand=%d ready=%d assocState=%d association=%s generation=%d "+
		"retired=%v timer=%v ranBlocked=%v creates=%d deletes=%v",
		phase, ue.State[models.AccessType_3_GPP_ACCESS].Current(), demand, ready, s.State, s.Association.ID,
		s.Generation, s.Retired, ue.T3550 != nil, blocked, a.create, a.deleted)
}

func comparisonSendDereg(ue *context.AmfUe) error {
	return DispatchGmmMessage(ue, models.AccessType_3_GPP_ACCESS, 0, notSwitchOff())
}

func TestUePolicyDeregistrationRegressionFSMGap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &comparisonConsumer{}
		ue, c, _ := integrationCoordinator(t, &factory.Ursp{Enabled: true}, a)
		integrationAccept(t, ue, ie.RegType_InitialReg)
		integrationComplete(t, ue)
		synctest.Wait()
		h := &comparisonBarrier{
			match:   "Handle event[Initialize Deregistration]",
			started: make(chan struct{}), release: make(chan struct{}),
		}
		l := logrus.New()
		l.SetOutput(io.Discard)
		l.AddHook(h)
		saved := logger.GmmLog
		logger.GmmLog = logrus.NewEntry(l)
		done := make(chan struct{})
		var once sync.Once
		t.Cleanup(func() { once.Do(func() { close(h.release) }); comparisonWait(t, done); logger.GmmLog = saved })
		go func() {
			defer close(done)
			if err := comparisonSendDereg(ue); err != nil && !errors.Is(err, context.ErrUePolicyStale) {
				t.Errorf("deregistration: %v", err)
			}
		}()
		comparisonWait(t, h.started)
		synctest.Wait()
		comparisonObservation(t, "old_fsm_paused", ue, c, a)
		integrationAccept(t, ue, ie.RegType_MobilityRegUpdating)
		integrationComplete(t, ue)
		synctest.Wait()
		comparisonObservation(t, "new_registration_ready", ue, c, a)
		once.Do(func() { close(h.release) })
		comparisonWait(t, done)
		synctest.Wait()
		comparisonObservation(t, "old_fsm_resumed", ue, c, a)
		require.False(t, ue.State[models.AccessType_3_GPP_ACCESS].Is(context.Registered),
			"generic baseline FSM overwrite is intentionally not repaired")
		for _, status := range c.Status() {
			if status.Owner == ue {
				require.Equal(t, context.UePolicyAccess3GPP, status.Demand)
				require.Zero(t, status.Ready)
			}
		}
	})
}

func TestUePolicyDeregistrationRegressionCleanupGap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &comparisonConsumer{}
		ue, c, _ := integrationCoordinator(t, &factory.Ursp{Enabled: true}, a)
		access := models.AccessType_3_GPP_ACCESS
		integrationAccept(t, ue, ie.RegType_InitialReg)
		integrationComplete(t, ue)
		synctest.Wait()
		h := &comparisonBarrier{
			match:   "Handle Deregistration Request(UE Originating)",
			started: make(chan struct{}), release: make(chan struct{}),
		}
		l := logrus.New()
		l.SetOutput(io.Discard)
		l.AddHook(h)
		ue.GmmLog = logrus.NewEntry(l)
		done := make(chan struct{})
		var once sync.Once
		t.Cleanup(func() { once.Do(func() { close(h.release) }); comparisonWait(t, done) })
		go func() {
			defer close(done)
			if err := comparisonSendDereg(ue); err != nil && !errors.Is(err, context.ErrUePolicyStale) {
				t.Errorf("deregistration: %v", err)
			}
		}()
		comparisonWait(t, h.started)
		synctest.Wait()
		comparisonObservation(t, "old_cleanup_paused", ue, c, a)
		oldRan := ue.GetRanUe(access)
		newRan := &context.RanUe{Ran: oldRan.Ran, RanUeNgapId: 2, AmfUeNgapId: 2, Tai: oldRan.Tai, Log: oldRan.Log}
		gmm_common.AttachRanUeToAmfUeAndReleaseOldIfAny(ue, newRan)
		integrationAccept(t, ue, ie.RegType_InitialReg)
		integrationComplete(t, ue)
		synctest.Wait()
		require.Equal(t, "p2", ue.UePolicyAssociationSnapshot().Association.ID)
		// A further registration owns a real production T3550 and the new RanUe.
		context.GetSelf().T3550Cfg = factory.TimerValue{Enable: true, ExpireTime: time.Hour, MaxRetryTimes: 4}
		integrationAccept(t, ue, ie.RegType_MobilityRegUpdating)
		require.NotNil(t, ue.T3550)
		require.False(t, newRan.UEPolicyDeliveryBlocked())
		comparisonObservation(t, "new_registration_pending", ue, c, a)
		once.Do(func() { close(h.release) })
		comparisonWait(t, done)
		synctest.Wait()
		comparisonObservation(t, "old_cleanup_resumed", ue, c, a)
		require.NotNil(t, ue.T3550, "stale cleanup must preserve the new timer")
		require.False(t, newRan.UEPolicyDeliveryBlocked(), "stale cleanup must not admit release")
		require.NotEqual(t, context.UeContextReleaseUeContext, newRan.ReleaseAction)
		require.False(t, ue.UePolicyAssociationSnapshot().Retired)
		require.Equal(t, "p2", ue.UePolicyAssociationSnapshot().Association.ID)
		_, deletedBefore := a.observed()
		require.Equal(t, []string{"p1"}, deletedBefore)
		// This is the exact cleanup function selected by NGAP Release Complete for
		// ReleaseUeContext. The test does not claim to exercise the NGAP wire dispatcher.
		gmm_common.RemoveAmfUe(ue, false)
		synctest.Wait()
		comparisonObservation(t, "release_complete_cleanup_bridge", ue, c, a)
		require.True(t, ue.UePolicyAssociationSnapshot().Retired)
		_, deletedAfter := a.observed()
		require.Equal(t, []string{"p1", "p2"}, deletedAfter)
	})
}

func TestUePolicyDeregistrationRegressionBeforeCapture(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &comparisonConsumer{}
		ue, c, _ := integrationCoordinator(t, &factory.Ursp{Enabled: true}, a)
		integrationAccept(t, ue, ie.RegType_InitialReg)
		integrationComplete(t, ue)
		synctest.Wait()
		h := &comparisonBarrier{
			match:   "Handle event[Gmm Message], transition from [Registered]",
			started: make(chan struct{}), release: make(chan struct{}),
		}
		l := logrus.New()
		l.SetOutput(io.Discard)
		l.AddHook(h)
		saved := logger.GmmLog
		logger.GmmLog = logrus.NewEntry(l)
		done := make(chan struct{})
		var once sync.Once
		t.Cleanup(func() { once.Do(func() { close(h.release) }); comparisonWait(t, done); logger.GmmLog = saved })
		go func() {
			defer close(done)
			if err := comparisonSendDereg(ue); err != nil && !errors.Is(err, context.ErrUePolicyStale) {
				t.Errorf("deregistration: %v", err)
			}
		}()
		comparisonWait(t, h.started)
		integrationAccept(t, ue, ie.RegType_MobilityRegUpdating)
		integrationComplete(t, ue)
		synctest.Wait()
		comparisonObservation(t, "before_capture_new_registration_ready", ue, c, a)
		once.Do(func() { close(h.release) })
		comparisonWait(t, done)
		synctest.Wait()
		comparisonObservation(t, "before_capture_old_event_resumed", ue, c, a)
		require.Equal(t, context.UePolicyAccess3GPP, ue.UePolicyAssociationSnapshot().Accesses)
		require.True(t, ue.State[models.AccessType_3_GPP_ACCESS].Is(context.Registered))
		require.Equal(t, "p1", ue.UePolicyAssociationSnapshot().Association.ID)
		_, deleted := a.observed()
		require.Empty(t, deleted)
	})
}

func TestUePolicyDeregistrationRegressionStaleReadiness(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &comparisonConsumer{}
		ue, c, _ := integrationCoordinator(t, &factory.Ursp{Enabled: true}, a)
		integrationAccept(t, ue, ie.RegType_InitialReg)
		integrationComplete(t, ue)
		synctest.Wait()
		h := &comparisonBarrier{
			match:   "Handle event[Initialize Deregistration]",
			started: make(chan struct{}), release: make(chan struct{}),
		}
		l := logrus.New()
		l.SetOutput(io.Discard)
		l.AddHook(h)
		saved := logger.GmmLog
		logger.GmmLog = logrus.NewEntry(l)
		done := make(chan struct{})
		var once, discoveryOnce sync.Once
		started, releaseDiscovery := make(chan struct{}), make(chan struct{})
		t.Cleanup(func() {
			once.Do(func() { close(h.release) })
			discoveryOnce.Do(func() { close(releaseDiscovery) })
			comparisonWait(t, done)
			logger.GmmLog = saved
		})
		go func() {
			defer close(done)
			if err := comparisonSendDereg(ue); err != nil && !errors.Is(err, context.ErrUePolicyStale) {
				t.Errorf("deregistration: %v", err)
			}
		}()
		comparisonWait(t, h.started)
		synctest.Wait()
		// Normalize both versions to an already-cleaned old association using the
		// production termination callback when the baseline still owns p1.
		if ue.UePolicyAssociationSnapshot().State == context.UePolicyActive {
			require.True(t, ue.HandleUePolicyCallback(ue.UePolicyCallbackBinding(), true,
				func(context.UePolicyAssociationSnapshot) bool { return true }))
		}
		synctest.Wait()
		require.Equal(t, context.UePolicyIdle, ue.UePolicyAssociationSnapshot().State)
		a.search = func(_ stdcontext.Context) { close(started); comparisonWait(t, releaseDiscovery) }
		integrationAccept(t, ue, ie.RegType_MobilityRegUpdating)
		integrationComplete(t, ue)
		comparisonWait(t, started)
		once.Do(func() { close(h.release) })
		comparisonWait(t, done)
		require.False(t, ue.State[models.AccessType_3_GPP_ACCESS].Is(context.Registered))
		comparisonObservation(t, "stale_readiness_before_discovery_return", ue, c, a)
		discoveryOnce.Do(func() { close(releaseDiscovery) })
		synctest.Wait()
		comparisonObservation(t, "stale_readiness_after_discovery_return", ue, c, a)
		a.mu.Lock()
		creates := a.create
		a.mu.Unlock()
		require.Equal(t, 1, creates, "stale readiness must not admit a second POST")
		for _, status := range c.Status() {
			if status.Owner == ue {
				require.Equal(t, context.UePolicyAccess3GPP, status.Demand)
				require.Zero(t, status.Ready)
			}
		}
	})
}

// Pause in the real event callback AFTER its readiness fence but BEFORE util
// State.Set. A new registration cannot reset the still-pending transition fence.
func TestUePolicyDeregistrationTransitionReadinessFence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &comparisonConsumer{}
		ue, c, _ := integrationCoordinator(t, &factory.Ursp{Enabled: true}, a)
		integrationAccept(t, ue, ie.RegType_InitialReg)
		integrationComplete(t, ue)
		synctest.Wait()
		h := &comparisonBarrier{
			match: string(InitDeregistrationEvent), exact: true,
			started: make(chan struct{}), release: make(chan struct{}),
		}
		l := logrus.New()
		l.SetOutput(io.Discard)
		l.SetLevel(logrus.DebugLevel)
		l.AddHook(h)
		saved := logger.GmmLog
		logger.GmmLog = logrus.NewEntry(l)
		done := make(chan struct{})
		var once sync.Once
		t.Cleanup(func() { once.Do(func() { close(h.release) }); comparisonWait(t, done); logger.GmmLog = saved })
		go func() { defer close(done); require.NoError(t, comparisonSendDereg(ue)) }()
		comparisonWait(t, h.started)
		synctest.Wait()
		integrationAccept(t, ue, ie.RegType_MobilityRegUpdating)
		integrationComplete(t, ue)
		synctest.Wait()
		require.True(t, ue.State[models.AccessType_3_GPP_ACCESS].Is(context.Registered))
		for _, status := range c.Status() {
			if status.Owner == ue {
				require.Equal(t, context.UePolicyAccess3GPP, status.Demand)
				require.Zero(t, status.Ready)
			}
		}
		creates, _ := a.observed()
		require.Equal(t, 1, creates)
		once.Do(func() { close(h.release) })
		comparisonWait(t, done)
		synctest.Wait()
		require.False(t, ue.State[models.AccessType_3_GPP_ACCESS].Is(context.Registered))
		creates, _ = a.observed()
		require.Equal(t, 1, creates)
	})
}

func (a *comparisonConsumer) observed() (int, []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.create, append([]string(nil), a.deleted...)
}
