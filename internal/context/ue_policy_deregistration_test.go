package context

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/amf/pkg/factory"
	nas_message "github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
)

func deregistrationFixture(t *testing.T) (*AmfUe, *registrationRecorder) {
	t.Helper()
	ue, recorder := policyRegistrationFixture()
	for _, access := range policyDeregistrationAccesses {
		ue.BeginUePolicyRegistration(access)
		require.NotZero(t, ue.AcceptUePolicyRegistration(access))
	}
	return ue, recorder
}

func TestUePolicyDeregistrationTargets(t *testing.T) {
	for _, mask := range []UePolicyAccessMask{UePolicyAccess3GPP, UePolicyAccessNon3GPP, uePolicyAllAccesses} {
		t.Run(string(rune('0'+mask)), func(t *testing.T) {
			ue, r := deregistrationFixture(t)
			token, err := ue.CaptureUePolicyDeregistration(models.AccessType_3_GPP_ACCESS, mask)
			require.NoError(t, err)
			require.NotEqual(t, token.procedure.revisions[0], token.procedure.revisions[1], "both revisions differ")
			require.True(t, ue.ApplyUePolicyDeregistration(token))
			count := len(r.events)
			require.True(t, ue.ApplyUePolicyDeregistration(token))
			require.Len(t, r.events, count, "duplicate must not publish another event")
			for i, access := range policyDeregistrationAccesses {
				s := ue.uePolicyRegistration.accesses[access]
				require.Equal(t, mask&(1<<i) == 0, s.demand)
				require.Equal(t, mask&(1<<i) != 0, s.blocked)
			}
		})
	}
}

func TestUePolicyDeregistrationStaleAndProcedureIdentity(t *testing.T) {
	ue, r := deregistrationFixture(t)
	access := models.AccessType_3_GPP_ACCESS
	token, err := ue.CaptureUePolicyDeregistration(access, uePolicyAllAccesses)
	require.NoError(t, err)
	// A registration of just the OTHER target makes the entire token stale;
	// the first target must not be partially cleared before discovering that.
	ue.BeginUePolicyRegistration(models.AccessType_NON_3_GPP_ACCESS)
	before := len(r.events)
	require.False(t, ue.ApplyUePolicyDeregistration(token))
	require.Len(t, r.events, before)
	require.True(t, ue.uePolicyRegistration.accesses[access].demand)
	old, err := ue.CaptureUePolicyDeregistration(access, UePolicyAccess3GPP)
	require.NoError(t, err)
	newer, err := ue.CaptureUePolicyDeregistration(access, UePolicyAccess3GPP)
	require.NoError(t, err)
	require.False(t, ue.ApplyUePolicyDeregistration(old), "same revision, different procedure")
	require.True(t, ue.ApplyUePolicyDeregistration(newer))
	other, _ := deregistrationFixture(t)
	require.False(t, other.ApplyUePolicyDeregistration(newer), "owner identity")
	require.False(t, ue.ApplyUePolicyDeregistration(UePolicyDeregistrationToken{}))
}

func TestUePolicyDeregistrationLateEvent(t *testing.T) {
	ue, r := deregistrationFixture(t)
	access := models.AccessType_3_GPP_ACCESS
	token, err := ue.CaptureUePolicyDeregistration(access, UePolicyAccess3GPP)
	require.NoError(t, err)
	start, result, done := make(chan struct{}), make(chan bool, 1), make(chan struct{})
	ctx := t.Context()
	go func() {
		defer close(done)
		select {
		case <-start:
			result <- ue.ApplyUePolicyDeregistration(token)
		case <-ctx.Done():
		}
	}()
	var once sync.Once
	t.Cleanup(func() {
		once.Do(func() { close(start) })
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("late event worker did not finish")
		}
	})
	ue.BeginUePolicyRegistration(access)
	ue.AcceptUePolicyRegistration(access)
	before := len(r.events)
	once.Do(func() { close(start) })
	select {
	case applied := <-result:
		require.False(t, applied)
	case <-time.After(time.Second):
		t.Fatal("late event timed out")
	}
	require.Len(t, r.events, before)
	require.True(t, ue.uePolicyRegistration.accesses[access].demand)
}

func TestUePolicyDeregistrationDeferredAndRetired(t *testing.T) {
	ue, _ := deregistrationFixture(t)
	access := models.AccessType_3_GPP_ACCESS
	token, err := ue.CaptureUePolicyDeregistration(access, UePolicyAccess3GPP)
	require.NoError(t, err)
	request := &nas_message.DeregReqUEOrig{}
	require.True(t, ue.DeferUePolicyDeregistration(request, token))
	require.Equal(t, token, ue.DeferredUePolicyDeregistrationToken(request))
	require.Equal(t, UePolicyDeregistrationToken{}, ue.DeferredUePolicyDeregistrationToken(&nas_message.DeregReqUEOrig{}))
	ue.BeginUePolicyRegistration(access)
	require.Nil(t, ue.DeferredDeregistrationRequest)
	require.Equal(t, UePolicyDeregistrationToken{}, ue.DeferredUePolicyDeregistrationToken(request))
	require.False(t, ue.DeferUePolicyDeregistration(request, token))
	require.False(t, ue.ApplyUePolicyDeregistration(token))
	current, err := ue.CaptureUePolicyDeregistration(access, UePolicyAccess3GPP)
	require.NoError(t, err)
	ue.RetireUePolicyAssociation()
	require.False(t, ue.ApplyUePolicyDeregistration(current))
}

func TestUePolicyDeregistrationConcurrentDuplicate(t *testing.T) {
	ue, r := deregistrationFixture(t)
	token, err := ue.CaptureUePolicyDeregistration(models.AccessType_3_GPP_ACCESS, uePolicyAllAccesses)
	require.NoError(t, err)
	before := len(r.events)
	start, results := make(chan struct{}), make(chan bool, 8)
	for range 8 {
		go func() {
			<-start
			results <- ue.ApplyUePolicyDeregistration(token)
		}()
	}
	close(start)
	for range 8 {
		select {
		case result := <-results:
			require.True(t, result)
		case <-time.After(time.Second):
			t.Fatal("duplicate apply timed out")
		}
	}
	require.Len(t, r.events, before+2)
}

func TestUePolicyDeregistrationWithoutObserver(t *testing.T) {
	ue, _ := deregistrationFixture(t)
	ue.servingAMF.SetUePolicyRegistrationObserver(nil)
	before := ue.UePolicyAssociationSnapshot()
	token, err := ue.CaptureUePolicyDeregistration(models.AccessType_3_GPP_ACCESS, uePolicyAllAccesses)
	require.NoError(t, err)
	require.True(t, ue.ApplyUePolicyDeregistration(token))
	require.Equal(t, before, ue.UePolicyAssociationSnapshot(), "OFF has no association operations")
}

func TestUePolicyDeregistrationDeferredSharedRegistrationData(t *testing.T) {
	ue, r := deregistrationFixture(t)
	access := models.AccessType_3_GPP_ACCESS
	token, err := ue.CaptureUePolicyDeregistration(access, UePolicyAccess3GPP)
	require.NoError(t, err)
	require.True(t, ue.DeferUePolicyDeregistration(&nas_message.DeregReqUEOrig{}, token))
	// A different access owns the shared RegistrationRequest now. Even though
	// the source and target's per-access revision did not change, a saved deferred
	// procedure must not resume its old GMM cleanup against those newer data.
	ue.BeginUePolicyRegistration(models.AccessType_NON_3_GPP_ACCESS)
	before := len(r.events)
	require.False(t, ue.ApplyUePolicyDeregistration(token))
	require.Len(t, r.events, before)
	require.True(t, ue.uePolicyRegistration.accesses[access].demand)
}

func TestUePolicyDeregistrationEarlyAdmission(t *testing.T) {
	for _, changed := range policyDeregistrationAccesses {
		t.Run(string(changed), func(t *testing.T) {
			ue, r := deregistrationFixture(t)
			source := models.AccessType_3_GPP_ACCESS
			admission := ue.AdmitUePolicyNas(source)
			ue.BeginUePolicyRegistration(changed)
			before := len(r.events)
			token, err := ue.CaptureUePolicyDeregistration(source, uePolicyAllAccesses, admission)
			require.ErrorIs(t, err, ErrUePolicyStale)
			require.False(t, ue.ApplyUePolicyDeregistration(token))
			require.Len(t, r.events, before)
			other, _ := deregistrationFixture(t)
			_, err = other.CaptureUePolicyDeregistration(source, uePolicyAllAccesses, admission)
			require.ErrorIs(t, err, ErrUePolicyStale)
		})
	}
}

func TestUePolicyDeregistrationCleanupIdentities(t *testing.T) {
	ue, _ := deregistrationFixture(t)
	access := models.AccessType_3_GPP_ACCESS
	ue.StartT3550(factory.TimerValue{Enable: true, ExpireTime: time.Hour, MaxRetryTimes: 4},
		func(int32, func() bool) {}, func() {})
	t.Cleanup(ue.StopAll5GSMMTimers)
	old := NewSmContext(5)
	old.SetAccessType(access)
	old.SetSmContextRef("old")
	ue.SmContextList.Store(int32(5), old)
	token, err := ue.CaptureUePolicyDeregistration(access, UePolicyAccess3GPP)
	require.NoError(t, err)
	resources, ok := ue.UePolicyDeregistrationResources(token)
	require.True(t, ok)
	require.Len(t, resources.SM, 1)
	ue.StopT3550()
	ue.StartT3550(factory.TimerValue{Enable: true, ExpireTime: time.Hour, MaxRetryTimes: 4},
		func(int32, func() bool) {}, func() {})
	freshTimer := ue.T3550
	fresh := NewSmContext(5)
	fresh.SetAccessType(access)
	fresh.SetSmContextRef("new")
	ue.SmContextList.Store(int32(5), fresh)
	require.True(t, ue.StopUePolicyDeregistrationTimers(token, true))
	require.Same(t, freshTimer, ue.T3550, "even within one revision, only the captured timer may stop")
	require.True(t, ue.CompleteUePolicyDeregistrationSM(token, resources.SM[0]))
	stored, ok := ue.SmContextList.Load(int32(5))
	require.True(t, ok)
	require.Same(t, fresh, stored)
	// The same object can also be repointed to another remote resource.
	ue.SmContextList.Store(int32(5), old)
	old.SetSmContextRef("reused")
	require.True(t, ue.CompleteUePolicyDeregistrationSM(token, resources.SM[0]))
	stored, ok = ue.SmContextList.Load(int32(5))
	require.True(t, ok)
	require.Same(t, old, stored)
}

func TestUePolicyDeregistrationSameRanReuse(t *testing.T) {
	ue, _ := deregistrationFixture(t)
	access := models.AccessType_3_GPP_ACCESS
	ran := &RanUe{Ran: &AmfRan{AnType: access}, Log: logger.NgapLog}
	ue.AttachRanUe(ran)
	token, err := ue.CaptureUePolicyDeregistration(access, UePolicyAccess3GPP)
	require.NoError(t, err)
	ue.BeginUePolicyRegistration(access)
	require.Same(t, ran, ue.GetRanUe(access))
	require.False(t, ue.AdmitUePolicyDeregistrationRelease(token, access, ran))
	require.False(t, ran.UEPolicyDeliveryBlocked())
	require.False(t, ue.UePolicyAssociationSnapshot().Retired)
}

func TestUePolicyDeregistrationTransitionCount(t *testing.T) {
	ue, r := deregistrationFixture(t)
	access := models.AccessType_3_GPP_ACCESS
	token, err := ue.CaptureUePolicyDeregistration(access, UePolicyAccess3GPP)
	require.NoError(t, err)
	// Concurrent duplicate FSM attempts share the procedure identity but each
	// commits independently in util. One Entry must not remove the other's fence.
	ue.UePolicyDeregistrationTransition(access, token, true)
	ue.UePolicyDeregistrationTransition(access, token, true)
	ue.BeginUePolicyRegistration(access)
	ue.State[access].Set(Registered)
	ue.SetOnGoing(access, &OnGoing{Procedure: OnGoingProcedureNothing})
	revision := ue.AcceptUePolicyRegistration(access)
	ue.CompleteUePolicyRegistration(access, revision, true)
	require.True(t, r.last(t).Demand)
	require.False(t, r.last(t).Ready)
	ue.UePolicyDeregistrationTransition(access, token, false)
	require.False(t, r.last(t).Ready)
	ue.UePolicyDeregistrationTransition(access, token, false)
	require.True(t, r.last(t).Ready)
	require.True(t, r.last(t).Demand)
}
