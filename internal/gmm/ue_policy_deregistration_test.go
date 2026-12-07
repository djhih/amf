package gmm

import (
	stdcontext "context"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	ngaptesting "github.com/free5gc/amf/internal/ngap/testing"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	nas_message "github.com/free5gc/nas/message"
	ngap_message "github.com/free5gc/ngap/message"
	"github.com/free5gc/openapi/models"
)

func TestUePolicyDeregistrationSwitchOff(t *testing.T) {
	for _, switchOff := range []bool{false, true} {
		t.Run(map[bool]string{false: "ordinary", true: "switch off"}[switchOff], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				api := &registrationIntegrationConsumer{}
				ue, _, _ := integrationCoordinator(t, &factory.Ursp{Enabled: true}, api)
				integrationAccept(t, ue, ie.RegType_InitialReg)
				integrationComplete(t, ue)
				synctest.Wait()
				assertRegistrationIO(t, api, 1, 1, 0)
				conn := ue.GetRanUe(models.AccessType_3_GPP_ACCESS).Ran.Conn.(*ngaptesting.SctpConnStub)
				before := len(conn.MsgList)
				request := notSwitchOff()
				request.DeregType.Switchoff = switchOff
				sendGmmMessage(t, ue, request)
				accepts := 0
				for i := before; i < len(conn.MsgList); i++ {
					if _, ok := sent(t, conn, i).(*ngap_message.DownlinkNASTransport); ok {
						accepts++
					}
				}
				if switchOff {
					require.Zero(t, accepts, "switch-off does not send or wait for NAS Accept")
				} else {
					require.Equal(t, 1, accepts)
				}
				synctest.Wait()
				require.True(t, ue.State[models.AccessType_3_GPP_ACCESS].Is(context.Deregistered))
				require.Zero(t, ue.UePolicyAssociationSnapshot().Accesses)
				assertRegistrationIO(t, api, 1, 1, 1)
			})
		})
	}
}

func TestUePolicyDeregistrationTargetFromRequest(t *testing.T) {
	ue, r := integrationDeregistrationRecorder(t)
	other := models.AccessType_NON_3_GPP_ACCESS
	ue.BeginUePolicyRegistration(other)
	ue.AcceptUePolicyRegistration(other)
	request := notSwitchOff()
	request.DeregType.AccessType = ie.AccessType_Non3gpp
	token, err := captureUePolicyDeregistration(ue, models.AccessType_3_GPP_ACCESS, request)
	require.NoError(t, err)
	require.True(t, ue.ApplyUePolicyDeregistration(token))
	require.Equal(t, context.UePolicyAccessNon3GPP, r.events[len(r.events)-1].Access)
	require.False(t, r.events[len(r.events)-1].Demand)
	// The source access still accepts proof, demonstrating that it was not blocked.
	access := models.AccessType_3_GPP_ACCESS
	ue.State[access].Set(context.Registered)
	ue.SetOnGoing(access, &context.OnGoing{Procedure: context.OnGoingProcedureNothing})
	ue.CompleteUePolicyRegistration(access, ue.UePolicyRegistrationRevision(access), true)
	require.True(t, r.events[len(r.events)-1].Demand)
}

func integrationDeregistrationRecorder(t *testing.T) (*context.AmfUe, *policyHookRecorder) {
	t.Helper()
	ue := newGutiTestUe(t, false)
	self := context.GetSelf()
	r := &policyHookRecorder{}
	self.SetUePolicyRegistrationObserver(r)
	t.Cleanup(func() { self.SetUePolicyRegistrationObserver(nil) })
	ue.PcfId = policyHookPCFID
	ue.BeginUePolicyRegistration(models.AccessType_3_GPP_ACCESS)
	ue.AcceptUePolicyRegistration(models.AccessType_3_GPP_ACCESS)
	return ue, r
}

func TestUePolicyDeregistrationDeferredRevision(t *testing.T) {
	ue, r := integrationDeregistrationRecorder(t)
	access := models.AccessType_3_GPP_ACCESS
	ue.State[access].Set(context.ContextSetup)
	ue.RequestIdentityType = ie.IdType_5GS_SUCI
	request := notSwitchOff()
	require.NoError(t, handleDeregistrationRequestDuringRegistration(ue.State[access], ue, access, request))
	token := ue.DeferredUePolicyDeregistrationToken(request)
	start, result, done := make(chan struct{}), make(chan error, 1), make(chan struct{})
	var once sync.Once
	go func() {
		defer close(done)
		select {
		case <-start:
			_, err := progressDeferredDeregistration(ue.State[access], ue, access, request, token)
			result <- err
		case <-t.Context().Done():
		}
	}()
	t.Cleanup(func() {
		once.Do(func() { close(start) })
		select {
		case <-done:
		case <-time.After(integrationBudget):
			t.Error("deferred worker did not finish")
		}
	})
	ue.BeginUePolicyRegistrationProcedure(access)
	ue.AcceptUePolicyRegistration(access)
	newRequest := gutiTestRegistrationRequest(t, ie.RegType_InitialReg, ue.GetGuti())
	ue.RegistrationRequest = newRequest
	before := len(r.events)
	once.Do(func() { close(start) })
	select {
	case err := <-result:
		require.ErrorIs(t, err, context.ErrUePolicyStale)
	case <-time.After(integrationBudget):
		t.Fatal("deferred worker timed out")
	}
	require.Same(t, newRequest, ue.RegistrationRequest)
	require.True(t, ue.State[access].Is(context.ContextSetup))
	require.Equal(t, context.OnGoingProcedureRegistration, ue.OnGoing(access).Procedure)
	require.Len(t, r.events, before)
}

func TestUePolicyDeregistrationDeferredComplete(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := &registrationIntegrationConsumer{}
		ue, _, _ := integrationCoordinator(t, &factory.Ursp{Enabled: true}, api)
		integrationAccept(t, ue, ie.RegType_MobilityRegUpdating)
		request := notSwitchOff()
		sendGmmMessage(t, ue, request)
		require.Same(t, request, ue.DeferredDeregistrationRequest)
		sendGmmMessage(t, ue, &nas_message.RegComplete{})
		synctest.Wait()
		require.True(t, ue.State[models.AccessType_3_GPP_ACCESS].Is(context.Deregistered))
		require.Nil(t, ue.DeferredDeregistrationRequest)
		assertRegistrationIO(t, api, 0, 0, 0)
	})
}

func TestUePolicyDeregistrationOff(t *testing.T) {
	for _, ursp := range []*factory.Ursp{nil, {Enabled: false}} {
		synctest.Test(t, func(t *testing.T) {
			api := &registrationIntegrationConsumer{}
			ue, _, _ := integrationCoordinator(t, ursp, api)
			integrationAccept(t, ue, ie.RegType_InitialReg)
			integrationComplete(t, ue)
			sendGmmMessage(t, ue, notSwitchOff())
			synctest.Wait()
			require.True(t, ue.State[models.AccessType_3_GPP_ACCESS].Is(context.Deregistered))
			assertRegistrationIO(t, api, 0, 0, 0)
		})
	}
}

func TestUePolicyDeregistrationDuringAcquisition(t *testing.T) {
	for _, stage := range []string{"discovery", "create"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				started, release := make(chan struct{}), make(chan struct{})
				var once sync.Once
				api := &registrationIntegrationConsumer{}
				block := func(_ stdcontext.Context) {
					close(started)
					select {
					case <-release:
					case <-time.After(integrationBudget):
						t.Error("acquisition barrier timed out")
					}
				}
				if stage == "discovery" {
					api.search = block
				} else {
					api.post = block
				}
				ue, _, _ := integrationCoordinator(t, &factory.Ursp{Enabled: true}, api)
				t.Cleanup(func() { once.Do(func() { close(release) }) })
				integrationAccept(t, ue, ie.RegType_InitialReg)
				integrationComplete(t, ue)
				select {
				case <-started:
				case <-time.After(integrationBudget):
					t.Fatal("acquisition did not start")
				}
				sendGmmMessage(t, ue, notSwitchOff())
				once.Do(func() { close(release) })
				synctest.Wait()
				if stage == "discovery" {
					assertRegistrationIO(t, api, 1, 0, 0)
				} else {
					assertRegistrationIO(t, api, 1, 1, 1)
				}
				require.Equal(t, context.UePolicyIdle, ue.UePolicyAssociationSnapshot().State)
			})
		})
	}
}

func TestUePolicyDeregistrationLastAccessCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := &registrationIntegrationConsumer{}
		ue, _, _ := integrationCoordinator(t, &factory.Ursp{Enabled: true}, api)
		integrationAccept(t, ue, ie.RegType_InitialReg)
		integrationComplete(t, ue)
		synctest.Wait()
		other := models.AccessType_NON_3_GPP_ACCESS
		ue.BeginUePolicyRegistration(other)
		ue.AcceptUePolicyRegistration(other)
		request := notSwitchOff()
		token, err := captureUePolicyDeregistration(ue, models.AccessType_3_GPP_ACCESS, request)
		require.NoError(t, err)
		require.True(t, ue.ApplyUePolicyDeregistration(token))
		synctest.Wait()
		assertRegistrationIO(t, api, 1, 1, 0)
		require.Equal(t, context.UePolicyAccessNon3GPP, ue.UePolicyAssociationSnapshot().Accesses)
		// Both-access request carries two different registration revisions. It
		// removes the remaining demand without depending on the legacy dual FSM.
		request.DeregType.AccessType = ie.AccessType_3gppAndNon3gpp
		token, err = captureUePolicyDeregistration(ue, models.AccessType_3_GPP_ACCESS, request)
		require.NoError(t, err)
		require.True(t, ue.ApplyUePolicyDeregistration(token))
		synctest.Wait()
		assertRegistrationIO(t, api, 1, 1, 1)
		require.Equal(t, context.UePolicyIdle, ue.UePolicyAssociationSnapshot().State)
	})
}
