package gmm

import (
	"fmt"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/logger"
	ngaptesting "github.com/free5gc/amf/internal/ngap/testing"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	"github.com/free5gc/openapi/models"
)

func continuationUe(t *testing.T, ursp *factory.Ursp) (
	*context.AmfUe, *registrationIntegrationConsumer, *ngaptesting.SctpConnStub, *ngaptesting.SctpConnStub,
) {
	t.Helper()
	api := &registrationIntegrationConsumer{}
	ue, _, _ := integrationCoordinator(t, ursp, api)
	integrationAccept(t, ue, ie.RegType_InitialReg)
	integrationComplete(t, ue)
	synctest.Wait()
	other := models.AccessType_NON_3_GPP_ACCESS
	conn := new(ngaptesting.SctpConnStub)
	ue.AttachRanUe(&context.RanUe{
		Ran:         &context.AmfRan{AnType: other, Conn: conn, Log: logger.NgapLog},
		RanUeNgapId: 2, AmfUeNgapId: 2, Log: logger.NgapLog,
	})
	ue.State[other].Set(context.Registered)
	ue.BeginUePolicyRegistration(other)
	ue.AcceptUePolicyRegistration(other)
	first := ue.GetRanUe(models.AccessType_3_GPP_ACCESS).Ran.Conn.(*ngaptesting.SctpConnStub)
	first.MsgList = nil
	return ue, api, first, conn
}

// Keep reporting an invalid first-access FSM transition while completing the
// valid non-3GPP source transition. Registered is now a valid target (Phase 4B.2).
func TestUePolicyDeregistrationBothAccessContinuation(t *testing.T) {
	for _, cfg := range []struct {
		name string
		ursp *factory.Ursp
	}{
		{"enabled", &factory.Ursp{Enabled: true}}, {"disabled", &factory.Ursp{Enabled: false}}, {"omitted", nil},
	} {
		for _, entry := range []string{"FSM", "handler"} {
			t.Run(cfg.name+"/"+entry, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					ue, api, first, source := continuationUe(t, cfg.ursp)
					ue.State[models.AccessType_3_GPP_ACCESS].Set(context.Authentication)
					access := models.AccessType_NON_3_GPP_ACCESS
					request := notSwitchOff()
					request.DeregType.AccessType = ie.AccessType_3gppAndNon3gpp
					request.DeregType.Switchoff = true
					if entry == "FSM" {
						// Production event admission, Registered callback, Entry, and cleanup.
						require.NoError(t, DispatchGmmMessage(ue, access, 0, request))
					} else {
						// Direct entry also verifies the cleanup's returned error, which the void
						// FSM Entry callback logs rather than returning through DispatchGmmMessage.
						ue.State[access].Set(context.DeregistrationInitiated)
						err := HandleDeregistrationRequest(ue, access, request)
						require.ErrorContains(t, err, "Unknown transition[From: Authentication, Event: Deregistration Accept]")
					}
					require.Equal(t, []string{"*message.UEContextReleaseCommand"}, sentNames(t, first))
					require.Equal(t, []string{"*message.UEContextReleaseCommand"}, sentNames(t, source))
					require.True(t, ue.State[access].Is(context.Deregistered))
					require.True(t, ue.State[models.AccessType_3_GPP_ACCESS].Is(context.Authentication),
						"an invalid first-access transition must not skip the other target")
					synctest.Wait()
					if cfg.ursp != nil && cfg.ursp.Enabled {
						assertRegistrationIO(t, api, 1, 1, 1)
					} else {
						assertRegistrationIO(t, api, 0, 0, 0)
					}
				})
			})
		}
	}
}

// Only the first release's actual SCTP write is paused. No producer or
// ownership lock is held across this barrier; every wait is bounded.
type continuationConn struct {
	*ngaptesting.SctpConnStub
	started, release chan struct{}
	once             sync.Once
}

func (c *continuationConn) Write(b []byte) (int, error) {
	c.once.Do(func() { close(c.started) })
	select {
	case <-c.release:
		return c.SctpConnStub.Write(b)
	case <-time.After(integrationBudget):
		return 0, fmt.Errorf("deregistration continuation barrier timed out")
	}
}

func TestUePolicyDeregistrationContinuationFences(t *testing.T) {
	for _, change := range []string{"revision", "RAN identity"} {
		t.Run(change, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ue, _, first, source := continuationUe(t, &factory.Ursp{Enabled: true})
				ue.State[models.AccessType_3_GPP_ACCESS].Set(context.Authentication)
				access := models.AccessType_NON_3_GPP_ACCESS
				ue.State[access].Set(context.DeregistrationInitiated)
				barrier := &continuationConn{SctpConnStub: first, started: make(chan struct{}), release: make(chan struct{})}
				ue.GetRanUe(models.AccessType_3_GPP_ACCESS).Ran.Conn = barrier
				request := notSwitchOff()
				request.DeregType.AccessType = ie.AccessType_3gppAndNon3gpp
				request.DeregType.Switchoff = true
				done := make(chan struct{})
				result := make(chan error, 1)
				var once sync.Once
				t.Cleanup(func() { once.Do(func() { close(barrier.release) }); comparisonWait(t, done) })
				go func() { defer close(done); result <- HandleDeregistrationRequest(ue, access, request) }()
				comparisonWait(t, barrier.started)
				replacement := new(ngaptesting.SctpConnStub)
				if change == "revision" {
					// Reuse exactly the same RanUe; only the registration revision advances.
					ue.BeginUePolicyRegistrationProcedure(access)
					ue.State[access].Set(context.ContextSetup)
					ue.AcceptUePolicyRegistration(access)
				} else {
					// Keep the revision, but replace the target RAN resource captured earlier.
					ue.AttachRanUe(&context.RanUe{
						Ran:         &context.AmfRan{AnType: access, Conn: replacement, Log: logger.NgapLog},
						RanUeNgapId: 3, AmfUeNgapId: 3, Log: logger.NgapLog,
					})
				}
				once.Do(func() { close(barrier.release) })
				comparisonWait(t, done)
				err := <-result
				require.ErrorIs(t, err, context.ErrUePolicyStale)
				if change == "RAN identity" {
					// The first FSM error must survive the later identity-fence rejection.
					require.ErrorContains(t, err, "Unknown transition[From: Authentication, Event: Deregistration Accept]")
					require.True(t, ue.State[access].Is(context.DeregistrationInitiated))
				} else {
					require.True(t, ue.State[access].Is(context.ContextSetup))
				}
				require.Equal(t, []string{"*message.UEContextReleaseCommand"}, sentNames(t, first))
				require.Empty(t, source.MsgList)
				require.Empty(t, replacement.MsgList)
				require.False(t, ue.GetRanUe(access).UEPolicyDeliveryBlocked())
				synctest.Wait()
			})
		})
	}
}
