package gmm

import (
	stdcontext "context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	gmm_common "github.com/free5gc/amf/internal/gmm/common"
	gmm_message "github.com/free5gc/amf/internal/gmm/message"
	"github.com/free5gc/amf/internal/logger"
	ngaptesting "github.com/free5gc/amf/internal/ngap/testing"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/internal/uepolicy"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	nas_message "github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
)

const integrationBudget = 5 * time.Second

// Only NF operations are injected. Registration Accept/Complete, the lifecycle
// producer, driver, ownership fence and coordinator are production code.
type registrationIntegrationConsumer struct {
	mu                       sync.Mutex
	discover, create, remove int
	request                  models.Pcf_UEPolCtrl_PolicyAssociationRequest
	search                   func(stdcontext.Context)
	post                     func(stdcontext.Context)
}

func (a *registrationIntegrationConsumer) DiscoverUePolicyPCF(ctx stdcontext.Context,
	request consumer.UePolicyPCFDiscoveryRequest,
) (context.UePolicyPCF, error) {
	a.mu.Lock()
	a.discover++
	a.mu.Unlock()
	if a.search != nil {
		a.search(ctx)
	}
	return context.UePolicyPCF{NFInstanceID: request.AMPolicyPCFID, APIRoot: "https://pcf.example"}, nil
}

func (a *registrationIntegrationConsumer) UEPolicyControlCreate(ctx stdcontext.Context, _ context.UePolicyPCF,
	r models.Pcf_UEPolCtrl_PolicyAssociationRequest,
) consumer.UePolicyCreateResponse {
	a.mu.Lock()
	a.create++
	a.request = r
	a.mu.Unlock()
	if a.post != nil {
		a.post(ctx)
	}
	return consumer.UePolicyCreateResponse{Result: context.UePolicyCreateResult{
		Outcome: context.UePolicyCreateSucceeded,
		Association: context.UePolicyAssociationRef{
			ID: "a", URI: "https://pcf.example/npcf-ue-policy-control/v1/policies/a",
		},
	}}
}

func (a *registrationIntegrationConsumer) UEPolicyControlDelete(stdcontext.Context, context.UePolicyPCF,
	context.UePolicyAssociationRef,
) consumer.UePolicyDeleteResponse {
	a.mu.Lock()
	a.remove++
	a.mu.Unlock()
	return consumer.UePolicyDeleteResponse{Outcome: consumer.UePolicyDeleteConfirmedDeleted}
}

func (a *registrationIntegrationConsumer) counts() (int, int, int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.discover, a.create, a.remove
}

func assertRegistrationIO(t *testing.T, a *registrationIntegrationConsumer, search, create, remove int) {
	t.Helper()
	s, c, d := a.counts()
	require.Equal(t, []int{search, create, remove}, []int{s, c, d})
}

func integrationCoordinator(t *testing.T, ursp *factory.Ursp, api uepolicy.Consumer,
) (*context.AmfUe, *uepolicy.Coordinator, *context.AMFContext) {
	t.Helper()
	self := context.GetSelf()
	savedTimer, savedGuami, savedTai := self.T3550Cfg, self.ServedGuamiList, self.SupportTaiLists
	savedConfig := factory.AmfConfig
	factory.AmfConfig = &factory.Config{Configuration: &factory.Configuration{}}
	self.T3550Cfg = factory.TimerValue{Enable: false}
	self.ServedGuamiList = []models.Guami{{PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: "cafe00"}}
	self.SupportTaiLists = []models.Tai{gutiTestTai}
	local := &context.AMFContext{NfId: self.NfId, ServedGuamiList: self.ServedGuamiList}
	ue := local.NewAmfUe("imsi-208930000007488")
	ue.SecurityContextAvailable = true
	ue.NgKsi = models.Amf_Comm_NgKsi{Ksi: 1}
	gutiTestConnect(ue, 1)
	t.Cleanup(ue.Remove)
	cfg := &factory.Config{Configuration: &factory.Configuration{Ursp: ursp}}
	c, err := uepolicy.New(local, cfg, api, uepolicy.Options{})
	require.NoError(t, err)
	if cfg.GetUrspEnabled() {
		local.SetUePolicyRegistrationObserver(uepolicy.NewRegistrationDriver(c, "https://amf.example/namf-callback/v1"))
	}
	ue.PcfId = policyHookPCFID
	t.Cleanup(func() {
		ctx, cancel := stdcontext.WithTimeout(stdcontext.Background(), integrationBudget)
		defer cancel()
		require.NoError(t, c.Shutdown(ctx))
		local.SetUePolicyRegistrationObserver(nil)
		self.T3550Cfg, self.ServedGuamiList, self.SupportTaiLists = savedTimer, savedGuami, savedTai
		factory.AmfConfig = savedConfig
	})
	return ue, c, local
}

func integrationAccept(t *testing.T, ue *context.AmfUe, regType uint8) {
	t.Helper()
	access := models.AccessType_3_GPP_ACCESS
	ue.RegistrationType5GS = regType
	ue.RegistrationRequest = gutiTestRegistrationRequest(t, regType, ue.GetGuti())
	ue.State[access].Set(context.ContextSetup)
	ue.SetOnGoing(access, &context.OnGoing{Procedure: context.OnGoingProcedureRegistration})
	ue.BeginUePolicyRegistration(access)
	gmm_message.SendRegistrationAccept(ue, access, nil, nil, nil, nil, nil)
}

func integrationComplete(t *testing.T, ue *context.AmfUe) {
	t.Helper()
	require.NoError(t, HandleRegistrationComplete(ue, models.AccessType_3_GPP_ACCESS, &nas_message.RegComplete{}))
}

func TestUePolicyIntegrationRegistrationUpdates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := &registrationIntegrationConsumer{}
		ue, _, _ := integrationCoordinator(t, &factory.Ursp{Enabled: true}, api)
		integrationAccept(t, ue, ie.RegType_InitialReg)
		synctest.Wait()
		assertRegistrationIO(t, api, 0, 0, 0)
		integrationComplete(t, ue)
		synctest.Wait()
		assertRegistrationIO(t, api, 1, 1, 0)
		require.Equal(t, ue.Supi, api.request.Supi)
		require.Equal(t, context.GetSelf().NfId, api.request.ServingNfId)
		require.NotNil(t, api.request.Guami)
		for _, regType := range []uint8{ie.RegType_MobilityRegUpdating, ie.RegType_PeriodicRegUpdating} {
			integrationAccept(t, ue, regType)
			integrationComplete(t, ue)
			synctest.Wait()
			assertRegistrationIO(t, api, 1, 1, 0)
		}
	})
}

func TestUePolicyIntegrationNoAdmission(t *testing.T) {
	for _, scenario := range []string{"incomplete", "bad security", "encode failure", "deferred deregistration"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				api := &registrationIntegrationConsumer{}
				ue, _, _ := integrationCoordinator(t, &factory.Ursp{Enabled: true}, api)
				if scenario == "encode failure" {
					ue.IntegrityAlg = 0xff
				}
				integrationAccept(t, ue, ie.RegType_InitialReg)
				switch scenario {
				case "bad security":
					ue.MacFailed = true
					integrationComplete(t, ue)
				case "deferred deregistration":
					request := notSwitchOff()
					token, err := captureUePolicyDeregistration(ue, models.AccessType_3_GPP_ACCESS, request)
					require.NoError(t, err)
					require.True(t, ue.DeferUePolicyDeregistration(request, token))
					integrationComplete(t, ue)
				}
				synctest.Wait()
				assertRegistrationIO(t, api, 0, 0, 0)
			})
		})
	}
}

type failedAcceptConn struct{ ngaptesting.SctpConnStub }

func (*failedAcceptConn) Write([]byte) (int, error) { return 0, errors.New("test SCTP write failure") }

func TestUePolicyIntegrationFailedAcceptTransport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := &registrationIntegrationConsumer{}
		ue, _, _ := integrationCoordinator(t, &factory.Ursp{Enabled: true}, api)
		self := context.GetSelf()
		self.T3550Cfg = factory.TimerValue{Enable: true, ExpireTime: time.Second, MaxRetryTimes: 0}
		ue.GetRanUe(models.AccessType_3_GPP_ACCESS).Ran.Conn = &failedAcceptConn{}
		integrationAccept(t, ue, ie.RegType_InitialReg)
		<-time.After(2 * time.Second) // virtual production T3550 expiry
		synctest.Wait()
		require.True(t, ue.State[models.AccessType_3_GPP_ACCESS].Is(context.Registered))
		assertRegistrationIO(t, api, 0, 0, 0)
	})
}

func TestUePolicyIntegrationOff(t *testing.T) {
	for _, enabled := range []*factory.Ursp{nil, {Enabled: false}} {
		api := &registrationIntegrationConsumer{}
		ue, _, _ := integrationCoordinator(t, enabled, api)
		integrationAccept(t, ue, ie.RegType_InitialReg)
		integrationComplete(t, ue)
		assertRegistrationIO(t, api, 0, 0, 0)
	}
}

func waitRegistrationIntegration(t *testing.T, signal <-chan struct{}) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(integrationBudget):
		t.Error("registration integration barrier timed out")
	}
}

func TestUePolicyIntegrationDiscoveryReplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		entered, reply := make(chan struct{}), make(chan struct{})
		defer func() {
			select {
			case <-reply:
			default:
				close(reply)
			}
		}()
		api := &registrationIntegrationConsumer{search: func(stdcontext.Context) {
			close(entered)
			waitRegistrationIntegration(t, reply) // late response deliberately ignores cancellation
		}}
		ue, _, local := integrationCoordinator(t, &factory.Ursp{Enabled: true}, api)
		integrationAccept(t, ue, ie.RegType_InitialReg)
		integrationComplete(t, ue)
		waitRegistrationIntegration(t, entered)
		replacement := local.NewAmfUe(ue.Supi)
		t.Cleanup(replacement.Remove)
		require.True(t, ue.UePolicyAssociationSnapshot().Retired)
		close(reply)
		synctest.Wait()
		assertRegistrationIO(t, api, 1, 0, 0)
		require.False(t, replacement.UePolicyAssociationSnapshot().Retired)
	})
}

func TestUePolicyIntegrationShutdownLateCreate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		entered, reply := make(chan struct{}), make(chan struct{})
		defer func() {
			select {
			case <-reply:
			default:
				close(reply)
			}
		}()
		api := &registrationIntegrationConsumer{post: func(stdcontext.Context) {
			close(entered)
			waitRegistrationIntegration(t, reply) // PCF may have committed despite cancellation
		}}
		ue, c, _ := integrationCoordinator(t, &factory.Ursp{Enabled: true}, api)
		integrationAccept(t, ue, ie.RegType_InitialReg)
		integrationComplete(t, ue)
		waitRegistrationIntegration(t, entered)
		finished := make(chan error, 1)
		go func() {
			ctx, cancel := stdcontext.WithTimeout(stdcontext.Background(), integrationBudget)
			defer cancel()
			finished <- c.Shutdown(ctx)
		}()
		synctest.Wait() // shutdown has fenced admission and is waiting for the worker
		require.True(t, ue.UePolicyAssociationSnapshot().Retired)
		close(reply)
		select {
		case err := <-finished:
			require.NoError(t, err)
		case <-time.After(integrationBudget):
			t.Fatal("shutdown did not join create/cleanup")
		}
		assertRegistrationIO(t, api, 1, 1, 1)
		require.Equal(t, context.UePolicyClosed, ue.UePolicyAssociationSnapshot().State)
	})
}

func TestUePolicyIntegrationRebindT3550Readiness(t *testing.T) {
	for _, mode := range []string{"rebind", "handover"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				api := &registrationIntegrationConsumer{}
				ue, _, _ := integrationCoordinator(t, &factory.Ursp{Enabled: true}, api)
				context.GetSelf().T3550Cfg = factory.TimerValue{Enable: true, ExpireTime: time.Hour, MaxRetryTimes: 4}
				integrationAccept(t, ue, ie.RegType_InitialReg)
				ran := &context.RanUe{
					Ran: &context.AmfRan{
						AnType: models.AccessType_3_GPP_ACCESS, Conn: new(ngaptesting.SctpConnStub), Log: logger.NgapLog,
					},
					RanUeNgapId: 2, AmfUeNgapId: 2, Log: logger.NgapLog, Tai: gutiTestTai,
				}
				if mode == "rebind" {
					gmm_common.AttachRanUeToAmfUeAndReleaseOldIfAny(ue, ran)
				} else {
					gmm_common.AttachRanUeToAmfUeAndReleaseOldHandover(ue, ue.GetRanUe(models.AccessType_3_GPP_ACCESS), ran)
				}
				require.True(t, ue.State[models.AccessType_3_GPP_ACCESS].Is(context.Registered))
				require.False(t, ue.HasT3550())
				synctest.Wait()
				assertRegistrationIO(t, api, 0, 0, 0) // abort is NOT security/Complete evidence
				require.Nil(t, ue.RegistrationRequest)
				// Model the authenticated post-Accept proof which HandleNAS passes after
				// successful Service Request/UL NAS dispatch. No direct readiness override.
				access := models.AccessType_3_GPP_ACCESS
				ue.CompleteUePolicyRegistration(access, ue.UePolicyRegistrationRevision(access), true)
				synctest.Wait()
				require.Equal(t, context.OnGoingProcedureNothing, ue.OnGoing(access).Procedure,
					"lower-layer abort must not strand ongoing registration")
				assertRegistrationIO(t, api, 1, 1, 0)
			})
		})
	}
}
