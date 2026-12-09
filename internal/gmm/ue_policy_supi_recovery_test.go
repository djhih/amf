package gmm

// Reproduction tests for "a SUPI stuck until the AMF restarts" (5bcaf97): after
// the first Create of a SUPI ends in 409 ASSOCIATION_EXISTS or an uncertain
// outcome, or after the Delete of its association keeps failing, the same SUPI
// must get a UE policy association again. Registration Accept/Complete, the
// UE-originating switch-off deregistration, the lifecycle producer, driver and
// coordinator are production code; only the NF operations are injected.
// Before ursp/supi-recovery the 409 and uncertain cases sent no second Create.

import (
	stdcontext "context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/internal/uepolicy"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	"github.com/free5gc/openapi/models"
)

const recoverySUPI = "imsi-208930000000001"

// The default delete budget: the first attempt plus three backoff retries
// (1s, 2s, 4s). Kept as a literal so this file also compiles against the
// pre-fix tree and shows the behavioral failure there.
const recoveryDeleteAttempts = 4

type recoveryConsumer struct {
	registrationIntegrationConsumer
	first          *consumer.UePolicyCreateResponse
	failDeletes    int
	createRequests []models.Pcf_UEPolCtrl_PolicyAssociationRequest
}

func (a *recoveryConsumer) UEPolicyControlCreate(ctx stdcontext.Context, pcf context.UePolicyPCF,
	r models.Pcf_UEPolCtrl_PolicyAssociationRequest,
) consumer.UePolicyCreateResponse {
	a.mu.Lock()
	first := a.first
	a.first = nil
	a.createRequests = append(a.createRequests, r)
	a.mu.Unlock()
	if first != nil {
		a.mu.Lock()
		a.create++
		a.request = r
		a.mu.Unlock()
		return *first
	}
	return a.registrationIntegrationConsumer.UEPolicyControlCreate(ctx, pcf, r)
}

func (a *recoveryConsumer) UEPolicyControlDelete(ctx stdcontext.Context, pcf context.UePolicyPCF,
	ref context.UePolicyAssociationRef,
) consumer.UePolicyDeleteResponse {
	a.mu.Lock()
	fail := a.failDeletes > 0
	if fail {
		a.failDeletes--
		a.remove++
	}
	a.mu.Unlock()
	if fail {
		return consumer.UePolicyDeleteResponse{
			Outcome: consumer.UePolicyDeleteUnconfirmed, StatusCode: http.StatusBadGateway,
			Err: errors.New("simulated 502"),
		}
	}
	return a.registrationIntegrationConsumer.UEPolicyControlDelete(ctx, pcf, ref)
}

func recoveryNewUe(local *context.AMFContext, id int64) *context.AmfUe {
	ue := local.NewAmfUe(recoverySUPI)
	ue.SecurityContextAvailable = true
	ue.NgKsi = models.Amf_Comm_NgKsi{Ksi: 1}
	gutiTestConnect(ue, id)
	ue.PcfId = policyHookPCFID
	return ue
}

// recoveryCoordinator mirrors integrationCoordinator but returns the Shutdown
// result to the test instead of requiring success.
func recoveryCoordinator(t *testing.T, api uepolicy.Consumer) (*context.AMFContext, *uepolicy.Coordinator) {
	t.Helper()
	self := context.GetSelf()
	savedTimer, savedGuami, savedTai := self.T3550Cfg, self.ServedGuamiList, self.SupportTaiLists
	savedConfig := factory.AmfConfig
	factory.AmfConfig = &factory.Config{Configuration: &factory.Configuration{}}
	self.T3550Cfg = factory.TimerValue{Enable: false}
	self.ServedGuamiList = []models.Guami{{PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: "cafe00"}}
	self.SupportTaiLists = []models.Tai{gutiTestTai}
	local := &context.AMFContext{NfId: "c0ffee00-0000-4000-8000-000000000a3f", ServedGuamiList: self.ServedGuamiList}
	cfg := &factory.Config{Configuration: &factory.Configuration{Ursp: &factory.Ursp{Enabled: true}}}
	c, err := uepolicy.New(local, cfg, api, uepolicy.Options{})
	require.NoError(t, err)
	driver := uepolicy.NewRegistrationDriver(c, "http://amf.free5gc.org:8000/namf-callback/v1")
	local.SetUePolicyRegistrationObserver(driver)
	t.Cleanup(func() {
		ctx, cancel := stdcontext.WithTimeout(stdcontext.Background(), integrationBudget)
		defer cancel()
		if shutdownErr := c.Shutdown(ctx); shutdownErr != nil {
			// The tests check the Shutdown result themselves where it matters.
			t.Logf("cleanup: coordinator Shutdown: %v", shutdownErr)
		}
		local.SetUePolicyRegistrationObserver(nil)
		self.T3550Cfg, self.ServedGuamiList, self.SupportTaiLists = savedTimer, savedGuami, savedTai
		factory.AmfConfig = savedConfig
	})
	return local, c
}

func recoverySwitchOff(t *testing.T, ue *context.AmfUe) {
	t.Helper()
	ran := ue.GetRanUe(models.AccessType_3_GPP_ACCESS)
	request := notSwitchOff()
	request.DeregType.Switchoff = true
	sendGmmMessage(t, ue, request)
	synctest.Wait()
	require.True(t, ue.CompleteUePolicyDeregistrationRelease(ran))
}

func shutdownResult(c *uepolicy.Coordinator) error {
	ctx, cancel := stdcontext.WithTimeout(stdcontext.Background(), integrationBudget)
	defer cancel()
	return c.Shutdown(ctx)
}

func TestUePolicySameSupiRecovery(t *testing.T) {
	const sameUeRereg = "same-ue-rereg" // no exit: the same AmfUe registers again
	firsts := []struct {
		name  string
		first *consumer.UePolicyCreateResponse
		// Create requests after the exit, before the second registration: the
		// replay of an uncertain POST when the owner retires.
		replays int
	}{
		{"success", nil, 0},
		{"409-ASSOCIATION_EXISTS", &consumer.UePolicyCreateResponse{
			Result:     context.UePolicyCreateResult{Outcome: context.UePolicyCreateFailed},
			StatusCode: http.StatusConflict, Problem: &models.ProblemDetails{Status: 409, Cause: "ASSOCIATION_EXISTS"},
		}, 0},
		{"uncertain-timeout-or-5xx", &consumer.UePolicyCreateResponse{
			Result: context.UePolicyCreateResult{Outcome: context.UePolicyCreateUncertain},
			Err:    errors.New("simulated timeout"),
		}, 1},
	}
	for _, tc := range firsts {
		for _, exit := range []string{"remove", "dereg-release", sameUeRereg} {
			t.Run(tc.name+"/"+exit, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					api := &recoveryConsumer{first: tc.first}
					local, c := recoveryCoordinator(t, api)
					ue1 := recoveryNewUe(local, 1)
					integrationAccept(t, ue1, ie.RegType_InitialReg)
					integrationComplete(t, ue1)
					synctest.Wait()
					_, created, _ := api.counts()
					require.Equal(t, 1, created)

					ue2 := ue1
					switch exit {
					case "remove":
						ue1.Remove()
					case "dereg-release":
						recoverySwitchOff(t, ue1)
					}
					synctest.Wait()
					_, created, deleted := api.counts()
					if exit != sameUeRereg {
						require.True(t, ue1.UePolicyAssociationSnapshot().Retired)
						require.Equal(t, context.UePolicyClosed, ue1.UePolicyAssociationSnapshot().State,
							"the first owner's association is resolved and cleaned up")
						require.Equal(t, 1+tc.replays, created)
						wantDeleted := 0
						if tc.name != "409-ASSOCIATION_EXISTS" {
							wantDeleted = 1 // the created (or replayed) association
						}
						require.Equal(t, wantDeleted, deleted)
						ue2 = recoveryNewUe(local, 2)
					}
					t.Cleanup(ue2.Remove)
					integrationAccept(t, ue2, ie.RegType_InitialReg)
					integrationComplete(t, ue2)
					synctest.Wait()

					_, created2, _ := api.counts()
					t.Logf("first=%s exit=%s creates=%d->%d", tc.name, exit, created, created2)
					require.Equal(t, context.UePolicyActive, ue2.UePolicyAssociationSnapshot().State,
						"the SUPI gets a UE policy association again")
					switch {
					case tc.name == "success" && exit == sameUeRereg:
						require.Equal(t, created, created2, "the existing association is kept")
					default:
						require.Equal(t, created+1, created2, "exactly one new Create or replay")
					}
					if tc.name == "uncertain-timeout-or-5xx" {
						api.mu.Lock()
						require.Equal(t, api.createRequests[0], api.createRequests[1],
							"the uncertain POST is resolved by sending the identical request")
						api.mu.Unlock()
					}
					require.NoError(t, shutdownResult(c), "nothing is left unresolved")
				})
			})
		}
	}
}

func TestUePolicyDeleteFailureSameSupiRecovery(t *testing.T) {
	for _, failures := range []int{1, 2, 1000} {
		t.Run(fmt.Sprintf("fail-%d-deletes", failures), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				api := &recoveryConsumer{failDeletes: failures}
				local, c := recoveryCoordinator(t, api)
				ue1 := recoveryNewUe(local, 1)
				integrationAccept(t, ue1, ie.RegType_InitialReg)
				integrationComplete(t, ue1)
				synctest.Wait()
				recoverySwitchOff(t, ue1)
				synctest.Wait()
				ue2 := recoveryNewUe(local, 2)
				t.Cleanup(ue2.Remove)
				integrationAccept(t, ue2, ie.RegType_InitialReg)
				integrationComplete(t, ue2)
				synctest.Wait()
				// Delete retries run after 1s, 2s and 4s of virtual time.
				time.Sleep(10 * time.Second)
				synctest.Wait()
				_, created, deleted := api.counts()
				t.Logf("delete failures=%d creates=%d deletes=%d ue1=%v", failures, created, deleted,
					ue1.UePolicyAssociationSnapshot().State)
				require.Equal(t, context.UePolicyActive, ue2.UePolicyAssociationSnapshot().State,
					"the SUPI is not blocked by the failing Delete")
				require.Equal(t, 2, created)
				if failures < recoveryDeleteAttempts {
					require.Equal(t, failures+1, deleted)
					require.Equal(t, context.UePolicyClosed, ue1.UePolicyAssociationSnapshot().State)
					require.NoError(t, shutdownResult(c))
					return
				}
				require.Equal(t, recoveryDeleteAttempts, deleted, "bounded retries")
				require.Equal(t, context.UePolicyDeletePending, ue1.UePolicyAssociationSnapshot().State)
				// The record is kept and reported, but it no longer blocks shutdown work.
				require.ErrorIs(t, shutdownResult(c), uepolicy.ErrUnresolved)
			})
		})
	}
}
