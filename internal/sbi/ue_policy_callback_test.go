package sbi

import (
	"net/http"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/openapi/models"
)

type callbackRegistrationRecorder struct {
	mu     sync.Mutex
	root   string
	events []amf_context.UePolicyRegistrationEvent
}

func (r *callbackRegistrationRecorder) CallbackRoot() string { return r.root }
func (r *callbackRegistrationRecorder) ObserveRegistration(
	_ *amf_context.AmfUe, _ string, e amf_context.UePolicyRegistrationEvent,
) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

// The HTTP test injects only the local observer. Validation/mutation is the same
// production closure, serialized by the ownership gate; coordinator concurrency
// and completion ordering are covered with the real driver in uepolicy tests.
func (r *callbackRegistrationRecorder) ApplyUePolicyCallback(ue *amf_context.AmfUe, supi string,
	apply func() ([]amf_context.UePolicyRegistrationEvent, bool),
) bool {
	err := amf_context.GetSelf().WithUePolicyOwner(ue, supi, func(uint64) error {
		events, valid := apply()
		if !valid {
			return amf_context.ErrUePolicyStale
		}
		for _, e := range events {
			r.ObserveRegistration(ue, supi, e)
		}
		return nil
	})
	return err == nil
}

func TestUePolicyCallbackContract(t *testing.T) {
	f := newSubscriptionFixture(t, "", &factory.Ursp{Enabled: true})
	ue, _ := transferUE(t, f, "imsi-208930000009192", true)
	updpSecurity(ue)
	self := amf_context.GetSelf()
	recorder := &callbackRegistrationRecorder{root: f.server.URL + factory.AmfCallbackResUriPrefix}
	self.SetUePolicyRegistrationObserver(recorder)
	t.Cleanup(func() { self.SetUePolicyRegistrationObserver(nil) })
	access := models.AccessType_3_GPP_ACCESS
	ue.PcfId = "11111111-1111-4111-8111-111111111111"
	ue.BeginUePolicyRegistration(access)
	ue.AcceptUePolicyRegistration(access)
	require.NotEmpty(t, recorder.events)
	callbackRoot := recorder.events[len(recorder.events)-1].Request.NotificationUri
	_, err := ue.UpdateUePolicyAccesses(amf_context.UePolicyAccess3GPP, 0)
	require.NoError(t, err)
	op, err := ue.BeginUePolicyCreate(amf_context.UePolicyPCF{
		NFInstanceID: ue.PcfId, APIRoot: "https://pcf.example/prefix",
	})
	require.NoError(t, err)
	callback, err := ue.PublishUePolicyCallback(op, callbackRoot)
	require.NoError(t, err)
	resource := "https://pcf.example/prefix/npcf-ue-policy-control/v1/policies/a"
	post := func(path string, body any) int {
		status, _, _ := subscriptionRequest(t, f.server.Client(), http.MethodPost, callback+path, body)
		return status
	}
	require.Equal(t, http.StatusNoContent, post("/update", models.Pcf_UEPolCtrl_PolicyUpdate{ResourceUri: resource}))
	require.Equal(t, http.StatusNotImplemented, post("/update", models.Pcf_UEPolCtrl_PolicyUpdate{
		ResourceUri: resource, Triggers: []models.Pcf_UEPolCtrl_RequestTrigger{models.Pcf_UEPolCtrl_RequestTrigger_LOC_CH},
	}))
	require.Equal(t, http.StatusNotFound, post("/update", models.Pcf_UEPolCtrl_PolicyUpdate{
		ResourceUri: "https://untrusted.example/npcf-ue-policy-control/v1/policies/a",
	}))
	require.Equal(t, http.StatusNoContent, post("/terminate", models.Pcf_UEPolCtrl_TerminationNotification{
		ResourceUri: resource, Cause: models.Pcf_UEPolCtrl_PolicyAssociationReleaseCause_UE_SUBSCRIPTION,
	}))
	recorder.mu.Lock()
	lastDemand := recorder.events[len(recorder.events)-1].Demand
	recorder.mu.Unlock()
	require.False(t, lastDemand)
	// HTTP contract accepts the callback before Finish. Real driver/compensating
	// delete interaction is separately exercised by the registration driver test.
	_, err = ue.FinishUePolicyCreate(op, amf_context.UePolicyCreateResult{
		Outcome:     amf_context.UePolicyCreateSucceeded,
		Association: amf_context.UePolicyAssociationRef{ID: "a", URI: resource},
	})
	require.NoError(t, err)
}

func TestUePolicyCallbackGenerationIsolation(t *testing.T) {
	f := newSubscriptionFixture(t, "", &factory.Ursp{Enabled: true})
	ue, _ := transferUE(t, f, "imsi-208930000009193", true)
	updpSecurity(ue)
	recorder := &callbackRegistrationRecorder{root: f.server.URL + factory.AmfCallbackResUriPrefix}
	f.self.SetUePolicyRegistrationObserver(recorder)
	t.Cleanup(func() { f.self.SetUePolicyRegistrationObserver(nil) })
	access := models.AccessType_3_GPP_ACCESS
	ue.PcfId = "11111111-1111-4111-8111-111111111111"
	ue.BeginUePolicyRegistration(access)
	ue.AcceptUePolicyRegistration(access)
	callbackRoot := recorder.events[len(recorder.events)-1].Request.NotificationUri
	pcf := amf_context.UePolicyPCF{NFInstanceID: ue.PcfId, APIRoot: "https://pcf.example/prefix"}
	_, err := ue.UpdateUePolicyAccesses(amf_context.UePolicyAccess3GPP, 0)
	require.NoError(t, err)
	op, err := ue.BeginUePolicyCreate(pcf)
	require.NoError(t, err)
	oldCallback, err := ue.PublishUePolicyCallback(op, callbackRoot)
	require.NoError(t, err)
	oldURI := pcf.APIRoot + "/npcf-ue-policy-control/v1/policies/old"
	_, err = ue.FinishUePolicyCreate(op, amf_context.UePolicyCreateResult{
		Outcome:     amf_context.UePolicyCreateSucceeded,
		Association: amf_context.UePolicyAssociationRef{ID: "old", URI: oldURI},
	})
	require.NoError(t, err)
	deregistration, captureErr := ue.CaptureUePolicyDeregistration(access, amf_context.UePolicyAccess3GPP)
	require.NoError(t, captureErr)
	require.True(t, ue.ApplyUePolicyDeregistration(deregistration))
	_, err = ue.UpdateUePolicyAccesses(0, amf_context.UePolicyAccess3GPP)
	require.NoError(t, err)
	deletion, err := ue.BeginUePolicyDelete()
	require.NoError(t, err)
	ue.BeginUePolicyRegistration(access)
	ue.AcceptUePolicyRegistration(access)
	_, err = ue.UpdateUePolicyAccesses(amf_context.UePolicyAccess3GPP, 0)
	require.NoError(t, err)
	_, err = ue.FinishUePolicyDelete(deletion, amf_context.UePolicyDeleteCompleted)
	require.NoError(t, err)
	next, err := ue.BeginUePolicyCreate(pcf)
	require.NoError(t, err)
	nextCallback, err := ue.PublishUePolicyCallback(next, callbackRoot)
	require.NoError(t, err)
	require.NotEqual(t, oldCallback, nextCallback)
	unchanged, err := ue.PublishUePolicyCallback(next, "https://ignored.example/")
	require.NoError(t, err)
	require.Equal(t, nextCallback, unchanged, "binding and URI are immutable within the same attempt")
	status, _, _ := subscriptionRequest(t, f.server.Client(), http.MethodPost, oldCallback+"/terminate",
		models.Pcf_UEPolCtrl_TerminationNotification{
			ResourceUri: oldURI, Cause: models.Pcf_UEPolCtrl_PolicyAssociationReleaseCause_UE_SUBSCRIPTION,
		})
	require.Equal(t, http.StatusNotFound, status, "old callback cannot terminate the next Creating association")
	postUpdate := func(uri, resource string) int {
		code, _, _ := subscriptionRequest(t, f.server.Client(), http.MethodPost, uri+"/update",
			models.Pcf_UEPolCtrl_PolicyUpdate{ResourceUri: resource})
		return code
	}
	nextURI := pcf.APIRoot + "/npcf-ue-policy-control/v1/policies/new"
	require.Equal(t, http.StatusNoContent, postUpdate(nextCallback, nextURI))
	_, err = ue.FinishUePolicyCreate(next, amf_context.UePolicyCreateResult{Outcome: amf_context.UePolicyCreateUncertain})
	require.NoError(t, err)
	require.Equal(t, http.StatusNotFound, postUpdate(oldCallback, oldURI))
	require.Equal(t, http.StatusNoContent, postUpdate(nextCallback, nextURI))
	// An externally confirmed late success keeps this attempt's binding.
	_, err = ue.ResolveUePolicyCreate(next, amf_context.UePolicyCreateResult{
		Outcome:     amf_context.UePolicyCreateSucceeded,
		Association: amf_context.UePolicyAssociationRef{ID: "new", URI: nextURI},
	})
	require.NoError(t, err)
	require.Equal(t, http.StatusNotFound, postUpdate(oldCallback, oldURI))
	require.Equal(t, http.StatusNoContent, postUpdate(nextCallback, nextURI))
	_, err = ue.UpdateUePolicyAccesses(0, amf_context.UePolicyAccess3GPP)
	require.NoError(t, err)
	require.Equal(t, http.StatusNotFound, postUpdate(nextCallback, nextURI), "DeletePending rejects callbacks")
	replacement := f.self.NewAmfUe(ue.Supi)
	t.Cleanup(replacement.Remove)
	require.Equal(t, http.StatusNotFound, postUpdate(nextCallback, nextURI), "retired owners cannot accept callbacks")
}
