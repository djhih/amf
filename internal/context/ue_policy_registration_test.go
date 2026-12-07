package context

import (
	"encoding/base64"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/nas/ie"
	nas_message "github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
)

type registrationRecorder struct {
	mu     sync.Mutex
	events []UePolicyRegistrationEvent
}

func (*registrationRecorder) CallbackRoot() string {
	return "https://amf.example/prefix/namf-callback/v1"
}

func (r *registrationRecorder) ObserveRegistration(_ *AmfUe, _ string, event UePolicyRegistrationEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event)
}

func (r *registrationRecorder) last(t *testing.T) UePolicyRegistrationEvent {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	require.NotEmpty(t, r.events)
	return r.events[len(r.events)-1]
}

func policyRegistrationFixture() (*AmfUe, *registrationRecorder) {
	self := &AMFContext{
		NfId:            "22222222-2222-4222-8222-222222222222",
		ServedGuamiList: []models.Guami{{AmfId: "cafe00", PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}}},
	}
	recorder := &registrationRecorder{}
	self.SetUePolicyRegistrationObserver(recorder)
	ue := &AmfUe{}
	ue.init()
	ue.servingAMF = self
	self.AddAmfUeToUePool(ue, "imsi-208930000000081")
	ue.PcfId = "11111111-1111-4111-8111-111111111111"
	ue.SecurityContextAvailable = true
	ue.NgKsi = models.Amf_Comm_NgKsi{Ksi: 1}
	ue.State[models.AccessType_3_GPP_ACCESS].Set(ContextSetup)
	ue.SetOnGoing(models.AccessType_3_GPP_ACCESS, &OnGoing{Procedure: OnGoingProcedureRegistration})
	return ue, recorder
}

func TestUePolicyRegistrationSnapshot(t *testing.T) {
	ue, r := policyRegistrationFixture()
	access := models.AccessType_3_GPP_ACCESS
	raw := []byte{0, 0xff, 0x72, 0, 0xa1}
	req := &nas_message.RegReq{
		PayloadCntrType: &ie.PayloadCntrType{Value: ie.PayloadCntrType_UEPolicy},
		PayloadCntr:     &ie.PayloadCntr{Contents: raw},
	}
	ue.BeginUePolicyRegistration(access)
	ue.CaptureUePolicyRegistrationRequest(access, req, false)
	token := ue.AcceptUePolicyRegistration(access)
	first := r.last(t)
	require.Empty(t, first.Request.UePolReq, "do not promote unverified outer data after authentication")
	require.False(t, first.Ready)
	require.NotZero(t, token)
	ue.BeginUePolicyRegistration(access)
	ue.CaptureUePolicyRegistrationRequest(access, req, true)
	expected := append([]byte(nil), raw...)
	raw[0] = 0xee
	secondToken := ue.AcceptUePolicyRegistration(access)
	current := r.last(t)
	require.Greater(t, secondToken, token)
	require.Equal(t, ue.Supi, current.Request.Supi)
	require.Equal(t, ue.PcfId, current.AMPolicyPCFID)
	require.Equal(t, ue.servingAMF.NfId, current.Request.ServingNfId)
	require.Equal(t, "cafe00", current.Request.Guami.AmfId)
	require.Equal(t, "0", current.Request.SuppFeat)
	require.Contains(t, current.Request.NotificationUri, "/prefix/namf-callback/v1/ue-policy/")
	decoded, err := base64.StdEncoding.DecodeString(current.Request.UePolReq)
	require.NoError(t, err)
	require.Equal(t, expected, decoded)
	ue.servingAMF.ServedGuamiList[0].PlmnId.Mcc = "999"
	require.Equal(t, "208", current.Request.Guami.PlmnId.Mcc)
	for i := 1; i < len(r.events); i++ {
		require.Greater(t, r.events[i].Revision, r.events[i-1].Revision)
	}
}

func TestUePolicyRegistrationReadiness(t *testing.T) {
	ue, r := policyRegistrationFixture()
	access := models.AccessType_3_GPP_ACCESS
	ue.BeginUePolicyRegistration(access)
	token := ue.AcceptUePolicyRegistration(access)
	ue.State[access].Set(Registered)
	ue.CompleteUePolicyRegistration(access, token, true)
	require.False(t, r.last(t).Ready, "Registered alone cannot bypass ongoing registration")
	ue.SetOnGoing(access, &OnGoing{Procedure: OnGoingProcedureNothing})
	ue.UePolicyRegistrationUnconfirmed(access, token)
	ue.UePolicyConnectionChanged(access)
	require.False(t, r.last(t).Ready, "idle/state alone cannot confirm an aborted registration")
	ran := &RanUe{Ran: &AmfRan{AnType: access}, Log: logger.NgapLog}
	ue.AttachRanUe(ran)
	ue.CompleteUePolicyRegistration(access, token, true)
	require.True(t, r.last(t).Ready)
	ran.BlockUEPolicyDelivery()
	ue.UePolicyConnectionChanged(access)
	require.False(t, r.last(t).Ready)
	ue.DetachRanUe(access, ran)
	require.True(t, r.last(t).Ready, "confirmed Registered/Idle can page after release")
	deregistration, captureErr := ue.CaptureUePolicyDeregistration(access, UePolicyAccess3GPP)
	require.NoError(t, captureErr)
	require.True(t, ue.ApplyUePolicyDeregistration(deregistration))
	ue.CompleteUePolicyRegistration(access, token, true)
	require.False(t, r.last(t).Demand, "deferred deregistration cannot re-enable demand")
	ue.BeginUePolicyRegistration(access)
	newer := ue.AcceptUePolicyRegistration(access)
	ue.CompleteUePolicyRegistration(access, newer, true)
	require.True(t, r.last(t).Ready)
	ue.UePolicyRegistrationUnconfirmed(access, token)
	require.True(t, r.last(t).Ready, "a stale timer token cannot cancel the next procedure")
}

func TestUePolicyRegistrationDoesNotUsePreAcceptProof(t *testing.T) {
	ue, r := policyRegistrationFixture()
	access := models.AccessType_3_GPP_ACCESS
	ue.BeginUePolicyRegistration(access)
	ue.State[access].Set(Registered)
	ue.SetOnGoing(access, &OnGoing{Procedure: OnGoingProcedureNothing})
	ue.CompleteUePolicyRegistration(access, ue.UePolicyRegistrationRevision(access), true)
	ue.AcceptUePolicyRegistration(access)
	require.False(t, r.last(t).Ready)
}

func TestUePolicyRegistrationRequestReuseAndOff(t *testing.T) {
	source, _ := policyRegistrationFixture()
	stored, r := policyRegistrationFixture()
	access := models.AccessType_3_GPP_ACCESS
	source.BeginUePolicyRegistration(access)
	source.SetUePolicyRegistrationRequest(access, []byte{0x71, 0, 0xff})
	stored.BeginUePolicyRegistration(access)
	raw := source.UePolicyRegistrationRequest(access)
	stored.SetUePolicyRegistrationRequest(access, raw)
	raw[0] = 0
	stored.AcceptUePolicyRegistration(access)
	require.Equal(t, base64.StdEncoding.EncodeToString([]byte{0x71, 0, 0xff}), r.last(t).Request.UePolReq)
	off := &AmfUe{}
	off.BeginUePolicyRegistration(access)
	require.Equal(t, off.UePolicyRegistrationRevision(access), off.AcceptUePolicyRegistration(access))
	require.Empty(t, off.UePolicyCallbackBinding(), "OFF keeps only local procedure revision, never a Create binding")
	require.Empty(t, off.UePolicyRegistrationRequest(access))
}
