package gmm

import (
	"encoding/base64"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	gmm_message "github.com/free5gc/amf/internal/gmm/message"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	nas_message "github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
)

const policyHookPCFID = "11111111-1111-4111-8111-111111111111"

type policyHookRecorder struct {
	events []context.UePolicyRegistrationEvent
}

func (*policyHookRecorder) CallbackRoot() string { return "http://amf.example/namf-callback/v1" }
func (r *policyHookRecorder) ObserveRegistration(_ *context.AmfUe, _ string, e context.UePolicyRegistrationEvent) {
	r.events = append(r.events, e)
}

func TestUePolicyRegistrationAcceptCompleteHook(t *testing.T) {
	types := []uint8{ie.RegType_InitialReg, ie.RegType_MobilityRegUpdating, ie.RegType_PeriodicRegUpdating}
	for _, regType := range types {
		t.Run(string(rune('0'+regType)), func(t *testing.T) {
			ue := newGutiTestUe(t, false)
			self := context.GetSelf()
			savedCfg := self.T3550Cfg
			self.T3550Cfg = factory.TimerValue{Enable: false}
			t.Cleanup(func() { self.T3550Cfg = savedCfg; self.SetUePolicyRegistrationObserver(nil) })
			recorder := &policyHookRecorder{}
			self.SetUePolicyRegistrationObserver(recorder)
			ue.PcfId = policyHookPCFID
			ue.RegistrationType5GS = regType
			ue.RegistrationRequest = gutiTestRegistrationRequest(t, regType, ue.GetGuti())
			ue.State[models.AccessType_3_GPP_ACCESS].Set(context.ContextSetup)
			ue.SetOnGoing(models.AccessType_3_GPP_ACCESS, &context.OnGoing{Procedure: context.OnGoingProcedureRegistration})
			ue.BeginUePolicyRegistration(models.AccessType_3_GPP_ACCESS)
			gmm_message.SendRegistrationAccept(ue, models.AccessType_3_GPP_ACCESS, nil, nil, nil, nil, nil)
			require.NotEmpty(t, recorder.events)
			require.False(t, recorder.events[len(recorder.events)-1].Ready)
			require.NoError(t, HandleRegistrationComplete(ue, models.AccessType_3_GPP_ACCESS, &nas_message.RegComplete{}))
			require.True(t, recorder.events[len(recorder.events)-1].Ready)
		})
	}
}

func TestUePolicySMCInnerRequestHook(t *testing.T) {
	ue := newGutiTestUe(t, false)
	self := context.GetSelf()
	t.Cleanup(func() { self.SetUePolicyRegistrationObserver(nil) })
	self.SetUePolicyRegistrationObserver(&policyHookRecorder{})
	access := models.AccessType_3_GPP_ACCESS
	ue.BeginUePolicyRegistration(access)
	// Exercise the production authenticated SMC parser/capture. Leave the fixture
	// registration type unset so ContextSetup does not invoke unrelated UDM/PCF
	// registration consumers; Accept/Complete hooks are covered above.
	ue.RegistrationType5GS = 0
	ue.State[access].Set(context.SecurityMode)
	inner := gutiTestRegistrationRequest(t, ie.RegType_InitialReg, ue.GetGuti())
	raw := []byte{0, 0x72, 0xff, 1}
	inner.PayloadCntrType = &ie.PayloadCntrType{Value: ie.PayloadCntrType_UEPolicy}
	inner.PayloadCntr = &ie.PayloadCntr{Contents: raw}
	encoded, err := inner.MarshalBinary()
	require.NoError(t, err)
	smc := &nas_message.SecModeComplete{NASMsgCntr: &ie.NASMsgCntr{Contents: encoded}}
	ue.MacFailed = true
	require.Error(t, HandleSecurityModeComplete(ue, access, 0, smc))
	require.Empty(t, ue.UePolicyRegistrationRequest(access))
	ue.MacFailed = false
	require.NoError(t, HandleSecurityModeComplete(ue, access, 0, smc))
	require.Equal(t, base64.StdEncoding.EncodeToString(raw),
		base64.StdEncoding.EncodeToString(ue.UePolicyRegistrationRequest(access)))
}

func TestUePolicyRegistrationT3550AbortHook(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ue := newGutiTestUe(t, false)
		self := context.GetSelf()
		saved := self.T3550Cfg
		self.T3550Cfg = factory.TimerValue{Enable: true, ExpireTime: time.Second, MaxRetryTimes: 0}
		t.Cleanup(func() { self.T3550Cfg = saved; self.SetUePolicyRegistrationObserver(nil) })
		r := &policyHookRecorder{}
		self.SetUePolicyRegistrationObserver(r)
		ue.PcfId = policyHookPCFID
		access := models.AccessType_3_GPP_ACCESS
		ue.RegistrationType5GS = ie.RegType_InitialReg
		ue.RegistrationRequest = gutiTestRegistrationRequest(t, ie.RegType_InitialReg, ue.GetGuti())
		ue.State[access].Set(context.ContextSetup)
		ue.SetOnGoing(access, &context.OnGoing{Procedure: context.OnGoingProcedureRegistration})
		ue.BeginUePolicyRegistration(access)
		gmm_message.SendRegistrationAccept(ue, access, nil, nil, nil, nil, nil)
		// Virtual time advances the real production timer. Wait establishes a happens-
		// before boundary with its completed callback; no real-time sleep is involved.
		<-time.After(2 * time.Second)
		synctest.Wait()
		require.True(t, ue.State[access].Is(context.Registered))
		require.Equal(t, context.OnGoingProcedureNothing, ue.OnGoing(access).Procedure)
		require.GreaterOrEqual(t, len(r.events), 2)
		require.True(t, r.events[len(r.events)-1].Demand)
		require.False(t, r.events[len(r.events)-1].Ready)
		// A later authenticated, accepted procedure proof can establish readiness.
		ue.CompleteUePolicyRegistration(access, ue.UePolicyRegistrationRevision(access), true)
		require.True(t, r.events[len(r.events)-1].Ready)
	})
}

func TestUePolicyRegistrationDeferredDeregistrationHook(t *testing.T) {
	ue := newGutiTestUe(t, false)
	self := context.GetSelf()
	self.T3550Cfg.Enable = false
	t.Cleanup(func() { self.SetUePolicyRegistrationObserver(nil) })
	r := &policyHookRecorder{}
	self.SetUePolicyRegistrationObserver(r)
	access := models.AccessType_3_GPP_ACCESS
	ue.PcfId = policyHookPCFID
	ue.RegistrationType5GS = ie.RegType_InitialReg
	ue.RegistrationRequest = gutiTestRegistrationRequest(t, ie.RegType_InitialReg, ue.GetGuti())
	ue.State[access].Set(context.ContextSetup)
	ue.BeginUePolicyRegistration(access)
	gmm_message.SendRegistrationAccept(ue, access, nil, nil, nil, nil, nil)
	request := notSwitchOff()
	token, err := captureUePolicyDeregistration(ue, models.AccessType_3_GPP_ACCESS, request)
	require.NoError(t, err)
	require.True(t, ue.DeferUePolicyDeregistration(request, token))
	require.NoError(t, HandleRegistrationComplete(ue, access, &nas_message.RegComplete{}))
	require.False(t, r.events[len(r.events)-1].Demand)
	ue.CompleteUePolicyRegistration(access, ue.UePolicyRegistrationRevision(access), true)
	require.False(t, r.events[len(r.events)-1].Ready)
}
