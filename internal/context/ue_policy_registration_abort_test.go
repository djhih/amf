package context

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/pkg/factory"
	nas_message "github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
)

func TestUePolicyRegistrationAbortRevisionFence(t *testing.T) {
	ue, recorder := policyRegistrationFixture()
	access := models.AccessType_3_GPP_ACCESS
	cfg := factory.TimerValue{ExpireTime: time.Hour, MaxRetryTimes: 1}
	t.Cleanup(func() { ue.StopT3550() })
	ue.BeginUePolicyRegistrationProcedure(access)
	oldRevision := ue.AcceptUePolicyRegistration(access)
	ue.StartT3550(cfg, func(int32, func() bool) {}, func() {})
	old := ue.UePolicyRegistrationAbortToken(access)
	ue.BeginUePolicyRegistrationProcedure(access)
	current := &nas_message.RegReq{}
	ue.RegistrationRequest = current
	ue.State[access].Set(ContextSetup)
	ue.AcceptUePolicyRegistration(access)
	ue.StartT3550(cfg, func(int32, func() bool) {}, func() {})
	revision := ue.UePolicyRegistrationRevision(access)
	require.Greater(t, revision, oldRevision)
	before := recorder.last(t).Revision
	require.False(t, ue.AbortUePolicyRegistrationAfterAccessFailure(access, old))
	require.False(t, ue.EndUePolicyRegistration(access, oldRevision), "late expiry cannot end the next procedure")
	require.Same(t, current, ue.RegistrationRequest)
	require.True(t, ue.State[access].Is(ContextSetup))
	require.Equal(t, OnGoingProcedureRegistration, ue.OnGoing(access).Procedure)
	require.True(t, ue.HasT3550())
	require.Equal(t, before, recorder.last(t).Revision)
	// Even without a registration revision change, replacing the timer invalidates
	// an old lower-layer event. It cannot stop the newly published timer.
	old = ue.UePolicyRegistrationAbortToken(access)
	ue.StopT3550()
	ue.StartT3550(cfg, func(int32, func() bool) {}, func() {})
	require.False(t, ue.AbortUePolicyRegistrationAfterAccessFailure(access, old))
	require.True(t, ue.HasT3550())
}

type registrationAbortLockProbe struct {
	*registrationRecorder
	t *testing.T
}

func (p *registrationAbortLockProbe) ObserveRegistration(ue *AmfUe, supi string, e UePolicyRegistrationEvent) {
	if e.Ready || e.RegistrationRevision == 0 {
		p.t.Error("abort must not invent readiness/security evidence")
	}
	if ue.Lock.TryLock() {
		ue.Lock.Unlock()
	} else {
		p.t.Error("Coordinator notification under UE lock")
	}
	if ue.RanUeMu.TryLock() {
		ue.RanUeMu.Unlock()
	} else {
		p.t.Error("Coordinator notification under RAN lock")
	}
	p.registrationRecorder.ObserveRegistration(ue, supi, e)
}

func TestUePolicyRegistrationAbortNoSecurityEvidence(t *testing.T) {
	ue, recorder := policyRegistrationFixture()
	access := models.AccessType_3_GPP_ACCESS
	ue.BeginUePolicyRegistrationProcedure(access)
	ue.AcceptUePolicyRegistration(access)
	// Exercise the no-T3550 resend configuration as well as ordinary expiry.
	ue.SetRegistrationAcceptResend(func() {})
	token := ue.UePolicyRegistrationAbortToken(access)
	ue.servingAMF.SetUePolicyRegistrationObserver(&registrationAbortLockProbe{
		registrationRecorder: recorder, t: t,
	})
	require.True(t, ue.AbortUePolicyRegistrationAfterAccessFailure(access, token))
	require.True(t, ue.State[access].Is(Registered))
	require.Equal(t, OnGoingProcedureNothing, ue.OnGoing(access).Procedure)
	require.False(t, ue.RegistrationAcceptSent())
	require.False(t, recorder.last(t).Ready)
	require.True(t, recorder.last(t).Demand)
	ue.UePolicyConnectionChanged(access)
	require.False(t, recorder.last(t).Ready, "connection/state alone must not confirm the UE")
}

func TestUePolicyRegistrationAbortOtherAccessRevision(t *testing.T) {
	ue, _ := policyRegistrationFixture()
	access := models.AccessType_3_GPP_ACCESS
	ue.BeginUePolicyRegistrationProcedure(access)
	revision := ue.AcceptUePolicyRegistration(access)
	ue.StartT3550(factory.TimerValue{ExpireTime: time.Hour, MaxRetryTimes: 1}, func(int32, func() bool) {}, func() {})
	token := ue.UePolicyRegistrationAbortToken(access)
	ue.BeginUePolicyRegistrationProcedure(models.AccessType_NON_3_GPP_ACCESS)
	newer := &nas_message.RegReq{}
	ue.RegistrationRequest = newer
	require.False(t, ue.AbortUePolicyRegistrationAfterAccessFailure(access, token))
	require.False(t, ue.EndUePolicyRegistration(access, revision))
	require.Same(t, newer, ue.RegistrationRequest, "an old access cannot clear the shared request of a newer procedure")
	require.Equal(t, OnGoingProcedureRegistration, ue.OnGoing(models.AccessType_NON_3_GPP_ACCESS).Procedure)
}
