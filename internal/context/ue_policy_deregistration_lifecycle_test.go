package context

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	"github.com/free5gc/openapi/models"
)

func TestUePolicyImplicitTimerRevision(t *testing.T) {
	for _, stage := range []string{"mobile reachable", "implicit"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ue, _ := policyRegistrationFixture()
				access := models.AccessType_3_GPP_ACCESS
				ue.State[access].Set(Registered)
				ue.BeginUePolicyRegistration(access)
				ue.T3512Value = 1
				savedMargin, savedCallback := mobileReachableTimerMargin, implicitDeregistrationWithRevision
				mobileReachableTimerMargin = 0
				callbacks := 0
				SetImplicitDeregistrationWithRevision(func(*AmfUe, uint64, uint64) { callbacks++ })
				t.Cleanup(func() {
					mobileReachableTimerMargin = savedMargin
					implicitDeregistrationWithRevision = savedCallback
					ue.Remove()
				})
				ue.RanUeMu.Lock()
				ue.startMobileReachableTimer()
				ue.RanUeMu.Unlock()
				if stage == "implicit" {
					<-time.After(time.Second)
					synctest.Wait()
					ue.RanUeMu.RLock()
					implicit := ue.ImplicitDeregistrationTimer
					ue.RanUeMu.RUnlock()
					require.NotNil(t, implicit)
				}
				ue.BeginUePolicyRegistrationProcedure(access)
				<-time.After(3 * time.Second)
				synctest.Wait() // virtual production timer expiry
				require.Zero(t, callbacks)
				ue.RanUeMu.RLock()
				mobile, implicit := ue.MobileReachableTimer, ue.ImplicitDeregistrationTimer
				ue.RanUeMu.RUnlock()
				require.Nil(t, mobile)
				require.Nil(t, implicit)
				require.False(t, ue.UePolicyAssociationSnapshot().Retired)
			})
		})
	}
}

func TestUePolicyNetworkCompletionIdentity(t *testing.T) {
	ue, _ := deregistrationFixture(t)
	access := models.AccessType_3_GPP_ACCESS
	first, err := ue.BeginNetworkUePolicyDeregistration(access, ie.AccessType_3gpp)
	require.NoError(t, err)
	second, err := ue.BeginNetworkUePolicyDeregistration(access, ie.AccessType_3gpp)
	require.NoError(t, err)
	require.False(t, ue.StartNetworkUePolicyDeregistrationTimer(first,
		factory.TimerValue{ExpireTime: time.Hour}, func(int32) {}, func() {}))
	require.True(t, ue.StartNetworkUePolicyDeregistrationTimer(second,
		factory.TimerValue{ExpireTime: time.Hour}, func(int32) {}, func() {}))
	t.Cleanup(ue.StopT3522)
	timer := ue.T3522
	otherAdmission := ue.AdmitUePolicyNas(models.AccessType_NON_3_GPP_ACCESS)
	require.False(t, ue.NetworkUePolicyDeregistration(otherAdmission).Targets(access))
	_, claimed := ue.ClaimNetworkUePolicyDeregistration(first)
	require.False(t, claimed)
	require.Same(t, timer, ue.T3522)
	_, claimed = ue.ClaimNetworkUePolicyDeregistration(second)
	require.True(t, claimed)
	require.Nil(t, ue.T3522)
	_, claimed = ue.ClaimNetworkUePolicyDeregistration(second)
	require.False(t, claimed, "Accept and expiry may claim only once")
	require.False(t, ue.NetworkUePolicyDeregistration().Targets(access))
}

func TestUePolicyImplicitRemovalAdmission(t *testing.T) {
	for _, renewed := range []bool{false, true} {
		t.Run(map[bool]string{false: "retire", true: "new registration wins"}[renewed], func(t *testing.T) {
			ue, _ := policyRegistrationFixture()
			access := models.AccessType_3_GPP_ACCESS
			ue.BeginUePolicyRegistration(access)
			revision := ue.AdmitUePolicyNas(access).ProducerRevision()
			token, err := ue.CaptureImplicitUePolicyDeregistration(revision)
			require.NoError(t, err)
			require.True(t, ue.ApplyUePolicyDeregistration(token))
			ue.State[access].Set(Deregistered)
			if renewed {
				ue.BeginUePolicyRegistrationProcedure(access)
			}
			require.Equal(t, !renewed, ue.RemoveUePolicyDeregistered(token))
			require.Equal(t, !renewed, ue.UePolicyAssociationSnapshot().Retired)
			if !renewed {
				before := ue.UePolicyRegistrationRevision(access)
				ue.BeginUePolicyRegistrationProcedure(access)
				require.Equal(t, before, ue.UePolicyRegistrationRevision(access), "retirement cannot be undone")
			} else {
				ue.Remove()
			}
		})
	}
}

func TestUePolicyImplicitConnectionCycleIdentity(t *testing.T) {
	ue, _ := policyRegistrationFixture()
	access := models.AccessType_3_GPP_ACCESS
	ue.BeginUePolicyRegistration(access)
	revision := ue.AdmitUePolicyNas(access).ProducerRevision()
	generation := ue.uePolicyRegistration.reachabilityGeneration.Load()
	token, err := ue.CaptureImplicitUePolicyDeregistration(revision, generation)
	require.NoError(t, err)
	ran := &RanUe{Ran: &AmfRan{AnType: access, Log: logger.NgapLog}, Log: logger.NgapLog}
	ue.AttachRanUe(ran)
	ue.DetachRanUe(access, ran)
	ran.DetachAmfUe()
	require.Equal(t, revision, ue.AdmitUePolicyNas(access).ProducerRevision())
	_, err = ue.CaptureImplicitUePolicyDeregistration(revision, generation)
	require.ErrorIs(t, err, ErrUePolicyStale, "same registration, different connection/timer cycle")
	require.False(t, ue.ApplyUePolicyDeregistration(token))
	require.False(t, ue.RemoveUePolicyDeregistered(token))
	ue.Remove()
}

func TestUePolicyP2NetworkTargetProjection(t *testing.T) {
	for _, renewed := range []UePolicyAccessMask{0, UePolicyAccess3GPP, UePolicyAccessNon3GPP, uePolicyAllAccesses} {
		t.Run(string(rune('0'+renewed)), func(t *testing.T) {
			ue, r := deregistrationFixture(t)
			token, err := ue.BeginNetworkUePolicyDeregistration(models.AccessType_3_GPP_ACCESS, ie.AccessType_3gppAndNon3gpp)
			require.NoError(t, err)
			for i, access := range policyDeregistrationAccesses {
				if renewed&(1<<i) != 0 {
					ue.BeginUePolicyRegistration(access)
					ue.AcceptUePolicyRegistration(access)
				}
			}
			before := len(r.events)
			completion, claimed := ue.ClaimNetworkUePolicyDeregistration(token)
			require.Equal(t, renewed != uePolicyAllAccesses, claimed)
			for i, access := range policyDeregistrationAccesses {
				valid := renewed&(1<<i) == 0
				require.Equal(t, valid, completion.Targets(access))
				require.Equal(t, !valid, ue.policyRegistrationAccess(access).demand)
				if claimed {
					local := completion.ForAccess(access)
					require.Equal(t, valid, ue.WithUePolicyDeregistrationAccessCleanup(local, func() {}))
					if valid && renewed != 0 {
						require.False(t, ue.WithUePolicyDeregistrationCleanup(local, func() { t.Error("shared fence bypassed") }))
					}
				}
			}
			after := len(r.events)
			_, again := ue.ClaimNetworkUePolicyDeregistration(token)
			require.False(t, again)
			require.Equal(t, after, len(r.events))
			require.Equal(t, int(2-(renewed&1)-((renewed>>1)&1)), after-before)
		})
	}
}

func TestUePolicyP2NetworkRevisionAfterClaim(t *testing.T) {
	ue, _ := deregistrationFixture(t)
	token, err := ue.BeginNetworkUePolicyDeregistration(models.AccessType_3_GPP_ACCESS, ie.AccessType_3gppAndNon3gpp)
	require.NoError(t, err)
	completion, claimed := ue.ClaimNetworkUePolicyDeregistration(token)
	require.True(t, claimed)
	ue.BeginUePolicyRegistration(models.AccessType_3_GPP_ACCESS)
	ue.AcceptUePolicyRegistration(models.AccessType_3_GPP_ACCESS)
	require.False(t, ue.WithUePolicyDeregistrationAccessCleanup(
		completion.ForAccess(models.AccessType_3_GPP_ACCESS), func() { t.Error("stale access") }))
	require.True(t, ue.WithUePolicyDeregistrationAccessCleanup(
		completion.ForAccess(models.AccessType_NON_3_GPP_ACCESS), func() {}))
	require.False(t, ue.WithUePolicyDeregistrationCleanup(
		completion.ForAccess(models.AccessType_NON_3_GPP_ACCESS), func() { t.Error("shared cleanup") }))
	require.False(t, ue.RemoveUePolicyDeregistered(completion))
}

func TestUePolicyP2RemovalKeepsGlobalFence(t *testing.T) {
	ue, _ := policyRegistrationFixture()
	access := models.AccessType_3_GPP_ACCESS
	ue.BeginUePolicyRegistration(access)
	ue.AcceptUePolicyRegistration(access)
	token, err := ue.BeginNetworkUePolicyDeregistration(access, ie.AccessType_3gpp)
	require.NoError(t, err)
	completion, claimed := ue.ClaimNetworkUePolicyDeregistration(token)
	require.True(t, claimed)
	ue.State[access].Set(Deregistered)
	// This admission precedes the other FSM's transition out of Deregistered.
	// State/demand/RAN checks alone therefore cannot guard whole-UE removal.
	ue.BeginUePolicyRegistrationProcedure(models.AccessType_NON_3_GPP_ACCESS)
	require.True(t, ue.WithUePolicyDeregistrationAccessCleanup(completion, func() {}))
	require.False(t, ue.RemoveUePolicyDeregistered(completion))
	require.False(t, ue.UePolicyAssociationSnapshot().Retired)
	ue.Remove()
}

func TestUePolicyP2RemovalKeepsReplacementOwner(t *testing.T) {
	ue, _ := policyRegistrationFixture()
	access := models.AccessType_3_GPP_ACCESS
	ue.BeginUePolicyRegistration(access)
	token, err := ue.CaptureImplicitUePolicyDeregistration(ue.UePolicyRegistrationRevision(access))
	require.NoError(t, err)
	require.True(t, ue.ApplyUePolicyDeregistration(token))
	ue.State[access].Set(Deregistered)
	newer := &AmfUe{}
	newer.init()
	ue.servingAMF.AddAmfUeToUePool(newer, ue.Supi)
	require.False(t, ue.RemoveUePolicyDeregistered(token))
	found, ok := ue.servingAMF.AmfUeFindBySupi(ue.Supi)
	require.True(t, ok)
	require.Same(t, newer, found)
	require.False(t, newer.UePolicyAssociationSnapshot().Retired)
	ue.Remove()
	newer.Remove()
}

func TestUePolicyP2NetworkEarlyProcedureIdentity(t *testing.T) {
	ue, _ := deregistrationFixture(t)
	access := models.AccessType_3_GPP_ACCESS
	first, err := ue.BeginNetworkUePolicyDeregistration(access, ie.AccessType_3gpp)
	require.NoError(t, err)
	oldEvent := ue.AdmitUePolicyNas(access)
	second, err := ue.BeginNetworkUePolicyDeregistration(access, ie.AccessType_3gpp)
	require.NoError(t, err)
	require.False(t, ue.NetworkUePolicyDeregistration(oldEvent).Targets(access),
		"old Accept must not capture the new procedure")
	_, claimed := ue.ClaimNetworkUePolicyDeregistration(first)
	require.False(t, claimed)
	current := ue.NetworkUePolicyDeregistration(ue.AdmitUePolicyNas(access))
	require.Equal(t, second, current)
	_, claimed = ue.ClaimNetworkUePolicyDeregistration(current)
	require.True(t, claimed)
}
