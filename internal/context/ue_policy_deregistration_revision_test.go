package context

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
)

func TestUePolicyP2OtherAccessImplicitTimer(t *testing.T) {
	for _, phase := range []string{"mobile reachable", "implicit"} {
		t.Run(phase, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ue, _ := policyRegistrationFixture()
				ue.State[models.AccessType_3_GPP_ACCESS].Set(Registered)
				ue.BeginUePolicyRegistration(models.AccessType_3_GPP_ACCESS)
				ue.T3512Value = 1
				savedMargin, savedCallback := mobileReachableTimerMargin, implicitDeregistration
				mobileReachableTimerMargin = 0
				calls := 0
				SetImplicitDeregistration(func(*AmfUe) { calls++ })
				t.Cleanup(func() { mobileReachableTimerMargin = savedMargin; implicitDeregistration = savedCallback; ue.Remove() })
				ue.RanUeMu.Lock()
				ue.startMobileReachableTimer()
				ue.RanUeMu.Unlock()
				if phase == "implicit" {
					<-time.After(time.Second)
					synctest.Wait()
				}
				// No 3GPP contact and no connection replacement: only the other access starts registration.
				rev := ue.UePolicyRegistrationRevision(models.AccessType_3_GPP_ACCESS)
				ue.BeginUePolicyRegistrationProcedure(models.AccessType_NON_3_GPP_ACCESS)
				<-time.After(3 * time.Second)
				synctest.Wait()
				require.Equal(t, rev, ue.UePolicyRegistrationRevision(models.AccessType_3_GPP_ACCESS))
				ue.RanUeMu.RLock()
				mobile, implicit := ue.MobileReachableTimer, ue.ImplicitDeregistrationTimer
				ue.RanUeMu.RUnlock()
				require.Nil(t, mobile)
				require.Nil(t, implicit)
				require.Equal(t, 1, calls, "other-access registration must not silently discard the 3GPP expiry")
			})
		})
	}
}
