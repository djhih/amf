package gmm

import (
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	gmm_message "github.com/free5gc/amf/internal/gmm/message"
	ngaptesting "github.com/free5gc/amf/internal/ngap/testing"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	nas_message "github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
)

const networkAcceptCompletion = "Accept"

func TestUePolicyDualAccessDeregistration(t *testing.T) {
	for _, cfg := range []struct {
		name string
		ursp *factory.Ursp
	}{
		{"enabled", &factory.Ursp{Enabled: true}}, {"disabled", &factory.Ursp{}}, {"omitted", nil},
	} {
		for _, source := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
			for _, target := range []uint8{ie.AccessType_3gpp, ie.AccessType_Non3gpp, ie.AccessType_3gppAndNon3gpp} {
				t.Run(cfg.name+"/"+string(source)+"/"+string(rune('0'+target)), func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						ue, api, _, _ := continuationUe(t, cfg.ursp)
						request := notSwitchOff()
						request.DeregType.AccessType = target
						request.DeregType.Switchoff = true
						first, second := ue.GetRanUe(models.AccessType_3_GPP_ACCESS), ue.GetRanUe(models.AccessType_NON_3_GPP_ACCESS)
						require.NoError(t, DispatchGmmMessage(ue, source, 0, request))
						for i, access := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
							targeted := target == ie.AccessType_3gppAndNon3gpp ||
								(i == 0 && target == ie.AccessType_3gpp) || (i == 1 && target == ie.AccessType_Non3gpp)
							ran := first
							if i == 1 {
								ran = second
							}
							if targeted {
								require.True(t, ue.State[access].Is(context.Deregistered))
								require.Equal(t, context.UeContextReleaseDeregistrationAccess, ran.ReleaseAction)
								require.True(t, ue.CompleteUePolicyDeregistrationRelease(ran))
							} else {
								require.True(t, ue.State[access].Is(context.Registered))
								require.Same(t, ran, ue.GetRanUe(access))
								require.False(t, ran.ReleasePending)
							}
						}
						synctest.Wait()
						snapshot := ue.UePolicyAssociationSnapshot()
						both := target == ie.AccessType_3gppAndNon3gpp
						require.Equal(t, both, snapshot.Retired)
						if cfg.ursp != nil && cfg.ursp.Enabled {
							deletes := 0
							if both {
								deletes = 1
							}
							assertRegistrationIO(t, api, 1, 1, deletes)
							if !both {
								require.NotZero(t, snapshot.Accesses)
							}
						} else {
							assertRegistrationIO(t, api, 0, 0, 0)
						}
					})
				})
			}
		}
	}
}

func TestUePolicyNetworkDeregistrationStaleCompletion(t *testing.T) {
	for _, completion := range []string{networkAcceptCompletion, "T3522"} {
		t.Run(completion, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ue, api, _, _ := continuationUe(t, &factory.Ursp{Enabled: true})
				access := models.AccessType_3_GPP_ACCESS
				old, err := ue.BeginNetworkUePolicyDeregistration(access, ie.AccessType_3gpp)
				require.NoError(t, err)
				admission := ue.AdmitUePolicyNas(access)
				ran := ue.GetRanUe(access)
				ue.BeginUePolicyRegistrationProcedure(access)
				ue.State[access].Set(context.ContextSetup)
				ue.AcceptUePolicyRegistration(access)
				// A new procedure's timer must survive the old completion (same RanUe).
				ue.StartT3522(factory.TimerValue{ExpireTime: time.Hour}, func(int32) {}, func() {})
				timer := ue.T3522
				done := make(chan struct{})
				result := make(chan error, 1)
				go func() {
					defer close(done)
					if completion == networkAcceptCompletion {
						result <- HandleDeregistrationAccept(ue, access, &nas_message.DeregAcceptUETerm{}, admission)
					} else {
						ue.ExpireNetworkUePolicyDeregistration(old)
					}
				}()
				comparisonWait(t, done)
				if completion == networkAcceptCompletion {
					require.ErrorIs(t, <-result, context.ErrUePolicyStale)
				}
				require.Same(t, timer, ue.T3522)
				require.Same(t, ran, ue.GetRanUe(access))
				require.False(t, ran.ReleasePending)
				require.True(t, ue.State[access].Is(context.ContextSetup))
				synctest.Wait()
				assertRegistrationIO(t, api, 1, 1, 0)
			})
		})
	}
}

func TestUePolicyNetworkDeregistrationCompletion(t *testing.T) {
	for _, cfg := range []struct {
		name string
		ursp *factory.Ursp
	}{
		{"enabled", &factory.Ursp{Enabled: true}}, {"disabled", &factory.Ursp{}}, {"omitted", nil},
	} {
		for _, completion := range []string{networkAcceptCompletion, "T3522"} {
			t.Run(cfg.name+"/"+completion, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					ue, api, _, _ := continuationUe(t, cfg.ursp)
					access := models.AccessType_3_GPP_ACCESS
					self := context.GetSelf()
					saved := self.T3522Cfg
					self.T3522Cfg = factory.TimerValue{Enable: true, ExpireTime: time.Second, MaxRetryTimes: 0}
					t.Cleanup(func() { self.T3522Cfg = saved })
					ran := ue.GetRanUe(access)
					ran.Ran.Conn = &exceptionalDeregistrationConn{SctpConnStub: ran.Ran.Conn.(*ngaptesting.SctpConnStub)}
					gmm_message.SendDeregistrationRequest(ran, ie.AccessType_3gpp, false, 0)
					if completion == networkAcceptCompletion {
						require.NoError(t, DispatchGmmMessage(ue, access, 0, &nas_message.DeregAcceptUETerm{}))
					} else {
						<-time.After(2 * time.Second)
						synctest.Wait()
					} // virtual production expiry
					require.True(t, ue.State[access].Is(context.Deregistered))
					require.True(t, ue.State[models.AccessType_NON_3_GPP_ACCESS].Is(context.Registered))
					require.True(t, ue.CompleteUePolicyDeregistrationRelease(ran))
					require.False(t, ue.UePolicyAssociationSnapshot().Retired)
					require.ErrorIs(t, HandleDeregistrationAccept(ue, access, &nas_message.DeregAcceptUETerm{}),
						context.ErrUePolicyStale)
					synctest.Wait()
					if cfg.ursp != nil && cfg.ursp.Enabled {
						assertRegistrationIO(t, api, 1, 1, 0)
					} else {
						assertRegistrationIO(t, api, 0, 0, 0)
					}
				})
			})
		}
	}
}

func TestUePolicyImplicitDeregistrationRevision(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ue, api, _, _ := continuationUe(t, &factory.Ursp{Enabled: true})
		access := models.AccessType_3_GPP_ACCESS
		revision := ue.UePolicyRegistrationRevision(access)
		// Capture the old expiry before the replacement registration, deliver later.
		started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			close(started)
			select {
			case <-release:
			case <-time.After(integrationBudget):
				return
			}
			handleImplicitDeregistrationRevision(ue, revision)
		}()
		comparisonWait(t, started)
		ran := ue.GetRanUe(access)
		ue.BeginUePolicyRegistrationProcedure(access)
		ue.State[access].Set(context.ContextSetup)
		ue.AcceptUePolicyRegistration(access)
		ue.StartT3550(factory.TimerValue{ExpireTime: time.Hour}, func(int32, func() bool) {}, func() {})
		timer := ue.T3550
		close(release)
		comparisonWait(t, done)
		require.Same(t, timer, ue.T3550)
		require.Same(t, ran, ue.GetRanUe(access))
		require.False(t, ue.UePolicyAssociationSnapshot().Retired)
		require.False(t, ran.ReleasePending)
		synctest.Wait()
		assertRegistrationIO(t, api, 1, 1, 0)
	})
}

func TestUePolicyImplicitAccessLoss(t *testing.T) {
	for _, cfg := range []struct {
		name string
		ursp *factory.Ursp
	}{
		{"enabled", &factory.Ursp{Enabled: true}}, {"disabled", &factory.Ursp{}}, {"omitted", nil},
	} {
		for _, keepOther := range []bool{false, true} {
			name := cfg.name + "/" + map[bool]string{false: "last access", true: "retain other access"}[keepOther]
			t.Run(name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					ue, api, _, _ := continuationUe(t, cfg.ursp)
					access, other := models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS
					require.NoError(t, ue.GetRanUe(access).Remove()) // ordinary CM-IDLE: no demand loss
					synctest.Wait()
					if cfg.ursp != nil && cfg.ursp.Enabled {
						assertRegistrationIO(t, api, 1, 1, 0)
					} else {
						assertRegistrationIO(t, api, 0, 0, 0)
					}
					if !keepOther {
						request := notSwitchOff()
						request.DeregType.AccessType = ie.AccessType_Non3gpp
						request.DeregType.Switchoff = true
						require.NoError(t, DispatchGmmMessage(ue, other, 0, request))
						require.True(t, ue.CompleteUePolicyDeregistrationRelease(ue.GetRanUe(other)))
					}
					handleImplicitDeregistrationRevision(ue, ue.UePolicyRegistrationRevision(access))
					synctest.Wait()
					require.True(t, ue.State[access].Is(context.Deregistered))
					require.Equal(t, !keepOther, ue.UePolicyAssociationSnapshot().Retired)
					deletes := 1
					if keepOther {
						deletes = 0
						require.NotNil(t, ue.GetRanUe(other))
					}
					if cfg.ursp != nil && cfg.ursp.Enabled {
						assertRegistrationIO(t, api, 1, 1, deletes)
					} else {
						assertRegistrationIO(t, api, 0, 0, 0)
					}
				})
			})
		}
	}
}

// The baseline SCTP stub appends without synchronization. Timer-driven sends
// and the caller's first write need a shared lock even with virtual time.
type exceptionalDeregistrationConn struct {
	*ngaptesting.SctpConnStub
	mu sync.Mutex
}

func (conn *exceptionalDeregistrationConn) Write(b []byte) (int, error) {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return conn.SctpConnStub.Write(b)
}

func TestUePolicyNetworkTimerExpiryInterleaving(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ue, api, _, _ := continuationUe(t, &factory.Ursp{Enabled: true})
		access := models.AccessType_3_GPP_ACCESS
		token, err := ue.BeginNetworkUePolicyDeregistration(access, ie.AccessType_3gpp)
		require.NoError(t, err)
		started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
		var once sync.Once
		t.Cleanup(func() { once.Do(func() { close(release) }); comparisonWait(t, done) })
		require.True(t, ue.StartNetworkUePolicyDeregistrationTimer(token,
			factory.TimerValue{ExpireTime: time.Second, MaxRetryTimes: 0}, func(int32) {}, func() {
				defer close(done)
				close(started)
				select {
				case <-release:
				case <-time.After(integrationBudget):
					return
				}
				ue.ExpireNetworkUePolicyDeregistration(token)
			}))
		comparisonWait(t, started) // actual timer has cleared its field before cancellation callback
		ue.BeginUePolicyRegistrationProcedure(access)
		ue.State[access].Set(context.ContextSetup)
		ue.AcceptUePolicyRegistration(access)
		ue.StartT3522(factory.TimerValue{ExpireTime: time.Hour}, func(int32) {}, func() {})
		current := ue.T3522
		once.Do(func() { close(release) })
		comparisonWait(t, done)
		require.Same(t, current, ue.T3522)
		require.True(t, ue.State[access].Is(context.ContextSetup))
		require.False(t, ue.GetRanUe(access).ReleasePending)
		require.False(t, ue.UePolicyAssociationSnapshot().Retired)
		synctest.Wait()
		assertRegistrationIO(t, api, 1, 1, 0)
	})
}
