package gmm

import (
	stdcontext "context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	"github.com/free5gc/openapi/models"
)

// Each case pauses an actual SDK HTTP operation, starts a new Registration on
// the SAME RanUe, and verifies completion cannot mutate or release new resources.
func TestUePolicyDeregistrationNFReturnFence(t *testing.T) {
	for _, stage := range []string{"smf", "am-policy", "sdm", "uecm"} {
		t.Run(stage, func(t *testing.T) {
			ue := newGutiTestUe(t, true)
			_, err := consumer.NewConsumer(nssaiTestApp{})
			require.NoError(t, err)
			access := models.AccessType_3_GPP_ACCESS
			ue.BeginUePolicyRegistration(access)
			paths := make(chan string, 16)
			started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			var releaseOnce, startedOnce sync.Once
			var connMu sync.Mutex
			conns := map[net.Conn]bool{}
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				paths <- r.Method + " " + r.URL.Path
				startedOnce.Do(func() { close(started) })
				select {
				case <-release:
				case <-r.Context().Done():
					return
				case <-time.After(5 * time.Second):
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			server.Config.Protocols = new(http.Protocols)
			server.Config.Protocols.SetUnencryptedHTTP2(true)
			server.Config.ConnState = func(c net.Conn, s http.ConnState) {
				connMu.Lock()
				defer connMu.Unlock()
				if s == http.StateClosed {
					delete(conns, c)
				} else {
					conns[c] = true
				}
			}
			server.Start()
			workerStarted := false
			t.Cleanup(func() {
				releaseOnce.Do(func() { close(release) })
				connMu.Lock()
				for c := range conns {
					if closeErr := c.Close(); closeErr != nil {
						t.Logf("test connection close: %v", closeErr)
					}
				}
				connMu.Unlock()
				if workerStarted {
					comparisonWait(t, done)
				}
				server.Close()
			})
			oldSM := context.NewSmContext(5)
			oldSM.SetAccessType(access)
			oldSM.SetSmfUri(server.URL)
			oldSM.SetSmContextRef("old-sm")
			if stage == "smf" {
				ue.StoreSmContext(5, oldSM)
			}
			oldPolicy := &models.Pcf_AMPolCtrl_PolicyAssociation{}
			if stage == "am-policy" || stage == "smf" {
				ue.AmPolicyAssociation = oldPolicy
				ue.PcfUri = server.URL
				ue.PolicyAssociationId = "old-policy"
			}
			ue.ContextValid = true
			ue.NudmUECMUri = server.URL
			ue.UeCmRegistered[access] = true
			if stage != "uecm" {
				ue.NudmSDMUri = server.URL
				ue.SdmSubscriptionId = "old-subscription"
			}
			result := make(chan error, 1)
			workerStarted = true
			go func() { defer close(done); result <- HandleDeregistrationRequest(ue, access, notSwitchOff()) }()
			comparisonWait(t, started)
			// Registration revision advances before new local resource publication.
			ue.BeginUePolicyRegistrationProcedure(access)
			ue.State[access].Set(context.ContextSetup)
			ran := ue.GetRanUe(access)
			freshSM := context.NewSmContext(5)
			freshSM.SetAccessType(access)
			freshSM.SetSmfUri(server.URL)
			freshSM.SetSmContextRef("new-sm")
			ue.StoreSmContext(5, freshSM)
			freshPolicy := &models.Pcf_AMPolCtrl_PolicyAssociation{}
			ue.AmPolicyAssociation = freshPolicy
			ue.PolicyAssociationId = "new-policy"
			ue.SdmSubscriptionId = "new-subscription"
			ue.StartT3550(factory.TimerValue{Enable: true, ExpireTime: time.Hour, MaxRetryTimes: 4},
				func(int32, func() bool) {}, func() {})
			timer := ue.T3550
			releaseOnce.Do(func() { close(release) })
			comparisonWait(t, done)
			require.ErrorIs(t, <-result, context.ErrUePolicyStale)
			require.Same(t, timer, ue.T3550)
			sm, ok := ue.SmContextList.Load(int32(5))
			require.True(t, ok)
			require.Same(t, freshSM, sm)
			require.Same(t, freshPolicy, ue.AmPolicyAssociation)
			require.Equal(t, "new-policy", ue.PolicyAssociationId)
			require.Equal(t, "new-subscription", ue.SdmSubscriptionId)
			require.True(t, ue.UeCmRegistered[access])
			require.False(t, ran.UEPolicyDeliveryBlocked())
			require.False(t, ue.UePolicyAssociationSnapshot().Retired)
			require.Len(t, paths, 1, "stale completion must not start the next NF operation")
			path := <-paths
			expected := map[string]string{
				"smf": "old-sm/release", "am-policy": "policies/old-policy",
				"sdm": "sdm-subscriptions/old-subscription", "uecm": "registrations/amf-3gpp-access",
			}
			require.True(t, strings.HasSuffix(path, expected[stage]), path)
		})
	}
}

func TestUePolicyDeregistrationLiveAdmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &comparisonConsumer{}
		ue, c, _ := integrationCoordinator(t, &factory.Ursp{Enabled: true}, a)
		started, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		t.Cleanup(func() { once.Do(func() { close(release) }) })
		a.search = func(_ stdcontext.Context) { close(started); comparisonWait(t, release) }
		integrationAccept(t, ue, ie.RegType_InitialReg)
		integrationComplete(t, ue)
		comparisonWait(t, started)
		// Deliberately bypass producer publication, as the legacy FSM Set can do.
		ue.State[models.AccessType_3_GPP_ACCESS].Set(context.DeregistrationInitiated)
		once.Do(func() { close(release) })
		synctest.Wait()
		creates, _ := a.observed()
		require.Zero(t, creates)
		require.Equal(t, context.UePolicyIdle, ue.UePolicyAssociationSnapshot().State)
		for _, status := range c.Status() {
			if status.Owner == ue {
				require.Equal(t, context.UePolicyAccess3GPP, status.Demand)
				require.Zero(t, status.Ready)
			}
		}
	})
}
