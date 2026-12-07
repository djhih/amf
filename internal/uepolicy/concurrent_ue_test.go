package uepolicy

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	nas_message "github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
)

// Twenty owners share real producer/driver/coordinator/association code. Only
// NF operations are injected; this is a component test, not a UE or NF E2E test.
func TestUePolicyConcurrentTwentyUEs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const owners, workers, queue = 20, 3, 2
		amf := &amf_context.AMFContext{
			NfId:            testOtherPCFID,
			ServedGuamiList: []models.Guami{{AmfId: "cafe00", PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}}},
		}
		release := make(chan struct{})
		var releaseOnce sync.Once
		entered := make(chan string, owners)
		var active, peak atomic.Int32
		expected := make(map[string]string, owners)
		api := &fakeConsumer{
			discover: func(ctx context.Context, r consumer.UePolicyPCFDiscoveryRequest) (amf_context.UePolicyPCF, error) {
				current := active.Add(1)
				defer active.Add(-1)
				for old := peak.Load(); current > old; old = peak.Load() {
					if peak.CompareAndSwap(old, current) {
						break
					}
				}
				if _, ok := expected[r.Supi]; !ok || r.AMPolicyPCFID != testPCFID {
					return amf_context.UePolicyPCF{}, errors.New("cross-owner discovery input")
				}
				select {
				case entered <- r.Supi:
				case <-ctx.Done():
					return amf_context.UePolicyPCF{}, ctx.Err()
				}
				select {
				case <-release:
					return testPCF, nil
				case <-ctx.Done():
					return amf_context.UePolicyPCF{}, ctx.Err()
				}
			},
			create: func(_ context.Context, r models.Pcf_UEPolCtrl_PolicyAssociationRequest) consumer.UePolicyCreateResponse {
				payload, ok := expected[r.Supi]
				if !ok || payload != r.UePolReq || r.Guami == nil || r.Guami.PlmnId == nil || r.Guami.PlmnId.Mcc != "208" {
					return consumer.UePolicyCreateResponse{
						Result: amf_context.UePolicyCreateResult{Outcome: amf_context.UePolicyCreateFailed},
						Err:    errors.New("cross-owner create input"),
					}
				}
				return consumer.UePolicyCreateResponse{Result: amf_context.UePolicyCreateResult{
					Outcome: amf_context.UePolicyCreateSucceeded,
					Association: amf_context.UePolicyAssociationRef{
						ID: r.Supi, URI: "https://pcf.example/npcf-ue-policy-control/v1/policies/" + r.Supi,
					},
				}}
			},
		}
		cfg := &factory.Config{Configuration: &factory.Configuration{Ursp: &factory.Ursp{Enabled: true}}}
		c, err := New(amf, cfg, api, Options{Workers: workers, QueueSize: queue, PipelineTimeout: 10 * testBudget})
		require.NoError(t, err)
		amf.SetUePolicyRegistrationObserver(NewRegistrationDriver(c, "https://amf.example/namf-callback/v1"))
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*testBudget)
			defer cancel()
			require.NoError(t, c.Shutdown(ctx))
		})
		t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
		ues := make([]*amf_context.AmfUe, owners)
		revisions := make([]uint64, owners)
		access := models.AccessType_3_GPP_ACCESS
		for i := range ues {
			supi := fmt.Sprintf("imsi-20893000001%04d", i)
			ue := amf.NewAmfUe(supi)
			ues[i] = ue
			t.Cleanup(ue.Remove)
			ue.PcfId = testPCFID
			ue.SecurityContextAvailable = true
			ue.NgKsi = models.Amf_Comm_NgKsi{Ksi: 1}
			ue.State[access].Set(amf_context.ContextSetup)
			ue.SetOnGoing(access, &amf_context.OnGoing{Procedure: amf_context.OnGoingProcedureRegistration})
			ue.BeginUePolicyRegistration(access)
			raw := []byte{0x71, byte(i), 0, 0xff}
			expected[supi] = base64.StdEncoding.EncodeToString(raw)
			ue.CaptureUePolicyRegistrationRequest(access, &nas_message.RegReq{
				PayloadCntrType: &ie.PayloadCntrType{Value: ie.PayloadCntrType_UEPolicy},
				PayloadCntr:     &ie.PayloadCntr{Contents: raw},
			}, true)
			revisions[i] = ue.AcceptUePolicyRegistration(access)
			raw[1] = 0xff // The caller's buffer is not retained by the producer.
		}
		synctest.Wait()
		assertCounts(t, api, 0, 0, 0)
		// Every phase starts at a channel barrier and joins a fixed number of callers.
		parallel := func(count int, fn func(int) error) {
			t.Helper()
			start := make(chan struct{})
			results := make(chan error, count)
			var wg sync.WaitGroup
			for i := 0; i < count; i++ {
				wg.Add(1)
				go func(index int) {
					defer wg.Done()
					select {
					case <-start:
					case <-time.After(testBudget):
						results <- errors.New("start barrier timed out")
						return
					}
					results <- fn(index)
				}(i)
			}
			joined := make(chan struct{})
			go func() { wg.Wait(); close(joined) }()
			close(start)
			deadline := time.After(testBudget)
			for i := 0; i < count; i++ {
				select {
				case result := <-results:
					require.NoError(t, result)
				case <-deadline:
					t.Fatal("producer stalled")
				}
			}
			select {
			case <-joined:
			case <-deadline:
				t.Fatal("producer join stalled")
			}
		}
		parallel(owners, func(i int) error {
			ue := ues[i]
			ue.State[access].Set(amf_context.Registered)
			ue.SetOnGoing(access, &amf_context.OnGoing{Procedure: amf_context.OnGoingProcedureNothing})
			ue.CompleteUePolicyRegistration(access, revisions[i], true)
			return nil
		})
		for i := 0; i < workers; i++ {
			select {
			case <-entered:
			case <-time.After(testBudget):
				t.Fatal("workers did not start")
			}
		}
		synctest.Wait()
		running, queued, deferred := 0, 0, 0
		for _, s := range c.Status() {
			if s.Running {
				running++
			}
			if s.Queued {
				queued++
			}
			if s.Deferred {
				deferred++
			}
		}
		require.Equal(t, workers, running)
		require.LessOrEqual(t, queued, queue)
		require.Positive(t, deferred)
		require.EqualValues(t, workers, peak.Load())
		releaseOnce.Do(func() { close(release) })
		synctest.Wait()
		assertCounts(t, api, owners, owners, 0)
		seenCallbacks := make(map[string]bool, owners)
		for _, ue := range ues {
			s := ue.UePolicyAssociationSnapshot()
			require.Equal(t, amf_context.UePolicyActive, s.State)
			require.Equal(t, ue.Supi, s.Association.ID)
			require.Equal(t, "https://pcf.example/npcf-ue-policy-control/v1/policies/"+ue.Supi, s.Association.URI)
			require.Equal(t, amf_context.UePolicyAccess3GPP, s.Accesses)
			binding := ue.UePolicyCallbackBinding()
			require.NotEmpty(t, binding)
			require.False(t, seenCallbacks[binding])
			seenCallbacks[binding] = true
		}
		duplicates := make([]Event, owners)
		c.mu.Lock()
		for i, ue := range ues {
			duplicates[i] = c.owners[ue].events[amf_context.UePolicyAccess3GPP]
		}
		c.mu.Unlock()
		parallel(owners, func(i int) error {
			for j := 0; j < 4; j++ {
				if e := c.Observe(ues[i], ues[i].Supi, duplicates[i]); e != nil {
					return e
				}
			}
			return nil
		})
		synctest.Wait()
		assertCounts(t, api, owners, owners, 0)
		// Only the first half adds a second access. Losing 3GPP must preserve those
		// associations and must not change ANY access/ref on the untouched half.
		for i := 0; i < owners/2; i++ {
			ue := ues[i]
			ue.BeginUePolicyRegistration(models.AccessType_NON_3_GPP_ACCESS)
			ue.AcceptUePolicyRegistration(models.AccessType_NON_3_GPP_ACCESS)
		}
		lose := func(ue *amf_context.AmfUe, an models.AccessType, mask amf_context.UePolicyAccessMask) error {
			token, e := ue.CaptureUePolicyDeregistration(an, mask)
			if e != nil {
				return e
			}
			if !ue.ApplyUePolicyDeregistration(token) {
				return amf_context.ErrUePolicyStale
			}
			return nil
		}
		parallel(owners/2, func(i int) error { return lose(ues[i], access, amf_context.UePolicyAccess3GPP) })
		synctest.Wait()
		assertCounts(t, api, owners, owners, 0)
		for i, ue := range ues {
			s := ue.UePolicyAssociationSnapshot()
			want := amf_context.UePolicyAccess3GPP
			if i < owners/2 {
				want = amf_context.UePolicyAccessNon3GPP
			}
			require.Equal(t, want, s.Accesses)
			require.Equal(t, amf_context.UePolicyActive, s.State)
			require.Equal(t, ue.Supi, s.Association.ID)
		}
		parallel(owners/2, func(i int) error {
			return lose(ues[i], models.AccessType_NON_3_GPP_ACCESS, amf_context.UePolicyAccessNon3GPP)
		})
		synctest.Wait()
		assertCounts(t, api, owners, owners, owners/2)
		for i, ue := range ues {
			s := ue.UePolicyAssociationSnapshot()
			if i < owners/2 {
				require.Equal(t, amf_context.UePolicyIdle, s.State)
				require.Empty(t, s.Association.URI)
			} else {
				require.Equal(t, amf_context.UePolicyActive, s.State)
				require.Equal(t, ue.Supi, s.Association.ID)
			}
		}
		parallel(owners/2, func(i int) error { return lose(ues[i+owners/2], access, amf_context.UePolicyAccess3GPP) })
		synctest.Wait()
		assertCounts(t, api, owners, owners, owners)
		api.mu.Lock()
		creates := append([]models.Pcf_UEPolCtrl_PolicyAssociationRequest(nil), api.creates...)
		deletes := append([]amf_context.UePolicyAssociationRef(nil), api.deletes...)
		api.mu.Unlock()
		createCounts, deleteCounts := map[string]int{}, map[string]int{}
		for _, r := range creates {
			createCounts[r.Supi]++
		}
		for _, r := range deletes {
			deleteCounts[r.ID]++
			require.Equal(t, "https://pcf.example/npcf-ue-policy-control/v1/policies/"+r.ID, r.URI)
		}
		for _, ue := range ues {
			require.Equal(t, 1, createCounts[ue.Supi])
			require.Equal(t, 1, deleteCounts[ue.Supi])
			require.Zero(t, ue.UePolicyAssociationSnapshot().Accesses)
			ue.Remove()
		}
		synctest.Wait()
		assertCounts(t, api, owners, owners, owners)
		for _, s := range c.Status() {
			require.Equal(t, amf_context.UePolicyClosed, s.Association.State)
			require.True(t, s.Association.Retired)
			require.False(t, s.NeedDelete)
			require.False(t, s.NeedReconcile)
			require.False(t, s.Running)
			require.False(t, s.Queued)
		}
	})
}
