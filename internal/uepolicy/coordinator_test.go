package uepolicy

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/openapi/models"
)

const (
	testDiscovery  = "discovery"
	testCreate     = "create"
	testCleanup    = "cleanup"
	testSUPI       = "imsi-208930000000001"
	testPCFID      = "11111111-1111-4111-8111-111111111111"
	testOtherPCFID = "22222222-2222-4222-8222-222222222222"
	testBudget     = time.Second
)

var (
	testPCF = amf_context.UePolicyPCF{NFInstanceID: testPCFID, APIRoot: "https://pcf.example"}
	testRef = amf_context.UePolicyAssociationRef{
		ID: "a", URI: "https://pcf.example/npcf-ue-policy-control/v1/policies/a",
	}
)

type fakeConsumer struct {
	mu          sync.Mutex
	discoveries []consumer.UePolicyPCFDiscoveryRequest
	creates     []models.Pcf_UEPolCtrl_PolicyAssociationRequest
	deletes     []amf_context.UePolicyAssociationRef
	discover    func(context.Context, consumer.UePolicyPCFDiscoveryRequest) (amf_context.UePolicyPCF, error)
	create      func(context.Context, models.Pcf_UEPolCtrl_PolicyAssociationRequest) consumer.UePolicyCreateResponse
	remove      func(context.Context, amf_context.UePolicyAssociationRef) consumer.UePolicyDeleteResponse
}

func (f *fakeConsumer) DiscoverUePolicyPCF(ctx context.Context, request consumer.UePolicyPCFDiscoveryRequest,
) (amf_context.UePolicyPCF, error) {
	f.mu.Lock()
	f.discoveries = append(f.discoveries, request)
	fn := f.discover
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, request)
	}
	return testPCF, nil
}

func (f *fakeConsumer) UEPolicyControlCreate(ctx context.Context, _ amf_context.UePolicyPCF,
	request models.Pcf_UEPolCtrl_PolicyAssociationRequest,
) consumer.UePolicyCreateResponse {
	f.mu.Lock()
	f.creates = append(f.creates, request)
	fn := f.create
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, request)
	}
	return succeeded(nil)
}

func (f *fakeConsumer) UEPolicyControlDelete(ctx context.Context, _ amf_context.UePolicyPCF,
	ref amf_context.UePolicyAssociationRef,
) consumer.UePolicyDeleteResponse {
	f.mu.Lock()
	f.deletes = append(f.deletes, ref)
	fn := f.remove
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, ref)
	}
	return consumer.UePolicyDeleteResponse{Outcome: consumer.UePolicyDeleteConfirmedDeleted}
}

func (f *fakeConsumer) counts() (int, int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.discoveries), len(f.creates), len(f.deletes)
}

func succeeded(err error) consumer.UePolicyCreateResponse {
	return consumer.UePolicyCreateResponse{
		Result: amf_context.UePolicyCreateResult{Outcome: amf_context.UePolicyCreateSucceeded, Association: testRef},
		Err:    err,
	}
}

func event(revision uint64, ready bool) Event {
	return Event{
		Access: amf_context.UePolicyAccess3GPP, Revision: revision, RegistrationRevision: 1,
		Demand: true, Ready: ready, AMPolicyPCFID: testPCFID,
		Request: models.Pcf_UEPolCtrl_PolicyAssociationRequest{
			Supi: testSUPI, SuppFeat: "0", NotificationUri: "https://amf.example/callback/ue-policy/a",
			ServingNfId: testOtherPCFID,
			Guami:       &models.Guami{AmfId: "cafe00", PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}},
		},
	}
}

func fixture(t *testing.T, api *fakeConsumer, options Options,
) (*Coordinator, *amf_context.AMFContext, *amf_context.AmfUe) {
	t.Helper()
	amf := &amf_context.AMFContext{}
	ue := &amf_context.AmfUe{}
	amf.AddAmfUeToUePool(ue, testSUPI)
	cfg := &factory.Config{Configuration: &factory.Configuration{Ursp: &factory.Ursp{Enabled: true}}}
	c, err := New(amf, cfg, api, options)
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*testBudget)
		defer cancel()
		// Unknown resources are expected in some cases, but workers must still drain.
		shutdownErr := c.Shutdown(ctx)
		require.False(t, errors.Is(shutdownErr, context.DeadlineExceeded), "shutdown leaked a worker: %v", shutdownErr)
	})
	return c, amf, ue
}

func wait(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(testBudget):
		t.Fatal("barrier did not complete")
	}
}

func assertCounts(t *testing.T, api *fakeConsumer, discoveries, creates, deletes int) {
	t.Helper()
	d, c, r := api.counts()
	require.Equal(t, discoveries, d, "discovery count")
	require.Equal(t, creates, c, "create count")
	require.Equal(t, deletes, r, "delete count")
}

func statusFor(t *testing.T, c *Coordinator, ue *amf_context.AmfUe) Status {
	t.Helper()
	for _, status := range c.Status() {
		if status.Owner == ue {
			return status
		}
	}
	t.Fatal("owner status missing")
	return Status{}
}

func TestUePolicyCoordinatorOff(t *testing.T) {
	for _, cfg := range []*factory.Config{
		nil,
		{},
		{Configuration: &factory.Configuration{}},
		{Configuration: &factory.Configuration{Ursp: &factory.Ursp{}}},
	} {
		c, err := New(&amf_context.AMFContext{}, cfg, nil, Options{})
		require.NoError(t, err)
		require.ErrorIs(t, c.Observe(nil, "", Event{}), ErrDisabled)
		require.ErrorIs(t, c.RetryCleanup(nil), ErrDisabled)
		require.Empty(t, c.Status())
		require.NoError(t, c.Shutdown(t.Context()))
	}
}

func TestUePolicyCoordinatorReadinessAndDuplicates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := &fakeConsumer{}
		c, _, ue := fixture(t, api, Options{})
		input := event(1, false)
		require.NoError(t, c.Observe(ue, testSUPI, input))
		synctest.Wait()
		assertCounts(t, api, 0, 0, 0)
		input.Request.Guami.AmfId = "changed-after-observe"
		// A readiness event supplies a fresh immutable snapshot.
		input = event(2, true)
		require.NoError(t, c.Observe(ue, testSUPI, input))
		input.Request.Guami.AmfId = "caller-mutation"
		synctest.Wait()
		require.Equal(t, amf_context.UePolicyActive, ue.UePolicyAssociationSnapshot().State)
		require.Equal(t, "cafe00", api.creates[0].Guami.AmfId)
		require.NoError(t, c.Observe(ue, testSUPI, event(2, true)))
		other := event(1, true)
		other.Access = amf_context.UePolicyAccessNon3GPP
		require.NoError(t, c.Observe(ue, testSUPI, other))
		require.NoError(t, c.Observe(ue, testSUPI, event(3, true)))
		synctest.Wait()
		assertCounts(t, api, 1, 1, 0)
		require.Equal(t, amf_context.UePolicyAccess3GPP|amf_context.UePolicyAccessNon3GPP,
			ue.UePolicyAssociationSnapshot().Accesses)
		require.ErrorIs(t, c.Observe(ue, testSUPI, event(2, true)), ErrEvent)
		bad := event(3, false)
		require.ErrorIs(t, c.Observe(ue, testSUPI, bad), ErrEvent)
	})
}

func TestUePolicyCoordinatorStaleDiscovery(t *testing.T) {
	for _, change := range []string{"aba", "pcf", "readiness", "registration"} {
		t.Run(change, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				entered, release := make(chan struct{}), make(chan struct{})
				var calls int
				api := &fakeConsumer{discover: func(_ context.Context, req consumer.UePolicyPCFDiscoveryRequest,
				) (amf_context.UePolicyPCF, error) {
					calls++
					if calls == 1 {
						close(entered)
						wait(t, release)
					} // Deliberately return success after cancellation.
					result := testPCF
					result.NFInstanceID = req.AMPolicyPCFID
					return result, nil
				}}
				c, _, ue := fixture(t, api, Options{})
				require.NoError(t, c.Observe(ue, testSUPI, event(1, true)))
				wait(t, entered)
				next := event(2, true)
				switch change {
				case "aba":
					lost := event(2, false)
					lost.Demand = false
					require.NoError(t, c.Observe(ue, testSUPI, lost))
					next.Revision = 3
				case "pcf":
					next.AMPolicyPCFID = testOtherPCFID
				case "readiness":
					paused := event(2, false)
					require.NoError(t, c.Observe(ue, testSUPI, paused))
					next.Revision = 3
				case "registration":
					next.RegistrationRevision = 2
				}
				require.NoError(t, c.Observe(ue, testSUPI, next))
				close(release)
				synctest.Wait()
				assertCounts(t, api, 2, 1, 0)
				require.Equal(t, uint64(1), ue.UePolicyAssociationSnapshot().Generation)
				require.Equal(t, next.AMPolicyPCFID, ue.UePolicyAssociationSnapshot().PCF.NFInstanceID)
			})
		})
	}
}

func TestUePolicyCoordinatorReplacementDuringDiscovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		entered, release := make(chan struct{}), make(chan struct{})
		api := &fakeConsumer{discover: func(_ context.Context, _ consumer.UePolicyPCFDiscoveryRequest,
		) (amf_context.UePolicyPCF, error) {
			close(entered)
			wait(t, release)
			return testPCF, nil
		}}
		c, amf, old := fixture(t, api, Options{})
		require.NoError(t, c.Observe(old, testSUPI, event(1, true)))
		wait(t, entered)
		oldEpoch := statusFor(t, c, old).Epoch
		newer := &amf_context.AmfUe{}
		amf.AddAmfUeToUePool(newer, testSUPI)
		// Replacing the owner is nonblocking while discovery is still outstanding.
		require.True(t, old.UePolicyAssociationSnapshot().Retired)
		require.ErrorIs(t, c.Observe(old, testSUPI, event(2, true)), amf_context.ErrUePolicyOwner)
		close(release)
		synctest.Wait()
		assertCounts(t, api, 1, 0, 0)
		require.Equal(t, uint64(0), old.UePolicyAssociationSnapshot().Generation)
		// Do not reuse the one-shot discovery barrier for the new owner.
		api.mu.Lock()
		api.discover = nil
		api.mu.Unlock()
		require.NoError(t, c.Observe(newer, testSUPI, event(1, true)))
		synctest.Wait()
		require.Greater(t, statusFor(t, c, newer).Epoch, oldEpoch)
		assertCounts(t, api, 2, 1, 0)
	})
}

func TestUePolicyCoordinatorCreateOutcomes(t *testing.T) {
	for _, outcome := range []amf_context.UePolicyCreateOutcome{
		amf_context.UePolicyCreateSucceeded, amf_context.UePolicyCreateFailed, amf_context.UePolicyCreateUncertain,
	} {
		t.Run(string(rune('0'+outcome)), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				diagnostic := errors.New("protocol diagnostic")
				api := &fakeConsumer{create: func(context.Context, models.Pcf_UEPolCtrl_PolicyAssociationRequest,
				) consumer.UePolicyCreateResponse {
					result := succeeded(diagnostic)
					result.Result.Outcome = outcome
					return result
				}}
				c, _, ue := fixture(t, api, Options{})
				require.NoError(t, c.Observe(ue, testSUPI, event(1, true)))
				synctest.Wait()
				status := statusFor(t, c, ue)
				require.ErrorIs(t, status.LastError, diagnostic)
				switch outcome {
				case amf_context.UePolicyCreateSucceeded:
					require.Equal(t, amf_context.UePolicyActive, status.Association.State)
					require.Equal(t, testRef, status.Association.Association)
				case amf_context.UePolicyCreateFailed:
					require.Equal(t, amf_context.UePolicyIdle, status.Association.State)
				case amf_context.UePolicyCreateUncertain:
					require.Equal(t, amf_context.UePolicyCreateUnknown, status.Association.State)
					require.True(t, status.RetryPending, "an uncertain create is reconciled after a backoff")
					require.NoError(t, c.Observe(ue, testSUPI, event(2, true)))
					synctest.Wait()
					assertCounts(t, api, 1, 1, 0) // a new event does not bypass the backoff
					ctx, cancel := context.WithTimeout(t.Context(), testBudget)
					defer cancel()
					// Shutdown replays the identical request once; it stays uncertain.
					require.ErrorIs(t, c.Shutdown(ctx), ErrUnresolved)
					require.Equal(t, amf_context.UePolicyCreateUnknown, statusFor(t, c, ue).Association.State)
					require.True(t, statusFor(t, c, ue).Exhausted)
					assertCounts(t, api, 1, 2, 0)
					return
				}
				assertCounts(t, api, 1, 1, 0)
			})
		})
	}
}

func TestUePolicyCoordinatorLateSuccessCleanup(t *testing.T) {
	for _, reason := range []string{"retire", "access-loss-and-return", "replacement"} {
		t.Run(reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				entered, release, deleting, deleted := make(chan struct{}), make(chan struct{}),
					make(chan struct{}), make(chan struct{})
				var createCalls int
				api := &fakeConsumer{
					create: func(_ context.Context, _ models.Pcf_UEPolCtrl_PolicyAssociationRequest,
					) consumer.UePolicyCreateResponse {
						createCalls++
						if createCalls == 1 {
							close(entered)
							wait(t, release)
						}
						return succeeded(errors.New("body was invalid"))
					},
					remove: func(ctx context.Context, ref amf_context.UePolicyAssociationRef) consumer.UePolicyDeleteResponse {
						require.NoError(t, ctx.Err(), "cleanup must not inherit the canceled create context")
						require.Equal(t, testRef, ref)
						close(deleting)
						wait(t, deleted)
						return consumer.UePolicyDeleteResponse{Outcome: consumer.UePolicyDeleteConfirmedDeleted}
					},
				}
				c, amf, old := fixture(t, api, Options{})
				require.NoError(t, c.Observe(old, testSUPI, event(1, true)))
				wait(t, entered)
				newer := old
				switch reason {
				case "retire":
					amf.RetireUePolicyOwner(old, testSUPI)
				case "access-loss-and-return":
					lost := event(2, false)
					lost.Demand = false
					require.NoError(t, c.Observe(old, testSUPI, lost))
					require.NoError(t, c.Observe(old, testSUPI, event(3, true)))
					require.True(t, old.UePolicyAssociationSnapshot().DeleteAfterCreate)
				case "replacement":
					newer = &amf_context.AmfUe{}
					amf.AddAmfUeToUePool(newer, testSUPI)
					require.NoError(t, c.Observe(newer, testSUPI, event(1, true)))
				}
				close(release)
				wait(t, deleting)
				synctest.Wait()
				assertCounts(t, api, 1, 1, 1) // New owner/generation cannot bypass the cleanup barrier.
				close(deleted)
				synctest.Wait()
				if reason == "retire" {
					require.Equal(t, amf_context.UePolicyClosed, old.UePolicyAssociationSnapshot().State)
					assertCounts(t, api, 1, 1, 1)
				} else {
					require.Equal(t, amf_context.UePolicyActive, newer.UePolicyAssociationSnapshot().State)
					assertCounts(t, api, 2, 2, 1)
				}
				// Further teardown should not re-enter the one-shot barrier.
				api.mu.Lock()
				api.remove = nil
				api.mu.Unlock()
			})
		})
	}
}

func TestUePolicyCoordinatorDeleteFailureRetainsBarrier(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		failure := errors.New("delete unconfirmed")
		api := &fakeConsumer{remove: func(context.Context, amf_context.UePolicyAssociationRef,
		) consumer.UePolicyDeleteResponse {
			return consumer.UePolicyDeleteResponse{Outcome: consumer.UePolicyDeleteUnconfirmed, Err: failure}
		}}
		c, amf, old := fixture(t, api, Options{})
		require.NoError(t, c.Observe(old, testSUPI, event(1, true)))
		synctest.Wait()
		newer := &amf_context.AmfUe{}
		amf.AddAmfUeToUePool(newer, testSUPI)
		require.NoError(t, c.Observe(newer, testSUPI, event(1, true)))
		synctest.Wait()
		oldStatus := statusFor(t, c, old)
		require.Equal(t, amf_context.UePolicyDeletePending, oldStatus.Association.State)
		require.Equal(t, testRef, oldStatus.Association.Association)
		require.ErrorIs(t, oldStatus.LastError, failure)
		assertCounts(t, api, 1, 1, 1)
		// An explicit cleanup retry releases the new owner's barrier only after confirmation.
		api.mu.Lock()
		api.remove = nil
		api.mu.Unlock()
		require.NoError(t, c.RetryCleanup(old))
		synctest.Wait()
		require.Equal(t, amf_context.UePolicyActive, newer.UePolicyAssociationSnapshot().State)
		assertCounts(t, api, 2, 2, 2)
	})
}

func uncertainCreate() consumer.UePolicyCreateResponse {
	return consumer.UePolicyCreateResponse{Result: amf_context.UePolicyCreateResult{
		Outcome: amf_context.UePolicyCreateUncertain,
	}, Err: context.DeadlineExceeded}
}

// The old owner's uncertain Create is resolved before the new owner creates:
// retirement replays the identical request once, the reference PCF answers with
// the (existing or new) association, and the retired owner deletes it.
func TestUePolicyCoordinatorUnknownReconciledBeforeReplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		api := &fakeConsumer{create: func(context.Context, models.Pcf_UEPolCtrl_PolicyAssociationRequest,
		) consumer.UePolicyCreateResponse {
			if calls.Add(1) == 1 {
				return uncertainCreate()
			}
			return succeeded(nil)
		}}
		c, amf, old := fixture(t, api, Options{})
		require.NoError(t, c.Observe(old, testSUPI, event(1, true)))
		synctest.Wait()
		require.Equal(t, amf_context.UePolicyCreateUnknown, statusFor(t, c, old).Association.State)
		require.ErrorIs(t, c.RetryCleanup(old), ErrEvent)
		newer := &amf_context.AmfUe{}
		amf.AddAmfUeToUePool(newer, testSUPI)
		require.NoError(t, c.Observe(newer, testSUPI, event(1, true)))
		synctest.Wait()
		require.Equal(t, amf_context.UePolicyClosed, old.UePolicyAssociationSnapshot().State)
		require.Equal(t, amf_context.UePolicyActive, newer.UePolicyAssociationSnapshot().State)
		assertCounts(t, api, 2, 3, 1)
		api.mu.Lock()
		defer api.mu.Unlock()
		require.Equal(t, api.creates[0], api.creates[1], "the replay is the identical request")
		require.Equal(t, testRef, api.deletes[0])
	})
}

// If the PCF never answers, the old owner gives up after 1+len(RetryBackoff)
// attempts and then no longer blocks the SUPI.
func TestUePolicyCoordinatorUnknownExhaustedDoesNotBlock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		api := &fakeConsumer{create: func(context.Context, models.Pcf_UEPolCtrl_PolicyAssociationRequest,
		) consumer.UePolicyCreateResponse {
			if calls.Add(1) <= int32(1+len(DefaultRetryBackoff)) {
				return uncertainCreate()
			}
			return succeeded(nil)
		}}
		c, amf, old := fixture(t, api, Options{})
		require.NoError(t, c.Observe(old, testSUPI, event(1, true)))
		synctest.Wait()
		newer := &amf_context.AmfUe{}
		amf.AddAmfUeToUePool(newer, testSUPI)
		require.NoError(t, c.Observe(newer, testSUPI, event(1, true)))
		synctest.Wait()
		require.Equal(t, amf_context.UePolicyIdle, newer.UePolicyAssociationSnapshot().State, "blocked while reconciling")
		assertCounts(t, api, 1, 2, 0)
		time.Sleep(10 * time.Second) // 2s + 4s backoff, virtual time
		synctest.Wait()
		status := statusFor(t, c, old)
		require.Equal(t, amf_context.UePolicyCreateUnknown, status.Association.State)
		require.True(t, status.Exhausted)
		require.True(t, status.NeedReconcile)
		require.Equal(t, amf_context.UePolicyActive, newer.UePolicyAssociationSnapshot().State)
		assertCounts(t, api, 2, 1+len(DefaultRetryBackoff)+1, 0)
	})
}

func TestUePolicyCoordinatorQueueAndShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		entered, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		api := &fakeConsumer{create: func(_ context.Context, _ models.Pcf_UEPolCtrl_PolicyAssociationRequest,
		) consumer.UePolicyCreateResponse {
			once.Do(func() { close(entered); wait(t, release) })
			return succeeded(nil)
		}}
		c, amf, first := fixture(t, api, Options{Workers: 1, QueueSize: 1})
		require.NoError(t, c.Observe(first, testSUPI, event(1, true)))
		wait(t, entered)
		for i, supi := range []string{"imsi-2", "imsi-3"} {
			ue := &amf_context.AmfUe{}
			amf.AddAmfUeToUePool(ue, supi)
			input := event(1, true)
			input.Request.Supi = supi
			err := c.Observe(ue, supi, input)
			if i == 0 {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrQueueFull)
			}
		}
		require.Len(t, c.Status(), 3)
		close(release)
		synctest.Wait()
		assertCounts(t, api, 3, 3, 0)
		ctx, cancel := context.WithTimeout(t.Context(), testBudget)
		defer cancel()
		require.NoError(t, c.Shutdown(ctx))
		assertCounts(t, api, 3, 3, 3)
		require.ErrorIs(t, c.Observe(first, testSUPI, event(2, true)), amf_context.ErrUePolicyOwner)
		require.ErrorIs(t, c.RetryCleanup(first), ErrClosed)
	})
}

func TestUePolicyCoordinatorShutdownTimeoutAndRetention(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		deleting, release := make(chan struct{}), make(chan struct{})
		api := &fakeConsumer{remove: func(ctx context.Context, _ amf_context.UePolicyAssociationRef,
		) consumer.UePolicyDeleteResponse {
			close(deleting)
			select {
			case <-release:
			case <-ctx.Done():
			}
			return consumer.UePolicyDeleteResponse{Outcome: consumer.UePolicyDeleteUnconfirmed, Err: context.DeadlineExceeded}
		}}
		c, _, ue := fixture(t, api, Options{CleanupTimeout: 2 * testBudget})
		require.NoError(t, c.Observe(ue, testSUPI, event(1, true)))
		synctest.Wait()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		require.ErrorIs(t, c.Shutdown(ctx), context.Canceled)
		wait(t, deleting)
		require.Equal(t, testRef, statusFor(t, c, ue).Association.Association)
		close(release)
		synctest.Wait()
		ctx2, cancel2 := context.WithTimeout(t.Context(), testBudget)
		defer cancel2()
		require.ErrorIs(t, c.Shutdown(ctx2), ErrUnresolved)
		status := statusFor(t, c, ue)
		require.Equal(t, amf_context.UePolicyDeletePending, status.Association.State)
		require.False(t, status.Running)
		assertCounts(t, api, 1, 1, 1)
	})
}

func TestUePolicyCoordinatorBudgetsAndNoLocksAcrossIO(t *testing.T) {
	for _, phase := range []string{testDiscovery, testCreate, testCleanup} {
		t.Run(phase, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				api := &fakeConsumer{}
				// Automatic retries are covered elsewhere; keep one attempt per phase here.
				c, amf, ue := fixture(t, api, Options{
					PipelineTimeout: testBudget, CleanupTimeout: testBudget, RetryBackoff: []time.Duration{},
				})
				probe := func(ctx context.Context) {
					// This would deadlock if a UE lock, association lock, or owner gate covered I/O.
					require.True(t, ue.Lock.TryLock())
					_ = ue.UePolicyAssociationSnapshot()
					ue.Lock.Unlock()
					require.NoError(t, amf.WithUePolicyOwner(ue, testSUPI, func(uint64) error { return nil }))
					_, ok := ctx.Deadline()
					require.True(t, ok)
					<-ctx.Done()
				}
				switch phase {
				case testDiscovery:
					api.discover = func(ctx context.Context, _ consumer.UePolicyPCFDiscoveryRequest,
					) (amf_context.UePolicyPCF, error) {
						probe(ctx)
						return amf_context.UePolicyPCF{}, ctx.Err()
					}
				case testCreate:
					api.create = func(ctx context.Context, _ models.Pcf_UEPolCtrl_PolicyAssociationRequest,
					) consumer.UePolicyCreateResponse {
						probe(ctx)
						return consumer.UePolicyCreateResponse{Result: amf_context.UePolicyCreateResult{
							Outcome: amf_context.UePolicyCreateUncertain,
						}, Err: ctx.Err()}
					}
				case testCleanup:
					api.remove = func(ctx context.Context, _ amf_context.UePolicyAssociationRef,
					) consumer.UePolicyDeleteResponse {
						// The old owner is retired here: probing admission must reject promptly.
						require.ErrorIs(t, amf.WithUePolicyOwner(ue, testSUPI, func(uint64) error { return nil }),
							amf_context.ErrUePolicyOwner)
						require.True(t, ue.Lock.TryLock())
						_ = ue.UePolicyAssociationSnapshot()
						ue.Lock.Unlock()
						<-ctx.Done()
						return consumer.UePolicyDeleteResponse{Outcome: consumer.UePolicyDeleteUnconfirmed, Err: ctx.Err()}
					}
				}
				require.NoError(t, c.Observe(ue, testSUPI, event(1, true)))
				if phase == testCleanup {
					synctest.Wait()
					amf.RetireUePolicyOwner(ue, testSUPI)
				}
				// Virtual time advances to the operation deadline; no real sleep or HTTP mock.
				synctest.Wait()
				// Wait only blocks until goroutines are durably blocked, not until timers fire.
				select {
				case <-time.After(2 * testBudget):
				case <-t.Context().Done():
					t.Fatal("test canceled")
				}
				synctest.Wait()
				require.False(t, statusFor(t, c, ue).Running)
				if phase == testCreate {
					require.Equal(t, amf_context.UePolicyCreateUnknown, ue.UePolicyAssociationSnapshot().State)
					// Shutdown retires the owner and replays the request once; let it succeed.
					api.mu.Lock()
					api.create = nil
					api.mu.Unlock()
				}
			})
		})
	}
}

func TestUePolicyCoordinatorConcurrentDuplicates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		entered, release := make(chan struct{}), make(chan struct{})
		api := &fakeConsumer{create: func(context.Context, models.Pcf_UEPolCtrl_PolicyAssociationRequest,
		) consumer.UePolicyCreateResponse {
			close(entered)
			wait(t, release)
			return succeeded(nil)
		}}
		c, _, ue := fixture(t, api, Options{Workers: 4})
		// All producers observe the same immutable registration event.
		input := event(1, true)
		start := make(chan struct{})
		results := make(chan error, 32)
		for i := 0; i < cap(results); i++ {
			go func() { wait(t, start); results <- c.Observe(ue, testSUPI, input) }()
		}
		close(start)
		for i := 0; i < cap(results); i++ {
			select {
			case err := <-results:
				require.NoError(t, err)
			case <-time.After(testBudget):
				t.Fatal("concurrent producer stalled")
			}
		}
		wait(t, entered)
		synctest.Wait()
		assertCounts(t, api, 1, 1, 0)
		close(release)
		synctest.Wait()
		assertCounts(t, api, 1, 1, 0)
	})
}

// Canceling an in-flight Create (owner retired) leaves its outcome unknown. It is
// not retried at once; after the first backoff the identical request is replayed
// and, because the owner retired, the association it reports is deleted.
func TestUePolicyCoordinatorCancellationThenReconcile(t *testing.T) {
	for _, phase := range []string{testDiscovery, testCreate} {
		t.Run(phase, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				started, stopped := make(chan struct{}), make(chan struct{})
				api := &fakeConsumer{}
				if phase == testDiscovery {
					api.discover = func(ctx context.Context, _ consumer.UePolicyPCFDiscoveryRequest,
					) (amf_context.UePolicyPCF, error) {
						close(started)
						<-ctx.Done()
						close(stopped)
						return amf_context.UePolicyPCF{}, ctx.Err()
					}
				} else {
					api.create = func(ctx context.Context, _ models.Pcf_UEPolCtrl_PolicyAssociationRequest,
					) consumer.UePolicyCreateResponse {
						close(started)
						<-ctx.Done()
						close(stopped)
						return consumer.UePolicyCreateResponse{Result: amf_context.UePolicyCreateResult{
							Outcome: amf_context.UePolicyCreateUncertain,
						}, Err: ctx.Err()}
					}
				}
				c, amf, ue := fixture(t, api, Options{})
				require.NoError(t, c.Observe(ue, testSUPI, event(1, true)))
				wait(t, started)
				amf.RetireUePolicyOwner(ue, testSUPI)
				wait(t, stopped)
				synctest.Wait()
				state := ue.UePolicyAssociationSnapshot().State
				if phase == testDiscovery {
					require.Equal(t, amf_context.UePolicyClosed, state)
					assertCounts(t, api, 1, 0, 0)
					return
				}
				require.Equal(t, amf_context.UePolicyCreateUnknown, state)
				assertCounts(t, api, 1, 1, 0)
				api.mu.Lock()
				api.create = nil
				api.mu.Unlock()
				time.Sleep(DefaultRetryBackoff[0] + time.Millisecond)
				synctest.Wait()
				require.Equal(t, amf_context.UePolicyClosed, ue.UePolicyAssociationSnapshot().State)
				assertCounts(t, api, 1, 2, 1)
			})
		})
	}
}

func TestUePolicyCoordinatorCleanupSurvivesFullQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		entered, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		api := &fakeConsumer{create: func(context.Context, models.Pcf_UEPolCtrl_PolicyAssociationRequest,
		) consumer.UePolicyCreateResponse {
			once.Do(func() { close(entered); wait(t, release) })
			return succeeded(nil)
		}}
		c, amf, old := fixture(t, api, Options{Workers: 1, QueueSize: 1})
		require.NoError(t, c.Observe(old, testSUPI, event(1, true)))
		wait(t, entered)
		another := &amf_context.AmfUe{}
		amf.AddAmfUeToUePool(another, "imsi-2")
		input := event(1, true)
		input.Request.Supi = "imsi-2"
		require.NoError(t, c.Observe(another, "imsi-2", input))
		amf.RetireUePolicyOwner(old, testSUPI)
		close(release)
		synctest.Wait()
		assertCounts(t, api, 2, 2, 1)
		require.Equal(t, amf_context.UePolicyClosed, old.UePolicyAssociationSnapshot().State)
		require.Equal(t, amf_context.UePolicyActive, another.UePolicyAssociationSnapshot().State)
	})
}

func TestUePolicyCoordinatorDiscoveryFailureDoesNotReserve(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		failure := errors.New("NRF unavailable")
		api := &fakeConsumer{discover: func(context.Context, consumer.UePolicyPCFDiscoveryRequest,
		) (amf_context.UePolicyPCF, error) {
			return amf_context.UePolicyPCF{}, failure
		}}
		c, _, ue := fixture(t, api, Options{})
		input := event(1, true)
		require.NoError(t, c.Observe(ue, testSUPI, input))
		synctest.Wait()
		require.NoError(t, c.Observe(ue, testSUPI, input))
		synctest.Wait()
		assertCounts(t, api, 1, 0, 0)
		require.Zero(t, ue.UePolicyAssociationSnapshot().Generation)
		require.ErrorIs(t, statusFor(t, c, ue).LastError, failure)
	})
}

func TestUePolicyCoordinatorDualAccessLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := &fakeConsumer{}
		c, _, ue := fixture(t, api, Options{})
		require.NoError(t, c.Observe(ue, testSUPI, event(1, true)))
		synctest.Wait()
		other := event(1, true)
		other.Access = amf_context.UePolicyAccessNon3GPP
		require.NoError(t, c.Observe(ue, testSUPI, other))
		lost := event(2, false)
		lost.Demand = false
		require.NoError(t, c.Observe(ue, testSUPI, lost))
		synctest.Wait()
		assertCounts(t, api, 1, 1, 0)
		require.Equal(t, amf_context.UePolicyAccessNon3GPP, ue.UePolicyAssociationSnapshot().Accesses)
		other.Revision = 2
		other.Ready, other.Demand = false, false
		require.NoError(t, c.Observe(ue, testSUPI, other))
		synctest.Wait()
		assertCounts(t, api, 1, 1, 1)
		require.Equal(t, amf_context.UePolicyIdle, ue.UePolicyAssociationSnapshot().State)
	})
}

func TestUePolicyCoordinatorAccessAddedDuringCreate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started, release := make(chan struct{}), make(chan struct{})
		api := &fakeConsumer{create: func(ctx context.Context, _ models.Pcf_UEPolCtrl_PolicyAssociationRequest,
		) consumer.UePolicyCreateResponse {
			close(started)
			wait(t, release)
			require.NoError(t, ctx.Err(), "adding another access must not cancel an admitted create")
			return succeeded(nil)
		}}
		c, _, ue := fixture(t, api, Options{})
		require.NoError(t, c.Observe(ue, testSUPI, event(1, true)))
		wait(t, started)
		other := event(1, true)
		other.Access = amf_context.UePolicyAccessNon3GPP
		require.NoError(t, c.Observe(ue, testSUPI, other))
		close(release)
		synctest.Wait()
		assertCounts(t, api, 1, 1, 0)
		require.Equal(t, amf_context.UePolicyActive, ue.UePolicyAssociationSnapshot().State)
	})
}

func TestUePolicyCoordinatorShutdownDuringCreateWithFullQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := make(chan struct{})
		api := &fakeConsumer{create: func(ctx context.Context, _ models.Pcf_UEPolCtrl_PolicyAssociationRequest,
		) consumer.UePolicyCreateResponse {
			close(started)
			<-ctx.Done()
			return succeeded(errors.New("late response after shutdown cancellation"))
		}}
		c, amf, old := fixture(t, api, Options{Workers: 1, QueueSize: 1})
		require.NoError(t, c.Observe(old, testSUPI, event(1, true)))
		wait(t, started)
		for i, supi := range []string{"imsi-queued", "imsi-deferred"} {
			ue := &amf_context.AmfUe{}
			amf.AddAmfUeToUePool(ue, supi)
			input := event(1, true)
			input.Request.Supi = supi
			err := c.Observe(ue, supi, input)
			if i == 0 {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrQueueFull)
			}
		}
		ctx, cancel := context.WithTimeout(t.Context(), testBudget)
		defer cancel()
		require.NoError(t, c.Shutdown(ctx))
		assertCounts(t, api, 1, 1, 1)
		require.Empty(t, c.Status(), "only resolved owners may be released")
		require.Equal(t, amf_context.UePolicyClosed, old.UePolicyAssociationSnapshot().State)
	})
}

func TestUePolicyCoordinatorRemoveUsesOwnershipFence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started, release := make(chan struct{}), make(chan struct{})
		api := &fakeConsumer{create: func(context.Context, models.Pcf_UEPolCtrl_PolicyAssociationRequest,
		) consumer.UePolicyCreateResponse {
			close(started)
			wait(t, release)
			return succeeded(nil)
		}}
		c, amf, ue := fixture(t, api, Options{})
		require.NoError(t, c.Observe(ue, testSUPI, event(1, true)))
		wait(t, started)
		ue.Remove()
		_, ok := amf.AmfUeFindBySupi(testSUPI)
		require.False(t, ok)
		require.ErrorIs(t, c.Observe(ue, testSUPI, event(2, true)), amf_context.ErrUePolicyOwner)
		close(release)
		synctest.Wait()
		assertCounts(t, api, 1, 1, 1)
		require.True(t, ue.UePolicyAssociationSnapshot().Retired)
		require.Equal(t, amf_context.UePolicyClosed, ue.UePolicyAssociationSnapshot().State)
	})
}

func TestUePolicyCoordinatorValidation(t *testing.T) {
	cfg := &factory.Config{Configuration: &factory.Configuration{Ursp: &factory.Ursp{Enabled: true}}}
	_, err := New(nil, cfg, &fakeConsumer{}, Options{})
	require.ErrorIs(t, err, ErrEvent)
	_, err = New(&amf_context.AMFContext{}, cfg, nil, Options{})
	require.ErrorIs(t, err, ErrEvent)
	for _, options := range []Options{
		{Workers: -1},
		{QueueSize: -1},
		{PipelineTimeout: -1},
		{CleanupTimeout: -1},
		{RetryBackoff: []time.Duration{time.Second, 0}},
	} {
		_, err = New(&amf_context.AMFContext{}, cfg, &fakeConsumer{}, options)
		require.ErrorIs(t, err, ErrEvent)
	}
	synctest.Test(t, func(t *testing.T) {
		c, amf, ue := fixture(t, &fakeConsumer{}, Options{})
		_, duplicateErr := New(amf, cfg, &fakeConsumer{}, Options{})
		require.ErrorIs(t, duplicateErr, amf_context.ErrUePolicyObserver)
		invalid := event(1, true)
		invalid.Access = 3
		require.ErrorIs(t, c.Observe(ue, testSUPI, invalid), ErrEvent)
		invalid = event(1, true)
		invalid.Demand = false
		require.ErrorIs(t, c.Observe(ue, testSUPI, invalid), ErrEvent)
		invalid = event(1, true)
		invalid.Request.Supi = "another-ue"
		require.ErrorIs(t, c.Observe(ue, testSUPI, invalid), ErrEvent)
		require.Empty(t, c.Status())
	})
}

func associationExists() consumer.UePolicyCreateResponse {
	return consumer.UePolicyCreateResponse{
		Result:     amf_context.UePolicyCreateResult{Outcome: amf_context.UePolicyCreateFailed},
		StatusCode: 409, Problem: &models.ProblemDetails{Cause: "ASSOCIATION_EXISTS"},
	}
}

// 409 ASSOCIATION_EXISTS is a definite rejection of this POST, not proof that no
// association exists: no resource ref is invented and nothing is deleted. The
// Create is retried a bounded number of times, a new registration procedure
// starts a new bounded episode, and the SUPI is never blocked for a new owner.
func TestUePolicyCoordinatorAssociationExistsBoundedRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := &fakeConsumer{create: func(context.Context, models.Pcf_UEPolCtrl_PolicyAssociationRequest,
		) consumer.UePolicyCreateResponse {
			return associationExists()
		}}
		c, amf, old := fixture(t, api, Options{})
		require.NoError(t, c.Observe(old, testSUPI, event(1, true)))
		synctest.Wait()
		status := statusFor(t, c, old)
		require.Equal(t, amf_context.UePolicyIdle, status.Association.State)
		require.Empty(t, status.Association.Association)
		require.True(t, status.AssociationConflict)
		require.True(t, status.NeedReconcile)
		require.True(t, status.RetryPending)
		require.NoError(t, c.Observe(old, testSUPI, event(2, true)))
		synctest.Wait()
		assertCounts(t, api, 1, 1, 0) // the same registration does not bypass the backoff
		time.Sleep(10 * time.Second)
		synctest.Wait()
		status = statusFor(t, c, old)
		require.True(t, status.Exhausted)
		require.False(t, status.RetryPending)
		n := 1 + len(DefaultRetryBackoff) // each retry is a new Create with its own discovery
		assertCounts(t, api, n, n, 0)
		renewed := event(3, true)
		renewed.RegistrationRevision = 2
		require.NoError(t, c.Observe(old, testSUPI, renewed))
		synctest.Wait()
		assertCounts(t, api, n+1, n+1, 0)
		newer := &amf_context.AmfUe{}
		amf.AddAmfUeToUePool(newer, testSUPI)
		api.mu.Lock()
		api.create = nil
		api.mu.Unlock()
		require.NoError(t, c.Observe(newer, testSUPI, event(1, true)))
		synctest.Wait()
		require.Equal(t, amf_context.UePolicyActive, newer.UePolicyAssociationSnapshot().State)
		assertCounts(t, api, n+2, n+2, 0)
		ctx, cancel := context.WithTimeout(t.Context(), testBudget)
		defer cancel()
		// A 409 is about a resource this AMF does not hold: not a shutdown liability.
		require.NoError(t, c.Shutdown(ctx))
		assertCounts(t, api, n+2, n+2, 1)
	})
}

// A mutex wait is not durable to synctest. Observe the actual completion frame
// contending on c.mu with a bounded real context, rather than assuming that a
// just-started worker has reached Finish. No production test hook is necessary.
func waitCompletionMutex(ctx context.Context, method string) error {
	buf := make([]byte, 64<<10)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		for _, stack := range strings.Split(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
			if strings.Contains(stack, method) && strings.Contains(stack, "sync.Mutex.Lock") {
				return nil
			}
		}
		runtime.Gosched()
	}
}

func waitCoordinatorIdle(ctx context.Context, c *Coordinator) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		busy := false
		for _, status := range c.Status() {
			busy = busy || status.Running || status.Queued
		}
		if !busy {
			return nil
		}
		runtime.Gosched()
	}
}

func TestUePolicyCoordinatorAtomicConflictCompletion(t *testing.T) {
	entered, reply := make(chan struct{}), make(chan struct{})
	var first sync.Once
	api := &fakeConsumer{create: func(context.Context, models.Pcf_UEPolCtrl_PolicyAssociationRequest,
	) consumer.UePolicyCreateResponse {
		first.Do(func() {
			close(entered)
			wait(t, reply)
		})
		return associationExists()
	}}
	// Real time: keep the automatic retry far away from the assertions.
	c, amf, old := fixture(t, api, Options{Workers: 2, RetryBackoff: []time.Duration{time.Hour}})
	ctx, cancel := context.WithTimeout(t.Context(), 2*testBudget)
	defer cancel()
	require.NoError(t, c.Observe(old, testSUPI, event(1, true)))
	wait(t, entered)
	c.mu.Lock()
	var unlock sync.Once
	defer unlock.Do(c.mu.Unlock)
	close(reply)
	require.NoError(t, waitCompletionMutex(ctx, "(*Coordinator).finishCreate"))
	// The review's gap must be impossible: no Phase 2A completion is published
	// while its conflict bookkeeping cannot acquire the coordinator mutex.
	require.Equal(t, amf_context.UePolicyCreating, old.UePolicyAssociationSnapshot().State)
	newer := &amf_context.AmfUe{}
	replaced := make(chan struct{})
	go func() { defer close(replaced); amf.AddAmfUeToUePool(newer, testSUPI) }()
	unlock.Do(c.mu.Unlock)
	wait(t, replaced)
	require.NoError(t, c.Observe(newer, testSUPI, event(1, true)))
	require.NoError(t, waitCoordinatorIdle(ctx, c))
	// The retired 409 owner holds no resource and is released; the new owner is
	// not quarantined by it and gets its own (here also conflicting) attempt.
	for _, status := range c.Status() {
		require.NotSame(t, old, status.Owner)
	}
	status := statusFor(t, c, newer)
	require.True(t, status.AssociationConflict)
	require.True(t, status.RetryPending)
	require.Equal(t, amf_context.UePolicyIdle, newer.UePolicyAssociationSnapshot().State)
	assertCounts(t, api, 2, 2, 0)
}

func TestUePolicyCoordinatorAtomicDeleteCompletion(t *testing.T) {
	entered, reply := make(chan struct{}), make(chan struct{})
	api := &fakeConsumer{remove: func(context.Context, amf_context.UePolicyAssociationRef,
	) consumer.UePolicyDeleteResponse {
		close(entered)
		wait(t, reply)
		return consumer.UePolicyDeleteResponse{Outcome: consumer.UePolicyDeleteConfirmedDeleted}
	}}
	c, amf, ue := fixture(t, api, Options{})
	ctx, cancel := context.WithTimeout(t.Context(), 2*testBudget)
	defer cancel()
	require.NoError(t, c.Observe(ue, testSUPI, event(1, true)))
	require.NoError(t, waitCoordinatorIdle(ctx, c))
	amf.RetireUePolicyOwner(ue, testSUPI)
	wait(t, entered)
	c.mu.Lock()
	var unlock sync.Once
	defer unlock.Do(c.mu.Unlock)
	close(reply)
	require.NoError(t, waitCompletionMutex(ctx, "(*Coordinator).finishDelete"))
	require.Equal(t, amf_context.UePolicyDeleting, ue.UePolicyAssociationSnapshot().State)
	require.Equal(t, testRef, ue.UePolicyAssociationSnapshot().Association)
	unlock.Do(c.mu.Unlock)
	require.NoError(t, waitCoordinatorIdle(ctx, c))
	require.Equal(t, amf_context.UePolicyClosed, ue.UePolicyAssociationSnapshot().State)
	assertCounts(t, api, 1, 1, 1)
}

func resetIdentity(amf *amf_context.AMFContext) {
	amf.NfId, amf.NrfUri = testOtherPCFID, "https://nrf.example"
	amf.OAuth2Required.Store(true)
}

func assertResetIdentity(t *testing.T, amf *amf_context.AMFContext) {
	t.Helper()
	require.Equal(t, testOtherPCFID, amf.NfId)
	require.Equal(t, "https://nrf.example", amf.NrfUri)
	require.True(t, amf.OAuth2Required.Load())
}

func TestUePolicyCoordinatorResetRequiresShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := &fakeConsumer{}
		c, amf, ue := fixture(t, api, Options{})
		resetIdentity(amf)
		// Even an empty queue is insufficient while admission is still open.
		require.ErrorIs(t, amf.Reset(), amf_context.ErrUePolicyResetBusy)
		require.NoError(t, c.Observe(ue, testSUPI, event(1, true)))
		synctest.Wait()
		before := ue.UePolicyAssociationSnapshot()
		require.ErrorIs(t, amf.Reset(), amf_context.ErrUePolicyResetBusy)
		require.Equal(t, before, ue.UePolicyAssociationSnapshot())
		assertResetIdentity(t, amf)
		assertCounts(t, api, 1, 1, 0)
		ctx, cancel := context.WithTimeout(t.Context(), testBudget)
		defer cancel()
		require.NoError(t, c.Shutdown(ctx))
		require.NoError(t, amf.Reset())
		_, exists := amf.AmfUeFindBySupi(testSUPI)
		require.False(t, exists)
		require.Empty(t, amf.NfId)
		require.Empty(t, amf.NrfUri)
		require.False(t, amf.OAuth2Required.Load())
		// Publication after Reset is serialized after it; the old coordinator stays
		// stopped, so this cannot create an association against the reset NF identity.
		newer := &amf_context.AmfUe{}
		amf.AddAmfUeToUePool(newer, testSUPI)
		require.ErrorIs(t, c.Observe(newer, testSUPI, event(1, true)), ErrClosed)
		assertCounts(t, api, 1, 1, 1)
	})
}

func TestUePolicyCoordinatorResetWhileWorkerActive(t *testing.T) {
	for _, phase := range []string{testDiscovery, testCreate, testCleanup} {
		t.Run(phase, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				started, reply := make(chan struct{}), make(chan struct{})
				api := &fakeConsumer{}
				switch phase {
				case testDiscovery:
					api.discover = func(context.Context, consumer.UePolicyPCFDiscoveryRequest) (amf_context.UePolicyPCF, error) {
						close(started)
						wait(t, reply)
						return testPCF, nil
					}
				case testCreate:
					api.create = func(context.Context, models.Pcf_UEPolCtrl_PolicyAssociationRequest,
					) consumer.UePolicyCreateResponse {
						close(started)
						wait(t, reply)
						return succeeded(nil)
					}
				case testCleanup:
					api.remove = func(context.Context, amf_context.UePolicyAssociationRef) consumer.UePolicyDeleteResponse {
						close(started)
						wait(t, reply)
						return consumer.UePolicyDeleteResponse{Outcome: consumer.UePolicyDeleteConfirmedDeleted}
					}
				}
				c, amf, ue := fixture(t, api, Options{})
				resetIdentity(amf)
				require.NoError(t, c.Observe(ue, testSUPI, event(1, true)))
				if phase == testCleanup {
					synctest.Wait()
					amf.RetireUePolicyOwner(ue, testSUPI)
				}
				wait(t, started)
				before := ue.UePolicyAssociationSnapshot()
				// Reset must reject promptly, not wait for the worker under the owner gate.
				require.ErrorIs(t, amf.Reset(), amf_context.ErrUePolicyResetBusy)
				require.Equal(t, before, ue.UePolicyAssociationSnapshot())
				assertResetIdentity(t, amf)
				close(reply)
				synctest.Wait()
				// Avoid reusing the one-shot cleanup barrier during fixture shutdown.
				api.mu.Lock()
				api.remove = nil
				api.mu.Unlock()
				ctx, cancel := context.WithTimeout(t.Context(), testBudget)
				defer cancel()
				require.NoError(t, c.Shutdown(ctx))
				require.NoError(t, amf.Reset())
			})
		})
	}
}

func TestUePolicyCoordinatorResetRetainsUnresolved(t *testing.T) {
	for _, resource := range []string{"unknown", "delete-pending", "conflict"} {
		t.Run(resource, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				api := &fakeConsumer{}
				switch resource {
				case "unknown":
					api.create = func(context.Context, models.Pcf_UEPolCtrl_PolicyAssociationRequest,
					) consumer.UePolicyCreateResponse {
						return consumer.UePolicyCreateResponse{Result: amf_context.UePolicyCreateResult{
							Outcome: amf_context.UePolicyCreateUncertain,
						}}
					}
				case "conflict":
					api.create = func(context.Context, models.Pcf_UEPolCtrl_PolicyAssociationRequest,
					) consumer.UePolicyCreateResponse {
						return consumer.UePolicyCreateResponse{
							Result: amf_context.UePolicyCreateResult{
								Outcome: amf_context.UePolicyCreateFailed,
							}, StatusCode: 409,
							Problem: &models.ProblemDetails{Cause: "ASSOCIATION_EXISTS"},
						}
					}
				case "delete-pending":
					api.remove = func(context.Context, amf_context.UePolicyAssociationRef,
					) consumer.UePolicyDeleteResponse {
						return consumer.UePolicyDeleteResponse{Outcome: consumer.UePolicyDeleteUnconfirmed}
					}
				}
				c, amf, ue := fixture(t, api, Options{})
				resetIdentity(amf)
				require.NoError(t, c.Observe(ue, testSUPI, event(1, true)))
				synctest.Wait()
				ctx, cancel := context.WithTimeout(t.Context(), testBudget)
				defer cancel()
				if resource == "conflict" {
					// A 409 is about a PCF resource this AMF does not hold: after
					// retirement it is not an unresolved cleanup liability.
					require.NoError(t, c.Shutdown(ctx))
					require.NoError(t, amf.Reset())
					return
				}
				require.ErrorIs(t, c.Shutdown(ctx), ErrUnresolved)
				before := ue.UePolicyAssociationSnapshot()
				err := amf.Reset()
				require.ErrorIs(t, err, amf_context.ErrUePolicyResetBusy)
				require.ErrorIs(t, err, ErrUnresolved)
				require.Equal(t, before, ue.UePolicyAssociationSnapshot())
				assertResetIdentity(t, amf)
				require.NotEmpty(t, c.Status())
				if resource == "delete-pending" {
					require.Equal(t, testRef, statusFor(t, c, ue).Association.Association)
				}
			})
		})
	}
}

func TestUePolicyCoordinatorOffReset(t *testing.T) {
	for _, cfg := range []*factory.Config{nil, {Configuration: &factory.Configuration{Ursp: &factory.Ursp{}}}} {
		amf := &amf_context.AMFContext{}
		c, err := New(amf, cfg, nil, Options{})
		require.NoError(t, err)
		amf.AddAmfUeToUePool(&amf_context.AmfUe{}, testSUPI)
		require.NoError(t, amf.Reset())
		require.NoError(t, c.Shutdown(t.Context()))
	}
}

func TestUePolicyCoordinatorResetDuringShutdown(t *testing.T) {
	for _, phase := range []string{testCreate, testCleanup} {
		t.Run(phase, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				started, reply, stopped := make(chan struct{}), make(chan struct{}), make(chan struct{})
				api := &fakeConsumer{}
				if phase == testCreate {
					api.create = func(context.Context, models.Pcf_UEPolCtrl_PolicyAssociationRequest,
					) consumer.UePolicyCreateResponse {
						close(started)
						wait(t, reply)
						return succeeded(nil) // A late success still needs independent cleanup.
					}
				} else {
					api.remove = func(context.Context, amf_context.UePolicyAssociationRef) consumer.UePolicyDeleteResponse {
						close(started)
						wait(t, reply)
						return consumer.UePolicyDeleteResponse{Outcome: consumer.UePolicyDeleteConfirmedDeleted}
					}
				}
				c, amf, ue := fixture(t, api, Options{})
				resetIdentity(amf)
				require.NoError(t, c.Observe(ue, testSUPI, event(1, true)))
				if phase == testCleanup {
					synctest.Wait()
					amf.RetireUePolicyOwner(ue, testSUPI)
				}
				wait(t, started)
				result := make(chan error, 1)
				ctx, cancel := context.WithTimeout(t.Context(), testBudget)
				defer cancel()
				go func() { defer close(stopped); result <- c.Shutdown(ctx) }()
				synctest.Wait()
				c.mu.Lock()
				admissionClosed, workers := c.closed, c.workers
				c.mu.Unlock()
				require.True(t, admissionClosed)
				require.Positive(t, workers)
				require.ErrorIs(t, amf.Reset(), amf_context.ErrUePolicyResetBusy)
				assertResetIdentity(t, amf)
				close(reply)
				wait(t, stopped)
				select {
				case err := <-result:
					require.NoError(t, err)
				case <-time.After(testBudget):
					t.Fatal("shutdown result missing")
				}
				require.NoError(t, amf.Reset())
			})
		})
	}
}
