package context

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// waitOwnerMutexAttempt observes a worker blocked inside the actual method,
// rather than treating "not scheduled yet" as evidence of exclusion. Mutex waits
// are not durable to synctest, so use a bounded real context and yield, not sleep.
func waitOwnerMutexAttempt(ctx context.Context, method string, done <-chan struct{}) error {
	buf := make([]byte, 64<<10)
	for {
		select {
		case <-done:
			return errors.New("operation completed without waiting for the ownership gate")
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		for _, stack := range strings.Split(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
			if strings.Contains(stack, method) && strings.Contains(stack, "sync.Mutex.Lock") {
				return nil
			}
		}
		runtime.Gosched()
	}
}

func ownerResult(result <-chan error) error {
	select {
	case err := <-result:
		return err
	case <-time.After(time.Second):
		return context.DeadlineExceeded
	}
}

func ownerWait(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Error("ownership worker failed to exit")
	}
}

func TestUePolicyOwnershipAdmissionOrdersReplacement(t *testing.T) {
	amf := &AMFContext{}
	old, newer := &AmfUe{}, &AmfUe{}
	const supi = "imsi-owner-gate"
	amf.AddAmfUeToUePool(old, supi)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	entered, release, admitted, replaced := make(chan struct{}), make(chan struct{}),
		make(chan struct{}), make(chan struct{})
	result := make(chan error, 1)
	var releaseOnce sync.Once
	defer func() {
		releaseOnce.Do(func() { close(release) })
		ownerWait(t, admitted)
		ownerWait(t, replaced)
	}()
	go func() {
		defer close(admitted)
		result <- amf.WithUePolicyOwner(old, supi, func(uint64) error {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
			_, err := old.UpdateUePolicyAccesses(UePolicyAccess3GPP, 0)
			if err != nil {
				return err
			}
			_, err = old.BeginUePolicyCreate(uePolicyTestPCF())
			return err
		})
	}()
	ownerWait(t, entered)
	go func() { defer close(replaced); amf.AddAmfUeToUePool(newer, supi) }()
	require.NoError(t, waitOwnerMutexAttempt(ctx, "(*AMFContext).AddAmfUeToUePool", replaced))
	releaseOnce.Do(func() { close(release) })
	ownerWait(t, admitted)
	require.NoError(t, ownerResult(result))
	ownerWait(t, replaced)
	require.True(t, old.UePolicyAssociationSnapshot().Retired)
	require.True(t, old.UePolicyAssociationSnapshot().DeleteAfterCreate)
	require.ErrorIs(t, amf.WithUePolicyOwner(old, supi, func(uint64) error { return nil }), ErrUePolicyOwner)
	require.NoError(t, amf.WithUePolicyOwner(newer, supi, func(epoch uint64) error {
		require.Greater(t, epoch, old.uePolicyOwnerEpoch)
		return nil
	}))
}

func TestUePolicyOwnershipRemoveDoesNotRetireStoredContext(t *testing.T) {
	amf := &AMFContext{}
	const supi = "imsi-stored-owner"
	stored, temporary := &AmfUe{}, &AmfUe{}
	amf.AddAmfUeToUePool(stored, supi)
	// Minimal contexts avoid unrelated identity/RAN fixtures while exercising Remove.
	temporary.servingAMF, temporary.Supi = amf, supi
	temporary.Remove()
	require.True(t, temporary.UePolicyAssociationSnapshot().Retired)
	require.False(t, stored.UePolicyAssociationSnapshot().Retired)
	require.NoError(t, amf.WithUePolicyOwner(stored, supi, func(uint64) error { return nil }))
	stored.servingAMF = amf
	stored.Remove()
	require.ErrorIs(t, amf.WithUePolicyOwner(stored, supi, func(uint64) error { return nil }), ErrUePolicyOwner)
}

func TestUePolicyOwnershipRetiredCannotBeRepublished(t *testing.T) {
	amf := &AMFContext{}
	ue := &AmfUe{}
	const supi = "imsi-retired-owner"
	amf.AddAmfUeToUePool(ue, supi)
	amf.RetireUePolicyOwner(ue, supi)
	amf.AddAmfUeToUePool(ue, supi)
	require.ErrorIs(t, amf.WithUePolicyOwner(ue, supi, func(uint64) error { return nil }), ErrUePolicyOwner)
	// An epoch overflow must also fail closed rather than reusing an admission token.
	amf.uePolicyOwnerEpoch = ^uint64(0)
	another := &AmfUe{}
	amf.AddAmfUeToUePool(another, "imsi-overflow")
	err := amf.WithUePolicyOwner(another, "imsi-overflow", func(uint64) error { return nil })
	require.ErrorIs(t, err, ErrUePolicyOwner)
}

type resetObserver struct {
	ready   func() error
	retired func(*AmfUe)
}

func (o *resetObserver) UePolicyOwnerRetired(ue *AmfUe, _ string, _ uint64) {
	if o.retired != nil {
		o.retired(ue)
	}
}

func (o *resetObserver) UePolicyResetReady() error {
	if o.ready != nil {
		return o.ready()
	}
	return nil
}

func TestUePolicyResetOrdersReplacementAndAdmission(t *testing.T) {
	amf := &AMFContext{NfId: "old-nf", NrfUri: "https://nrf.example"}
	const supi = "imsi-reset-gate"
	old, newer := &AmfUe{}, &AmfUe{}
	amf.AddAmfUeToUePool(old, supi)
	retired, release, resetDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
	replaced, admissionDone := make(chan struct{}), make(chan struct{})
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	var retireCalls atomic.Int32
	observer := &resetObserver{retired: func(ue *AmfUe) {
		if ue == old && retireCalls.Add(1) == 1 {
			close(retired)
			select {
			case <-release:
			case <-ctx.Done():
			}
		}
	}}
	require.NoError(t, amf.SetUePolicyOwnerObserver(observer))
	result := make(chan error, 1)
	admissionResult := make(chan error, 1)
	var admitted atomic.Bool
	var releaseOnce sync.Once
	defer func() {
		releaseOnce.Do(func() { close(release) })
		ownerWait(t, resetDone)
		ownerWait(t, replaced)
		ownerWait(t, admissionDone)
	}()
	go func() { defer close(resetDone); result <- amf.Reset() }()
	ownerWait(t, retired)
	// This is the review's pause after retirement. Replacement and admission must
	// both actually wait for the SAME gate until all Reset mutations are complete.
	go func() { defer close(replaced); amf.AddAmfUeToUePool(newer, supi) }()
	go func() {
		defer close(admissionDone)
		admissionResult <- amf.WithUePolicyOwner(old, supi, func(uint64) error { admitted.Store(true); return nil })
	}()
	require.NoError(t, waitOwnerMutexAttempt(ctx, "(*AMFContext).AddAmfUeToUePool", replaced))
	require.NoError(t, waitOwnerMutexAttempt(ctx, "(*AMFContext).WithUePolicyOwner", admissionDone))
	releaseOnce.Do(func() { close(release) })
	ownerWait(t, resetDone)
	require.NoError(t, ownerResult(result))
	ownerWait(t, replaced)
	ownerWait(t, admissionDone)
	require.ErrorIs(t, ownerResult(admissionResult), ErrUePolicyOwner)
	require.False(t, admitted.Load())
	require.Empty(t, amf.NfId)
	require.Empty(t, amf.NrfUri)
	require.Equal(t, UePolicyIdle, newer.UePolicyAssociationSnapshot().State)
}

func TestUePolicyResetRejectionHasNoSideEffects(t *testing.T) {
	amf := &AMFContext{NfId: "keep-nf", NrfUri: "https://nrf.example"}
	ue := &AmfUe{}
	const supi = "imsi-reset-rejection"
	amf.AddAmfUeToUePool(ue, supi)
	before := ue.UePolicyAssociationSnapshot()
	observer := &resetObserver{ready: func() error { return ErrUePolicyResetBusy }}
	require.NoError(t, amf.SetUePolicyOwnerObserver(observer))
	require.ErrorIs(t, amf.Reset(), ErrUePolicyResetBusy)
	require.Equal(t, before, ue.UePolicyAssociationSnapshot())
	found, ok := amf.AmfUeFindBySupi(supi)
	require.True(t, ok)
	require.Same(t, ue, found)
	require.Equal(t, "keep-nf", amf.NfId)
	require.Equal(t, "https://nrf.example", amf.NrfUri)
}

func TestUePolicyResetRejectsUntrackedResource(t *testing.T) {
	amf := &AMFContext{NfId: "keep-nf"}
	ue := &AmfUe{}
	amf.AddAmfUeToUePool(ue, "imsi-untracked-resource")
	op := uePolicyTestBegin(t, ue)
	_, err := ue.FinishUePolicyCreate(op, uePolicyTestSuccess())
	require.NoError(t, err)
	require.NoError(t, amf.SetUePolicyOwnerObserver(&resetObserver{}))
	require.ErrorIs(t, amf.Reset(), ErrUePolicyResetBusy)
	require.Equal(t, UePolicyActive, ue.UePolicyAssociationSnapshot().State)
	require.Equal(t, "keep-nf", amf.NfId)
}

func TestUePolicyResetWithoutObserverKeepsLegacyBehavior(t *testing.T) {
	amf := &AMFContext{NfId: "old-nf", NrfUri: "https://nrf.example"}
	ue := &AmfUe{}
	amf.AddAmfUeToUePool(ue, "imsi-legacy-reset")
	require.NoError(t, amf.Reset())
	_, ok := amf.AmfUeFindBySupi("imsi-legacy-reset")
	require.False(t, ok)
	require.Empty(t, amf.NfId)
	require.Empty(t, amf.NrfUri)
}
