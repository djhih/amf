package context

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func uePolicyTestPCF() UePolicyPCF {
	return UePolicyPCF{NFInstanceID: "pcf-a", APIRoot: "https://pcf.example"}
}

func uePolicyTestSuccess() UePolicyCreateResult {
	return UePolicyCreateResult{
		Outcome: UePolicyCreateSucceeded,
		Association: UePolicyAssociationRef{
			ID: "association-a", URI: "https://pcf.example/npcf-ue-policy-control/v1/policies/association-a",
		},
	}
}

func uePolicyTestBegin(t *testing.T, ue *AmfUe) UePolicyOperation {
	t.Helper()
	_, err := ue.UpdateUePolicyAccesses(uePolicyAllAccesses, 0)
	require.NoError(t, err)
	op, err := ue.BeginUePolicyCreate(uePolicyTestPCF())
	require.NoError(t, err)
	return op
}

func TestUePolicyLifecycle(t *testing.T) {
	ue := &AmfUe{}
	require.Equal(t, UePolicyAssociationSnapshot{}, ue.UePolicyAssociationSnapshot())
	create := uePolicyTestBegin(t, ue)
	_, err := ue.BeginUePolicyCreate(uePolicyTestPCF())
	require.ErrorIs(t, err, ErrUePolicyState)
	tr, err := ue.FinishUePolicyCreate(create, uePolicyTestSuccess())
	require.NoError(t, err)
	require.Equal(t, UePolicyActive, tr.Snapshot.State)
	_, err = ue.FinishUePolicyCreate(create, uePolicyTestSuccess())
	require.ErrorIs(t, err, ErrUePolicyStale)
	require.Equal(t, tr.Snapshot, ue.UePolicyAssociationSnapshot())

	tr, err = ue.UpdateUePolicyAccesses(0, UePolicyAccess3GPP)
	require.NoError(t, err)
	require.Equal(t, UePolicyActive, tr.Snapshot.State)
	tr, err = ue.UpdateUePolicyAccesses(0, UePolicyAccessNon3GPP)
	require.NoError(t, err)
	require.True(t, tr.NeedDelete)
	firstDelete, err := ue.BeginUePolicyDelete()
	require.NoError(t, err)
	require.Equal(t, uePolicyTestSuccess().Association, firstDelete.Snapshot().Association)
	_, err = ue.BeginUePolicyDelete()
	require.ErrorIs(t, err, ErrUePolicyState)
	tr, err = ue.FinishUePolicyDelete(firstDelete, UePolicyDeleteRetry)
	require.NoError(t, err)
	require.True(t, tr.NeedDelete)

	// New demand cannot reverse a teardown that has already been requested.
	tr, err = ue.UpdateUePolicyAccesses(UePolicyAccess3GPP, 0)
	require.NoError(t, err)
	require.Equal(t, UePolicyDeletePending, tr.Snapshot.State)
	secondDelete, err := ue.BeginUePolicyDelete()
	require.NoError(t, err)
	before := ue.UePolicyAssociationSnapshot()
	_, err = ue.FinishUePolicyDelete(firstDelete, UePolicyDeleteCompleted)
	require.ErrorIs(t, err, ErrUePolicyStale)
	require.Equal(t, before, ue.UePolicyAssociationSnapshot())
	tr, err = ue.FinishUePolicyDelete(secondDelete, UePolicyDeleteCompleted)
	require.NoError(t, err)
	require.Equal(t, UePolicyIdle, tr.Snapshot.State)
	require.Empty(t, tr.Snapshot.PCF)
	require.Empty(t, tr.Snapshot.Association)
	require.Equal(t, uint64(3), tr.Snapshot.Generation)
	next, err := ue.BeginUePolicyCreate(uePolicyTestPCF())
	require.NoError(t, err)
	require.Equal(t, uint64(4), next.Snapshot().Generation)
	_, err = ue.FinishUePolicyCreate(create, uePolicyTestSuccess())
	require.ErrorIs(t, err, ErrUePolicyStale)
	_, err = ue.FinishUePolicyCreate(next, UePolicyCreateResult{Outcome: UePolicyCreateFailed})
	require.NoError(t, err)
	require.Equal(t, UePolicyIdle, ue.UePolicyAssociationSnapshot().State)
}

func TestUePolicyCreateOutcomes(t *testing.T) {
	for _, outcome := range []UePolicyCreateOutcome{
		UePolicyCreateSucceeded, UePolicyCreateFailed, UePolicyCreateUncertain,
	} {
		for _, demand := range []string{"registered", "deregistered", "retired"} {
			t.Run(demand+"/"+string(rune('0'+outcome)), func(t *testing.T) {
				ue := &AmfUe{}
				op := uePolicyTestBegin(t, ue)
				switch demand {
				case "deregistered":
					_, err := ue.UpdateUePolicyAccesses(0, uePolicyAllAccesses)
					require.NoError(t, err)
				case "retired":
					ue.RetireUePolicyAssociation()
				}
				result := UePolicyCreateResult{Outcome: outcome}
				if outcome == UePolicyCreateSucceeded {
					result = uePolicyTestSuccess()
				}
				tr, err := ue.FinishUePolicyCreate(op, result)
				require.NoError(t, err)
				switch outcome {
				case UePolicyCreateSucceeded:
					if demand == "registered" {
						require.Equal(t, UePolicyActive, tr.Snapshot.State)
					} else {
						require.True(t, tr.NeedDelete)
					}
				case UePolicyCreateFailed:
					want := UePolicyIdle
					if demand == "retired" {
						want = UePolicyClosed
					}
					require.Equal(t, want, tr.Snapshot.State)
				case UePolicyCreateUncertain:
					require.True(t, tr.NeedReconcile)
					_, err = ue.BeginUePolicyCreate(uePolicyTestPCF())
					require.Error(t, err)
					_, err = ue.FinishUePolicyCreate(op, uePolicyTestSuccess())
					require.ErrorIs(t, err, ErrUePolicyStale)
				}
			})
		}
	}
}

func TestUePolicyUnknownResolution(t *testing.T) {
	for _, retired := range []bool{false, true} {
		for _, found := range []bool{false, true} {
			ue := &AmfUe{}
			op := uePolicyTestBegin(t, ue)
			_, err := ue.ResolveUePolicyCreate(op, uePolicyTestSuccess())
			require.ErrorIs(t, err, ErrUePolicyStale)
			unknown := UePolicyCreateResult{Outcome: UePolicyCreateUncertain}
			_, err = ue.FinishUePolicyCreate(op, unknown)
			require.NoError(t, err)
			if retired {
				tr := ue.RetireUePolicyAssociation()
				require.True(t, tr.NeedReconcile)
			}
			tr, err := ue.ResolveUePolicyCreate(op, unknown)
			require.NoError(t, err)
			require.True(t, tr.NeedReconcile)
			result := UePolicyCreateResult{Outcome: UePolicyCreateFailed}
			want := UePolicyIdle
			if retired {
				want = UePolicyClosed
			}
			if found {
				result, want = uePolicyTestSuccess(), UePolicyActive
				if retired {
					want = UePolicyDeletePending
				}
			}
			tr, err = ue.ResolveUePolicyCreate(op, result)
			require.NoError(t, err)
			require.Equal(t, want, tr.Snapshot.State)
			_, err = ue.ResolveUePolicyCreate(op, result)
			require.ErrorIs(t, err, ErrUePolicyStale)
		}
	}
}

func TestUePolicyValidationAndIdentity(t *testing.T) {
	ue := &AmfUe{}
	_, err := ue.BeginUePolicyCreate(uePolicyTestPCF())
	require.ErrorIs(t, err, ErrUePolicyNotNeeded)
	for _, masks := range [][2]UePolicyAccessMask{{4, 0}, {0, 4}, {1, 1}} {
		_, err = ue.UpdateUePolicyAccesses(masks[0], masks[1])
		require.ErrorIs(t, err, ErrUePolicyInvalid)
	}
	_, err = ue.UpdateUePolicyAccesses(UePolicyAccess3GPP, 0)
	require.NoError(t, err)
	before := ue.UePolicyAssociationSnapshot()
	for _, pcf := range []UePolicyPCF{
		{},
		{NFInstanceID: "pcf-a"},
		{APIRoot: "https://pcf.example"},
		{NFInstanceID: "pcf-a", APIRoot: "/relative"},
		{NFInstanceID: "pcf-a", APIRoot: "ftp://pcf.example"},
	} {
		_, err = ue.BeginUePolicyCreate(pcf)
		require.ErrorIs(t, err, ErrUePolicyInvalid)
		require.Equal(t, before, ue.UePolicyAssociationSnapshot())
	}
	op, err := ue.BeginUePolicyCreate(uePolicyTestPCF())
	require.NoError(t, err)
	before = ue.UePolicyAssociationSnapshot()
	for _, result := range []UePolicyCreateResult{
		{},
	} {
		_, err = ue.FinishUePolicyCreate(op, result)
		require.ErrorIs(t, err, ErrUePolicyInvalid)
		require.Equal(t, before, ue.UePolicyAssociationSnapshot())
	}

	// Equal SUPIs and generations do not make two local owners interchangeable.
	other := &AmfUe{Supi: "imsi-208930000000001"}
	ue.Supi = other.Supi
	otherOp := uePolicyTestBegin(t, other)
	_, err = other.FinishUePolicyCreate(op, uePolicyTestSuccess())
	require.ErrorIs(t, err, ErrUePolicyStale)
	_, err = ue.FinishUePolicyCreate(UePolicyOperation{}, uePolicyTestSuccess())
	require.ErrorIs(t, err, ErrUePolicyStale)
	ue.RetireUePolicyAssociation()
	tr, err := ue.FinishUePolicyCreate(op, uePolicyTestSuccess())
	require.NoError(t, err)
	require.True(t, tr.NeedDelete)
	_, err = other.FinishUePolicyCreate(otherOp, uePolicyTestSuccess())
	require.NoError(t, err)
	del, err := ue.BeginUePolicyDelete()
	require.NoError(t, err)
	_, err = ue.FinishUePolicyDelete(op, UePolicyDeleteCompleted)
	require.ErrorIs(t, err, ErrUePolicyStale)
	_, err = ue.FinishUePolicyDelete(del, 0)
	require.ErrorIs(t, err, ErrUePolicyInvalid)
	_, err = other.FinishUePolicyDelete(del, UePolicyDeleteCompleted)
	require.ErrorIs(t, err, ErrUePolicyStale)
	_, err = ue.FinishUePolicyDelete(del, UePolicyDeleteCompleted)
	require.NoError(t, err)
	require.Equal(t, UePolicyActive, other.UePolicyAssociationSnapshot().State)
	require.Equal(t, UePolicyClosed, ue.UePolicyAssociationSnapshot().State)
	require.Equal(t, ue.RetireUePolicyAssociation(), ue.RetireUePolicyAssociation())
	_, err = ue.UpdateUePolicyAccesses(UePolicyAccess3GPP, 0)
	require.ErrorIs(t, err, ErrUePolicyNotNeeded)
	_, err = ue.BeginUePolicyCreate(uePolicyTestPCF())
	require.ErrorIs(t, err, ErrUePolicyNotNeeded)

	snap := other.UePolicyAssociationSnapshot()
	snap.PCF.APIRoot = "https://changed.example"
	require.NotEqual(t, snap, other.UePolicyAssociationSnapshot())
	opSnap := otherOp.Snapshot()
	opSnap.PCF = UePolicyPCF{}
	require.Equal(t, uePolicyTestPCF(), otherOp.Snapshot().PCF)
}

func TestUePolicyRetireStates(t *testing.T) {
	for _, state := range []UePolicyAssociationState{
		UePolicyIdle, UePolicyCreating, UePolicyActive, UePolicyCreateUnknown,
		UePolicyDeletePending, UePolicyDeleting, UePolicyClosed,
	} {
		ue, op := uePolicyTestState(t, state)
		before := ue.UePolicyAssociationSnapshot()
		tr := ue.RetireUePolicyAssociation()
		want := state
		switch state {
		case UePolicyIdle:
			want = UePolicyClosed
		case UePolicyActive:
			want = UePolicyDeletePending
		}
		require.Equal(t, want, tr.Snapshot.State)
		require.Equal(t, before.Association, tr.Snapshot.Association)
		require.True(t, tr.Snapshot.Retired)
		require.Zero(t, tr.Snapshot.Accesses)
		require.Equal(t, tr, ue.RetireUePolicyAssociation())
		var err error
		switch state {
		case UePolicyCreating:
			_, err = ue.FinishUePolicyCreate(op, uePolicyTestSuccess())
		case UePolicyCreateUnknown:
			_, err = ue.ResolveUePolicyCreate(op, uePolicyTestSuccess())
		}
		require.NoError(t, err)
		if ue.UePolicyAssociationSnapshot().State == UePolicyDeletePending {
			op, err = ue.BeginUePolicyDelete()
			require.NoError(t, err)
		}
		if ue.UePolicyAssociationSnapshot().State == UePolicyDeleting {
			_, err = ue.FinishUePolicyDelete(op, UePolicyDeleteCompleted)
			require.NoError(t, err)
		}
		require.Equal(t, UePolicyClosed, ue.UePolicyAssociationSnapshot().State)
	}
}

func TestUePolicyGenerationExhaustion(t *testing.T) {
	ue := &AmfUe{}
	_, err := ue.UpdateUePolicyAccesses(UePolicyAccess3GPP, 0)
	require.NoError(t, err)
	ue.uePolicyAssociation.generation = ^uint64(0)
	before := ue.UePolicyAssociationSnapshot()
	_, err = ue.BeginUePolicyCreate(uePolicyTestPCF())
	require.ErrorIs(t, err, ErrUePolicyGeneration)
	require.Equal(t, before, ue.UePolicyAssociationSnapshot())
	ue, _ = uePolicyTestState(t, UePolicyDeletePending)
	ue.uePolicyAssociation.generation = ^uint64(0)
	before = ue.UePolicyAssociationSnapshot()
	_, err = ue.BeginUePolicyDelete()
	require.ErrorIs(t, err, ErrUePolicyGeneration)
	require.Equal(t, before, ue.UePolicyAssociationSnapshot())
}

func TestUePolicyConcurrentReservations(t *testing.T) {
	ue := &AmfUe{}
	_, err := ue.UpdateUePolicyAccesses(uePolicyAllAccesses, 0)
	require.NoError(t, err)
	for _, create := range []bool{true, false} {
		start := make(chan struct{})
		winners := make(chan UePolicyOperation, 32)
		failures := make(chan error, 32)
		var wg sync.WaitGroup
		for i := 0; i < 32; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				var op UePolicyOperation
				var beginErr error
				if create {
					op, beginErr = ue.BeginUePolicyCreate(uePolicyTestPCF())
				} else {
					op, beginErr = ue.BeginUePolicyDelete()
				}
				if beginErr == nil {
					winners <- op
				} else {
					failures <- beginErr
				}
			}()
		}
		close(start)
		wg.Wait()
		require.Len(t, winners, 1)
		require.Len(t, failures, 31)
		close(failures)
		for beginErr := range failures {
			require.ErrorIs(t, beginErr, ErrUePolicyState)
		}
		op := <-winners
		if create {
			_, err = ue.FinishUePolicyCreate(op, uePolicyTestSuccess())
			require.NoError(t, err)
			ue.RetireUePolicyAssociation()
		} else {
			_, err = ue.FinishUePolicyDelete(op, UePolicyDeleteCompleted)
			require.NoError(t, err)
		}
	}
	require.Equal(t, UePolicyClosed, ue.UePolicyAssociationSnapshot().State)
}

func TestUePolicyConcurrentFinishAndRetire(t *testing.T) {
	ue := &AmfUe{}
	op := uePolicyTestBegin(t, ue)
	start := make(chan struct{})
	finished := make(chan error, 1)
	retired := make(chan struct{})
	go func() {
		<-start
		_, err := ue.FinishUePolicyCreate(op, uePolicyTestSuccess())
		finished <- err
	}()
	go func() {
		<-start
		ue.RetireUePolicyAssociation()
		close(retired)
	}()
	close(start)
	require.NoError(t, <-finished)
	<-retired
	snap := ue.UePolicyAssociationSnapshot()
	require.Equal(t, UePolicyDeletePending, snap.State)
	require.True(t, snap.Retired)
	require.Equal(t, uePolicyTestSuccess().Association, snap.Association)
}

func TestUePolicyConcurrentAccessRemovalAndSnapshots(t *testing.T) {
	ue := &AmfUe{}
	op := uePolicyTestBegin(t, ue)
	_, err := ue.FinishUePolicyCreate(op, uePolicyTestSuccess())
	require.NoError(t, err)
	start := make(chan struct{})
	readNow := make(chan struct{})
	readDone := make(chan struct{})
	stopReader := make(chan struct{})
	errorsCh := make(chan error, 2)
	var wg sync.WaitGroup
	for _, access := range []UePolicyAccessMask{UePolicyAccess3GPP, UePolicyAccessNon3GPP} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, updateErr := ue.UpdateUePolicyAccesses(0, access)
			errorsCh <- updateErr
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-readNow:
				snap := ue.UePolicyAssociationSnapshot()
				if snap.State == UePolicyDeletePending && snap.Accesses != 0 {
					t.Error("snapshot observed a partially committed access removal")
				}
				readDone <- struct{}{}
			case <-stopReader:
				return
			}
		}
	}()
	// Keep the reader alive across both updates, rather than letting all reads
	// finish before either writer has been scheduled.
	readNow <- struct{}{}
	<-readDone
	close(start)
	require.NoError(t, <-errorsCh)
	readNow <- struct{}{}
	<-readDone
	require.NoError(t, <-errorsCh)
	readNow <- struct{}{}
	<-readDone
	close(stopReader)
	wg.Wait()
	snap := ue.UePolicyAssociationSnapshot()
	require.Zero(t, snap.Accesses)
	require.Equal(t, UePolicyDeletePending, snap.State)
}

// Reach real states through public operations, with valid resource data.
func uePolicyTestState(t *testing.T, state UePolicyAssociationState) (*AmfUe, UePolicyOperation) {
	t.Helper()
	ue := &AmfUe{}
	if state == UePolicyIdle || state == UePolicyClosed {
		if state == UePolicyClosed {
			ue.RetireUePolicyAssociation()
		}
		return ue, UePolicyOperation{}
	}
	op := uePolicyTestBegin(t, ue)
	if state == UePolicyCreating {
		return ue, op
	}
	result := uePolicyTestSuccess()
	if state == UePolicyCreateUnknown {
		result = UePolicyCreateResult{Outcome: UePolicyCreateUncertain}
	}
	_, err := ue.FinishUePolicyCreate(op, result)
	require.NoError(t, err)
	if state == UePolicyDeletePending || state == UePolicyDeleting {
		_, err = ue.UpdateUePolicyAccesses(0, uePolicyAllAccesses)
		require.NoError(t, err)
		if state == UePolicyDeleting {
			op, err = ue.BeginUePolicyDelete()
			require.NoError(t, err)
		}
	}
	require.Equal(t, state, ue.UePolicyAssociationSnapshot().State)
	return ue, op
}

func TestUePolicyCanonicalResource(t *testing.T) {
	const collection = "https://pcf.example/npcf-ue-policy-control/v1/policies/"
	tests := []struct {
		name string
		ref  UePolicyAssociationRef
		id   string
	}{
		{name: "plain", ref: UePolicyAssociationRef{ID: "a", URI: collection + "a"}, id: "a"},
		{name: "derive ID", ref: UePolicyAssociationRef{URI: collection + "a"}, id: "a"},
		{name: "encoded slash", ref: UePolicyAssociationRef{ID: "a/b", URI: collection + "a%2Fb"}, id: "a/b"},
		{name: "decode once", ref: UePolicyAssociationRef{ID: "a%2Fb", URI: collection + "a%252Fb"}, id: "a%2Fb"},
		{name: "lowercase escape", ref: UePolicyAssociationRef{URI: collection + "a%2fb"}, id: "a/b"},
		{name: "encoded space", ref: UePolicyAssociationRef{URI: collection + "a%20b"}, id: "a b"},
		{name: "encoded delimiter", ref: UePolicyAssociationRef{URI: collection + "a%3Fb%23c"}, id: "a?b#c"},
		{name: "encoded unreserved", ref: UePolicyAssociationRef{ID: "a", URI: collection + "%61"}, id: "a"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ue := &AmfUe{}
			op := uePolicyTestBegin(t, ue)
			tr, err := ue.FinishUePolicyCreate(op, UePolicyCreateResult{
				Outcome: UePolicyCreateSucceeded, Association: tt.ref,
			})
			require.NoError(t, err)
			require.Equal(t, UePolicyActive, tr.Snapshot.State)
			require.Equal(t, UePolicyAssociationRef{ID: tt.id, URI: tt.ref.URI}, tr.Snapshot.Association)
			ue.RetireUePolicyAssociation()
			del, err := ue.BeginUePolicyDelete()
			require.NoError(t, err)
			require.Equal(t, tr.Snapshot.Association, del.Snapshot().Association)
		})
	}
	invalid := []UePolicyAssociationRef{
		{},
		{ID: "id", URI: "/relative"},
		{ID: "a", URI: collection + "b"},
		{ID: "a%2Fb", URI: collection + "a%2Fb"},
		{URI: collection},
		{URI: "https://pcf.example"},
		{URI: "https://pcf.example/other/a"},
		{URI: collection + "a/b"},
		{URI: collection + "%ZZ"},
		{URI: collection + "%2e%2e"},
		{URI: collection + "a?query=1"},
		{URI: collection + "a?"},
		{URI: collection + "a#fragment"},
		{URI: collection + "a#"},
	}
	for _, ref := range invalid {
		ue := &AmfUe{}
		op := uePolicyTestBegin(t, ue)
		tr, err := ue.FinishUePolicyCreate(op, UePolicyCreateResult{
			Outcome: UePolicyCreateSucceeded, Association: ref,
		})
		require.ErrorIs(t, err, ErrUePolicyInvalid)
		require.True(t, tr.NeedReconcile)
		require.Empty(t, tr.Snapshot.Association)
		require.Equal(t, uePolicyTestPCF(), tr.Snapshot.PCF)
		_, err = ue.BeginUePolicyCreate(uePolicyTestPCF())
		require.ErrorIs(t, err, ErrUePolicyState)
		ue.RetireUePolicyAssociation()
		tr, err = ue.ResolveUePolicyCreate(op, uePolicyTestSuccess())
		require.NoError(t, err)
		require.True(t, tr.NeedDelete)
	}
}

func TestUePolicyReregistrationKeepsCleanupIntent(t *testing.T) {
	for _, unknown := range []bool{false, true} {
		ue := &AmfUe{}
		op := uePolicyTestBegin(t, ue)
		if unknown {
			_, err := ue.FinishUePolicyCreate(op, UePolicyCreateResult{Outcome: UePolicyCreateUncertain})
			require.NoError(t, err)
		}
		// The response cannot be delivered until removal and re-registration finish.
		release := make(chan struct{})
		done := make(chan UePolicyTransition, 1)
		errorsCh := make(chan error, 1)
		go func() {
			<-release
			var tr UePolicyTransition
			var finishErr error
			if unknown {
				tr, finishErr = ue.ResolveUePolicyCreate(op, uePolicyTestSuccess())
			} else {
				tr, finishErr = ue.FinishUePolicyCreate(op, uePolicyTestSuccess())
			}
			done <- tr
			errorsCh <- finishErr
		}()
		_, err := ue.UpdateUePolicyAccesses(0, uePolicyAllAccesses)
		require.NoError(t, err)
		require.True(t, ue.UePolicyAssociationSnapshot().DeleteAfterCreate)
		_, err = ue.UpdateUePolicyAccesses(UePolicyAccess3GPP, 0)
		require.NoError(t, err)
		close(release)
		tr := <-done
		require.NoError(t, <-errorsCh)
		require.True(t, tr.NeedDelete)
		require.False(t, tr.Snapshot.Retired)

		del, err := ue.BeginUePolicyDelete()
		require.NoError(t, err)
		tr, err = ue.FinishUePolicyDelete(del, UePolicyDeleteCompleted)
		require.NoError(t, err)
		require.False(t, tr.Snapshot.DeleteAfterCreate)
		newCreate, err := ue.BeginUePolicyCreate(uePolicyTestPCF())
		require.NoError(t, err)
		newResult := UePolicyCreateResult{
			Outcome: UePolicyCreateSucceeded,
			Association: UePolicyAssociationRef{
				URI: "https://pcf.example/npcf-ue-policy-control/v1/policies/association-b",
			},
		}
		tr, err = ue.FinishUePolicyCreate(newCreate, newResult)
		require.NoError(t, err)
		require.Equal(t, "association-b", tr.Snapshot.Association.ID)
		before := tr.Snapshot
		_, err = ue.FinishUePolicyCreate(op, uePolicyTestSuccess())
		require.ErrorIs(t, err, ErrUePolicyStale)
		_, err = ue.ResolveUePolicyCreate(op, uePolicyTestSuccess())
		require.ErrorIs(t, err, ErrUePolicyStale)
		_, err = ue.FinishUePolicyDelete(del, UePolicyDeleteCompleted)
		require.ErrorIs(t, err, ErrUePolicyStale)
		require.Equal(t, before, ue.UePolicyAssociationSnapshot())
	}
}

func TestUePolicyDeleteRetryRejectsConcurrentOldCompletion(t *testing.T) {
	ue, first := uePolicyTestState(t, UePolicyDeleting)
	_, err := ue.FinishUePolicyDelete(first, UePolicyDeleteRetry)
	require.NoError(t, err)
	second, err := ue.BeginUePolicyDelete()
	require.NoError(t, err)
	start := make(chan struct{})
	oldDone := make(chan error, 1)
	go func() {
		<-start
		_, oldErr := ue.FinishUePolicyDelete(first, UePolicyDeleteCompleted)
		oldDone <- oldErr
	}()
	// This stale response arrives after retry reservation but before its result.
	before := ue.UePolicyAssociationSnapshot()
	close(start)
	require.ErrorIs(t, <-oldDone, ErrUePolicyStale)
	require.Equal(t, before, ue.UePolicyAssociationSnapshot())
	_, err = ue.FinishUePolicyDelete(second, UePolicyDeleteCompleted)
	require.NoError(t, err)
	require.Equal(t, UePolicyIdle, ue.UePolicyAssociationSnapshot().State)
}

func TestUePolicyReservationDoesNotHoldLocksAcrossWork(t *testing.T) {
	ue := &AmfUe{}
	op := uePolicyTestBegin(t, ue)
	workStarted := make(chan struct{})
	releaseWork := make(chan struct{})
	finished := make(chan error, 1)
	go func() {
		close(workStarted)
		<-releaseWork // Simulated external work, with no Context lock held.
		_, err := ue.FinishUePolicyCreate(op, uePolicyTestSuccess())
		finished <- err
	}()
	<-workStarted
	ue.Lock.Lock()
	// Context operations must not try to reacquire the caller's UE lock.
	require.Equal(t, UePolicyCreating, ue.UePolicyAssociationSnapshot().State)
	ue.RetireUePolicyAssociation()
	ue.Lock.Unlock()
	close(releaseWork)
	require.NoError(t, <-finished)
	require.Equal(t, UePolicyDeletePending, ue.UePolicyAssociationSnapshot().State)
}
