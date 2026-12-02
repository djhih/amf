package context

import (
	"errors"
	"net/url"
	"strings"
	"sync"
)

type UePolicyAssociationState uint8

const (
	UePolicyIdle UePolicyAssociationState = iota
	UePolicyCreating
	UePolicyActive
	UePolicyCreateUnknown
	UePolicyDeletePending
	UePolicyDeleting
	UePolicyClosed
)

type UePolicyAccessMask uint8

const (
	UePolicyAccess3GPP UePolicyAccessMask = 1 << iota
	UePolicyAccessNon3GPP
	uePolicyAllAccesses = UePolicyAccess3GPP | UePolicyAccessNon3GPP
)

var (
	ErrUePolicyState      = errors.New("UE policy operation is not allowed in the current state")
	ErrUePolicyNotNeeded  = errors.New("UE policy owner is retired or has no access demand")
	ErrUePolicyInvalid    = errors.New("invalid UE policy data or outcome")
	ErrUePolicyStale      = errors.New("stale or already completed UE policy operation")
	ErrUePolicyGeneration = errors.New("UE policy generation exhausted")
)

type UePolicyPCF struct {
	NFInstanceID string
	APIRoot      string
}

type UePolicyAssociationRef struct {
	// ID is decoded exactly once from URI's final path segment. Future clients
	// must preserve URI or escape ID as one segment when constructing a request.
	ID  string
	URI string
}

// UePolicyAssociationContext is zero-value ready and must not be copied after use.
// All fields are guarded by mu; no method performs I/O or acquires AmfUe.Lock.
type UePolicyAssociationContext struct {
	mu                sync.Mutex
	state             UePolicyAssociationState
	generation        uint64
	retired           bool
	deleteAfterCreate bool
	accesses          UePolicyAccessMask
	pcf               UePolicyPCF
	association       UePolicyAssociationRef
}

type UePolicyAssociationSnapshot struct {
	State             UePolicyAssociationState
	Generation        uint64
	Retired           bool
	DeleteAfterCreate bool
	Accesses          UePolicyAccessMask
	PCF               UePolicyPCF
	Association       UePolicyAssociationRef
}

// UePolicyTransition reports level-triggered work intentions, not completed cleanup.
// Repeated intentions are safe: Begin methods reserve at most one local operation.
// Flags describe stored state even on error; an invalid remote success can require
// reconciliation. A flag never authorizes sending a request without reservation.
type UePolicyTransition struct {
	Snapshot      UePolicyAssociationSnapshot
	NeedDelete    bool
	NeedReconcile bool
}

// UePolicyOperation binds a reservation to its original owner and generation.
// Its snapshot is immutable and remains usable after retirement for cleanup.
type UePolicyOperation struct {
	owner    *AmfUe
	snapshot UePolicyAssociationSnapshot
}

func (op UePolicyOperation) Snapshot() UePolicyAssociationSnapshot {
	return op.snapshot
}

type UePolicyCreateOutcome uint8

const (
	UePolicyCreateSucceeded UePolicyCreateOutcome = iota + 1
	UePolicyCreateFailed
	UePolicyCreateUncertain
)

type UePolicyCreateResult struct {
	Outcome     UePolicyCreateOutcome
	Association UePolicyAssociationRef
}

type UePolicyDeleteResult uint8

const (
	UePolicyDeleteCompleted UePolicyDeleteResult = iota + 1
	UePolicyDeleteRetry
)

func (c *UePolicyAssociationContext) snapshotLocked() UePolicyAssociationSnapshot {
	return UePolicyAssociationSnapshot{
		State: c.state, Generation: c.generation, Retired: c.retired,
		DeleteAfterCreate: c.deleteAfterCreate,
		Accesses:          c.accesses, PCF: c.pcf, Association: c.association,
	}
}

func (c *UePolicyAssociationContext) transitionLocked() UePolicyTransition {
	return UePolicyTransition{
		Snapshot: c.snapshotLocked(), NeedDelete: c.state == UePolicyDeletePending,
		NeedReconcile: c.state == UePolicyCreateUnknown,
	}
}

func (ue *AmfUe) UePolicyAssociationSnapshot() UePolicyAssociationSnapshot {
	c := &ue.uePolicyAssociation
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.snapshotLocked()
}

// UpdateUePolicyAccesses tracks local demand, independently of GMM state and RAN
// connectivity. The caller must supply ordered lifecycle events in a later phase.
func (ue *AmfUe) UpdateUePolicyAccesses(add, remove UePolicyAccessMask) (UePolicyTransition, error) {
	c := &ue.uePolicyAssociation
	c.mu.Lock()
	defer c.mu.Unlock()
	if (add|remove)&^uePolicyAllAccesses != 0 || add&remove != 0 {
		return c.transitionLocked(), ErrUePolicyInvalid
	}
	if c.retired && add != 0 {
		return c.transitionLocked(), ErrUePolicyNotNeeded
	}
	previous := c.accesses
	c.accesses = (c.accesses | add) &^ remove
	if previous != 0 && c.accesses == 0 {
		switch c.state {
		case UePolicyActive:
			c.state = UePolicyDeletePending
		case UePolicyCreating, UePolicyCreateUnknown:
			c.deleteAfterCreate = true
		}
	}
	return c.transitionLocked(), nil
}

func validUePolicyURI(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") &&
		u.Hostname() != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery &&
		!strings.Contains(raw, "#")
}

// canonicalUePolicyAssociation derives the resource ID from the URI, not from
// separately supplied metadata. Split before decoding so %2F remains one segment;
// decode once so %252F represents the literal ID %2F, rather than a slash.
func canonicalUePolicyAssociation(ref UePolicyAssociationRef) (UePolicyAssociationRef, error) {
	if !validUePolicyURI(ref.URI) {
		return UePolicyAssociationRef{}, ErrUePolicyInvalid
	}
	u, err := url.Parse(ref.URI)
	if err != nil {
		return UePolicyAssociationRef{}, ErrUePolicyInvalid
	}
	escaped := u.EscapedPath()
	separator := strings.LastIndexByte(escaped, '/')
	if separator < 0 {
		return UePolicyAssociationRef{}, ErrUePolicyInvalid
	}
	collection, err := url.PathUnescape(escaped[:separator])
	if err != nil || !strings.HasSuffix(collection, "/policies") {
		return UePolicyAssociationRef{}, ErrUePolicyInvalid
	}
	id, err := url.PathUnescape(escaped[separator+1:])
	if err != nil || strings.TrimSpace(id) == "" || id == "." || id == ".." || (ref.ID != "" && ref.ID != id) {
		return UePolicyAssociationRef{}, ErrUePolicyInvalid
	}
	return UePolicyAssociationRef{ID: id, URI: u.String()}, nil
}

func (c *UePolicyAssociationContext) reserveLocked(ue *AmfUe) (UePolicyOperation, error) {
	if c.generation == ^uint64(0) {
		return UePolicyOperation{}, ErrUePolicyGeneration
	}
	c.generation++
	return UePolicyOperation{owner: ue, snapshot: c.snapshotLocked()}, nil
}

func (ue *AmfUe) BeginUePolicyCreate(pcf UePolicyPCF) (UePolicyOperation, error) {
	c := &ue.uePolicyAssociation
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.retired || c.accesses == 0 {
		return UePolicyOperation{}, ErrUePolicyNotNeeded
	}
	if c.state != UePolicyIdle {
		return UePolicyOperation{}, ErrUePolicyState
	}
	if strings.TrimSpace(pcf.NFInstanceID) == "" || !validUePolicyURI(pcf.APIRoot) {
		return UePolicyOperation{}, ErrUePolicyInvalid
	}
	if c.generation == ^uint64(0) {
		return UePolicyOperation{}, ErrUePolicyGeneration
	}
	c.state, c.pcf = UePolicyCreating, pcf
	return c.reserveLocked(ue)
}

func (c *UePolicyAssociationContext) matchesLocked(
	ue *AmfUe, op UePolicyOperation, state UePolicyAssociationState,
) bool {
	return op.owner == ue && op.snapshot.Generation == c.generation && c.state == state &&
		op.snapshot.State == UePolicyCreating
}

func (c *UePolicyAssociationContext) clearLocked() {
	c.pcf, c.association = UePolicyPCF{}, UePolicyAssociationRef{}
	c.deleteAfterCreate = false
	c.state = UePolicyIdle
	if c.retired {
		c.state = UePolicyClosed
	}
}

func (ue *AmfUe) finishUePolicyCreate(
	op UePolicyOperation, result UePolicyCreateResult, expected UePolicyAssociationState,
) (UePolicyTransition, error) {
	c := &ue.uePolicyAssociation
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.matchesLocked(ue, op, expected) {
		return c.transitionLocked(), ErrUePolicyStale
	}
	switch result.Outcome {
	case UePolicyCreateSucceeded:
		ref, err := canonicalUePolicyAssociation(result.Association)
		if err != nil {
			// The peer may already own a resource. Do not turn malformed success
			// into definite failure or authorize another Create.
			c.state = UePolicyCreateUnknown
			return c.transitionLocked(), err
		}
		c.association, c.state = ref, UePolicyActive
		if c.retired || c.accesses == 0 || c.deleteAfterCreate {
			c.state = UePolicyDeletePending
		}
	case UePolicyCreateFailed:
		c.clearLocked()
	case UePolicyCreateUncertain:
		c.state = UePolicyCreateUnknown
	default:
		return c.transitionLocked(), ErrUePolicyInvalid
	}
	return c.transitionLocked(), nil
}

// FinishUePolicyCreate consumes the HTTP outcome. Failed means definite rejection;
// a timeout or otherwise ambiguous outcome must use Uncertain, never Failed.
// Invalid success is retained as CreateUnknown and reports a reconciliation intent.
func (ue *AmfUe) FinishUePolicyCreate(
	op UePolicyOperation, result UePolicyCreateResult,
) (UePolicyTransition, error) {
	return ue.finishUePolicyCreate(op, result, UePolicyCreating)
}

// ResolveUePolicyCreate only accepts an externally established result for an
// uncertain create: Succeeded means found, Failed means confirmed absent. It
// implements no reconciliation API and cannot infer absence from a timeout.
func (ue *AmfUe) ResolveUePolicyCreate(
	op UePolicyOperation, result UePolicyCreateResult,
) (UePolicyTransition, error) {
	return ue.finishUePolicyCreate(op, result, UePolicyCreateUnknown)
}

func (ue *AmfUe) BeginUePolicyDelete() (UePolicyOperation, error) {
	c := &ue.uePolicyAssociation
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != UePolicyDeletePending {
		return UePolicyOperation{}, ErrUePolicyState
	}
	if c.generation == ^uint64(0) {
		return UePolicyOperation{}, ErrUePolicyGeneration
	}
	c.state = UePolicyDeleting
	return c.reserveLocked(ue)
}

func (ue *AmfUe) FinishUePolicyDelete(
	op UePolicyOperation, result UePolicyDeleteResult,
) (UePolicyTransition, error) {
	c := &ue.uePolicyAssociation
	c.mu.Lock()
	defer c.mu.Unlock()
	if op.owner != ue || op.snapshot.Generation != c.generation ||
		op.snapshot.State != UePolicyDeleting || c.state != UePolicyDeleting {
		return c.transitionLocked(), ErrUePolicyStale
	}
	switch result {
	case UePolicyDeleteCompleted:
		c.clearLocked()
	case UePolicyDeleteRetry:
		c.state = UePolicyDeletePending
	default:
		return c.transitionLocked(), ErrUePolicyInvalid
	}
	return c.transitionLocked(), nil
}

// RetireUePolicyAssociation is an irreversible local fence. In-flight operations
// retain their token so that late success can produce a compensating delete.
// Retirement does not imply remote cleanup, and is not wired into Remove yet.
func (ue *AmfUe) RetireUePolicyAssociation() UePolicyTransition {
	c := &ue.uePolicyAssociation
	c.mu.Lock()
	defer c.mu.Unlock()
	c.retired, c.accesses = true, 0
	switch c.state {
	case UePolicyIdle:
		c.state = UePolicyClosed
	case UePolicyActive:
		c.state = UePolicyDeletePending
	case UePolicyCreating, UePolicyCreateUnknown:
		c.deleteAfterCreate = true
	}
	return c.transitionLocked()
}
