package context

import (
	"sync"

	"github.com/google/uuid"
)

// Separate from the producer mutex: admission must never acquire that mutex
// under the owner/coordinator gates (the producer takes those gates itself).
type uePolicyCallback struct {
	mu         sync.Mutex
	binding    string
	uri        string
	generation uint64
}

type UePolicyCallbackObserver interface {
	ApplyUePolicyCallback(*AmfUe, string, func() ([]UePolicyRegistrationEvent, bool)) bool
}

// PublishUePolicyCallback runs under the owner gate and coordinator mutex, after
// BeginCreate and before HTTP I/O. Every reservation receives a fresh binding.
func (ue *AmfUe) PublishUePolicyCallback(op UePolicyOperation, root string) (string, error) {
	s := ue.UePolicyAssociationSnapshot()
	if op.owner != ue || s.Generation != op.snapshot.Generation || s.State != UePolicyCreating || s.Retired {
		return "", ErrUePolicyStale
	}
	ue.uePolicyCallback.mu.Lock()
	defer ue.uePolicyCallback.mu.Unlock()
	if ue.uePolicyCallback.generation == s.Generation && ue.uePolicyCallback.binding != "" {
		return ue.uePolicyCallback.uri, nil
	}
	binding, err := uuid.NewRandom()
	if err != nil {
		return "", err
	}
	ue.uePolicyCallback.binding = binding.String()
	ue.uePolicyCallback.generation = s.Generation
	ue.uePolicyCallback.uri = root + ue.uePolicyCallback.binding
	return ue.uePolicyCallback.uri, nil
}

func (ue *AmfUe) UePolicyCallbackBinding() string {
	ue.uePolicyCallback.mu.Lock()
	defer ue.uePolicyCallback.mu.Unlock()
	return ue.uePolicyCallback.binding
}

// HandleUePolicyCallback validates and optionally terminates under one owner /
// coordinator critical section. validate must perform local URI checks only.
// The actual DELETE uses the Create result, never the callback-supplied URI.
func (ue *AmfUe) HandleUePolicyCallback(binding string, terminate bool,
	validate func(UePolicyAssociationSnapshot) bool,
) bool {
	observer, ok := ue.policyRegistrationObserver().(UePolicyCallbackObserver)
	if !ok || binding == "" || validate == nil {
		return false
	}
	ue.uePolicyRegistration.mu.Lock()
	defer ue.uePolicyRegistration.mu.Unlock()
	var supi string
	for _, s := range ue.uePolicyRegistration.accesses {
		if s.accepted {
			supi = s.request.Supi
			break
		}
	}
	if supi == "" {
		return false
	}
	return observer.ApplyUePolicyCallback(ue, supi, func() ([]UePolicyRegistrationEvent, bool) {
		ue.uePolicyCallback.mu.Lock()
		matches, generation := binding == ue.uePolicyCallback.binding, ue.uePolicyCallback.generation
		ue.uePolicyCallback.mu.Unlock()
		snapshot := ue.UePolicyAssociationSnapshot()
		if !matches || snapshot.Generation != generation || snapshot.Retired ||
			(snapshot.State != UePolicyCreating && snapshot.State != UePolicyActive &&
				snapshot.State != UePolicyCreateUnknown) ||
			!validate(snapshot) {
			return nil, false
		}
		var events []UePolicyRegistrationEvent
		if terminate {
			for access, s := range ue.uePolicyRegistration.accesses {
				s.blocked, s.demand, s.confirmed = true, false, false
				if event, accepted := ue.policyRegistrationEvent(access, s); accepted {
					events = append(events, event)
				}
			}
		}
		return events, true
	})
}
