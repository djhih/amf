package context

import (
	nas_message "github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
)

// UePolicyDeregistrationToken is an opaque, immutable reference to one procedure.
// All procedure bookkeeping is protected by the owner's registration producer
// mutex. Tokens must be captured when accepting the request, never at completion.
// UePolicyNasAdmission identifies an event once it enters the AMF dispatcher.
// It cannot identify an old over-the-air message not yet admitted to the AMF.
type UePolicyNasAdmission struct {
	owner            *AmfUe
	access           models.AccessType
	revision         uint64
	producerRevision uint64
	networkProcedure *uePolicyDeregistrationProcedure
}

func (ue *AmfUe) AdmitUePolicyNas(access models.AccessType) UePolicyNasAdmission {
	ue.uePolicyRegistration.mu.Lock()
	defer ue.uePolicyRegistration.mu.Unlock()
	return UePolicyNasAdmission{
		owner: ue, access: access, revision: ue.policyRegistrationAccess(access).registration,
		producerRevision: ue.uePolicyRegistration.revision,
		networkProcedure: ue.uePolicyRegistration.networkToken.procedure,
	}
}

type UePolicyDeregistrationToken struct {
	procedure *uePolicyDeregistrationProcedure
	targets   UePolicyAccessMask // zero uses the original immutable target mask
}

type uePolicyDeregistrationProcedure struct {
	owner                  *AmfUe
	source                 models.AccessType
	sourceRevision         uint64
	producerRevision       uint64 // shared registration data used when progressing a deferred request
	deferredRequest        *nas_message.DeregReqUEOrig
	targets                UePolicyAccessMask
	revisions              [2]uint64
	resources              UePolicyDeregistrationResources
	applied                UePolicyAccessMask
	network                bool
	networkClaimed         bool
	implicit               bool
	reachabilityGeneration uint64
}

var policyDeregistrationAccesses = [...]models.AccessType{
	models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS,
}

// CaptureUePolicyDeregistration reserves a new procedure identity under the
// producer mutex. A newer procedure for any target supersedes the older token.
// It performs no I/O, including when no URSP observer is installed.
func (ue *AmfUe) CaptureUePolicyDeregistration(source models.AccessType,
	targets UePolicyAccessMask, admission ...UePolicyNasAdmission,
) (UePolicyDeregistrationToken, error) {
	if ue == nil || targets == 0 || targets&^uePolicyAllAccesses != 0 ||
		(source != models.AccessType_3_GPP_ACCESS && source != models.AccessType_NON_3_GPP_ACCESS) {
		return UePolicyDeregistrationToken{}, ErrUePolicyInvalid
	}
	ue.uePolicyRegistration.mu.Lock()
	defer ue.uePolicyRegistration.mu.Unlock()
	return ue.capturePolicyDeregistrationLocked(source, targets, admission...)
}

// Caller holds the registration producer mutex.
func (ue *AmfUe) capturePolicyDeregistrationLocked(source models.AccessType,
	targets UePolicyAccessMask, admission ...UePolicyNasAdmission,
) (UePolicyDeregistrationToken, error) {
	if ue.UePolicyAssociationSnapshot().Retired {
		return UePolicyDeregistrationToken{}, ErrUePolicyStale
	}
	if len(admission) != 0 {
		a := admission[0]
		if a.owner != ue || a.access != source || a.revision != ue.policyRegistrationAccess(source).registration ||
			a.producerRevision != ue.uePolicyRegistration.revision {
			return UePolicyDeregistrationToken{}, ErrUePolicyStale
		}
	}
	p := &uePolicyDeregistrationProcedure{
		owner: ue, source: source, targets: targets, resources: ue.capturePolicyDeregistrationResources(),
		sourceRevision:   ue.policyRegistrationAccess(source).registration,
		producerRevision: ue.uePolicyRegistration.revision,
	}
	for i, access := range policyDeregistrationAccesses {
		if targets&(1<<i) != 0 {
			s := ue.policyRegistrationAccess(access)
			p.revisions[i] = s.registration
			s.deregistration = p
		}
	}
	return UePolicyDeregistrationToken{procedure: p}, nil
}

func (ue *AmfUe) validPolicyDeregistrationLocked(token UePolicyDeregistrationToken) bool {
	p := token.procedure
	if p != nil && p.implicit && p.reachabilityGeneration != ue.uePolicyRegistration.reachabilityGeneration.Load() {
		return false
	}
	if p == nil || p.owner != ue || ue.UePolicyAssociationSnapshot().Retired {
		return false
	}
	if p.deferredRequest != nil && p.producerRevision != ue.uePolicyRegistration.revision {
		return false
	}
	source := ue.uePolicyRegistration.accesses[p.source]
	if !p.network && (source == nil || source.registration != p.sourceRevision) {
		return false
	}
	for i, access := range policyDeregistrationAccesses {
		if token.Targets(access) {
			s := ue.uePolicyRegistration.accesses[access]
			if s == nil || s.registration != p.revisions[i] || s.deregistration != p {
				return false
			}
		}
	}
	return true
}

// ApplyUePolicyDeregistration atomically validates every target before changing
// any demand. Duplicate application succeeds without publishing another event.
// Publication is local/nonblocking, in producer -> owner gate -> coordinator ->
// association order. Neither this method nor its observer may perform NF I/O.
func (ue *AmfUe) ApplyUePolicyDeregistration(token UePolicyDeregistrationToken) bool {
	if ue == nil {
		return false
	}
	observer := ue.policyRegistrationObserver()
	ue.uePolicyRegistration.mu.Lock()
	defer ue.uePolicyRegistration.mu.Unlock()
	if !ue.validPolicyDeregistrationLocked(token) || (token.procedure.network && !token.procedure.networkClaimed) {
		return false
	}
	ue.applyPolicyDeregistrationLocked(token, observer)
	return true
}

func (ue *AmfUe) applyPolicyDeregistrationLocked(token UePolicyDeregistrationToken,
	observer UePolicyRegistrationObserver,
) {
	p := token.procedure
	for i, access := range policyDeregistrationAccesses {
		mask := UePolicyAccessMask(1 << i)
		if token.Targets(access) && p.applied&mask == 0 {
			p.applied |= mask
			s := ue.policyRegistrationAccess(access)
			s.blocked, s.demand, s.confirmed = true, false, false
			if observer != nil {
				ue.emitPolicyRegistration(observer, access, s)
			}
		}
	}
}

// DeferUePolicyDeregistration retains the original request/token pair. Registration
// completion may clear the public request field; its caller must snapshot both
// before that transition. A new Registration invalidates and drops this pair.
func (ue *AmfUe) DeferUePolicyDeregistration(request *nas_message.DeregReqUEOrig,
	token UePolicyDeregistrationToken,
) bool {
	ue.uePolicyRegistration.mu.Lock()
	defer ue.uePolicyRegistration.mu.Unlock()
	if request == nil || !ue.validPolicyDeregistrationLocked(token) {
		return false
	}
	p := token.procedure
	if p.producerRevision != ue.uePolicyRegistration.revision ||
		(p.deferredRequest != nil && p.deferredRequest != request) {
		return false
	}
	p.deferredRequest = request
	ue.uePolicyRegistration.deferredRequest = request
	ue.uePolicyRegistration.deferredToken = token
	ue.DeferredDeregistrationRequest = request
	return true
}

func (ue *AmfUe) DeferredUePolicyDeregistrationToken(request *nas_message.DeregReqUEOrig) UePolicyDeregistrationToken {
	ue.uePolicyRegistration.mu.Lock()
	defer ue.uePolicyRegistration.mu.Unlock()
	if request == nil || request != ue.uePolicyRegistration.deferredRequest {
		return UePolicyDeregistrationToken{}
	}
	return ue.uePolicyRegistration.deferredToken
}

// UePolicyDeregistrationTransition fences readiness BEFORE util's unconditional
// State.Set, including a stale transition that we cannot abort. Entry removes
// only this procedure's fence and publishes actual readiness. Demand and NAS
// security evidence are untouched. Registration cannot reset a pending fence.
func (ue *AmfUe) UePolicyDeregistrationTransition(access models.AccessType,
	token UePolicyDeregistrationToken, pending bool,
) {
	observer := ue.policyRegistrationObserver()
	if observer == nil || token.procedure == nil || token.procedure.owner != ue {
		return
	}
	ue.uePolicyRegistration.mu.Lock()
	defer ue.uePolicyRegistration.mu.Unlock()
	s := ue.policyRegistrationAccess(access)
	if pending {
		if s.pendingDeregistrations == nil {
			s.pendingDeregistrations = make(map[*uePolicyDeregistrationProcedure]uint64)
		}
		s.pendingDeregistrations[token.procedure]++
	} else if s.pendingDeregistrations[token.procedure] <= 1 {
		delete(s.pendingDeregistrations, token.procedure)
	} else {
		s.pendingDeregistrations[token.procedure]--
	}
	ue.emitPolicyRegistration(observer, access, s)
}

// ProducerRevision is immutable event evidence for delayed timer entry.
func (admission UePolicyNasAdmission) ProducerRevision() uint64 { return admission.producerRevision }
