package context

import (
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	"github.com/free5gc/openapi/models"
)

// Targets is immutable; accessing it never reads mutable procedure bookkeeping.
func (token UePolicyDeregistrationToken) Targets(access models.AccessType) bool {
	if token.procedure == nil ||
		(access != models.AccessType_3_GPP_ACCESS && access != models.AccessType_NON_3_GPP_ACCESS) {
		return false
	}
	mask := UePolicyAccess3GPP
	if access == models.AccessType_NON_3_GPP_ACCESS {
		mask = UePolicyAccessNon3GPP
	}
	targets := token.procedure.targets
	if token.targets != 0 {
		targets = token.targets & targets
	}
	return targets&mask != 0
}

func deregistrationAccessMask(accessType uint8) UePolicyAccessMask {
	switch accessType {
	case ie.AccessType_3gpp:
		return UePolicyAccess3GPP
	case ie.AccessType_Non3gpp:
		return UePolicyAccessNon3GPP
	case ie.AccessType_3gppAndNon3gpp:
		return uePolicyAllAccesses
	default:
		return 0
	}
}

// BeginNetworkUePolicyDeregistration binds the existing network-initiated send
// to its original revisions. Completion must never capture a fresh procedure.
func (ue *AmfUe) BeginNetworkUePolicyDeregistration(source models.AccessType, accessType uint8) (
	UePolicyDeregistrationToken, error,
) {
	mask := deregistrationAccessMask(accessType)
	if mask == 0 || (source != models.AccessType_3_GPP_ACCESS && source != models.AccessType_NON_3_GPP_ACCESS) {
		return UePolicyDeregistrationToken{}, ErrUePolicyInvalid
	}
	ue.uePolicyRegistration.mu.Lock()
	defer ue.uePolicyRegistration.mu.Unlock()
	token, err := ue.capturePolicyDeregistrationLocked(source, mask)
	if err == nil {
		token.procedure.network = true
		ue.uePolicyRegistration.networkToken = token
		ue.DeregistrationTargetAccessType = accessType
	}
	return token, err
}

// NetworkUePolicyDeregistration accepts only the previously issued procedure,
// including the early NAS admission evidence when supplied by the dispatcher.
func (ue *AmfUe) NetworkUePolicyDeregistration(admission ...UePolicyNasAdmission) UePolicyDeregistrationToken {
	ue.uePolicyRegistration.mu.Lock()
	defer ue.uePolicyRegistration.mu.Unlock()
	token := ue.uePolicyRegistration.networkToken
	if ue.networkDeregistrationTargetsLocked(token) == 0 {
		return UePolicyDeregistrationToken{}
	}
	if len(admission) != 0 {
		a := admission[0]
		if a.owner != ue || a.networkProcedure != token.procedure ||
			a.access != token.procedure.source || a.revision != token.procedure.sourceRevision {
			return UePolicyDeregistrationToken{}
		}
	} else if ue.policyRegistrationAccess(token.procedure.source).registration != token.procedure.sourceRevision {
		// Direct callers lacking early event evidence cannot bind a late response
		// to a source registration that has already been replaced.
		return UePolicyDeregistrationToken{}
	}
	return token
}

// CaptureImplicitUePolicyDeregistration compares the epoch captured when the
// mobile-reachable timer started, before reserving any access loss. RanUeMu is
// acquired only after the producer mutex; timer callbacks release it first.
func (ue *AmfUe) CaptureImplicitUePolicyDeregistration(revision uint64, generation ...uint64) (
	UePolicyDeregistrationToken, error,
) {
	ue.uePolicyRegistration.mu.Lock()
	defer ue.uePolicyRegistration.mu.Unlock()
	expectedGeneration := ue.uePolicyRegistration.reachabilityGeneration.Load()
	if len(generation) != 0 {
		expectedGeneration = generation[0]
	}
	if len(generation) != 0 && generation[0] != ue.uePolicyRegistration.reachabilityGeneration.Load() {
		return UePolicyDeregistrationToken{}, ErrUePolicyStale
	}
	if revision != ue.policyRegistrationAccess(models.AccessType_3_GPP_ACCESS).registration ||
		ue.CmConnect(models.AccessType_3_GPP_ACCESS) {
		return UePolicyDeregistrationToken{}, ErrUePolicyStale
	}
	token, err := ue.capturePolicyDeregistrationLocked(models.AccessType_3_GPP_ACCESS, UePolicyAccess3GPP)
	if err == nil {
		token.procedure.implicit = true
		token.procedure.reachabilityGeneration = expectedGeneration
	}
	return token, err
}

// RemoveUePolicyDeregistered admits irreversible retirement under the SAME
// producer boundary as Registration and Create admission. Removal runs after
// unlocking; once retired, this owner cannot admit a new Registration/Create.
// A live registration on either access retains the owner, even with URSP off.
func (ue *AmfUe) RemoveUePolicyDeregistered(token UePolicyDeregistrationToken) bool {
	ue.uePolicyRegistration.mu.Lock()
	remove := ue.validPolicyDeregistrationLocked(token) &&
		token.procedure.producerRevision == ue.uePolicyRegistration.revision
	ue.RanUeMu.RLock()
	if remove && token.procedure.implicit &&
		token.procedure.reachabilityGeneration != ue.uePolicyRegistration.reachabilityGeneration.Load() {
		remove = false
	}
	if remove {
		for _, access := range policyDeregistrationAccesses {
			s := ue.policyRegistrationAccess(access)
			state := ue.State[access]
			if s.demand || (state != nil && !state.Is(Deregistered)) || ue.RanUe[access] != nil {
				remove = false
				break
			}
		}
	}
	if remove {
		amf := ue.servingAMF
		if amf == nil {
			amf = GetSelf()
		}
		amf.RetireUePolicyOwner(ue, ue.Supi)
	}
	ue.RanUeMu.RUnlock()
	ue.uePolicyRegistration.mu.Unlock()
	if remove {
		ue.Remove()
	}
	return remove
}

// CompleteUePolicyDeregistrationRelease detaches only the admitted access.
// Token/revision and same-RanUe identity are checked together with local removal.
// It is also used for locally completed N2 releases. No HTTP I/O occurs here.
func (ue *AmfUe) CompleteUePolicyDeregistrationRelease(ran *RanUe) bool {
	if ran == nil || ran.Ran == nil {
		return false
	}
	token := UePolicyDeregistrationToken{procedure: ran.deregistrationRelease.Load()}
	completed := false
	ue.uePolicyRegistration.mu.Lock()
	access := ran.Ran.AnType
	index := 0
	if access == models.AccessType_NON_3_GPP_ACCESS {
		index = 1
	}
	p := token.procedure
	s := ue.policyRegistrationAccess(access)
	// Completion changes only this RAN resource, not shared SM/UDM/AM policy
	// data. Registration on the OTHER access must not strand this released RAN.
	valid := p != nil && p.owner == ue && token.Targets(access) &&
		p.revisions[index] == s.registration && s.deregistration == p &&
		p.resources.Ran[index] == ran && !ue.UePolicyAssociationSnapshot().Retired
	if valid {
		ue.RanUeMu.Lock()
		if ue.RanUe[access] == ran && ran.GetAmfUe() == ue {
			ue.detachRanUe(access, ran)
			ran.DetachAmfUe()
			ran.ReleasePending = false
			completed = true
		}
		ue.RanUeMu.Unlock()
		if completed {
			// Already detached: Remove cannot reenter the producer through DetachRanUe.
			if err := ran.Remove(); err != nil {
				ran.Log.Warnf("Deregistration RAN cleanup: %v", err)
			}
		}
	}
	ue.uePolicyRegistration.mu.Unlock()
	if completed {
		ue.UePolicyConnectionChanged(ran.Ran.AnType)
		ue.RemoveUePolicyDeregistered(token)
	}
	return completed
}

// StartNetworkUePolicyDeregistrationTimer orders timer publication against
// Registration and other network procedures, rather than checking then starting.
func (ue *AmfUe) StartNetworkUePolicyDeregistrationTimer(token UePolicyDeregistrationToken,
	cfg factory.TimerValue, expired func(int32), cancel func(),
) bool {
	ue.uePolicyRegistration.mu.Lock()
	defer ue.uePolicyRegistration.mu.Unlock()
	if !ue.validPolicyDeregistrationLocked(token) || ue.uePolicyRegistration.networkToken != token ||
		token.procedure.producerRevision != ue.uePolicyRegistration.revision {
		return false
	}
	ue.StartT3522(cfg, expired, cancel)
	ue.timerMu.Lock()
	token.procedure.resources.timers[1] = ue.T3522
	ue.timerMu.Unlock()
	return true
}

// ClaimNetworkUePolicyDeregistration makes Accept/expiry mutually exclusive.
// A replaced timer or procedure cannot stop the new owner's T3522.
func (ue *AmfUe) ClaimNetworkUePolicyDeregistration(token UePolicyDeregistrationToken) (
	UePolicyDeregistrationToken, bool,
) {
	observer := ue.policyRegistrationObserver()
	ue.uePolicyRegistration.mu.Lock()
	defer ue.uePolicyRegistration.mu.Unlock()
	targets := ue.networkDeregistrationTargetsLocked(token)
	if targets == 0 || ue.uePolicyRegistration.networkToken != token {
		return UePolicyDeregistrationToken{}, false
	}
	p := token.procedure
	p.networkClaimed = true
	ue.uePolicyRegistration.networkToken = UePolicyDeregistrationToken{}
	ue.DeregistrationTargetAccessType = 0
	timer := p.resources.timers[1]
	if timer != nil && ue.clearTimer(&ue.T3522, timer) {
		timer.Stop()
	}
	completion := UePolicyDeregistrationToken{procedure: p, targets: targets}
	// Demand loss and claim use ONE producer critical section. A target that
	// re-registers later is fenced again before its local transition/release.
	ue.applyPolicyDeregistrationLocked(completion, observer)
	return completion, true
}

func (ue *AmfUe) networkDeregistrationTargetsLocked(token UePolicyDeregistrationToken) UePolicyAccessMask {
	p := token.procedure
	if p == nil || p.owner != ue || !p.network || p.networkClaimed || ue.UePolicyAssociationSnapshot().Retired {
		return 0
	}
	var targets UePolicyAccessMask
	for i, access := range policyDeregistrationAccesses {
		s := ue.policyRegistrationAccess(access)
		if token.Targets(access) && s.registration == p.revisions[i] && s.deregistration == p {
			targets |= 1 << i
		}
	}
	return targets
}

// ForAccess projects the original evidence; it never captures a new revision.
// Ordinary UE-initiated procedures keep their all-target/global fence.
func (token UePolicyDeregistrationToken) ForAccess(access models.AccessType) UePolicyDeregistrationToken {
	if !token.Targets(access) {
		return UePolicyDeregistrationToken{}
	}
	if !token.procedure.network {
		return token
	}
	mask := UePolicyAccess3GPP
	if access == models.AccessType_NON_3_GPP_ACCESS {
		mask = UePolicyAccessNon3GPP
	}
	return UePolicyDeregistrationToken{procedure: token.procedure, targets: mask}
}

// WithUePolicyDeregistrationAccessCleanup permits only local access work. It
// cannot authorize shared SMF/UDM/AM-policy cleanup or whole-UE retirement.
func (ue *AmfUe) WithUePolicyDeregistrationAccessCleanup(token UePolicyDeregistrationToken, fn func()) bool {
	if !token.HasAccessScopedCompletion() {
		return ue.WithUePolicyDeregistrationCleanup(token, fn)
	}
	ue.uePolicyRegistration.mu.Lock()
	defer ue.uePolicyRegistration.mu.Unlock()
	if (token.procedure.network && !token.procedure.networkClaimed) || !ue.validPolicyDeregistrationLocked(token) {
		return false
	}
	fn()
	return true
}

// UePolicyDeregistrationAccessResources returns the already captured resources,
// including when another access invalidated SHARED cleanup. No recapture occurs.
func (ue *AmfUe) UePolicyDeregistrationAccessResources(token UePolicyDeregistrationToken) (
	UePolicyDeregistrationResources, bool,
) {
	ue.uePolicyRegistration.mu.Lock()
	defer ue.uePolicyRegistration.mu.Unlock()
	p := token.procedure
	if p == nil || p.owner != ue || (!p.network && !p.implicit) ||
		(p.network && !p.networkClaimed) || ue.UePolicyAssociationSnapshot().Retired {
		return UePolicyDeregistrationResources{}, false
	}
	r := p.resources
	r.SM = append([]UePolicyDeregistrationSM(nil), r.SM...)
	return r, true
}

// NetworkDeregistrationExpired is installed by GMM. The timer owns an immutable
// token; the callback must revalidate it before any cleanup or state change.
var networkDeregistrationExpired func(*AmfUe, UePolicyDeregistrationToken)

func SetNetworkDeregistrationExpired(fn func(*AmfUe, UePolicyDeregistrationToken)) {
	networkDeregistrationExpired = fn
}

func (ue *AmfUe) ExpireNetworkUePolicyDeregistration(token UePolicyDeregistrationToken) {
	completion, ok := ue.ClaimNetworkUePolicyDeregistration(token)
	if !ok {
		return
	}
	if networkDeregistrationExpired != nil {
		networkDeregistrationExpired(ue, completion)
	}
}

func (token UePolicyDeregistrationToken) SourceAccess() models.AccessType {
	if token.procedure == nil {
		return ""
	}
	return token.procedure.source
}

// UePolicyDeregistrationRetainsAccess computes shared-resource lifetime from
// targets, not the access over which the NAS request arrived.
func (ue *AmfUe) UePolicyDeregistrationRetainsAccess(token UePolicyDeregistrationToken) bool {
	retain := true
	ue.WithUePolicyDeregistrationCleanup(token, func() {
		retain = false
		for _, access := range policyDeregistrationAccesses {
			if !token.Targets(access) {
				state := ue.State[access]
				s := ue.policyRegistrationAccess(access)
				if s.demand || (state != nil && !state.Is(Deregistered)) {
					retain = true
				}
			}
		}
	})
	return retain
}

func (token UePolicyDeregistrationToken) IsNetworkDeregistration() bool {
	return token.procedure != nil && token.procedure.network
}

func (token UePolicyDeregistrationToken) HasAccessScopedCompletion() bool {
	return token.procedure != nil && (token.procedure.network || token.procedure.implicit)
}

func (token UePolicyDeregistrationToken) IsImplicitDeregistration() bool {
	return token.procedure != nil && token.procedure.implicit
}
