package context

import "github.com/free5gc/openapi/models"

// UePolicyRegistrationAbort identifies both the procedure and the exact Accept
// timer observed before an access transition. Never substitute a newer timer.
type UePolicyRegistrationAbort struct {
	owner    *AmfUe
	access   models.AccessType
	revision uint64
	timer    *Timer
	accepted bool
}

// Capture before taking RanUeMu. The producer and timer locks are never acquired
// in reverse order by a timer callback.
func (ue *AmfUe) UePolicyRegistrationAbortToken(access models.AccessType) UePolicyRegistrationAbort {
	ue.uePolicyRegistration.mu.Lock()
	defer ue.uePolicyRegistration.mu.Unlock()
	ue.timerMu.Lock()
	defer ue.timerMu.Unlock()
	return UePolicyRegistrationAbort{
		owner: ue, access: access,
		revision: ue.policyRegistrationAccess(access).registration,
		timer:    ue.T3550, accepted: ue.T3550 != nil || ue.registrationAcceptResend != nil,
	}
}

// AbortUePolicyRegistrationAfterAccessFailure must be called without UE/RAN
// locks. It ends only the observed procedure, and supplies NO security evidence.
func (ue *AmfUe) AbortUePolicyRegistrationAfterAccessFailure(access models.AccessType,
	token UePolicyRegistrationAbort,
) bool {
	if !token.accepted || token.owner != ue || token.access != access {
		return false
	}
	return ue.endUePolicyRegistration(access, token.revision, &token)
}

// EndUePolicyRegistration is used by a T3550 callback after it has atomically
// removed its own timer. A delayed callback cannot clear a newer registration.
func (ue *AmfUe) EndUePolicyRegistration(access models.AccessType, revision uint64) bool {
	return ue.endUePolicyRegistration(access, revision, nil)
}

func (ue *AmfUe) endUePolicyRegistration(access models.AccessType, revision uint64,
	token *UePolicyRegistrationAbort,
) bool {
	observer := ue.policyRegistrationObserver()
	ue.Lock.Lock()
	ueLocked := true
	defer func() {
		if ueLocked {
			ue.Lock.Unlock()
		}
	}()
	ue.uePolicyRegistration.mu.Lock()
	defer ue.uePolicyRegistration.mu.Unlock()
	s := ue.policyRegistrationAccess(access)
	if revision != s.registration || revision != ue.uePolicyRegistration.revision {
		return false
	}
	if token != nil {
		if token.timer != nil {
			if !ue.clearTimer(&ue.T3550, token.timer) {
				return false
			}
			token.timer.Stop()
		} else {
			ue.timerMu.Lock()
			matches := ue.T3550 == nil && ue.registrationAcceptResend != nil
			ue.timerMu.Unlock()
			if !matches {
				return false
			}
		}
	}
	ue.State[access].Set(Registered)
	ue.ClearRegistrationRequestData(access)
	s.confirmed = false
	// Keep the producer lock through local publication, preserving revision
	// ordering. Neither UE nor RAN locks cover Coordinator notification or NF I/O.
	ue.Lock.Unlock()
	ueLocked = false
	if observer != nil {
		ue.emitPolicyRegistration(observer, access, s)
	}
	return true
}
