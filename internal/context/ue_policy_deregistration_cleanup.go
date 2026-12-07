package context

import (
	business_metrics "github.com/free5gc/amf/internal/metrics/business"
	"github.com/free5gc/openapi/models"
)

// UePolicyDeregistrationResources contains values identifying the admitted
// procedure's resources, never a mutable UE used as an HTTP request source.
type UePolicyDeregistrationResources struct {
	SM                                           []UePolicyDeregistrationSM
	PCFURI, PCFID, PolicyID                      string
	Policy                                       *models.Pcf_AMPolCtrl_PolicyAssociation // identity only, never serialized
	SDMURI, UECMURI, UDMID, SUPI, SubscriptionID string
	ContextValid                                 bool
	Registered                                   [2]bool
	Ran                                          [2]*RanUe
	Guami                                        models.Guami
	timers                                       [7]*Timer
	macFailed                                    bool
}

type UePolicyDeregistrationSM struct {
	Context        *SmContext // identity only
	URI, NFID, Ref string
	ID             int32
	Access         models.AccessType
	TimeZone       string
}

func (ue *AmfUe) capturePolicyDeregistrationResources() UePolicyDeregistrationResources {
	r := UePolicyDeregistrationResources{
		PCFURI: ue.PcfUri, PCFID: ue.PcfId, PolicyID: ue.PolicyAssociationId, Policy: ue.AmPolicyAssociation,
		SDMURI: ue.NudmSDMUri, UECMURI: ue.NudmUECMUri, UDMID: ue.UdmId, SUPI: ue.Supi,
		SubscriptionID: ue.SdmSubscriptionId, ContextValid: ue.ContextValid, macFailed: ue.MacFailed,
	}
	if g := GetSelf().ServedGuamiList; len(g) != 0 {
		r.Guami = g[0]
		if r.Guami.PlmnId != nil {
			plmn := *r.Guami.PlmnId
			r.Guami.PlmnId = &plmn
		}
	}
	for i, a := range policyDeregistrationAccesses {
		r.Ran[i] = ue.GetRanUe(a)
		r.Registered[i] = ue.UeCmRegistered[a]
	}
	ue.timerMu.Lock()
	r.timers = [7]*Timer{ue.T3513, ue.T3522, ue.T3550, ue.T3560, ue.T3565, ue.T3570, ue.T3555}
	ue.timerMu.Unlock()
	ue.SmContextList.Range(func(_, v interface{}) bool {
		s := v.(*SmContext)
		r.SM = append(r.SM, UePolicyDeregistrationSM{
			Context: s, URI: s.SmfUri(), NFID: s.SmfID(), Ref: s.SmContextRef(),
			ID: s.PduSessionID(), Access: s.AccessType(), TimeZone: ue.TimeZone,
		})
		return true
	})
	return r
}

// WithUePolicyDeregistrationCleanup orders local mutations against new
// Registration. Shared resources require the global producer revision too.
// fn must not call the producer, observer, FSM, or perform network I/O.
func (ue *AmfUe) WithUePolicyDeregistrationCleanup(token UePolicyDeregistrationToken, fn func()) bool {
	ue.uePolicyRegistration.mu.Lock()
	defer ue.uePolicyRegistration.mu.Unlock()
	if !ue.validPolicyDeregistrationLocked(token) || token.procedure.producerRevision != ue.uePolicyRegistration.revision {
		return false
	}
	fn()
	return true
}

func (ue *AmfUe) UePolicyDeregistrationResources(token UePolicyDeregistrationToken) (
	UePolicyDeregistrationResources, bool,
) {
	var r UePolicyDeregistrationResources
	valid := ue.WithUePolicyDeregistrationCleanup(token, func() {
		r = token.procedure.resources
		r.SM = append([]UePolicyDeregistrationSM(nil), r.SM...)
	})
	return r, valid
}

func (ue *AmfUe) StopUePolicyDeregistrationTimers(token UePolicyDeregistrationToken, all bool) bool {
	return ue.WithUePolicyDeregistrationCleanup(token, func() {
		r := token.procedure.resources
		fields := []**Timer{&ue.T3513, &ue.T3522, &ue.T3550, &ue.T3560, &ue.T3565, &ue.T3570, &ue.T3555}
		for i, f := range fields {
			// An idle 3GPP expiry owns paging, not registration/security/configuration
			// timers that may now belong to the other access.
			if token.procedure.implicit && i != 0 {
				continue
			}
			if !token.procedure.implicit && i != 6 && (!all || r.macFailed) {
				continue
			}
			if timer := r.timers[i]; timer != nil && ue.clearTimer(f, timer) {
				timer.Stop()
				if i == 0 && ue.OnGoing(models.AccessType_3_GPP_ACCESS).Procedure == OnGoingProcedurePaging {
					ue.SetOnGoing(models.AccessType_3_GPP_ACCESS, &OnGoing{Procedure: OnGoingProcedureNothing})
				}
			}
		}
		if all && !r.macFailed && !token.procedure.implicit {
			ue.SetRegistrationAcceptResend(nil)
		}
	})
}

func (ue *AmfUe) CompleteUePolicyDeregistrationSM(token UePolicyDeregistrationToken, sm UePolicyDeregistrationSM) bool {
	return ue.WithUePolicyDeregistrationCleanup(token, func() {
		if sm.Context.SmContextRef() == sm.Ref && sm.Context.SmfUri() == sm.URI && sm.Context.SmfID() == sm.NFID &&
			ue.SmContextList.CompareAndDelete(sm.ID, sm.Context) {
			business_metrics.IncrPduSessionEventCounter(string(sm.Access), business_metrics.PDU_SESSION_RELEASE_EVENT)
		}
	})
}

// AdmitUePolicyDeregistrationRelease is the local release admission boundary.
// Revision guards same-RanUe reuse, pointer identity guards replacement. A new
// registration after admission cannot revoke an already-admitted RAN operation.
func (ue *AmfUe) AdmitUePolicyDeregistrationRelease(token UePolicyDeregistrationToken,
	access models.AccessType, ran *RanUe,
) bool {
	admitted := false
	ue.WithUePolicyDeregistrationAccessCleanup(token, func() {
		if ran != nil && ue.GetRanUe(access) == ran && ran.GetAmfUe() == ue {
			ran.deregistrationRelease.Store(token.procedure)
			ran.BlockUEPolicyDelivery()
			admitted = true
		}
	})
	return admitted
}

func (ue *AmfUe) AbortUePolicyDeregistrationTimers(token UePolicyDeregistrationToken) bool {
	return ue.WithUePolicyDeregistrationCleanup(token, func() {
		r := token.procedure.resources
		for _, entry := range []struct {
			field    **Timer
			expected *Timer
		}{
			{&ue.T3550, r.timers[2]}, {&ue.T3560, r.timers[3]}, {&ue.T3570, r.timers[5]},
		} {
			if entry.expected != nil && ue.clearTimer(entry.field, entry.expected) {
				entry.expected.Stop()
			}
		}
	})
}

// UePolicyDeregistrationRanReleased recognizes an already completed ordinary
// N2 release. It never admits a command against a replacement/current RanUe.
func (ue *AmfUe) UePolicyDeregistrationRanReleased(token UePolicyDeregistrationToken,
	access models.AccessType, expected *RanUe,
) bool {
	released := false
	ue.WithUePolicyDeregistrationAccessCleanup(token, func() {
		released = ue.GetRanUe(access) == nil && (expected == nil || expected.GetAmfUe() == nil)
	})
	return released
}
