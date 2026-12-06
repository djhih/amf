package common

import (
	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/openapi/models"
)

// StopAll5GSMMTimers stops every 5GMM timer of the UE; see
// context.AmfUe.StopAll5GSMMTimers.
func StopAll5GSMMTimers(ue *context.AmfUe) {
	ue.StopAll5GSMMTimers()
}

// Stop5GSMMTimersForAccessFailure leaves the Registration Accept timer/resend
// for revision- and timer-aware termination after the RAN lock is released.
func Stop5GSMMTimersForAccessFailure(ue *context.AmfUe) {
	ue.StopT3513()
	ue.StopT3522()
	ue.StopT3560()
	ue.StopT3565()
	ue.StopT3570()
	ue.StopT3555()
	if ue.OnGoing(models.AccessType_3_GPP_ACCESS).Procedure == context.OnGoingProcedurePaging {
		ue.SetOnGoing(models.AccessType_3_GPP_ACCESS, &context.OnGoing{Procedure: context.OnGoingProcedureNothing})
	}
}
