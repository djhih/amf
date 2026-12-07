package gmm

import (
	"fmt"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/nas/ie"
	nas_message "github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/fsm"
)

func captureUePolicyDeregistration(ue *context.AmfUe, source models.AccessType,
	request *nas_message.DeregReqUEOrig, admission ...context.UePolicyNasAdmission,
) (context.UePolicyDeregistrationToken, error) {
	if request == nil || request.DeregType == nil {
		return context.UePolicyDeregistrationToken{}, fmt.Errorf("missing deregistration type")
	}
	var targets context.UePolicyAccessMask
	switch request.DeregType.AccessType {
	case ie.AccessType_3gpp:
		targets = context.UePolicyAccess3GPP
	case ie.AccessType_Non3gpp:
		targets = context.UePolicyAccessNon3GPP
	case ie.AccessType_3gppAndNon3gpp:
		targets = context.UePolicyAccess3GPP | context.UePolicyAccessNon3GPP
	default:
		return context.UePolicyDeregistrationToken{}, fmt.Errorf("invalid deregistration access type")
	}
	return ue.CaptureUePolicyDeregistration(source, targets, admission...)
}

func initiateUePolicyDeregistration(state *fsm.State, ue *context.AmfUe, access models.AccessType,
	request *nas_message.DeregReqUEOrig, token context.UePolicyDeregistrationToken,
) error {
	if !ue.ApplyUePolicyDeregistration(token) {
		return context.ErrUePolicyStale
	}
	if !token.Targets(access) {
		// The NAS source is not necessarily a deregistration target.
		return handleDeregistrationRequest(ue, access, request, token)
	}
	return GmmFSM.SendEvent(state, InitDeregistrationEvent, fsm.ArgsType{
		ArgAmfUe: ue, ArgAccessType: access, ArgNASMessage: request, ArgUePolicyDeregistration: token,
	}, logger.GmmLog)
}

// DispatchGmmMessage admits the NAS event before the FSM selects its callback.
// All production NAS dispatch passes this boundary; direct handler callers admit
// at their own entry. No lock is held while executing FSM callbacks or NF I/O.
func DispatchGmmMessage(ue *context.AmfUe, access models.AccessType, procedure int64, msg nas_message.Message) error {
	admission := ue.AdmitUePolicyNas(access)
	if _, deregistering := msg.(*nas_message.DeregReqUEOrig); deregistering {
		defer ue.UePolicyConnectionChanged(access)
	}
	return GmmFSM.SendEvent(ue.State[access], GmmMessageEvent, fsm.ArgsType{
		ArgAmfUe: ue, ArgAccessType: access, ArgProcedureCode: procedure, ArgNASMessage: msg,
		ArgUePolicyNasAdmission: admission,
	}, logger.GmmLog)
}

func policyNasAdmission(ue *context.AmfUe, access models.AccessType, args fsm.ArgsType) context.UePolicyNasAdmission {
	if a, ok := args[ArgUePolicyNasAdmission].(context.UePolicyNasAdmission); ok {
		return a
	}
	// Compatibility for direct, synchronous GMM callers. Production uses DispatchGmmMessage.
	return ue.AdmitUePolicyNas(access)
}
