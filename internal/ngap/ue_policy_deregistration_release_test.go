package ngap

import (
	"testing"

	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	ngap_message "github.com/free5gc/amf/internal/ngap/message"
	ngaptesting "github.com/free5gc/amf/internal/ngap/testing"
	ngapType "github.com/free5gc/ngap/ie"
	"github.com/free5gc/openapi/models"
)

func TestUePolicyAccessReleaseCompletion(t *testing.T) {
	for _, completion := range []string{"NGAP Complete", "local N2 release", "ordinary N2"} {
		for _, renewal := range []string{"none", "same access", "other access"} {
			name := completion
			name += "/" + renewal
			t.Run(name, func(t *testing.T) {
				self := amf_context.GetSelf()
				NewAmfContext(self)
				ue := self.NewAmfUe("imsi-208930000000151")
				t.Cleanup(ue.Remove)
				access, other := models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS
				ran := NewAmfRan(new(ngaptesting.SctpConnStub))
				ranUe, err := ran.NewRanUe(1)
				require.NoError(t, err)
				ue.AttachRanUe(ranUe)
				otherRan := NewAmfRan(new(ngaptesting.SctpConnStub))
				otherRan.AnType = other
				otherUe, err := otherRan.NewRanUe(2)
				require.NoError(t, err)
				ue.AttachRanUe(otherUe)
				ue.State[access].Set(amf_context.Registered)
				ue.State[other].Set(amf_context.Registered)
				ue.BeginUePolicyRegistration(access)
				ue.BeginUePolicyRegistration(other)
				token, err := ue.CaptureUePolicyDeregistration(access, amf_context.UePolicyAccess3GPP)
				require.NoError(t, err)
				action := amf_context.UeContextN2NormalRelease
				if completion != "ordinary N2" {
					require.True(t, ue.ApplyUePolicyDeregistration(token))
					ue.State[access].Set(amf_context.Deregistered)
					require.True(t, ue.AdmitUePolicyDeregistrationRelease(token, access, ranUe))
					action = amf_context.UeContextReleaseDeregistrationAccess
				}
				ngap_message.SendUEContextReleaseCommand(ranUe, action,
					ngap_message.CauseChoiceNas, ngapType.CauseNasPresentDeregister)
				if renewal != "none" {
					renewedAccess := access
					if renewal == "other access" {
						renewedAccess = other
					}
					ue.BeginUePolicyRegistrationProcedure(renewedAccess)
					ue.State[renewedAccess].Set(amf_context.ContextSetup)
				}
				if completion == "local N2 release" {
					completeUeContextRelease(ran, ranUe)
				} else {
					handleUEContextReleaseCompleteMain(ran, ranUe, nil, nil, nil, nil)
				}
				got, ok := self.AmfUeFindBySupi(ue.Supi)
				require.True(t, ok)
				require.Same(t, ue, got)
				require.Same(t, otherUe, ue.GetRanUe(other))
				require.False(t, ue.UePolicyAssociationSnapshot().Retired)
				if renewal == "same access" && completion != "ordinary N2" {
					require.Same(t, ranUe, ue.GetRanUe(access), "same-RanUe revision reuse must reject the old completion")
					require.True(t, ranUe.ReleasePending, "stale completion must not mutate the new local resource")
				} else {
					require.Nil(t, ue.GetRanUe(access))
				}
			})
		}
	}
}
