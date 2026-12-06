package sbi

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	ngap_message "github.com/free5gc/amf/internal/ngap/message"
	ngapType "github.com/free5gc/ngap/ie"
	"github.com/free5gc/openapi/models"
)

func TestUPDPLifecycleAdmission(t *testing.T) {
	for _, mode := range []string{"connected deregistered", "release requested"} {
		t.Run(mode, func(t *testing.T) {
			f := newSubscriptionFixture(t, "", nil)
			ue, conn := transferUE(t, f, "imsi-208930000009191", true)
			updpSecurity(ue)
			if mode == "connected deregistered" {
				ue.State[models.AccessType_3_GPP_ACCESS].Set(amf_context.Deregistered)
			} else {
				ran := ue.GetRanUe(models.AccessType_3_GPP_ACCESS)
				ngap_message.SendUEContextReleaseCommand(ran, amf_context.UeContextN2NormalRelease,
					ngap_message.CauseChoiceNas, ngapType.CauseNasPresentNormalRelease)
				require.True(t, ran.ReleasePending)
				require.True(t, ran.UEPolicyDeliveryBlocked())
			}
			writesBefore := len(conn.MsgList)
			_, before := ue.NASCounts()
			code, headers, body := exceptionalTransfer(t, f, ue.Supi, updpPayloads[0], 0, false)
			require.Equal(t, http.StatusGatewayTimeout, code, string(body))
			var problem models.Amf_Comm_N1N2MessageTransferError
			require.NoError(t, json.Unmarshal(body, &problem))
			require.Equal(t, "UE_NOT_REACHABLE", problem.Error.Cause)
			require.Empty(t, headers.Get("Location"))
			require.Len(t, conn.MsgList, writesBefore)
			require.Nil(t, ue.N1N2Message)
			_, after := ue.NASCounts()
			require.Equal(t, before, after)
			id, err := ue.N1N2MessageIDGenerator.Allocate()
			require.NoError(t, err)
			require.EqualValues(t, 1, id)
		})
	}
}
