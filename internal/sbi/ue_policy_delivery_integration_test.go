package sbi

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/pkg/factory"
	nas_message "github.com/free5gc/nas/message"
	ngap_message "github.com/free5gc/ngap/message"
	"github.com/free5gc/openapi/models"
)

// The operation remains reserved until both downlink delivery and the secured
// UE reply have completed. This exercises the early-delivery window without
// repeating the PCF Create consumer's HTTP wire-contract tests.
func TestUePolicyIntegrationDeliveryBeforeCreateFinish(t *testing.T) {
	f := newSubscriptionFixture(t, "", &factory.Ursp{Enabled: true})
	ue, conn := transferUE(t, f, "imsi-208930000009194", true)
	security := updpSecurity(ue)
	_, err := ue.UpdateUePolicyAccesses(amf_context.UePolicyAccess3GPP, 0)
	require.NoError(t, err)
	op, err := ue.BeginUePolicyCreate(amf_context.UePolicyPCF{
		NFInstanceID: "11111111-1111-4111-8111-111111111111", APIRoot: "https://pcf.example",
	})
	require.NoError(t, err)
	notifications := make(chan updpNotification, 1)
	callback, stop := transferFailureServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		result := readUPDPNotification(r)
		select {
		case notifications <- result:
		case <-r.Context().Done():
		case <-time.After(subscriptionTestTimeout):
			t.Error("early delivery notification channel blocked")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	id, _ := subscribeHTTP(t, f, "", ue.Supi, models.Amf_Comm_UeN1N2InfoSubscriptionCreateData{
		N1MessageClass: models.Amf_Comm_N1MessageClass_UPDP, N1NotifyCallbackUri: callback.URL + "/notify",
	})
	checkDownlink := func(index int, payload []byte) {
		t.Helper()
		ngap, parseErr := ngap_message.Parse(conn.MsgList[index])
		require.NoError(t, parseErr)
		downlink, ok := ngap.(*ngap_message.DownlinkNASTransport)
		require.True(t, ok)
		decoded, decodeErr := nas_message.Parse(downlink.NASPDU.Value, security)
		require.NoError(t, decodeErr)
		transport, ok := decoded.(*nas_message.DLNASTransport)
		require.True(t, ok)
		require.EqualValues(t, 0x05, transport.PayloadCntrType.Value)
		require.Equal(t, payload, transport.PayloadCntr.Contents)
	}
	code, _, body := exceptionalTransfer(t, f, ue.Supi, updpPayloads[0], 0, false)
	require.Equal(t, http.StatusOK, code, string(body))
	require.Len(t, conn.MsgList, 1)
	checkDownlink(0, updpPayloads[0])
	require.Equal(t, amf_context.UePolicyCreating, ue.UePolicyAssociationSnapshot().State)
	// Full secure NAS/Registered FSM -> actual h2c PCF notification. Detailed
	// MAC/COUNT assertions are already covered by Phase 3B and are not duplicated.
	security.UplinkCount.Set(0, 1)
	updpHandleNAS(t, ue,
		updpUL(t, security, updpPayloads[1], nas_message.SecHdrTypeIntegrityProtectedAndCiphered), stop)
	select {
	case notification := <-notifications:
		require.NoError(t, notification.err)
		require.Equal(t, 2, notification.proto)
		require.Equal(t, id, notification.metadata.N1NotifySubscriptionId)
		require.Equal(t, models.Amf_Comm_N1MessageClass_UPDP, notification.metadata.N1MessageContainer.N1MessageClass)
		require.Equal(t, updpPayloads[1], notification.payload)
	case <-time.After(subscriptionTestTimeout):
		t.Fatal("UE response did not reach PCF before Create Finish")
	}
	require.Equal(t, amf_context.UePolicyCreating, ue.UePolicyAssociationSnapshot().State)
	_, err = ue.FinishUePolicyCreate(op, amf_context.UePolicyCreateResult{
		Outcome: amf_context.UePolicyCreateSucceeded,
		Association: amf_context.UePolicyAssociationRef{
			ID: "a", URI: "https://pcf.example/npcf-ue-policy-control/v1/policies/a",
		},
	})
	require.NoError(t, err)
	require.Equal(t, amf_context.UePolicyActive, ue.UePolicyAssociationSnapshot().State)
	// The same UE/subscription must also carry policy traffic after reservation
	// completion. Reuse the existing wire/security fixtures rather than a codec.
	code, _, body = exceptionalTransfer(t, f, ue.Supi, updpPayloads[1], 0, false)
	require.Equal(t, http.StatusOK, code, string(body))
	require.Len(t, conn.MsgList, 2)
	checkDownlink(1, updpPayloads[1])
	security.UplinkCount.Set(0, 2)
	updpHandleNAS(t, ue, updpUL(t, security, updpPayloads[0], nas_message.SecHdrTypeIntegrityProtectedAndCiphered), stop)
	select {
	case notification := <-notifications:
		require.NoError(t, notification.err)
		require.Equal(t, id, notification.metadata.N1NotifySubscriptionId)
		require.Equal(t, models.Amf_Comm_N1MessageClass_UPDP, notification.metadata.N1MessageContainer.N1MessageClass)
		require.Equal(t, updpPayloads[0], notification.payload)
		require.Equal(t, 2, notification.proto)
	case <-time.After(subscriptionTestTimeout):
		t.Fatal("Active association UE response did not reach PCF")
	}
	require.Equal(t, amf_context.UePolicyActive, ue.UePolicyAssociationSnapshot().State)
}
