package sbi

import (
	"encoding/binary"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/amf/internal/nas"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	nas_message "github.com/free5gc/nas/message"
	ngap_message "github.com/free5gc/ngap/message"
	"github.com/free5gc/openapi"
	related "github.com/free5gc/openapi/mediatype/multipart"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/fsm"
	"github.com/free5gc/util/idgenerator"
)

func exceptionalTransfer(t *testing.T, f *subscriptionFixture, ueID string, payload []byte, ppi int32, skip bool,
) (int, http.Header, []byte) {
	t.Helper()
	model := models.N1N2MessageTransferRequestBody{
		JsonData: &models.Amf_Comm_N1N2MessageTransferReqData{
			Ppi: ppi, SkipInd: skip,
			N1MessageContainer: &models.Amf_Comm_N1MessageContainer{
				N1MessageClass:   models.Amf_Comm_N1MessageClass_UPDP,
				N1MessageContent: &models.RefToBinaryData{ContentId: "updp"},
			},
		},
		BinaryDataN1Message: &related.RelatedContent{ContentID: "updp", Content: payload},
	}
	ct, raw, err := openapi.Serialize(model, "multipart/related")
	require.NoError(t, err)
	return transferRawHTTP(t, f, transferCollection(f, "", ueID), ct, raw)
}

// HandleNAS and its notifier are synchronous. Drain only after its worker has
// returned, so an empty channel is evidence of no notification, without a sleep.
func exceptionalNotifications(t *testing.T, ch <-chan updpNotification, want map[string]string, payload []byte) {
	t.Helper()
	got := make(map[string]int)
	for {
		select {
		case n := <-ch:
			require.NoError(t, n.err)
			id, ok := want[n.path]
			require.True(t, ok, "unexpected recipient %q", n.path)
			require.Equal(t, id, n.metadata.N1NotifySubscriptionId)
			require.NotNil(t, n.metadata.N1MessageContainer)
			require.Equal(t, models.Amf_Comm_N1MessageClass_UPDP, n.metadata.N1MessageContainer.N1MessageClass)
			require.Equal(t, payload, n.payload)
			require.Equal(t, 2, n.proto)
			got[n.path]++
		default:
			require.Len(t, got, len(want))
			for path := range want {
				require.Equal(t, 1, got[path], path)
			}
			return
		}
	}
}

func TestUPDPExceptionalSubscriptions(t *testing.T) {
	for _, cfg := range []struct {
		name string
		ursp *factory.Ursp
	}{
		{"omitted", nil}, {"disabled", &factory.Ursp{Enabled: false}},
	} {
		t.Run(cfg.name, func(t *testing.T) {
			f := newSubscriptionFixture(t, "", cfg.ursp)
			ue, _ := transferUE(t, f, "imsi-208930000009101", true)
			other, _ := transferUE(t, f, "imsi-208930000009102", true)
			ue.N1N2MessageSubscribeIDGenerator = idgenerator.NewGenerator(1, 8)
			security, otherSecurity := updpSecurity(ue), updpSecurity(other)
			notifications := make(chan updpNotification, 16)
			cb, stop := transferFailureServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := readUPDPNotification(r)
				select {
				case notifications <- n:
				case <-r.Context().Done():
				case <-time.After(subscriptionTestTimeout):
					t.Error("notification channel blocked")
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			subscribe := func(target *amf_context.AmfUe, path string, class models.Amf_Comm_N1MessageClass) (string, string) {
				return subscribeHTTP(t, f, "", target.Supi, models.Amf_Comm_UeN1N2InfoSubscriptionCreateData{
					N1MessageClass: class, N1NotifyCallbackUri: cb.URL + path,
				})
			}
			send := func(target *amf_context.AmfUe, sec *nas_message.SecCtx, payload []byte, want map[string]string) {
				t.Helper()
				sentCount := sec.UplinkCount.Get()
				updpHandleNAS(t, target, updpUL(t, sec, payload, nas_message.SecHdrTypeIntegrityProtectedAndCiphered), stop)
				after, _ := target.NASCounts()
				require.Equal(t, sentCount, after.Get())
				exceptionalNotifications(t, notifications, want, payload)
			}
			send(ue, security, updpPayloads[0], nil) // no subscriptions at all
			subscribe(ue, "/lpp", models.Amf_Comm_N1MessageClass_LPP)
			otherID, _ := subscribe(other, "/other", models.Amf_Comm_N1MessageClass_UPDP)
			send(ue, security, updpPayloads[1], nil) // neither LPP nor the other UE is eligible
			first, location := subscribe(ue, "/first", models.Amf_Comm_N1MessageClass_UPDP)
			send(ue, security, updpPayloads[0], map[string]string{"/first": first})
			second, secondLocation := subscribe(ue, "/second", models.Amf_Comm_N1MessageClass_UPDP)
			send(ue, security, updpPayloads[1], map[string]string{"/first": first, "/second": second})
			code, _, body := subscriptionRequest(t, f.server.Client(), http.MethodDelete, location, nil)
			require.Equal(t, http.StatusNoContent, code, string(body))
			send(ue, security, updpPayloads[0], map[string]string{"/second": second})
			send(other, otherSecurity, updpPayloads[1], map[string]string{"/other": otherID})
			code, _, body = subscriptionRequest(t, f.server.Client(), http.MethodDelete, secondLocation, nil)
			require.Equal(t, http.StatusNoContent, code, string(body))
			send(ue, security, updpPayloads[1], nil)
		})
	}
}

func TestUPDPExceptionalDownlinkRejections(t *testing.T) {
	for _, name := range []string{
		"registration", "handover", "detached RAN", "unknown UE", "deregistered idle", "context setup idle",
	} {
		t.Run(name, func(t *testing.T) {
			f := newSubscriptionFixture(t, "", nil)
			connected := name != "deregistered idle" && name != "context setup idle"
			ue, conn := transferUE(t, f, "imsi-208930000009103", connected)
			updpSecurity(ue)
			ueID := ue.Supi
			status, cause := http.StatusConflict, "TEMPORARY_REJECT_REGISTRATION_ONGOING"
			switch name {
			case "registration":
				ue.SetOnGoing(models.AccessType_3_GPP_ACCESS, &amf_context.OnGoing{
					Procedure: amf_context.OnGoingProcedureRegistration,
				})
			case "handover":
				ue.SetOnGoing(models.AccessType_3_GPP_ACCESS, &amf_context.OnGoing{
					Procedure: amf_context.OnGoingProcedureN2Handover,
				})
				cause = "TEMPORARY_REJECT_HANDOVER_ONGOING"
			case "detached RAN":
				ue.GetRanUe(models.AccessType_3_GPP_ACCESS).DetachAmfUe()
			case "unknown UE":
				ueID = "imsi-unknown"
				status = http.StatusNotFound
				cause = "CONTEXT_NOT_FOUND"
			case "deregistered idle":
				ue.State[models.AccessType_3_GPP_ACCESS].Set(amf_context.Deregistered)
				status = http.StatusGatewayTimeout
				cause = "UE_NOT_REACHABLE"
			case "context setup idle":
				ue.State[models.AccessType_3_GPP_ACCESS].Set(amf_context.ContextSetup)
				status = http.StatusGatewayTimeout
				cause = "UE_NOT_REACHABLE"
			}
			before, dlBefore := ue.NASCounts()
			code, headers, body := exceptionalTransfer(t, f, ueID, updpPayloads[0], 0, false)
			require.Equal(t, status, code, string(body))
			require.Empty(t, headers.Get("Location"))
			if status == http.StatusNotFound {
				require.Equal(t, "application/problem+json", headers.Get("Content-Type"))
				var problem models.ProblemDetails
				require.NoError(t, json.Unmarshal(body, &problem))
				require.Equal(t, cause, problem.Cause)
				require.EqualValues(t, status, problem.Status)
			} else {
				var problem models.Amf_Comm_N1N2MessageTransferError
				require.NoError(t, json.Unmarshal(body, &problem))
				require.NotNil(t, problem.Error)
				require.Equal(t, cause, problem.Error.Cause)
				require.EqualValues(t, status, problem.Error.Status)
			}
			require.Empty(t, conn.MsgList)
			require.Nil(t, ue.N1N2Message)
			after, dlAfter := ue.NASCounts()
			require.Equal(t, before, after)
			require.Equal(t, dlBefore, dlAfter)
			id, err := ue.N1N2MessageIDGenerator.Allocate()
			require.NoError(t, err)
			require.EqualValues(t, 1, id, "rejection must not consume a message ID")
		})
	}
}

func TestUPDPExceptionalUplinkBeforeRegistered(t *testing.T) {
	for _, state := range []fsm.StateType{
		amf_context.Deregistered, amf_context.ContextSetup, amf_context.Authentication, amf_context.SecurityMode,
	} {
		t.Run(string(state), func(t *testing.T) {
			f := newSubscriptionFixture(t, "", nil)
			ue, _ := transferUE(t, f, "imsi-208930000009104", true)
			sec := updpSecurity(ue)
			notifications := make(chan updpNotification, 4)
			cb, stop := transferFailureServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				select {
				case notifications <- readUPDPNotification(r):
				case <-r.Context().Done():
				case <-time.After(subscriptionTestTimeout):
					t.Error("callback blocked")
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			id, _ := subscribeHTTP(t, f, "", ue.Supi, models.Amf_Comm_UeN1N2InfoSubscriptionCreateData{
				N1MessageClass: models.Amf_Comm_N1MessageClass_UPDP, N1NotifyCallbackUri: cb.URL + "/updp",
			})
			ue.State[models.AccessType_3_GPP_ACCESS].Set(state)
			sec.UplinkCount.Set(0, 10)
			updpHandleNAS(t, ue, updpUL(t, sec, updpPayloads[0], nas_message.SecHdrTypeIntegrityProtectedAndCiphered), stop)
			exceptionalNotifications(t, notifications, nil, nil)
			ul, _ := ue.NASCounts()
			require.EqualValues(t, 10, ul.Get(), "valid security is accepted before the GMM state rejects dispatch")
			require.True(t, ue.State[models.AccessType_3_GPP_ACCESS].Is(state))
			ue.State[models.AccessType_3_GPP_ACCESS].Set(amf_context.Registered)
			updpHandleNAS(t, ue, updpUL(t, sec, updpPayloads[1], nas_message.SecHdrTypeIntegrityProtectedAndCiphered), stop)
			exceptionalNotifications(t, notifications, map[string]string{"/updp": id}, updpPayloads[1])
		})
	}
}

func exceptionalIdle(t *testing.T, f *subscriptionFixture) {
	t.Helper()
	paging, update := f.self.T3513Cfg, f.self.T3555Cfg
	f.self.T3513Cfg.Enable = false
	f.self.T3555Cfg.Enable = false
	t.Cleanup(func() { f.self.T3513Cfg = paging; f.self.T3555Cfg = update })
}

func TestUPDPExceptionalPagingConflicts(t *testing.T) {
	for _, ppi := range []int32{0, 2, 3, 5} {
		t.Run(strconv.FormatInt(int64(ppi), 10), func(t *testing.T) {
			f := newSubscriptionFixture(t, "", nil)
			exceptionalIdle(t, f)
			ue, conn := transferUE(t, f, "imsi-208930000009105", false)
			ue.N1N2MessageIDGenerator = idgenerator.NewGenerator(1, 2)
			updpSecurity(ue)
			code, headers, body := exceptionalTransfer(t, f, ue.Supi, updpPayloads[0], 3, false)
			require.Equal(t, http.StatusAccepted, code, string(body))
			first := ue.N1N2Message
			require.NotNil(t, first)
			require.Equal(t, headers.Get("Location"), first.ResourceUri)
			require.Len(t, conn.MsgList, 1)
			message, err := ngap_message.Parse(conn.MsgList[0])
			require.NoError(t, err)
			paging, ok := message.(*ngap_message.Paging)
			require.True(t, ok)
			require.NotNil(t, paging.PagingPriority)
			require.EqualValues(t, 3, paging.PagingPriority.Value)
			code, replacementHeaders, body := exceptionalTransfer(t, f, ue.Supi, updpPayloads[1], ppi, false)
			if ppi == 2 {
				require.Equal(t, http.StatusAccepted, code, string(body))
				require.NotSame(t, first, ue.N1N2Message)
				require.Equal(t, updpPayloads[1], ue.N1N2Message.Request.BinaryDataN1Message.Content)
				require.Equal(t, transferCollection(f, "", ue.Supi)+"/2", replacementHeaders.Get("Location"))
				require.Equal(t, replacementHeaders.Get("Location"), ue.N1N2Message.ResourceUri)
				require.EqualValues(t, 2, ue.OnGoing(models.AccessType_3_GPP_ACCESS).Ppi)
				require.Len(t, conn.MsgList, 2)
				replacement, replacementErr := ngap_message.Parse(conn.MsgList[1])
				require.NoError(t, replacementErr)
				page, isPaging := replacement.(*ngap_message.Paging)
				require.True(t, isPaging)
				require.NotNil(t, page.PagingPriority)
				require.EqualValues(t, 2, page.PagingPriority.Value)
				code, _, body = subscriptionRequest(t, f.server.Client(), http.MethodGet, first.ResourceUri, nil)
				require.Equal(t, http.StatusNotFound, code, string(body))
				code, _, body = subscriptionRequest(t, f.server.Client(), http.MethodGet, replacementHeaders.Get("Location"), nil)
				require.Equal(t, http.StatusOK, code, string(body))
				require.JSONEq(t, `"ATTEMPTING_TO_REACH_UE"`, string(body))
				return
			}
			require.Equal(t, http.StatusConflict, code, string(body))
			var problem models.Amf_Comm_N1N2MessageTransferError
			require.NoError(t, json.Unmarshal(body, &problem))
			require.NotNil(t, problem.Error)
			require.Equal(t, "HIGHER_PRIORITY_REQUEST_ONGOING", problem.Error.Cause)
			require.Same(t, first, ue.N1N2Message)
			require.Equal(t, updpPayloads[0], first.Request.BinaryDataN1Message.Content)
			require.Len(t, conn.MsgList, 1)
			require.EqualValues(t, 3, ue.OnGoing(models.AccessType_3_GPP_ACCESS).Ppi)
			id, err := ue.N1N2MessageIDGenerator.Allocate()
			require.NoError(t, err)
			require.EqualValues(t, 2, id)
		})
	}
}

func TestUPDPExceptionalSkipPaging(t *testing.T) {
	f := newSubscriptionFixture(t, "", &factory.Ursp{Enabled: false})
	exceptionalIdle(t, f)
	ue, conn := transferUE(t, f, "imsi-208930000009106", false)
	updpSecurity(ue)
	code, headers, body := exceptionalTransfer(t, f, ue.Supi, updpPayloads[0], 0, true)
	require.Equal(t, http.StatusOK, code, string(body))
	var result models.Amf_Comm_N1N2MessageTransferRspData
	require.NoError(t, json.Unmarshal(body, &result))
	require.Equal(t, models.Amf_Comm_N1N2MessageTransferCause_N1_MSG_NOT_TRANSFERRED, result.Cause)
	require.Empty(t, headers.Get("Location"))
	require.Nil(t, ue.N1N2Message)
	require.Empty(t, conn.MsgList)
	require.Equal(t, amf_context.OnGoingProcedureNothing, ue.OnGoing(models.AccessType_3_GPP_ACCESS).Procedure)
	_, dl := ue.NASCounts()
	require.Zero(t, dl.Get())
}

func TestUPDPExceptionalPagingServiceRequest(t *testing.T) {
	for _, cfg := range []struct {
		name string
		ursp *factory.Ursp
	}{
		{"omitted", nil}, {"disabled", &factory.Ursp{Enabled: false}},
	} {
		t.Run(cfg.name, func(t *testing.T) {
			f := newSubscriptionFixture(t, "", cfg.ursp)
			exceptionalIdle(t, f)
			ue, conn := transferUE(t, f, "imsi-208930000009107", false)
			sec := updpSecurity(ue)
			ue.DLCount.Set(0, 255)
			sec.DownlinkCount.Set(0, 254)
			sec.DownlinkCount.MarkAccepted()
			code, headers, body := exceptionalTransfer(t, f, ue.Supi, updpPayloads[0], 0, false)
			require.Equal(t, http.StatusAccepted, code, string(body))
			var result models.Amf_Comm_N1N2MessageTransferRspData
			require.NoError(t, json.Unmarshal(body, &result))
			require.Equal(t, models.Amf_Comm_N1N2MessageTransferCause_ATTEMPTING_TO_REACH_UE, result.Cause)
			require.NotNil(t, ue.N1N2Message)
			require.Equal(t, updpPayloads[0], ue.N1N2Message.Request.BinaryDataN1Message.Content)
			location := headers.Get("Location")
			require.Equal(t, transferCollection(f, "", ue.Supi)+"/1", location)
			code, _, body = subscriptionRequest(t, f.server.Client(), http.MethodGet, location, nil)
			require.Equal(t, http.StatusOK, code, string(body))
			require.JSONEq(t, `"ATTEMPTING_TO_REACH_UE"`, string(body))
			require.Len(t, conn.MsgList, 1)
			page, err := ngap_message.Parse(conn.MsgList[0])
			require.NoError(t, err)
			_, ok := page.(*ngap_message.Paging)
			require.True(t, ok)

			// Model the RAN connection binding preceding HandleNAS, without bypassing
			// Service Request security, GMM dispatch or pending-message processing.
			stored, ok := f.self.AmfRanPool.Load(conn)
			require.True(t, ok)
			ran := stored.(*amf_context.AmfRan)
			tai := ue.RegistrationArea[models.AccessType_3_GPP_ACCESS][0]
			support := f.self.SupportTaiLists
			f.self.SupportTaiLists = []models.Tai{tai}
			t.Cleanup(func() { f.self.SupportTaiLists = support })
			ranUE := &amf_context.RanUe{
				Ran: ran, RanUeNgapId: 1, AmfUeNgapId: 1, Tai: tai, Log: logger.NgapLog,
			}
			ue.AttachRanUe(ranUE)
			sec.UplinkCount.Set(0, 10)
			var tmsi [4]byte
			binary.BigEndian.PutUint32(tmsi[:], uint32(ue.GetTmsi()))
			pdu, err := nas_message.Marshal(&nas_message.SvcReq{
				Ngksi:   &ie.NASKeySetId{Tsc: ie.SecCtxTypeNative, Ksi: 1},
				SvcType: &ie.SvcType{Value: ie.SvcType_MobileTermSvc},
				TMSI5GS: &ie.MobileId5GS{TypeOfId: ie.IdType_5GS_TMSI, TMSI5G: tmsi},
			}, sec, nas_message.SecHdrTypeIntegrityProtected)
			require.NoError(t, err)
			done := make(chan struct{})
			go func() { defer close(done); nas.HandleNAS(ranUE, ngap_message.ProcedureCodeInitialUEMessage, pdu, true) }()
			t.Cleanup(func() {
				select {
				case <-done:
				case <-time.After(subscriptionTestTimeout):
					t.Error("Service Request worker did not finish")
				}
			})
			select {
			case <-done:
			case <-t.Context().Done():
				t.Fatal("test canceled")
			case <-time.After(subscriptionTestTimeout):
				t.Fatal("Service Request timed out")
			}
			require.False(t, ue.MacFailed)
			ul, dl := ue.NASCounts()
			require.EqualValues(t, 10, ul.Get())
			require.Nil(t, ue.N1N2Message, "successful Service Request must clear pending payload")
			require.Equal(t, amf_context.OnGoingProcedureNothing, ue.OnGoing(models.AccessType_3_GPP_ACCESS).Procedure)
			require.Nil(t, ue.T3513)
			var types []nas_message.MsgType
			for index, wire := range conn.MsgList[1:] {
				ngap, parseErr := ngap_message.Parse(wire)
				require.NoError(t, parseErr)
				downlink, isDownlink := ngap.(*ngap_message.DownlinkNASTransport)
				require.True(t, isDownlink, "NGAP type %T", ngap)
				encrypted := []byte(downlink.NASPDU.Value)
				require.Equal(t, nas_message.SecHdrTypeIntegrityProtectedAndCiphered, nas_message.GetSecHdrType(encrypted))
				count := uint32(255 + index)
				verifier := sec.Clone()
				verifier.DownlinkCount.Set(uint16(count>>8), byte(count))
				mac, macErr := verifier.NASMacCalculate(nas_message.DirectionDownlink, encrypted[6:])
				require.NoError(t, macErr)
				require.Equal(t, mac, encrypted[2:6])
				msg, decodeErr := nas_message.Parse(encrypted, sec)
				require.NoError(t, decodeErr)
				types = append(types, msg.MsgType())
				if transport, isTransport := msg.(*nas_message.DLNASTransport); isTransport {
					require.EqualValues(t, 0x05, transport.PayloadCntrType.Value)
					require.Equal(t, updpPayloads[0], transport.PayloadCntr.Contents)
				}
			}
			require.Equal(t, []nas_message.MsgType{
				nas_message.MsgTypeSvcAccept, nas_message.MsgTypeDLNASTransport, nas_message.MsgTypeCfgUpdateCmd,
			}, types)
			require.EqualValues(t, 258, dl.Get())
			code, _, body = subscriptionRequest(t, f.server.Client(), http.MethodGet, location, nil)
			require.Equal(t, http.StatusNotFound, code, string(body))
		})
	}
}
