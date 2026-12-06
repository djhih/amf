package sbi

import (
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/nas"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	nas_message "github.com/free5gc/nas/message"
	ngap_message "github.com/free5gc/ngap/message"
	"github.com/free5gc/openapi"
	related "github.com/free5gc/openapi/mediatype/multipart"
	"github.com/free5gc/openapi/models"
)

// Opaque protocol bytes, deliberately including zero, non-ASCII and MIME-like data.
var updpPayloads = [][]byte{{0, 0xff, 0x7e, 1, 0x05}, []byte("\x01\x00\xfe\r\n--UPDP\x80")}

func updpSecurity(ue *amf_context.AmfUe) *nas_message.SecCtx {
	ue.SecurityContextAvailable = true
	ue.NgKsi = models.Amf_Comm_NgKsi{Tsc: models.Amf_Comm_ScType_NATIVE, Ksi: 1}
	ue.CipheringAlg = uint8(nas_message.AlgCiphering128NEA2)
	ue.IntegrityAlg = uint8(nas_message.AlgIntegrity128NIA2)
	ue.KnasEnc = [16]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	ue.KnasInt = [16]byte{15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0}
	return nas_message.NewSecCtx(nas_message.UESide, nas_message.Bearer3GPP,
		nas_message.AlgCiphering128NEA2, nas_message.AlgIntegrity128NIA2, ue.KnasEnc[:], ue.KnasInt[:])
}

func TestUPDPSecureDownlink(t *testing.T) {
	for _, config := range []struct {
		name string
		ursp *factory.Ursp
	}{
		{"omitted", nil}, {"disabled", &factory.Ursp{Enabled: false}},
	} {
		t.Run(config.name, func(t *testing.T) {
			f := newSubscriptionFixture(t, "", config.ursp)
			ue, conn := transferUE(t, f, "imsi-208930000009001", true)
			security := updpSecurity(ue)
			// Cross the sequence-number rollover to also verify overflow, not just SQN.
			ue.DLCount.Set(0, 255)
			security.DownlinkCount.Set(0, 254)
			security.DownlinkCount.MarkAccepted()
			var saved [][]byte
			for index, payload := range updpPayloads {
				request := models.N1N2MessageTransferRequestBody{
					JsonData: &models.Amf_Comm_N1N2MessageTransferReqData{
						N1MessageContainer: &models.Amf_Comm_N1MessageContainer{
							N1MessageClass:   models.Amf_Comm_N1MessageClass_UPDP,
							N1MessageContent: &models.RefToBinaryData{ContentId: "updp"},
						},
					},
					BinaryDataN1Message: &related.RelatedContent{ContentID: "updp", Content: payload},
				}
				ct, raw, err := openapi.Serialize(request, "multipart/related")
				require.NoError(t, err)
				code, _, body := transferRawHTTP(t, f, transferCollection(f, "", ue.Supi), ct, raw)
				require.Equal(t, http.StatusOK, code, string(body))
				require.Len(t, conn.MsgList, index+1)
				ngap, err := ngap_message.Parse(conn.MsgList[index])
				require.NoError(t, err)
				downlink, ok := ngap.(*ngap_message.DownlinkNASTransport)
				require.True(t, ok, "NGAP type %T", ngap)
				pdu := []byte(downlink.NASPDU.Value)
				require.Greater(t, len(pdu), int(nas_message.SecHdrLen))
				require.Equal(t, nas_message.SecHdrTypeIntegrityProtectedAndCiphered, nas_message.GetSecHdrType(pdu))
				count := uint32(255 + index)
				require.Equal(t, byte(count), pdu[6])
				// Explicit direction/count MAC and AES checks, independent of UE Parse's counter estimation.
				verifier := security.Clone()
				verifier.DownlinkCount.Set(uint16(count>>8), byte(count))
				mac, err := verifier.NASMacCalculate(nas_message.DirectionDownlink, pdu[6:])
				require.NoError(t, err)
				require.Equal(t, mac, pdu[2:6])
				plain, err := verifier.NASEncrypt(nas_message.DirectionDownlink, pdu[7:])
				require.NoError(t, err)
				require.NotEqual(t, plain, pdu[7:], "NEA2 must encrypt the NAS message")
				decoded, err := nas_message.Parse(pdu, security)
				require.NoError(t, err, "UE-side MAC verification and decryption")
				transport, ok := decoded.(*nas_message.DLNASTransport)
				require.True(t, ok, "NAS type %T", decoded)
				require.EqualValues(t, 0x05, transport.PayloadCntrType.Value)
				require.Equal(t, payload, transport.PayloadCntr.Contents)
				independent, err := nas_message.Parse(plain, nil)
				require.NoError(t, err)
				require.Equal(t, payload, independent.(*nas_message.DLNASTransport).PayloadCntr.Contents)
				_, dl := ue.NASCounts()
				require.Equal(t, count+1, dl.Get())
				require.Equal(t, count, security.DownlinkCount.Get())
				saved = append(saved, append([]byte(nil), conn.MsgList[index]...))
			}
			require.Equal(t, saved[0], conn.MsgList[0], "second transfer must not overwrite first SCTP write")
			require.NotEqual(t, saved[0], saved[1])
		})
	}
}

type updpNotification struct {
	method, media   string
	path            string
	proto           int
	metadata        models.Amf_Comm_N1MessageNotification
	id, binaryMedia string
	payload         []byte
	err             error
}

// Decode MIME independently of the SDK decoder: verify the actual wire reference,
// media types, part count and binary payload received by the PCF.
func readUPDPNotification(r *http.Request) (result updpNotification) {
	result.method = r.Method
	result.path, result.proto = r.URL.Path, r.ProtoMajor
	var params map[string]string
	result.media, params, result.err = mime.ParseMediaType(r.Header.Get("Content-Type"))
	if result.err != nil {
		return result
	}
	reader := multipart.NewReader(io.LimitReader(r.Body, 128<<10), params["boundary"])
	for index := 0; ; index++ {
		part, err := reader.NextPart()
		if err == io.EOF {
			if index != 2 {
				result.err = io.ErrUnexpectedEOF
			}
			break
		}
		if err != nil {
			result.err = err
			return result
		}
		data, err := io.ReadAll(part)
		if err != nil {
			result.err = err
			return result
		}
		media, _, err := mime.ParseMediaType(part.Header.Get("Content-Type"))
		if err != nil {
			result.err = err
			return result
		}
		if index == 0 && media == "application/json" {
			result.err = json.Unmarshal(data, &result.metadata)
			if result.err != nil {
				return result
			}
		} else if index == 1 {
			result.id = strings.Trim(part.Header.Get("Content-ID"), "<>")
			result.binaryMedia = media
			result.payload = data
		} else {
			result.err = io.ErrUnexpectedEOF
			return result
		}
	}
	return result
}

// HandleNAS is synchronous through the production FSM and HTTP notifier. Bound
// the whole call and close hijacked h2c sockets before waiting for worker exit.
func updpHandleNAS(t *testing.T, ue *amf_context.AmfUe, pdu []byte, stop func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		nas.HandleNAS(ue.RanUe[models.AccessType_3_GPP_ACCESS],
			ngap_message.ProcedureCodeUplinkNASTransport, pdu, false)
	}()
	t.Cleanup(func() {
		stop()
		select {
		case <-done:
		case <-time.After(subscriptionTestTimeout):
			t.Error("NAS worker did not stop")
		}
	})
	select {
	case <-done:
	case <-t.Context().Done():
		t.Fatal("test canceled during NAS processing")
	case <-time.After(subscriptionTestTimeout):
		t.Fatal("NAS processing timed out")
	}
}

func updpUL(t *testing.T, security *nas_message.SecCtx, payload []byte, header nas_message.SecHdrType) []byte {
	t.Helper()
	pdu, err := nas_message.Marshal(&nas_message.ULNASTransport{
		PayloadCntrType: &ie.PayloadCntrType{Value: ie.PayloadCntrType_UEPolicy},
		PayloadCntr:     &ie.PayloadCntr{Contents: payload},
	}, security, header)
	require.NoError(t, err)
	return pdu
}

func TestUPDPSecureUplink(t *testing.T) {
	for _, config := range []struct {
		name string
		ursp *factory.Ursp
	}{
		{"omitted", nil}, {"disabled", &factory.Ursp{Enabled: false}},
	} {
		t.Run(config.name, func(t *testing.T) {
			f := newSubscriptionFixture(t, "", config.ursp)
			ue, _ := transferUE(t, f, "imsi-208930000009002", true)
			security := updpSecurity(ue)
			ue.ULCount.Set(0, 254)
			ue.ULCount.MarkAccepted()
			security.UplinkCount.Set(0, 255)
			notifications := make(chan updpNotification, 4)
			cb, stop := transferFailureServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				notification := readUPDPNotification(r)
				select {
				case notifications <- notification:
				case <-r.Context().Done():
				case <-time.After(subscriptionTestTimeout):
					t.Error("notification channel blocked")
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			id, _ := subscribeHTTP(t, f, "", ue.Supi, models.Amf_Comm_UeN1N2InfoSubscriptionCreateData{
				N1MessageClass: models.Amf_Comm_N1MessageClass_UPDP, N1NotifyCallbackUri: cb.URL + "/notify",
			})
			for index, payload := range updpPayloads {
				pdu := updpUL(t, security, payload, nas_message.SecHdrTypeIntegrityProtectedAndCiphered)
				updpHandleNAS(t, ue, pdu, stop)
				select {
				case notification := <-notifications:
					require.NoError(t, notification.err)
					require.Equal(t, http.MethodPost, notification.method)
					require.Equal(t, "/notify", notification.path)
					require.Equal(t, 2, notification.proto, "PCF callback must traverse real h2c")
					require.Equal(t, "multipart/related", notification.media)
					require.Equal(t, id, notification.metadata.N1NotifySubscriptionId)
					require.NotNil(t, notification.metadata.N1MessageContainer)
					container := notification.metadata.N1MessageContainer
					require.Equal(t, models.Amf_Comm_N1MessageClass_UPDP, container.N1MessageClass)
					require.NotNil(t, container.N1MessageContent)
					require.NotEmpty(t, notification.id)
					require.Equal(t, container.N1MessageContent.ContentId, notification.id)
					require.Equal(t, "application/vnd.3gpp.5gnas", notification.binaryMedia)
					require.Equal(t, payload, notification.payload)
				default:
					t.Fatal("synchronous NAS handler returned without notification")
				}
				ul, _ := ue.NASCounts()
				require.EqualValues(t, 255+index, ul.Get())
				require.False(t, ue.MacFailed)
			}
		})
	}
}

func TestUPDPSecureUplinkRejectsInvalidSecurity(t *testing.T) {
	for _, name := range []string{"bad MAC", "replay", "plain", "invalid header", "missing context"} {
		t.Run(name, func(t *testing.T) {
			f := newSubscriptionFixture(t, "", nil)
			ue, _ := transferUE(t, f, "imsi-208930000009003", true)
			security := updpSecurity(ue)
			ue.ULCount.Set(0, 9)
			ue.ULCount.MarkAccepted()
			security.UplinkCount.Set(0, 10)
			notifications := make(chan updpNotification, 4)
			cb, stop := transferFailureServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				notification := readUPDPNotification(r)
				select {
				case notifications <- notification:
				case <-r.Context().Done():
				case <-time.After(subscriptionTestTimeout):
					t.Error("notification channel blocked")
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			subscribeHTTP(t, f, "", ue.Supi, models.Amf_Comm_UeN1N2InfoSubscriptionCreateData{
				N1MessageClass: models.Amf_Comm_N1MessageClass_UPDP, N1NotifyCallbackUri: cb.URL + "/notify",
			})
			pdu := updpUL(t, security, updpPayloads[0], nas_message.SecHdrTypeIntegrityProtectedAndCiphered)
			expected := uint32(9)
			switch name {
			case "bad MAC":
				pdu[2] ^= 0x80
			case "replay":
				updpHandleNAS(t, ue, append([]byte(nil), pdu...), stop)
				select {
				case n := <-notifications:
					require.NoError(t, n.err)
					require.Equal(t, updpPayloads[0], n.payload)
				default:
					t.Fatal("first valid message was not delivered")
				}
				expected = 10
			case "plain":
				pdu = updpUL(t, nil, updpPayloads[0], nas_message.SecHdrTypePlainNas)
			case "invalid header":
				pdu[1] = 0x0f
			case "missing context":
				ue.SecurityContextAvailable = false
			}
			updpHandleNAS(t, ue, pdu, stop)
			select {
			case <-notifications:
				t.Fatal("invalid security triggered PCF notification")
			default:
			}
			ul, _ := ue.NASCounts()
			require.Equal(t, expected, ul.Get(), "rejected packet must not advance UL COUNT")
			// Prove rejection did not poison the next valid exchange.
			ue.SecurityContextAvailable = true
			security.UplinkCount.Set(0, byte(expected+1))
			updpHandleNAS(t, ue, updpUL(t, security, updpPayloads[1], nas_message.SecHdrTypeIntegrityProtectedAndCiphered), stop)
			select {
			case n := <-notifications:
				require.NoError(t, n.err)
				require.Equal(t, updpPayloads[1], n.payload)
			default:
				t.Fatal("valid message after rejection was not delivered")
			}
			ul, _ = ue.NASCounts()
			require.Equal(t, expected+1, ul.Get())
			require.False(t, ue.MacFailed)
		})
	}
}
