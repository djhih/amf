package sbi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/logger"
	ngaptesting "github.com/free5gc/amf/internal/ngap/testing"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/idgenerator"
)

type transferPart struct {
	media, id string
	data      []byte
}

// Independent MIME wire fixture: do not use SDK serialization to test decoding.
func transferHTTP(t *testing.T, f *subscriptionFixture, uri string, data any, parts ...transferPart,
) (int, http.Header, []byte) {
	t.Helper()
	var wire bytes.Buffer
	writer := multipart.NewWriter(&wire)
	jsonData, err := json.Marshal(data)
	require.NoError(t, err)
	all := append([]transferPart{{media: "application/json; charset=utf-8", data: jsonData}}, parts...)
	for _, part := range all {
		header := textproto.MIMEHeader{"Content-Type": {part.media}}
		if part.id != "" {
			header.Set("Content-ID", part.id)
		}
		out, createErr := writer.CreatePart(header)
		require.NoError(t, createErr)
		_, err = out.Write(part.data)
		require.NoError(t, err)
	}
	require.NoError(t, writer.Close())
	return transferRawHTTP(t, f, uri, "multipart/related; boundary="+writer.Boundary(), wire.Bytes())
}

func transferRawHTTP(t *testing.T, f *subscriptionFixture, uri, contentType string,
	raw []byte,
) (int, http.Header, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), subscriptionTestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uri, bytes.NewReader(raw))
	require.NoError(t, err)
	req.Header.Set("Content-Type", contentType)
	req.Host = "untrusted.invalid"
	req.Header.Set("Forwarded", "host=attacker.invalid;proto=https")
	response, err := f.server.Client().Do(req)
	require.NoError(t, err)
	defer func() { require.NoError(t, response.Body.Close()) }()
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	return response.StatusCode, response.Header, body
}

func transferJSON(n1, n2 bool) map[string]any {
	data := map[string]any{}
	if n1 {
		data["n1MessageContainer"] = map[string]any{
			"n1MessageClass": "UPDP", "n1MessageContent": map[string]any{"contentId": "n1"},
		}
	}
	if n2 {
		data["pduSessionId"] = 1
		data["n2InfoContainer"] = map[string]any{"n2InformationClass": "SM", "smInfo": map[string]any{
			"pduSessionId": 1, "sNssai": map[string]any{"sst": 1, "sd": "010203"},
			"n2InfoContent": map[string]any{"ngapIeType": "PDU_RES_SETUP_REQ", "ngapData": map[string]any{"contentId": "n2"}},
		}}
	}
	return data
}

func transferUE(t *testing.T, f *subscriptionFixture, supi string, connected bool,
) (*amf_context.AmfUe, *ngaptesting.SctpConnStub) {
	t.Helper()
	ue := f.ue(t, supi, 1)
	ue.N1N2MessageIDGenerator = idgenerator.NewGenerator(1, 1)
	ue.State[models.AccessType_3_GPP_ACCESS].Set(amf_context.Registered)
	tai := models.Tai{PlmnId: &models.PlmnId{Mcc: "208", Mnc: "93"}, Tac: "000001"}
	ue.RegistrationArea[models.AccessType_3_GPP_ACCESS] = []models.Tai{tai}
	ue.SecurityContextAvailable = true // Null algorithms suffice for SBI boundary tests; security is Phase 3B.2.
	sm := amf_context.NewSmContext(1)
	sm.SetAccessType(models.AccessType_3_GPP_ACCESS)
	sm.SetSnssai(models.Snssai{Sst: 1, Sd: "010203"})
	ue.StoreSmContext(1, sm)
	conn := new(ngaptesting.SctpConnStub)
	ran := &amf_context.AmfRan{
		AnType: models.AccessType_3_GPP_ACCESS, Conn: conn, Log: logger.NgapLog,
		SupportedTAList: []amf_context.SupportedTAI{{Tai: tai}},
	}
	f.self.AmfRanPool.Store(conn, ran)
	t.Cleanup(func() { f.self.AmfRanPool.Delete(conn) })
	if connected {
		r := &amf_context.RanUe{Ran: ran, RanUeNgapId: 1, AmfUeNgapId: 1, InitialContextSetup: true, Log: logger.NgapLog}
		r.SetAmfUe(ue)
		ue.RanUe[models.AccessType_3_GPP_ACCESS] = r
		ue.AccessAndMobilitySubscriptionData = &models.Udm_SDM_AccessAndMobilitySubscriptionData{
			SubscribedUeAmbr: &models.AmbrRm{Uplink: "1 Gbps", Downlink: "1 Gbps"},
		}
	}
	return ue, conn
}

func transferCollection(f *subscriptionFixture, prefix, ueID string) string {
	return f.server.URL + prefix + factory.AmfCommResUriPrefix + "/ue-contexts/" + url.PathEscape(ueID) + "/n1-n2-messages"
}

func TestN1N2TransferRejectsInvalidMultipart(t *testing.T) {
	for _, connected := range []bool{false, true} {
		for _, tc := range []struct {
			name   string
			change func(map[string]any, *[]transferPart)
		}{
			{"mismatch", func(_ map[string]any, p *[]transferPart) { (*p)[0].id = "other" }},
			{"missing reference", func(d map[string]any, _ *[]transferPart) {
				delete(d["n1MessageContainer"].(map[string]any), "n1MessageContent")
			}},
			{"empty reference", func(d map[string]any, _ *[]transferPart) {
				d["n1MessageContainer"].(map[string]any)["n1MessageContent"] = map[string]any{"contentId": ""}
			}},
			{"invalid PDU session ID", func(d map[string]any, _ *[]transferPart) { d["pduSessionId"] = 256 }},
			{"negative PDU session ID", func(d map[string]any, _ *[]transferPart) { d["pduSessionId"] = -1 }},
			{"invalid paging indicator", func(d map[string]any, _ *[]transferPart) { d["ppi"] = 8 }},
			{"N2 missing reference", func(d map[string]any, p *[]transferPart) {
				n2 := transferJSON(false, true)["n2InfoContainer"].(map[string]any)
				delete(n2["smInfo"].(map[string]any)["n2InfoContent"].(map[string]any), "ngapData")
				d["n2InfoContainer"] = n2
				*p = append(*p, transferPart{"application/vnd.3gpp.ngap", "n2", []byte{0}})
			}},
			{"N2 mismatch", func(d map[string]any, p *[]transferPart) {
				d["n2InfoContainer"] = transferJSON(false, true)["n2InfoContainer"]
				*p = append(*p, transferPart{"application/vnd.3gpp.ngap", "wrong", []byte{0}})
			}},
			{"N2 missing SM", func(d map[string]any, _ *[]transferPart) {
				d["n2InfoContainer"] = map[string]any{"n2InformationClass": "SM"}
			}},
			{"missing binary", func(_ map[string]any, p *[]transferPart) { *p = nil }},
			{"empty payload", func(_ map[string]any, p *[]transferPart) { (*p)[0].data = nil }},
			{"oversize payload", func(_ map[string]any, p *[]transferPart) { (*p)[0].data = bytes.Repeat([]byte{1}, 65536) }},
			{"missing class", func(d map[string]any, _ *[]transferPart) {
				delete(d["n1MessageContainer"].(map[string]any), "n1MessageClass")
			}},
			{"missing container", func(d map[string]any, _ *[]transferPart) { delete(d, "n1MessageContainer") }},
			{"bad Content-ID", func(_ map[string]any, p *[]transferPart) { (*p)[0].id = "<n1" }},
			{"duplicate Content-ID", func(_ map[string]any, p *[]transferPart) { *p = append(*p, (*p)[0]) }},
			{"wrong media", func(_ map[string]any, p *[]transferPart) { (*p)[0].media = "application/vnd.3gpp.ngap" }},
			{"unreferenced binary", func(_ map[string]any, p *[]transferPart) {
				*p = append(*p, transferPart{"application/vnd.3gpp.ngap", "extra", []byte{1}})
			}},
			{"empty JSON", func(d map[string]any, _ *[]transferPart) {
				for k := range d {
					delete(d, k)
				}
			}},
		} {
			t.Run(tc.name+map[bool]string{true: "/connected", false: "/idle"}[connected], func(t *testing.T) {
				f := newSubscriptionFixture(t, "", nil)
				ue, conn := transferUE(t, f, "imsi-208930000008001", connected)
				data := transferJSON(true, false)
				parts := []transferPart{{"application/vnd.3gpp.5gnas", "<n1>", []byte{0, 1, 255}}}
				tc.change(data, &parts)
				status, headers, body := transferHTTP(t, f, transferCollection(f, "", ue.Supi), data, parts...)
				require.Equal(t, http.StatusBadRequest, status, string(body))
				require.Equal(t, "application/problem+json", headers.Get("Content-Type"))
				var problem models.ProblemDetails
				require.NoError(t, json.Unmarshal(body, &problem))
				require.EqualValues(t, status, problem.Status)
				require.Contains(t, []string{"INVALID_MSG_FORMAT", "MANDATORY_IE_MISSING"}, problem.Cause)
				ue.Lock.Lock()
				defer ue.Lock.Unlock()
				require.Nil(t, ue.N1N2Message)
				require.Empty(t, conn.MsgList, "no NAS or Paging")
				require.Equal(t, amf_context.OnGoingProcedureNothing, ue.OnGoing(models.AccessType_3_GPP_ACCESS).Procedure)
				id, err := ue.N1N2MessageIDGenerator.Allocate()
				require.NoError(t, err)
				require.EqualValues(t, 1, id, "invalid request must not consume ID")
			})
		}
	}
}

func TestN1N2TransferConnectedCompatibility(t *testing.T) {
	for _, tc := range []struct {
		name   string
		n1, n2 bool
		size   int
	}{
		{"N1", true, false, 3},
		{"N2", false, true, 0},
		{"N1+N2", true, true, 3},
		{"NAS maximum", true, false, 65535},
		{"NAS minimum", true, false, 1},
		{"NGAP over NAS limit", false, true, 65536},
		{"N1 with SM metadata", true, true, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSubscriptionFixture(t, "", &factory.Ursp{Enabled: false})
			ue, conn := transferUE(t, f, "imsi-208930000008002", true)
			var parts []transferPart
			if tc.n2 {
				size := 1
				if !tc.n1 && tc.size > 0 {
					size = tc.size
				}
				parts = append(parts, transferPart{"application/vnd.3gpp.ngap", "<n2>", make([]byte, size)})
			}
			if tc.n1 {
				parts = append(parts, transferPart{
					"application/vnd.3gpp.5gnas; charset=binary", "n1", bytes.Repeat([]byte{0xff}, tc.size),
				})
			}
			data := transferJSON(tc.n1, tc.n2)
			if tc.name == "N1 with SM metadata" {
				delete(data["n2InfoContainer"].(map[string]any)["smInfo"].(map[string]any), "n2InfoContent")
				parts = parts[1:] // no NGAP binary exists for metadata alone
			}
			status, _, body := transferHTTP(t, f, transferCollection(f, "", ue.Supi), data, parts...)
			require.Equal(t, http.StatusOK, status, string(body))
			require.NotEmpty(t, conn.MsgList)
			require.Nil(t, ue.N1N2Message)
		})
	}
}

func TestN1N2TransferPagingStatusAndFailureURI(t *testing.T) {
	for _, prefix := range []string{"", "/edge%20site"} {
		t.Run(prefix, func(t *testing.T) {
			f := newSubscriptionFixture(t, prefix, nil)
			previous := f.self.T3513Cfg
			f.self.T3513Cfg.Enable = false
			t.Cleanup(func() { f.self.T3513Cfg = previous })
			ue, conn := transferUE(t, f, "imsi-208930000008003%?# x", false)
			other, _ := transferUE(t, f, "imsi-208930000008004", false)
			notifications := make(chan models.Amf_Comm_N1N2MsgTxfrFailureNotification, 1)
			cb, stopCallback := transferFailureServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var notification models.Amf_Comm_N1N2MsgTxfrFailureNotification
				if err := json.NewDecoder(r.Body).Decode(&notification); err != nil {
					t.Errorf("invalid failure notification: %v", err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				notifications <- notification
				w.WriteHeader(http.StatusNoContent)
			}))
			data := transferJSON(true, false)
			data["n1n2FailureTxfNotifURI"] = cb.URL + "/failure"
			collection := transferCollection(f, prefix, ue.Supi)
			status, headers, body := transferHTTP(t, f, collection, data,
				transferPart{"application/vnd.3gpp.5gnas", "<n1>", []byte{0, 1, 255}})
			require.Equal(t, http.StatusAccepted, status, string(body))
			location := headers.Get("Location")
			require.Equal(t, collection+"/1", location)
			require.Equal(t, location, ue.N1N2Message.ResourceUri)
			require.Equal(t, []byte{0, 1, 255}, ue.N1N2Message.Request.BinaryDataN1Message.Content)
			require.NotEmpty(t, conn.MsgList, "paging must be sent")
			status, _, body = subscriptionRequest(t, f.server.Client(), http.MethodGet, location, nil)
			require.Equal(t, http.StatusOK, status, string(body))
			require.JSONEq(t, `"ATTEMPTING_TO_REACH_UE"`, string(body))
			for _, wrong := range []string{
				collection + "/2", collection + "/01", transferCollection(f, prefix, other.Supi) + "/1",
			} {
				status, _, body = subscriptionRequest(t, f.server.Client(), http.MethodGet, wrong, nil)
				require.Equal(t, http.StatusNotFound, status, string(body))
			}
			transferFailureNotify(t, ue, stopCallback)
			select {
			case notified := <-notifications:
				require.Equal(t, location, notified.N1n2MsgDataUri)
			case <-t.Context().Done():
				t.Fatal("test canceled")
			case <-time.After(subscriptionTestTimeout):
				t.Fatal("failure callback not received")
			}
		})
	}
}

func TestN1N2TransferBadAPIRootHasNoSideEffects(t *testing.T) {
	for _, root := range []string{
		"http://pcf.invalid:0/edge", "http://pcf.invalid:/edge",
		"http://pcf.invalid:65536/edge", "http://user@amf.invalid/edge",
	} {
		t.Run(root, func(t *testing.T) {
			f := newSubscriptionFixture(t, "", nil)
			ue, conn := transferUE(t, f, "imsi-208930000008005", false)
			service := f.self.NfService[models.Nrf_NFMgmt_ServiceName_NAMF_COMM]
			service.ApiPrefix = root
			f.self.NfService[models.Nrf_NFMgmt_ServiceName_NAMF_COMM] = service
			status, headers, body := transferHTTP(t, f, transferCollection(f, "", ue.Supi),
				transferJSON(true, false), transferPart{"application/vnd.3gpp.5gnas", "n1", []byte{1}})
			require.Equal(t, http.StatusInternalServerError, status, string(body))
			require.Empty(t, headers.Get("Location"))
			require.Nil(t, ue.N1N2Message)
			require.Empty(t, conn.MsgList)
			id, err := ue.N1N2MessageIDGenerator.Allocate()
			require.NoError(t, err)
			require.EqualValues(t, 1, id)
		})
	}
}

func TestN1N2TransferAdvertisedLocation(t *testing.T) {
	for _, root := range []string{
		"http://amf.example/edge%20site", "https://192.0.2.1:65535/deploy", "http://[2001:db8::1]/%65dge",
	} {
		t.Run(root, func(t *testing.T) {
			f := newSubscriptionFixture(t, "", nil)
			previous := f.self.T3513Cfg
			f.self.T3513Cfg.Enable = false
			t.Cleanup(func() { f.self.T3513Cfg = previous })
			ue, _ := transferUE(t, f, "imsi-208930000008006", false)
			service := f.self.NfService[models.Nrf_NFMgmt_ServiceName_NAMF_COMM]
			service.ApiPrefix = root
			if strings.HasPrefix(root, "https://192.0.2.1") {
				service.Scheme = models.UriScheme_HTTPS
				service.ApiPrefix = "/deploy"
				service.IpEndPoints = []models.Nrf_NFMgmt_IpEndPoint{{Ipv4Address: "192.0.2.1", Port: 65535}}
			}
			f.self.NfService[models.Nrf_NFMgmt_ServiceName_NAMF_COMM] = service
			status, headers, body := transferHTTP(t, f, transferCollection(f, "", ue.Supi),
				transferJSON(true, false), transferPart{"application/vnd.3gpp.5gnas", "n1", []byte{1}})
			require.Equal(t, http.StatusAccepted, status, string(body))
			expected := strings.TrimRight(root, "/") + factory.AmfCommResUriPrefix +
				"/ue-contexts/" + ue.Supi + "/n1-n2-messages/1"
			require.Equal(t, expected, headers.Get("Location"))
		})
	}
}

func TestN1N2TransferInvalidJSON(t *testing.T) {
	for index, data := range []any{
		nil,
		[]string{"not an object"},
		map[string]any{"n1MessageContainer": map[string]any{"n1MessageClass": 42}},
	} {
		t.Run(strconv.Itoa(index), func(t *testing.T) {
			f := newSubscriptionFixture(t, "", nil)
			ue, conn := transferUE(t, f, "imsi-208930000008007", false)
			status, headers, body := transferHTTP(t, f, transferCollection(f, "", ue.Supi), data)
			require.Equal(t, http.StatusBadRequest, status, string(body))
			require.Equal(t, "application/problem+json", headers.Get("Content-Type"))
			require.Empty(t, headers.Get("Location"))
			require.Nil(t, ue.N1N2Message)
			require.Empty(t, conn.MsgList)
			id, err := ue.N1N2MessageIDGenerator.Allocate()
			require.NoError(t, err)
			require.EqualValues(t, 1, id)
		})
	}
}
