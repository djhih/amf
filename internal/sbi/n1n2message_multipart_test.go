package sbi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	amf_context "github.com/free5gc/amf/internal/context"
	callback "github.com/free5gc/amf/internal/sbi/processor/notifier"
	"github.com/free5gc/openapi"
	related "github.com/free5gc/openapi/mediatype/multipart"
	"github.com/free5gc/openapi/models"
)

// Unlike the production callback's background context, the test owns a deadline
// and an explicit way to close even hijacked h2c connections before UE cleanup.
func transferFailureServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, func()) {
	t.Helper()
	var mu sync.Mutex
	connections := make(map[net.Conn]bool)
	stopped := false
	server := httptest.NewUnstartedServer(h2c.NewHandler(handler, &http2.Server{}))
	server.Config.ConnState = func(conn net.Conn, state http.ConnState) {
		if state == http.StateNew {
			mu.Lock()
			closed := stopped
			if !closed {
				connections[conn] = true
			}
			mu.Unlock()
			if closed {
				if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
					t.Errorf("late callback close: %v", err)
				}
			} else {
				deadlineErr := conn.SetDeadline(time.Now().Add(subscriptionTestTimeout))
				if deadlineErr != nil && !errors.Is(deadlineErr, net.ErrClosed) {
					t.Errorf("callback deadline: %v", deadlineErr)
				}
			}
		}
		if state == http.StateClosed {
			mu.Lock()
			delete(connections, conn)
			mu.Unlock()
		}
	}
	server.Start()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			mu.Lock()
			stopped = true
			var active []net.Conn
			for conn := range connections {
				active = append(active, conn)
			}
			mu.Unlock()
			for _, conn := range active {
				if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
					t.Errorf("callback close: %v", err)
				}
			}
			server.Close()
		})
	}
	t.Cleanup(stop)
	return server, stop
}

func transferFailureNotify(t *testing.T, ue *amf_context.AmfUe, stop func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		callback.SendN1N2TransferFailureNotification(ue, models.Amf_Comm_N1N2MessageTransferCause_UE_NOT_RESPONDING)
	}()
	// This cleanup precedes fixture UE cleanup, including on an early failure.
	t.Cleanup(func() {
		stop()
		select {
		case <-done:
		case <-time.After(subscriptionTestTimeout):
			t.Error("callback worker did not stop after connection cleanup")
		}
	})
	select {
	case <-done:
	case <-t.Context().Done():
		stop()
		t.Fatal("test canceled during callback HTTP request")
	case <-time.After(subscriptionTestTimeout):
		stop()
		t.Fatal("callback HTTP request timed out")
	}
}

func TestN1N2TransferContentID(t *testing.T) {
	for _, tc := range []struct {
		raw, canonical string
		valid          bool
	}{
		{"n1", "n1", true},
		{"<n1>", "n1", true},
		{`<"a b"@pcf.example>`, `"a b"@pcf.example`, true},

		{`(c) <"a (b) \"c" (x) @ PCF.example> (tail)`, `"a (b) \"c"@PCF.example`, true},
		{"\t(comment) <n1%2Fa@PCF.example> (end)", "n1%2Fa@PCF.example", true},
		{`<n1@[pcf]>`, `n1@[pcf]`, true},
		{`<"a<>b"@pcf.example>`, `"a<>b"@pcf.example`, true},
		{"", "", false},
		{"<n1", "", false},
		{"n1>", "", false},
		{"<>", "", false},
		{"n1 n2", "", false},
		{"<n1> trailing", "", false},
		{"<n1><n2>", "", false},
		{"n1(unclosed", "", false},
		{"n1 (dangling\\", "", false},
		{"<n1@>", "", false},
		{`<"a b">`, "", false},
		{`"a b"`, "", false},
		{"n1\r\nInjected: x", "", false},
		{"<\x00n1>", "", false},
		{"<n1\x7f>", "", false},
		{"<n1\x01>", "", false},
		{`<"unfinished@pcf>`, "", false},
		{`n1..x`, "", false},
		{`<n1@pcf..example>`, "", false},
		{`display <n1@pcf>`, "", false},
	} {
		t.Run(fmt.Sprintf("%q", tc.raw), func(t *testing.T) {
			got, valid := n1n2ContentID(tc.raw)
			require.Equal(t, tc.valid, valid)
			if valid {
				require.Equal(t, tc.canonical, got)
			}
		})
	}
}

func TestN1N2TransferSDKContentIDsAndClasses(t *testing.T) {
	for _, class := range []models.Amf_Comm_N1MessageClass{
		models.Amf_Comm_N1MessageClass_SM, models.Amf_Comm_N1MessageClass_SMS,
		models.Amf_Comm_N1MessageClass_LPP, models.Amf_Comm_N1MessageClass_UPDP,
	} {
		for _, ids := range []struct{ ref, header string }{
			{"n1", "n1"},
			{`<"a b"@pcf.example>`, `<"a b"@pcf.example>`},
			{`"a (b) \"c"@PCF.example`, `(outer) <"a (b) \"c" (x) @ PCF.example> (tail)`},
			{`n1%2Fa@PCF.example`, `<n1%2Fa@PCF.example>`},
			{`"a b"@pcf.example`, "(folded)\r\n\t<\"a b\"@pcf.example>\r\n (tail)"},
		} {
			t.Run(string(class)+"/"+ids.ref, func(t *testing.T) {
				f := newSubscriptionFixture(t, "", nil)
				ue, conn := transferUE(t, f, "imsi-208930000008201", true)
				model := models.N1N2MessageTransferRequestBody{
					JsonData: &models.Amf_Comm_N1N2MessageTransferReqData{
						PduSessionId: 1,
						N1MessageContainer: &models.Amf_Comm_N1MessageContainer{
							N1MessageClass:   class,
							N1MessageContent: &models.RefToBinaryData{ContentId: ids.ref},
						},
					},
					BinaryDataN1Message: &related.RelatedContent{ContentID: ids.header, Content: []byte{0, 1, 255}},
				}
				ct, raw, err := openapi.Serialize(model, "multipart/related")
				require.NoError(t, err)
				status, _, body := transferRawHTTP(t, f, transferCollection(f, "", ue.Supi), ct, raw)
				require.Equal(t, http.StatusOK, status, string(body))
				require.Len(t, conn.MsgList, 1)
			})
		}
	}
}

func transferMultipartWire(t testing.TB, parts ...transferPart) (string, []byte) {
	t.Helper()
	var raw bytes.Buffer
	writer := multipart.NewWriter(&raw)
	for _, part := range parts {
		header := textproto.MIMEHeader{"Content-Type": {part.media}}
		if part.id != "" {
			header.Set("Content-ID", part.id)
		}
		out, err := writer.CreatePart(header)
		require.NoError(t, err)
		_, err = out.Write(part.data)
		require.NoError(t, err)
	}
	require.NoError(t, writer.Close())
	return "multipart/related; boundary=" + writer.Boundary(), raw.Bytes()
}

func TestN1N2TransferMIMERoot(t *testing.T) {
	data, err := json.Marshal(transferJSON(true, false))
	require.NoError(t, err)
	root := transferPart{"application/json; charset=utf-8", "<root@amf>", data}
	binary := transferPart{"application/vnd.3gpp.5gnas", "<n1>", []byte{0, 1, 255}}
	for _, connected := range []bool{true, false} {
		for _, tc := range []struct {
			name, params string
			parts        []transferPart
			valid        bool
		}{
			{"SDK parameters omitted", "", []transferPart{{"application/json", "", data}, binary}, true},
			{"type with parameters", `; type="application/json"`, []transferPart{root, binary}, true},
			{"JSON last with start", `; start="<root@amf>"; type="application/json"`, []transferPart{binary, root}, true},
			{
				"quoted root with CFWS", `; start="<\"root id\"@AMF>"; type="application/json"`,
				[]transferPart{binary, {root.media, `(c) <"root id"@AMF> (tail)`, data}},
				true,
			},
			{"missing start", `; start="<missing>"`, []transferPart{root, binary}, false},
			{"binary start", `; start="<n1>"`, []transferPart{root, binary}, false},
			{"no start binary first", "", []transferPart{binary, root}, false},
			{"empty start", `; start=""`, []transferPart{root, binary}, false},
			{"wrong type", `; type="application/octet-stream"`, []transferPart{root, binary}, false},
			{"empty type", `; type=""`, []transferPart{root, binary}, false},
			{"duplicate JSON", "", []transferPart{root, root, binary}, false},
			{"root binary CID collision", "", []transferPart{{root.media, "<n1>", data}, binary}, false},
			{"CFWS normalized collision", "", []transferPart{{root.media, "(c) <n1> (tail)", data}, binary}, false},
			{"root invalid CID", "", []transferPart{{root.media, "<broken", data}, binary}, false},
			{"duplicate CID headers", "", []transferPart{root, {binary.media, "n1\r\nContent-ID: other", binary.data}}, false},
			{"duplicate media headers", "", []transferPart{root, {
				binary.media, "n1\r\nContent-Type: application/vnd.3gpp.ngap", binary.data,
			}}, false},
			{"control in CID", "", []transferPart{root, {binary.media, "<n1\x01>", binary.data}}, false},
			{"unclosed comment CID", "", []transferPart{root, {binary.media, "n1(comment", binary.data}}, false},
			{"case sensitive IDs", "", []transferPart{root, {binary.media, "<N1>", binary.data}}, false},
			{"percent not decoded", "", []transferPart{root, {binary.media, "<n%31>", binary.data}}, false},
		} {
			t.Run(fmt.Sprintf("%s/connected=%t", tc.name, connected), func(t *testing.T) {
				f := newSubscriptionFixture(t, "", nil)
				ue, conn := transferUE(t, f, "imsi-208930000008202", connected)
				previous := f.self.T3513Cfg
				f.self.T3513Cfg.Enable = false
				t.Cleanup(func() { f.self.T3513Cfg = previous })
				ct, raw := transferMultipartWire(t, tc.parts...)
				status, headers, body := transferRawHTTP(t, f, transferCollection(f, "", ue.Supi), ct+tc.params, raw)
				if tc.valid {
					expected := http.StatusAccepted
					if connected {
						expected = http.StatusOK
					}
					require.Equal(t, expected, status, string(body))
					require.NotEmpty(t, conn.MsgList)
					if !connected {
						require.Equal(t, []byte{0, 1, 255}, ue.N1N2Message.Request.BinaryDataN1Message.Content)
					}
					return
				}
				require.Equal(t, http.StatusBadRequest, status, string(body))
				require.Equal(t, "application/problem+json", headers.Get("Content-Type"))
				require.Empty(t, headers.Get("Location"))
				require.Nil(t, ue.N1N2Message)
				require.Empty(t, conn.MsgList)
				require.Equal(t, amf_context.OnGoingProcedureNothing, ue.OnGoing(models.AccessType_3_GPP_ACCESS).Procedure)
				id, allocateErr := ue.N1N2MessageIDGenerator.Allocate()
				require.NoError(t, allocateErr)
				require.EqualValues(t, 1, id)
			})
		}
	}
}

type transferReadCounter struct {
	source io.Reader
	count  int
}

func (r *transferReadCounter) Read(b []byte) (int, error) {
	n, err := r.source.Read(b)
	r.count += n
	return n, err
}

func TestN1N2TransferEarlyRejection(t *testing.T) {
	root := transferPart{
		"application/json", "root",
		[]byte(`{"n1MessageContainer":{"n1MessageClass":"UPDP","n1MessageContent":{"contentId":"n1"}}}`),
	}
	nas := transferPart{"application/vnd.3gpp.5gnas", "n1", []byte{1}}
	ngap := transferPart{"application/vnd.3gpp.ngap", "n2", []byte{1}}
	huge := bytes.Repeat([]byte{1}, 1<<20)
	for _, tc := range []struct {
		name  string
		parts []transferPart
		limit int
	}{
		{"unknown media", []transferPart{root, {"application/octet-stream", "extra", huge}}, 16384},
		{"duplicate JSON", []transferPart{root, {"application/json", "other", huge}}, 16384},
		{"duplicate CID", []transferPart{root, nas, {nas.media, nas.id, huge}}, 16384},
		{"invalid CID", []transferPart{root, {nas.media, "<broken", huge}}, 16384},
		{"missing CID", []transferPart{root, {nas.media, "", huge}}, 16384},
		{"second NGAP", []transferPart{root, ngap, {ngap.media, "other", huge}}, 16384},
		{"third NAS", []transferPart{root, nas, {nas.media, "mt", []byte{1}}, {nas.media, "extra", huge}}, 16384},
		{"fifth part", []transferPart{
			root, nas, {nas.media, "mt", []byte{1}}, ngap, {"application/json", "extra", huge},
		}, 16384},
		{"oversized NAS", []transferPart{root, {nas.media, nas.id, huge}}, 65536 + 16384},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ct, raw := transferMultipartWire(t, tc.parts...)
			source := &transferReadCounter{source: bytes.NewReader(raw)}
			_, err := decodeN1N2TransferParts(source, ct)
			require.Error(t, err)
			require.LessOrEqual(t, source.count, tc.limit, "rejection must not Close/drain the remaining body")
		})
	}
}

func TestN1N2TransferFailureCallbackCleanup(t *testing.T) {
	f := newSubscriptionFixture(t, "", nil)
	ue, _ := transferUE(t, f, "imsi-208930000008203", false)
	started, handlerDone := make(chan struct{}), make(chan struct{})
	server, stop := transferFailureServer(t, func(_ http.ResponseWriter, r *http.Request) {
		close(started)
		defer close(handlerDone)
		<-r.Context().Done() // The peer deliberately holds its response until cleanup.
	})
	ue.N1N2Message = &amf_context.N1N2Message{
		Request: models.N1N2MessageTransferRequestBody{JsonData: &models.Amf_Comm_N1N2MessageTransferReqData{
			N1n2FailureTxfNotifURI: server.URL + "/failure",
		}},
		Status:      models.Amf_Comm_N1N2MessageTransferCause_ATTEMPTING_TO_REACH_UE,
		ResourceUri: "http://amf.example/pending/1",
	}
	ctx, cancel := context.WithTimeout(t.Context(), subscriptionTestTimeout)
	defer cancel()
	cleanupDone := make(chan struct{})
	go func() {
		defer close(cleanupDone)
		select {
		case <-started:
			stop()
		case <-ctx.Done():
			stop()
		}
	}()
	transferFailureNotify(t, ue, stop)
	for _, done := range []<-chan struct{}{cleanupDone, handlerDone} {
		select {
		case <-done:
		case <-ctx.Done():
			t.Fatal("callback cleanup did not finish")
		}
	}
}
