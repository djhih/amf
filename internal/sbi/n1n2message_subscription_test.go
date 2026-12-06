package sbi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/sbi/processor"
	callback "github.com/free5gc/amf/internal/sbi/processor/notifier"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/idgenerator"
)

const subscriptionTestTimeout = 5 * time.Second

type subscriptionTestApp struct {
	ServerAmf
	config    *factory.Config
	processor *processor.Processor
}

func (a *subscriptionTestApp) Context() *amf_context.AMFContext { return amf_context.GetSelf() }
func (a *subscriptionTestApp) Config() *factory.Config          { return a.config }
func (a *subscriptionTestApp) Processor() *processor.Processor  { return a.processor }

type subscriptionFixture struct {
	server    *httptest.Server
	processor *processor.Processor
	self      *amf_context.AMFContext
}

// Use the real communication routes and authorization middleware, with OAuth off.
// The outer prefix models a deployment proxy; the AMF router keeps its API path.
func newSubscriptionFixture(t *testing.T, prefix string, ursp *factory.Ursp) *subscriptionFixture {
	t.Helper()
	self := amf_context.GetSelf()
	previousServices, previousGuami := self.NfService, self.ServedGuamiList
	previousConfig := factory.AmfConfig
	previousOAuth := self.OAuth2Required.Load()
	self.OAuth2Required.Store(false)
	self.ServedGuamiList = []models.Guami{{PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: "cafe00"}}
	config := &factory.Config{Configuration: &factory.Configuration{
		ServiceNameList: []string{string(models.Nrf_NFMgmt_ServiceName_NAMF_COMM)}, Ursp: ursp,
	}}
	factory.AmfConfig = config
	t.Cleanup(func() {
		self.NfService, self.ServedGuamiList = previousServices, previousGuami
		self.OAuth2Required.Store(previousOAuth)
		factory.AmfConfig = previousConfig
	})
	p := &processor.Processor{}
	app := &subscriptionTestApp{config: config, processor: p}
	router := newRouter(&Server{ServerAmf: app})
	decodedPrefix, err := url.PathUnescape(prefix)
	require.NoError(t, err)
	var handler http.Handler = router
	if prefix != "" {
		handler = http.StripPrefix(decodedPrefix, router)
	}
	server := httptest.NewServer(handler)
	server.Client().Timeout = subscriptionTestTimeout
	t.Cleanup(server.Close)
	u, err := url.Parse(server.URL)
	require.NoError(t, err)
	port, err := strconv.ParseInt(u.Port(), 10, 32)
	require.NoError(t, err)
	self.NfService = map[models.Nrf_NFMgmt_ServiceName]models.Nrf_NFMgmt_NFService{
		models.Nrf_NFMgmt_ServiceName_NAMF_COMM: {
			ServiceName:     models.Nrf_NFMgmt_ServiceName_NAMF_COMM,
			NfServiceStatus: models.Nrf_NFMgmt_NFServiceStatus_REGISTERED,
			Scheme:          models.UriScheme_HTTP, ApiPrefix: prefix,
			IpEndPoints: []models.Nrf_NFMgmt_IpEndPoint{{Ipv4Address: u.Hostname(), Port: int32(port)}},
		},
	}
	return &subscriptionFixture{server: server, processor: p, self: self}
}

func (f *subscriptionFixture) ue(t *testing.T, supi string, maxID int64) *amf_context.AmfUe {
	t.Helper()
	ue := f.self.NewAmfUe(supi)
	ue.N1N2MessageSubscribeIDGenerator = idgenerator.NewGenerator(1, maxID)
	t.Cleanup(func() { ue.Remove() })
	return ue
}

func subscriptionRequest(t *testing.T, client *http.Client, method, uri string, body any) (int, http.Header, []byte) {
	t.Helper()
	var data []byte
	var err error
	if body != nil {
		data, err = json.Marshal(body)
		require.NoError(t, err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), subscriptionTestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, uri, bytes.NewReader(data))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Forwarded", "host=attacker.invalid;proto=https")
	req.Header.Set("X-Forwarded-Host", "attacker.invalid")
	req.Host = "untrusted.invalid"
	response, err := client.Do(req)
	require.NoError(t, err)
	defer func() { require.NoError(t, response.Body.Close()) }()
	data, err = io.ReadAll(response.Body)
	require.NoError(t, err)
	return response.StatusCode, response.Header, data
}

func subscribeHTTP(t *testing.T, f *subscriptionFixture, prefix, ueID string,
	data models.Amf_Comm_UeN1N2InfoSubscriptionCreateData,
) (string, string) {
	t.Helper()
	collection := f.server.URL + prefix + factory.AmfCommResUriPrefix + "/ue-contexts/" +
		url.PathEscape(ueID) + "/n1-n2-messages/subscriptions"
	status, headers, body := subscriptionRequest(t, f.server.Client(), http.MethodPost, collection, data)
	require.Equal(t, http.StatusCreated, status, string(body))
	var created models.Amf_Comm_UeN1N2InfoSubscriptionCreatedData
	require.NoError(t, json.Unmarshal(body, &created))
	require.NotEmpty(t, created.N1n2NotifySubscriptionId)
	location := headers.Get("Location")
	require.Equal(t, collection+"/"+url.PathEscape(created.N1n2NotifySubscriptionId), location)
	return created.N1n2NotifySubscriptionId, location
}

func assertSubscriptionProblem(t *testing.T, status int, headers http.Header, body []byte, cause string) {
	t.Helper()
	require.Equal(t, http.StatusNotFound, status)
	require.Equal(t, "application/problem+json", headers.Get("Content-Type"))
	var problem models.ProblemDetails
	require.NoError(t, json.Unmarshal(body, &problem))
	require.EqualValues(t, status, problem.Status)
	require.Equal(t, cause, problem.Cause)
}

func TestN1N2SubscriptionHTTP(t *testing.T) {
	for _, tc := range []struct {
		name, prefix string
		ursp         *factory.Ursp
	}{
		{name: "omitted"}, {name: "disabled", prefix: "/edge%20site", ursp: &factory.Ursp{Enabled: false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSubscriptionFixture(t, tc.prefix, tc.ursp)
			// Exercise escaping without changing the production router's path settings.
			ue := f.ue(t, "imsi-208930000001001%?# x", 2)
			other := f.ue(t, "imsi-208930000001002", 1)
			data := models.Amf_Comm_UeN1N2InfoSubscriptionCreateData{
				N1MessageClass: models.Amf_Comm_N1MessageClass_LPP, N1NotifyCallbackUri: "http://pcf.invalid/callback",
				N2InformationClass: models.Amf_Comm_N2InformationClass_NRP_PA, N2NotifyCallbackUri: "http://lmf.invalid/callback",
			}
			id, location := subscribeHTTP(t, f, tc.prefix, ue.Supi, data)
			_, location2 := subscribeHTTP(t, f, tc.prefix, ue.Supi, data)
			_, otherLocation := subscribeHTTP(t, f, tc.prefix, other.Supi, data)
			stored, ok := ue.N1N2MessageSubscription.Load(int64(1))
			require.True(t, ok)
			require.Equal(t, data, stored)
			_, ok = ue.N1N2MessageSubscription.Load(id)
			require.False(t, ok, "map keys must remain int64")

			invalid := []string{"", "01", "+1", "-1", "0", "2147483648", "9223372036854775808", "abc", " 1", "1 ", "3"}
			for _, bad := range invalid {
				problem := f.processor.N1N2MessageUnSubscribeProcedure(ue.Supi, bad)
				require.NotNil(t, problem, bad)
				require.Equal(t, "SUBSCRIPTION_NOT_FOUND", problem.Cause, bad)
				require.EqualValues(t, http.StatusNotFound, problem.Status)
			}
			for _, bad := range []string{"01", "+1", "-1", "0", "2147483648", "9223372036854775808", "abc", "3"} {
				uri := location[:strings.LastIndex(location, "/")+1] + url.PathEscape(bad)
				status, headers, body := subscriptionRequest(t, f.server.Client(), http.MethodDelete, uri, nil)
				assertSubscriptionProblem(t, status, headers, body, "SUBSCRIPTION_NOT_FOUND")
			}
			_, err := ue.N1N2MessageSubscribeIDGenerator.Allocate()
			require.Error(t, err, "invalid deletes must not free allocated IDs")
			status, _, body := subscriptionRequest(t, f.server.Client(), http.MethodDelete, location, nil)
			require.Equal(t, http.StatusNoContent, status, string(body))
			require.Empty(t, body)
			_, ok = ue.N1N2MessageSubscription.Load(int64(1))
			require.False(t, ok)
			status, headers, body := subscriptionRequest(t, f.server.Client(), http.MethodDelete, location, nil)
			assertSubscriptionProblem(t, status, headers, body, "SUBSCRIPTION_NOT_FOUND")
			require.Nil(t, f.processor.N1N2MessageUnSubscribeProcedure(ue.Supi, "2"))
			_, ok = other.N1N2MessageSubscription.Load(int64(1))
			require.True(t, ok)
			// Both real deletions released their IDs; no unknown/duplicate delete can
			// release the other UE's ID. Re-subscribe also proves Location remains usable.
			_, _ = subscribeHTTP(t, f, tc.prefix, ue.Supi, data)
			_, _ = subscribeHTTP(t, f, tc.prefix, ue.Supi, data)
			_, err = ue.N1N2MessageSubscribeIDGenerator.Allocate()
			require.Error(t, err)
			_, err = other.N1N2MessageSubscribeIDGenerator.Allocate()
			require.Error(t, err)
			require.NotEqual(t, location, location2)
			status, _, _ = subscriptionRequest(t, f.server.Client(), http.MethodDelete, otherLocation, nil)
			require.Equal(t, http.StatusNoContent, status)
			missing := f.server.URL + tc.prefix + factory.AmfCommResUriPrefix +
				"/ue-contexts/imsi-missing/n1-n2-messages/subscriptions/1"
			status, headers, body = subscriptionRequest(t, f.server.Client(), http.MethodDelete, missing, nil)
			assertSubscriptionProblem(t, status, headers, body, "CONTEXT_NOT_FOUND")
		})
	}
}

func TestN1N2SubscriptionConcurrentUnsubscribe(t *testing.T) {
	f := newSubscriptionFixture(t, "", nil)
	ue := f.ue(t, "imsi-208930000001003", 1)
	_, location := subscribeHTTP(t, f, "", ue.Supi, models.Amf_Comm_UeN1N2InfoSubscriptionCreateData{})
	const workers = 8
	start := make(chan struct{})
	results := make(chan int, workers)
	var workersDone sync.WaitGroup
	ctx, cancel := context.WithTimeout(t.Context(), subscriptionTestTimeout)
	defer cancel()
	for range workers {
		workersDone.Add(1)
		go func() {
			defer workersDone.Done()
			select {
			case <-start:
			case <-ctx.Done():
				results <- 0
				return
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodDelete, location, nil)
			if err != nil {
				results <- 0
				return
			}
			res, err := f.server.Client().Do(req)
			if err != nil {
				results <- 0
				return
			}
			if closeErr := res.Body.Close(); closeErr != nil {
				results <- 0
				return
			}
			results <- res.StatusCode
		}()
	}
	finished := make(chan struct{})
	go func() { workersDone.Wait(); close(finished) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-finished:
		case <-time.After(subscriptionTestTimeout):
			t.Error("unsubscribe workers did not exit")
		}
	})
	close(start)
	successes := 0
	for range workers {
		select {
		case code := <-results:
			if code == http.StatusNoContent {
				successes++
			} else {
				require.Equal(t, http.StatusNotFound, code)
			}
		case <-ctx.Done():
			t.Fatal("concurrent unsubscribe did not finish")
		}
	}
	require.Equal(t, 1, successes)
	_, ok := ue.N1N2MessageSubscription.Load(int64(1))
	require.False(t, ok)
	id, err := ue.N1N2MessageSubscribeIDGenerator.Allocate()
	require.NoError(t, err)
	require.EqualValues(t, 1, id)
	_, err = ue.N1N2MessageSubscribeIDGenerator.Allocate()
	require.Error(t, err)
}

// The SDK sends h2c notifications. Track hijacked connections, because
// httptest.Server.Close alone does not close them. No global transport changes.
func subscriptionNotifyServer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	var connections sync.Map
	server := httptest.NewUnstartedServer(h2c.NewHandler(handler, &http2.Server{}))
	server.Config.ConnState = func(conn net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Store(conn, struct{}{})
		}
		if state == http.StateClosed {
			connections.Delete(conn)
		}
	}
	server.Start()
	t.Cleanup(func() {
		connections.Range(func(key, _ any) bool {
			if err := key.(net.Conn).Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				t.Errorf("close notification connection: %v", err)
			}
			return true
		})
		server.Close()
	})
	return server
}

func TestN1N2SubscriptionNotify(t *testing.T) {
	for _, tc := range []struct {
		name string
		ursp *factory.Ursp
	}{{name: "omitted"}, {name: "disabled", ursp: &factory.Ursp{Enabled: false}}} {
		t.Run(tc.name, func(t *testing.T) { testN1N2SubscriptionNotify(t, tc.ursp) })
	}
}

func testN1N2SubscriptionNotify(t *testing.T, ursp *factory.Ursp) {
	t.Helper()
	f := newSubscriptionFixture(t, "", ursp)
	ue := f.ue(t, "imsi-208930000001004", 3)
	var updp, lpp, n2 atomic.Int32
	server := subscriptionNotifyServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Error("notification must use POST")
		}
		switch r.URL.Path {
		case "/updp":
			var body models.N1MessageNotifyRequestBody
			if err := openapi.Deserialize(&body, readSubscriptionBody(t, r), r.Header.Get("Content-Type")); err != nil {
				t.Errorf("notify multipart: %v", err)
			}
			if body.JsonData == nil || body.JsonData.N1NotifySubscriptionId != "1" ||
				body.BinaryDataN1Message == nil || !bytes.Equal(body.BinaryDataN1Message.Content, []byte{1, 2, 3}) {
				t.Error("wrong UPDP wire payload")
			}
			updp.Add(1)
		case "/lpp":
			lpp.Add(1)
		case "/n2":
			n2.Add(1)
		default:
			t.Errorf("unexpected notification: %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	_, location := subscribeHTTP(t, f, "", ue.Supi, models.Amf_Comm_UeN1N2InfoSubscriptionCreateData{
		N1MessageClass: models.Amf_Comm_N1MessageClass_UPDP, N1NotifyCallbackUri: server.URL + "/updp",
	})
	_, _ = subscribeHTTP(t, f, "", ue.Supi, models.Amf_Comm_UeN1N2InfoSubscriptionCreateData{
		N1MessageClass: models.Amf_Comm_N1MessageClass_LPP, N1NotifyCallbackUri: server.URL + "/lpp",
		N2InformationClass: models.Amf_Comm_N2InformationClass_NRP_PA, N2NotifyCallbackUri: server.URL + "/n2",
	})
	callback.SendN1MessageNotify(ue, models.Amf_Comm_N1MessageClass_UPDP, []byte{1, 2, 3}, nil)
	require.EqualValues(t, 1, updp.Load())
	status, _, _ := subscriptionRequest(t, f.server.Client(), http.MethodDelete, location, nil)
	require.Equal(t, http.StatusNoContent, status)
	callback.SendN1MessageNotify(ue, models.Amf_Comm_N1MessageClass_UPDP, []byte{1, 2, 3}, nil)
	callback.SendN1MessageNotify(ue, models.Amf_Comm_N1MessageClass_LPP, []byte{4}, nil)
	callback.SendN2InfoNotify(ue, models.Amf_Comm_N2InformationClass_NRP_PA, nil, []byte{5})
	require.EqualValues(t, 1, updp.Load())
	require.EqualValues(t, 1, lpp.Load())
	require.EqualValues(t, 1, n2.Load())
}

func readSubscriptionBody(t *testing.T, r *http.Request) []byte {
	t.Helper()
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		t.Errorf("read notification: %v", err)
	}
	return body
}

func TestN1N2SubscriptionInflightNotify(t *testing.T) {
	f := newSubscriptionFixture(t, "", nil)
	ue := f.ue(t, "imsi-208930000001005", 1)
	ctx, cancel := context.WithTimeout(t.Context(), subscriptionTestTimeout)
	defer cancel()
	started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	var calls atomic.Int32
	server := subscriptionNotifyServer(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			close(started)
		}
		select {
		case <-release:
		case <-ctx.Done():
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusNoContent)
	})
	_, location := subscribeHTTP(t, f, "", ue.Supi, models.Amf_Comm_UeN1N2InfoSubscriptionCreateData{
		N1MessageClass: models.Amf_Comm_N1MessageClass_UPDP, N1NotifyCallbackUri: server.URL,
	})
	go func() {
		defer close(done)
		callback.SendN1MessageNotify(ue, models.Amf_Comm_N1MessageClass_UPDP, []byte{1}, nil)
	}()
	t.Cleanup(func() {
		unblock()
		select {
		case <-done:
		case <-time.After(subscriptionTestTimeout):
			t.Error("notification worker did not exit")
		}
	})
	select {
	case <-started:
	case <-done:
		t.Fatal("notify returned before callback started")
	case <-ctx.Done():
		t.Fatal("callback did not start")
	}
	// A blocked callback must not hold ue.Lock or delay successful unsubscribe.
	status, _, _ := subscriptionRequest(t, f.server.Client(), http.MethodDelete, location, nil)
	require.Equal(t, http.StatusNoContent, status)
	select {
	case <-done:
		t.Fatal("callback should still be in flight")
	default:
	}
	unblock()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("notification did not finish")
	}
	callback.SendN1MessageNotify(ue, models.Amf_Comm_N1MessageClass_UPDP, []byte{2}, nil)
	require.EqualValues(t, 1, calls.Load())
}

func TestN1N2SubscriptionAddressFailure(t *testing.T) {
	f := newSubscriptionFixture(t, "", nil)
	ue := f.ue(t, "imsi-208930000001006", 1)
	f.self.NfService = nil
	collection := f.server.URL + factory.AmfCommResUriPrefix + "/ue-contexts/" +
		ue.Supi + "/n1-n2-messages/subscriptions"
	status, headers, body := subscriptionRequest(t, f.server.Client(), http.MethodPost, collection,
		models.Amf_Comm_UeN1N2InfoSubscriptionCreateData{})
	require.Equal(t, http.StatusInternalServerError, status)
	require.Equal(t, "application/problem+json", headers.Get("Content-Type"))
	require.Empty(t, headers.Get("Location"))
	var problem models.ProblemDetails
	require.NoError(t, json.Unmarshal(body, &problem))
	require.EqualValues(t, status, problem.Status)
	require.Equal(t, "SYSTEM_FAILURE", problem.Cause)
	empty := true
	ue.N1N2MessageSubscription.Range(func(_, _ any) bool { empty = false; return false })
	require.True(t, empty)
	id, err := ue.N1N2MessageSubscribeIDGenerator.Allocate()
	require.NoError(t, err, "address failure must not allocate an ID")
	require.EqualValues(t, 1, id)
	missing := strings.Replace(collection, ue.Supi, "imsi-missing", 1)
	status, headers, body = subscriptionRequest(t, f.server.Client(), http.MethodPost, missing,
		models.Amf_Comm_UeN1N2InfoSubscriptionCreateData{})
	assertSubscriptionProblem(t, status, headers, body, "CONTEXT_NOT_FOUND")
}

func TestN1N2SubscriptionMaxID(t *testing.T) {
	f := newSubscriptionFixture(t, "", nil)
	ue := f.ue(t, "imsi-208930000001007", 2147483647)
	ue.N1N2MessageSubscribeIDGenerator = idgenerator.NewGenerator(2147483647, 2147483647)
	id, location := subscribeHTTP(t, f, "", ue.Supi, models.Amf_Comm_UeN1N2InfoSubscriptionCreateData{})
	require.Equal(t, "2147483647", id)
	status, _, _ := subscriptionRequest(t, f.server.Client(), http.MethodDelete, location, nil)
	require.Equal(t, http.StatusNoContent, status)
	allocated, err := ue.N1N2MessageSubscribeIDGenerator.Allocate()
	require.NoError(t, err)
	require.EqualValues(t, 2147483647, allocated)
}

func TestN1N2SubscriptionLegacyAPIRootHTTP(t *testing.T) {
	for _, tc := range []struct {
		name, root string
		valid      bool
	}{
		{name: "out of range", root: "http://amf.example.org:65536/edge"},
		{name: "explicit zero", root: "http://amf.example.org:0/edge"},
		{name: "empty port", root: "http://amf.example.org:/edge"},
		{name: "negative port", root: "http://amf.example.org:-1/edge"},
		{name: "nonnumeric port", root: "http://amf.example.org:abc/edge"},
		{name: "overflow port", root: "http://amf.example.org:18446744073709551616/edge"},
		{name: "IPv6 explicit zero", root: "https://[2001:db8::18]:0/edge"},
		{name: "IPv6 empty port", root: "https://[2001:db8::18]:/edge"},
		{name: "HTTP omitted port", root: "http://amf.example.org/edge", valid: true},
		{name: "HTTPS omitted port", root: "https://amf.example.org/edge", valid: true},
		{name: "minimum port", root: "http://amf.example.org:1/edge", valid: true},
		{name: "maximum port", root: "https://amf.example.org:65535/edge", valid: true},
		{name: "IPv4", root: "http://127.0.0.18:8000/edge", valid: true},
		{name: "IPv6", root: "https://[2001:db8::18]:8000/edge", valid: true},
		{name: "IPv6 omitted port", root: "http://[2001:db8::18]/edge", valid: true},
		{name: "escaped prefix", root: "https://amf.example.org:443/edge%2fsite/%25/%20", valid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSubscriptionFixture(t, "", nil)
			ue := f.ue(t, "imsi-208930000001008", 1)
			service := f.self.NfService[models.Nrf_NFMgmt_ServiceName_NAMF_COMM]
			service.ApiPrefix = tc.root
			if strings.HasPrefix(tc.root, "https:") {
				service.Scheme = models.UriScheme_HTTPS
			}
			f.self.NfService[models.Nrf_NFMgmt_ServiceName_NAMF_COMM] = service
			collection := f.server.URL + factory.AmfCommResUriPrefix + "/ue-contexts/" +
				ue.Supi + "/n1-n2-messages/subscriptions"
			status, headers, body := subscriptionRequest(t, f.server.Client(), http.MethodPost, collection,
				models.Amf_Comm_UeN1N2InfoSubscriptionCreateData{})
			if tc.valid {
				require.Equal(t, http.StatusCreated, status, string(body))
				var created models.Amf_Comm_UeN1N2InfoSubscriptionCreatedData
				require.NoError(t, json.Unmarshal(body, &created))
				require.Equal(t, "1", created.N1n2NotifySubscriptionId)
				require.Equal(t, tc.root+factory.AmfCommResUriPrefix+"/ue-contexts/"+ue.Supi+
					"/n1-n2-messages/subscriptions/1", headers.Get("Location"))
				_, stored := ue.N1N2MessageSubscription.Load(int64(1))
				require.True(t, stored)
				return
			}
			require.Equal(t, http.StatusInternalServerError, status, string(body))
			require.Empty(t, headers.Get("Location"))
			require.Equal(t, "application/problem+json", headers.Get("Content-Type"))
			var problem models.ProblemDetails
			require.NoError(t, json.Unmarshal(body, &problem))
			require.EqualValues(t, status, problem.Status)
			require.Equal(t, "SYSTEM_FAILURE", problem.Cause)
			entries := 0
			ue.N1N2MessageSubscription.Range(func(_, _ any) bool { entries++; return true })
			require.Zero(t, entries)
			id, err := ue.N1N2MessageSubscribeIDGenerator.Allocate()
			require.NoError(t, err, "invalid API root must not consume the sole subscription ID")
			require.EqualValues(t, 1, id)
		})
	}
}

func TestN1N2SubscriptionEndpointDefaultPortHTTP(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		scheme                 models.UriScheme
		ipv4, ipv6, fqdn, root string
	}{
		{name: "HTTP IPv4", scheme: models.UriScheme_HTTP, ipv4: "127.0.0.18", root: "http://127.0.0.18:80"},
		{name: "HTTPS FQDN", scheme: models.UriScheme_HTTPS, fqdn: "amf.example.org", root: "https://amf.example.org:443"},
		{name: "HTTPS IP fallback", scheme: models.UriScheme_HTTPS, ipv6: "2001:db8::18", root: "https://[2001:db8::18]:443"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSubscriptionFixture(t, "", nil)
			ue := f.ue(t, "imsi-208930000001009", 1)
			service := f.self.NfService[models.Nrf_NFMgmt_ServiceName_NAMF_COMM]
			service.Scheme, service.Fqdn, service.ApiPrefix = tc.scheme, tc.fqdn, "/edge%2Fsite"
			service.IpEndPoints = []models.Nrf_NFMgmt_IpEndPoint{{Ipv4Address: tc.ipv4, Ipv6Address: tc.ipv6, Port: 0}}
			f.self.NfService[models.Nrf_NFMgmt_ServiceName_NAMF_COMM] = service
			collection := f.server.URL + factory.AmfCommResUriPrefix + "/ue-contexts/" +
				ue.Supi + "/n1-n2-messages/subscriptions"
			status, headers, body := subscriptionRequest(t, f.server.Client(), http.MethodPost, collection,
				models.Amf_Comm_UeN1N2InfoSubscriptionCreateData{})
			require.Equal(t, http.StatusCreated, status, string(body))
			require.Equal(t, tc.root+"/edge%2Fsite"+factory.AmfCommResUriPrefix+"/ue-contexts/"+ue.Supi+
				"/n1-n2-messages/subscriptions/1", headers.Get("Location"))
			_, stored := ue.N1N2MessageSubscription.Load(int64(1))
			require.True(t, stored)
		})
	}
}
