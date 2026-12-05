package consumer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/openapi/models"
	NFDisc "github.com/free5gc/openapi/nrf/NFDisc"
)

const (
	uePolicyTestDiscoveryPath = "/nnrf-disc/v1/nf-instances"
	uePolicyTestTokenPath     = "/oauth2/token"
	uePolicyTestPCFID         = "4947a69a-f61b-4bc1-b9da-47c9c5d14b64"
	uePolicyTestOtherID       = "758d40c5-9aff-4a91-b1a0-5b71c31188a8"
	uePolicyTestSupi          = "imsi-208930000000001"
	uePolicyTestRoot          = "http://127.0.0.7:8000"
)

func uePolicyDiscoveryRequest() UePolicyPCFDiscoveryRequest {
	return UePolicyPCFDiscoveryRequest{Supi: uePolicyTestSupi, AMPolicyPCFID: uePolicyTestPCFID}
}

func uePolicyTestService() models.Nrf_NFDisc_NFService {
	return models.Nrf_NFDisc_NFService{
		ServiceName:     models.Nrf_NFMgmt_ServiceName_NPCF_UE_POLICY_CONTROL,
		NfServiceStatus: models.Nrf_NFMgmt_NFServiceStatus_REGISTERED,
		Versions:        []models.Nrf_NFMgmt_NFServiceVersion{{ApiVersionInUri: "v1"}},
		Scheme:          models.UriScheme_HTTP,
		IpEndPoints:     []models.Nrf_NFMgmt_IpEndPoint{{Ipv4Address: "127.0.0.7", Port: 8000}},
	}
}

func uePolicyTestProfile() models.Nrf_NFDisc_NFProfile {
	return models.Nrf_NFDisc_NFProfile{
		NfInstanceId: uePolicyTestPCFID, NfType: models.Nrf_NFMgmt_NFType_PCF,
		NfStatus:   models.Nrf_NFMgmt_NFStatus_REGISTERED,
		NfServices: []models.Nrf_NFDisc_NFService{uePolicyTestService()},
	}
}

// Exercise the real SDK cleartext HTTP/2 transport without global interception.
func uePolicyTestServer(t *testing.T, handler http.HandlerFunc) *Consumer {
	t.Helper()
	server := httptest.NewUnstartedServer(h2c.NewHandler(handler, &http2.Server{}))
	// h2c hijacks connections, which httptest.Server.Close no longer owns.
	// Track them too so failure cleanup also releases HTTP/2 serving goroutines.
	var connections sync.Map
	server.Config.ConnState = func(conn net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			connections.Store(conn, struct{}{})
		case http.StateClosed:
			connections.Delete(conn)
		}
	}
	server.Start()
	t.Cleanup(func() {
		connections.Range(func(key, _ any) bool {
			if err := key.(net.Conn).Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				t.Errorf("close NRF connection: %v", err)
			}
			return true
		})
		server.Close()
	})
	self := newTestAmfContext()
	self.NrfUri = server.URL
	self.NrfNfInstanceID = uePolicyTestOtherID
	c := newTestConsumer(t, self)
	c.Config().Configuration.Ursp = &factory.Ursp{Enabled: true}
	return c
}

func uePolicyWriteProfiles(t *testing.T, w http.ResponseWriter, profiles ...models.Nrf_NFDisc_NFProfile) {
	w.Header().Set("Content-Type", "application/json")
	t.Helper()
	body, err := json.Marshal(models.Nrf_NFDisc_SearchResult{NfInstances: profiles})
	require.NoError(t, err)
	uePolicyWriteBody(t, w, body)
}

func uePolicyWriteBody(t *testing.T, w http.ResponseWriter, body []byte) {
	t.Helper()
	if _, err := w.Write(body); err != nil {
		t.Errorf("write NRF fixture: %v", err)
	}
}

func TestUePolicySelection(t *testing.T) {
	now := time.Now()
	tests := []struct {
		name   string
		change func(*models.Nrf_NFDisc_NFProfile)
		want   string
	}{
		{"valid", func(*models.Nrf_NFDisc_NFProfile) {}, uePolicyTestRoot},
		{"wrong instance", func(p *models.Nrf_NFDisc_NFProfile) { p.NfInstanceId = uePolicyTestOtherID }, ""},
		{"empty ID", func(p *models.Nrf_NFDisc_NFProfile) { p.NfInstanceId = "" }, ""},
		{"wrong type", func(p *models.Nrf_NFDisc_NFProfile) { p.NfType = models.Nrf_NFMgmt_NFType_SMF }, ""},
		{"profile suspended", func(p *models.Nrf_NFDisc_NFProfile) { p.NfStatus = models.Nrf_NFMgmt_NFStatus_SUSPENDED }, ""},
		{"missing service", func(p *models.Nrf_NFDisc_NFProfile) { p.NfServices = nil }, ""},
		{"wrong service", func(p *models.Nrf_NFDisc_NFProfile) {
			p.NfServices[0].ServiceName = models.Nrf_NFMgmt_ServiceName_NPCF_AM_POLICY_CONTROL
		}, ""},
		{"service suspended", func(p *models.Nrf_NFDisc_NFProfile) {
			p.NfServices[0].NfServiceStatus = models.Nrf_NFMgmt_NFServiceStatus_SUSPENDED
		}, ""},
		{"no versions", func(p *models.Nrf_NFDisc_NFProfile) { p.NfServices[0].Versions = nil }, ""},
		{"v2 only", func(p *models.Nrf_NFDisc_NFProfile) {
			p.NfServices[0].Versions[0].ApiVersionInUri = "v2"
		}, ""},
		{"expired", func(p *models.Nrf_NFDisc_NFProfile) { p.NfServices[0].Versions[0].Expiry = &now }, ""},
		{"future expiry", func(p *models.Nrf_NFDisc_NFProfile) {
			future := now.Add(time.Hour)
			p.NfServices[0].Versions[0].Expiry = &future
		}, uePolicyTestRoot},
		{"missing address", func(p *models.Nrf_NFDisc_NFProfile) { p.NfServices[0].IpEndPoints = nil }, ""},
		{"bad scheme", func(p *models.Nrf_NFDisc_NFProfile) { p.NfServices[0].Scheme = "ftp" }, ""},
		{"bad prefix", func(p *models.Nrf_NFDisc_NFProfile) { p.NfServices[0].ApiPrefix = "/prefix?bad" }, ""},
		{"prefix", func(p *models.Nrf_NFDisc_NFProfile) {
			p.NfServices[0].ApiPrefix = "/prefix"
		}, uePolicyTestRoot + "/prefix"},
		{"FQDN", func(p *models.Nrf_NFDisc_NFProfile) {
			p.NfServices[0].Fqdn = "pcf.example"
			p.NfServices[0].IpEndPoints[0].Ipv4Address = ""
		}, "http://pcf.example:8000"},
		{"IPv6", func(p *models.Nrf_NFDisc_NFProfile) {
			p.NfServices[0].IpEndPoints[0].Ipv4Address = ""
			p.NfServices[0].IpEndPoints[0].Ipv6Address = "::1"
		}, "http://[::1]:8000"},
		{"endpoint default port", func(p *models.Nrf_NFDisc_NFProfile) {
			p.NfServices[0].IpEndPoints[0].Port = 0
		}, "http://127.0.0.7:80"},
		{"endpoint lowest port", func(p *models.Nrf_NFDisc_NFProfile) {
			p.NfServices[0].IpEndPoints[0].Port = 1
		}, "http://127.0.0.7:1"},
		{"endpoint highest port", func(p *models.Nrf_NFDisc_NFProfile) {
			p.NfServices[0].IpEndPoints[0].Port = 65535
		}, "http://127.0.0.7:65535"},
		{"all endpoints invalid", func(p *models.Nrf_NFDisc_NFProfile) {
			p.NfServices[0].IpEndPoints[0].Port = 65536
			bad := uePolicyTestService()
			bad.ApiPrefix = "http://pcf.example:99999"
			p.NfServices = append(p.NfServices, bad)
		}, ""},
		{"service map", func(p *models.Nrf_NFDisc_NFProfile) {
			p.NfServiceList = map[string]models.Nrf_NFDisc_NFService{"ue": p.NfServices[0]}
			p.NfServices = nil
		}, uePolicyTestRoot},
		{"map precedence", func(p *models.Nrf_NFDisc_NFProfile) {
			bad := uePolicyTestService()
			bad.Versions[0].ApiVersionInUri = "v2"
			p.NfServiceList = map[string]models.Nrf_NFDisc_NFService{"v2": bad}
		}, ""},
		{"exclude preferred v2", func(p *models.Nrf_NFDisc_NFProfile) {
			bad := uePolicyTestService()
			bad.Versions[0].ApiVersionInUri = "v2"
			bad.Priority = 1
			bad.IpEndPoints[0].Ipv4Address = "127.0.0.99"
			p.NfServices[0].Priority = 2
			p.NfServices = append(p.NfServices, bad)
		}, uePolicyTestRoot},
		{"exclude preferred v2 map", func(p *models.Nrf_NFDisc_NFProfile) {
			bad := uePolicyTestService()
			bad.Versions[0].ApiVersionInUri = "v2"
			bad.Priority = 1
			good := uePolicyTestService()
			good.Priority = 2
			p.NfServiceList = map[string]models.Nrf_NFDisc_NFService{"bad": bad, "good": good}
		}, uePolicyTestRoot},
		{"skip broken endpoint", func(p *models.Nrf_NFDisc_NFProfile) {
			bad := uePolicyTestService()
			bad.Priority = 1
			bad.IpEndPoints = nil
			p.NfServices[0].Priority = 2
			p.NfServices = append(p.NfServices, bad)
		}, uePolicyTestRoot},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			profile := uePolicyTestProfile()
			tt.change(&profile)
			before, err := json.Marshal(profile)
			require.NoError(t, err)
			other := uePolicyTestProfile()
			other.NfInstanceId = uePolicyTestOtherID
			other.Priority = 1
			got, err := selectUePolicyPCF([]models.Nrf_NFDisc_NFProfile{other, profile}, uePolicyTestPCFID, now)
			if tt.want == "" {
				require.ErrorIs(t, err, ErrUePolicyPCFUnavailable)
				require.Zero(t, got)
			} else {
				require.NoError(t, err)
				require.Equal(t, amf_context.UePolicyPCF{
					NFInstanceID: uePolicyTestPCFID, APIRoot: tt.want,
				}, got)
			}
			after, err := json.Marshal(profile)
			require.NoError(t, err)
			require.Equal(t, before, after)
		})
	}
	got, err := selectUePolicyPCF(nil, uePolicyTestPCFID, now)
	require.ErrorIs(t, err, ErrUePolicyPCFUnavailable)
	require.Zero(t, got)
}

func TestUePolicyDiscoveryHTTP(t *testing.T) {
	for _, locality := range []string{"", "taipei"} {
		t.Run("locality="+locality, func(t *testing.T) {
			var calls atomic.Int32
			c := uePolicyTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				expected := map[string][]string{
					"target-nf-type": {"PCF"}, "requester-nf-type": {"AMF"},
					"service-names": {"npcf-ue-policy-control"}, "target-nf-instance-id": {uePolicyTestPCFID},
					"supi": {uePolicyTestSupi},
				}
				if locality != "" {
					expected["preferred-locality"] = []string{locality}
				}
				if r.Method != http.MethodGet || r.URL.Path != uePolicyTestDiscoveryPath ||
					!reflect.DeepEqual(map[string][]string(r.URL.Query()), expected) || r.Header.Get("Authorization") != "" {
					t.Errorf("unexpected NRF request: %s %s", r.Method, r.URL)
				}
				profile := uePolicyTestProfile()
				profile.NfInstanceId = strings.ToUpper(uePolicyTestPCFID)
				uePolicyWriteProfiles(t, w, profile)
			})
			c.Context().Locality = locality
			ue := &amf_context.AmfUe{
				Supi: uePolicyTestSupi, PcfId: strings.ToUpper(uePolicyTestPCFID), PcfUri: "http://am-policy.example",
			}
			before := ue.UePolicyAssociationSnapshot()
			request := UePolicyPCFDiscoveryRequest{Supi: ue.Supi, AMPolicyPCFID: ue.PcfId}
			got, err := c.DiscoverUePolicyPCF(t.Context(), request)
			require.NoError(t, err)
			require.Equal(t, uePolicyTestRoot, got.APIRoot)
			require.EqualValues(t, 1, calls.Load())
			require.Equal(t, before, ue.UePolicyAssociationSnapshot())
			require.Equal(t, uePolicyTestPCFID, got.NFInstanceID)
			require.Equal(t, strings.ToUpper(uePolicyTestPCFID), request.AMPolicyPCFID)
			require.Equal(t, strings.ToUpper(uePolicyTestPCFID), ue.PcfId)
			require.Equal(t, "http://am-policy.example", ue.PcfUri)
		})
	}
}

func TestUePolicyDiscoveryOffAndInvalid(t *testing.T) {
	var calls atomic.Int32
	c := uePolicyTestServer(t, func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(500) })
	c.Context().OAuth2Required.Store(true)
	for _, setting := range []*factory.Ursp{nil, {Enabled: false}} {
		c.Config().Configuration.Ursp = setting
		got, err := c.DiscoverUePolicyPCF(t.Context(), uePolicyDiscoveryRequest())
		require.ErrorIs(t, err, ErrUePolicyDiscoveryDisabled)
		require.Zero(t, got)
	}
	c.Config().Configuration.Ursp = &factory.Ursp{Enabled: true}
	for _, request := range []UePolicyPCFDiscoveryRequest{
		{},
		{Supi: uePolicyTestSupi},
		{Supi: uePolicyTestSupi, AMPolicyPCFID: "invalid"},
		{Supi: " ", AMPolicyPCFID: uePolicyTestPCFID},
	} {
		got, err := c.DiscoverUePolicyPCF(t.Context(), request)
		require.ErrorIs(t, err, ErrUePolicyDiscoveryInvalid)
		require.Zero(t, got)
	}
	//nolint:staticcheck // Exercise the explicit invalid-context guard.
	got, err := c.DiscoverUePolicyPCF(nil, uePolicyDiscoveryRequest())
	require.ErrorIs(t, err, ErrUePolicyDiscoveryInvalid)
	require.Zero(t, got)
	c.Context().NrfUri = "http://nrf.example?bad"
	got, err = c.DiscoverUePolicyPCF(t.Context(), uePolicyDiscoveryRequest())
	require.ErrorIs(t, err, ErrUePolicyDiscoveryInvalid)
	require.Zero(t, got)
	require.Zero(t, calls.Load())
}

func TestUePolicyDiscoveryRejectsOtherPCF(t *testing.T) {
	var calls atomic.Int32
	c := uePolicyTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		other := uePolicyTestProfile()
		other.NfInstanceId = uePolicyTestOtherID
		target := uePolicyTestProfile()
		target.NfServices[0].Versions[0].ApiVersionInUri = "v2"
		uePolicyWriteProfiles(t, w, other, target)
	})
	got, err := c.DiscoverUePolicyPCF(t.Context(), uePolicyDiscoveryRequest())
	require.ErrorIs(t, err, ErrUePolicyPCFUnavailable)
	require.Zero(t, got)
	require.EqualValues(t, 1, calls.Load())
}

func TestUePolicyDiscoveryConnectionFailure(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	server.Close()
	c := newTestConsumer(t, newTestAmfContext())
	c.Config().Configuration.Ursp = &factory.Ursp{Enabled: true}
	c.Context().NrfUri = server.URL
	got, err := c.DiscoverUePolicyPCF(t.Context(), uePolicyDiscoveryRequest())
	require.Error(t, err)
	require.Zero(t, got)
}

func TestUePolicyDiscoveryFailures(t *testing.T) {
	for _, status := range []int{400, 403, 404, 500} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls atomic.Int32
			c := uePolicyTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(status)
				uePolicyWriteBody(t, w, []byte(`{"cause":"SYSTEM_FAILURE"}`))
			})
			got, err := c.DiscoverUePolicyPCF(t.Context(), uePolicyDiscoveryRequest())
			require.Error(t, err)
			require.Zero(t, got)
			require.EqualValues(t, 1, calls.Load())
		})
	}
	for _, body := range []string{"null", "{}", `{"nfInstances":[]}`, "invalid JSON"} {
		t.Run(body, func(t *testing.T) {
			c := uePolicyTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				uePolicyWriteBody(t, w, []byte(body))
			})
			got, err := c.DiscoverUePolicyPCF(t.Context(), uePolicyDiscoveryRequest())
			require.Error(t, err)
			require.Zero(t, got)
		})
	}
}

func TestUePolicyDiscoveryCancellation(t *testing.T) {
	for _, tokenStage := range []bool{false, true} {
		t.Run(fmt.Sprint(tokenStage), func(t *testing.T) {
			started := make(chan struct{})
			stopped := make(chan struct{})
			releaseHandler := make(chan struct{})
			var calls atomic.Int32
			c := uePolicyTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) != 1 {
					t.Error("unexpected subsequent request")
					return
				}
				expectedPath := uePolicyTestDiscoveryPath
				if tokenStage {
					expectedPath = uePolicyTestTokenPath
				}
				if r.URL.Path != expectedPath {
					t.Errorf("canceled wrong stage: %s", r.URL.Path)
				}
				close(started)
				defer close(stopped)
				select {
				case <-r.Context().Done():
				case <-releaseHandler: // Also release the handler when an assertion fails.
				}
			})
			c.Context().OAuth2Required.Store(tokenStage)
			ctx, cancel := context.WithCancel(t.Context())
			watchdog, stopWatchdog := context.WithTimeout(t.Context(), testDeadline)
			defer stopWatchdog()
			done := make(chan error, 1)
			exited := make(chan struct{})
			// Registered after the server cleanup, so cancellation and handler release
			// happen before server.Close. Join the worker even on an early test failure.
			t.Cleanup(func() {
				cancel()
				close(releaseHandler)
				cleanup, stop := context.WithTimeout(context.Background(), testDeadline)
				defer stop()
				select {
				case <-exited:
				case <-cleanup.Done():
					t.Error("discovery worker did not exit during cleanup")
				}
			})
			go func() {
				defer close(exited)
				got, err := c.DiscoverUePolicyPCF(ctx, uePolicyDiscoveryRequest())
				if got != (amf_context.UePolicyPCF{}) {
					done <- errors.New("nonzero result on cancellation")
					return
				}
				done <- err
			}()
			select {
			case <-started:
			case err := <-done:
				t.Fatalf("discovery returned before HTTP request started: %v", err)
			case <-watchdog.Done():
				t.Fatal("request did not start before test deadline")
			}
			cancel()
			select {
			case err := <-done:
				require.ErrorIs(t, err, context.Canceled)
			case <-watchdog.Done():
				t.Fatal("discovery did not return after cancellation")
			}
			select {
			case <-stopped:
			case <-watchdog.Done():
				t.Fatal("HTTP handler did not observe cancellation")
			}
			require.EqualValues(t, 1, calls.Load()) // Token cancellation must not start Discovery.
		})
	}
	c := uePolicyTestServer(t, func(w http.ResponseWriter, r *http.Request) { t.Error("unexpected request") })
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	got, err := c.DiscoverUePolicyPCF(ctx, uePolicyDiscoveryRequest())
	require.ErrorIs(t, err, context.Canceled)
	require.Zero(t, got)
}

type uePolicyRoundTripper func(*http.Request) (*http.Response, error)

func (f uePolicyRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestUePolicyDiscoveryDeadline(t *testing.T) {
	for _, budget := range []time.Duration{0, time.Second} {
		t.Run(budget.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := newTestConsumer(t, newTestAmfContext())
				c.Config().Configuration.Ursp = &factory.Ursp{Enabled: true}
				cfg := NFDisc.NewConfiguration()
				cfg.SetBasePath(c.Context().NrfUri)
				var calls int
				cfg.SetHTTPClient(&http.Client{Transport: uePolicyRoundTripper(func(r *http.Request) (*http.Response, error) {
					calls++
					<-r.Context().Done()
					return nil, r.Context().Err()
				})})
				c.nfDiscClients[c.Context().NrfUri] = NFDisc.NewAPIClient(cfg)
				ctx := t.Context()
				expected := uePolicyDiscoveryTimeout
				if budget != 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, budget)
					defer cancel()
					expected = budget
				}
				start := time.Now()
				got, err := c.DiscoverUePolicyPCF(ctx, uePolicyDiscoveryRequest())
				require.ErrorIs(t, err, context.DeadlineExceeded)
				require.Zero(t, got)
				require.Equal(t, expected, time.Since(start))
				require.Equal(t, 1, calls)
			})
		})
	}
}

func TestUePolicyDiscoveryConcurrent(t *testing.T) {
	const workers = 12
	var calls atomic.Int32
	var supis sync.Map
	c := uePolicyTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if _, duplicate := supis.LoadOrStore(r.URL.Query().Get("supi"), true); duplicate {
			t.Error("duplicate SUPI from concurrent queries")
		}
		if r.URL.Query().Get("target-nf-instance-id") != uePolicyTestPCFID {
			t.Error("wrong target ID")
		}
		if r.URL.Query().Get("supi") == "" {
			t.Error("missing SUPI")
		}
		uePolicyWriteProfiles(t, w, uePolicyTestProfile())
	})
	start := make(chan struct{})
	results := make(chan error, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			request := uePolicyDiscoveryRequest()
			request.Supi = fmt.Sprintf("imsi-%015d", i)
			got, err := c.DiscoverUePolicyPCF(t.Context(), request)
			if err == nil && got.APIRoot != uePolicyTestRoot {
				err = errors.New("wrong API root")
			}
			results <- err
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	for err := range results {
		require.NoError(t, err)
	}
	require.EqualValues(t, workers, calls.Load())
	require.Len(t, c.nfDiscClients, 1)
}

func TestUePolicyUUIDIdentity(t *testing.T) {
	for _, requested := range []string{uePolicyTestPCFID, strings.ToUpper(uePolicyTestPCFID)} {
		for _, returned := range []string{
			uePolicyTestPCFID, strings.ToUpper(uePolicyTestPCFID), uePolicyTestOtherID, "invalid", "",
		} {
			t.Run(requested+"/"+returned, func(t *testing.T) {
				profile := uePolicyTestProfile()
				profile.NfInstanceId = returned
				got, err := selectUePolicyPCF([]models.Nrf_NFDisc_NFProfile{profile}, requested, time.Now())
				if strings.EqualFold(returned, uePolicyTestPCFID) {
					require.NoError(t, err)
					require.Equal(t, uePolicyTestPCFID, got.NFInstanceID)
				} else {
					require.ErrorIs(t, err, ErrUePolicyPCFUnavailable)
					require.Zero(t, got)
				}
			})
		}
	}
	for _, requested := range []string{"invalid", "", "6ba7b810-9dad-11d1-80b4-00c04fd430c8"} {
		got, err := selectUePolicyPCF([]models.Nrf_NFDisc_NFProfile{uePolicyTestProfile()}, requested, time.Now())
		require.ErrorIs(t, err, ErrUePolicyDiscoveryInvalid)
		require.Zero(t, got)
	}
}

func TestUePolicyAPIRootAuthority(t *testing.T) {
	for _, raw := range []string{
		"http://pcf.example", "https://pcf.example/operator/%65dge", "http://pcf.example:1",
		"http://pcf.example:65535", "http://[::1]", "https://[2001:db8::1]:65535/prefix",
	} {
		require.True(t, uePolicyAPIRoot(raw), raw)
	}
	for _, raw := range []string{
		"http://pcf.example:0", "http://pcf.example:65536", "http://pcf.example:99999",
		"http://pcf.example:", "http://pcf.example:-1", "http://pcf.example:invalid",
		"http://:8000", "http://[pcf.example]:8000", "http://[127.0.0.7]:8000", "http://2001:db8::1",
		"http://user@pcf.example", "http://pcf.example?query", "http://pcf.example#fragment",
	} {
		require.False(t, uePolicyAPIRoot(raw), raw)
	}
}

func TestUePolicySelectionAPIRootCandidates(t *testing.T) {
	tests := []struct {
		prefix string
		want   string
	}{
		{"http://pcf.example", "http://pcf.example"},
		{"http://pcf.example:1", "http://pcf.example:1"},
		{"http://pcf.example:65535", "http://pcf.example:65535"},
		{"http://[::1]:65535/operator/%65dge", "http://[::1]:65535/operator/%65dge"},
		{"/operator/%65dge", uePolicyTestRoot + "/operator/%65dge"},
		{"http://pcf.example/operator/%65dge", "http://pcf.example/operator/%65dge"},
		{"http://pcf.example" + uePolicyServicePath, ""},
		{"http://pcf.example" + uePolicyServicePath + "/", ""},
		{"http://pcf.example:0", ""},
		{"http://pcf.example:65536", ""},
		{"http://pcf.example:99999", ""},
		{"http://pcf.example:", ""},
		{"http://pcf.example:-1", ""},
		{"http://pcf.example:invalid", ""},
		{"http://[pcf.example]:8000", ""},
	}
	for _, serviceMap := range []bool{false, true} {
		for _, tt := range tests {
			t.Run(fmt.Sprintf("map=%t/%s", serviceMap, tt.prefix), func(t *testing.T) {
				for _, withFallback := range []bool{false, true} {
					profile := uePolicyTestProfile()
					service := uePolicyTestService()
					service.ApiPrefix, service.Priority = tt.prefix, 1
					profile.NfServices = []models.Nrf_NFDisc_NFService{service}
					if withFallback {
						good := uePolicyTestService()
						good.Priority = 2
						profile.NfServices = append(profile.NfServices, good)
					}
					if serviceMap {
						profile.NfServiceList = make(map[string]models.Nrf_NFDisc_NFService)
						for i, entry := range profile.NfServices {
							profile.NfServiceList[fmt.Sprint(i)] = entry
						}
						profile.NfServices = nil
					}
					before, err := json.Marshal(profile)
					require.NoError(t, err)
					got, err := selectUePolicyPCF([]models.Nrf_NFDisc_NFProfile{profile}, uePolicyTestPCFID, time.Now())
					expected := tt.want
					if expected == "" && withFallback {
						expected = uePolicyTestRoot
					}
					if expected == "" {
						require.ErrorIs(t, err, ErrUePolicyPCFUnavailable)
						require.Zero(t, got)
					} else {
						require.NoError(t, err)
						require.Equal(t, expected, got.APIRoot)
					}
					after, err := json.Marshal(profile)
					require.NoError(t, err)
					require.Equal(t, before, after)
				}
			})
		}
	}
}
