package consumer

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/h2non/gock"
	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
)

func TestUePolicyDiscoveryOAuth(t *testing.T) {
	var tokenCalls, discoveryCalls atomic.Int32
	c := uePolicyTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case uePolicyTestTokenPath:
			tokenCalls.Add(1)
			if err := r.ParseForm(); err != nil {
				t.Errorf("token form: %v", err)
			}
			expected := map[string]string{
				"grant_type": "client_credentials", "nfInstanceId": testNfId,
				"nfType": "AMF", "targetNfType": "NRF", "targetNfInstanceId": uePolicyTestOtherID,
				"scope": "nnrf-disc",
			}
			if r.Method != http.MethodPost || len(r.PostForm) != len(expected) {
				t.Errorf("invalid token request: %v", r.PostForm)
			}
			for key, value := range expected {
				if r.PostForm.Get(key) != value {
					t.Errorf("token %s: got %q, want %q", key, r.PostForm.Get(key), value)
				}
			}
			w.Header().Set("Content-Type", "application/json")
			uePolicyWriteBody(t, w, []byte(`{"access_token":"ue-policy-token","token_type":"Bearer","expires_in":60}`))
		case uePolicyTestDiscoveryPath:
			discoveryCalls.Add(1)
			if r.Header.Get("Authorization") != "Bearer ue-policy-token" {
				t.Error("missing discovery bearer token")
			}
			uePolicyWriteProfiles(t, w, uePolicyTestProfile())
		default:
			t.Errorf("unexpected request %s", r.URL)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	c.Context().OAuth2Required.Store(true)
	got, err := c.DiscoverUePolicyPCF(t.Context(), uePolicyDiscoveryRequest())
	require.NoError(t, err)
	require.Equal(t, uePolicyTestRoot, got.APIRoot)
	require.EqualValues(t, 1, tokenCalls.Load())
	require.EqualValues(t, 1, discoveryCalls.Load())
	type contextKey struct{}
	parent, cancel := context.WithTimeout(context.WithValue(t.Context(), contextKey{}, "retained"), time.Minute)
	defer cancel()
	authenticated, err := uePolicyDiscoveryTokenContext(parent, c.Context())
	require.NoError(t, err)
	require.Equal(t, "retained", authenticated.Value(contextKey{}))
	deadline, ok := authenticated.Deadline()
	require.True(t, ok)
	expectedDeadline, _ := parent.Deadline()
	require.Equal(t, expectedDeadline, deadline)
	cancel()
	require.ErrorIs(t, authenticated.Err(), context.Canceled)
}

func TestUePolicyDiscoveryTokenFailure(t *testing.T) {
	for _, body := range []string{"null", "{}", `{"access_token":" "}`, "invalid JSON", "denied"} {
		t.Run(body, func(t *testing.T) {
			var calls atomic.Int32
			c := uePolicyTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path != uePolicyTestTokenPath {
					t.Error("discovery after token failure")
				}
				w.Header().Set("Content-Type", "application/json")
				if body == "denied" {
					w.WriteHeader(http.StatusForbidden)
				}
				uePolicyWriteBody(t, w, []byte(body))
			})
			c.Context().OAuth2Required.Store(true)
			got, err := c.DiscoverUePolicyPCF(t.Context(), uePolicyDiscoveryRequest())
			require.Error(t, err)
			require.Zero(t, got)
			require.EqualValues(t, 1, calls.Load())
		})
	}
}

func TestUePolicyDiscoveryTokenContext(t *testing.T) {
	c := newTestConsumer(t, newTestAmfContext())
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	got, err := uePolicyDiscoveryTokenContext(ctx, c.Context())
	require.NoError(t, err)
	require.Same(t, ctx, got)
	require.Nil(t, got.Value(openapi.ContextOAuth2))
	c.Context().OAuth2Required.Store(true)
	for _, id := range []string{"", "invalid", "6ba7b810-9dad-11d1-80b4-00c04fd430c8"} {
		c.Context().NrfNfInstanceID = id
		_, err = uePolicyDiscoveryTokenContext(ctx, c.Context())
		require.ErrorIs(t, err, ErrUePolicyDiscoveryInvalid)
	}
	c.Context().NrfNfInstanceID = uePolicyTestOtherID
	c.Context().NfId = " "
	_, err = uePolicyDiscoveryTokenContext(ctx, c.Context())
	require.ErrorIs(t, err, ErrUePolicyDiscoveryInvalid)
}

func TestUePolicyDiscoveryOAuthSharedDeadline(t *testing.T) {
	tests := []struct {
		name           string
		callerBudget   time.Duration
		expected       time.Duration
		discoveryCalls int
	}{
		{"shared five seconds", 0, 5 * time.Second, 1},
		{"caller deadline in discovery", 4 * time.Second, 4 * time.Second, 1},
		{"caller deadline in token", 2 * time.Second, 2 * time.Second, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := newNrfTestConsumer(t)
				c.Config().Configuration.Ursp = &factory.Ursp{Enabled: true}
				c.Context().OAuth2Required.Store(true)
				c.Context().NrfNfInstanceID = uePolicyTestOtherID
				var tokenCalls, discoveryCalls int
				gock.New(testNrfUri).Post(uePolicyTestTokenPath).Reply(http.StatusOK).
					JSON(map[string]any{"access_token": "shared-budget-token", "token_type": "Bearer", "expires_in": 60}).
					Map(func(r *http.Response) *http.Response { tokenCalls++; return r }).Delay(3 * time.Second)
				gock.New(testNrfUri).Get(uePolicyTestDiscoveryPath).Reply(http.StatusOK).
					JSON(models.Nrf_NFDisc_SearchResult{NfInstances: []models.Nrf_NFDisc_NFProfile{uePolicyTestProfile()}}).
					Map(func(r *http.Response) *http.Response {
						discoveryCalls++
						deadline, ok := r.Request.Context().Deadline()
						if !ok {
							t.Error("discovery request has no deadline")
						}
						// The token request used three seconds of the same budget.
						require.Equal(t, tt.expected-3*time.Second, time.Until(deadline))
						return r
					}).Delay(3 * time.Second)
				ctx := t.Context()
				if tt.callerBudget != 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, tt.callerBudget)
					defer cancel()
				}
				start := time.Now()
				got, err := c.DiscoverUePolicyPCF(ctx, uePolicyDiscoveryRequest())
				require.ErrorIs(t, err, context.DeadlineExceeded)
				require.Zero(t, got)
				require.Equal(t, tt.expected, time.Since(start))
				require.Equal(t, 1, tokenCalls)
				require.Equal(t, tt.discoveryCalls, discoveryCalls)
			})
		})
	}
}

func TestUePolicyDiscoveryOAuthTokenCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newNrfTestConsumer(t)
		c.Config().Configuration.Ursp = &factory.Ursp{Enabled: true}
		c.Context().OAuth2Required.Store(true)
		c.Context().NrfNfInstanceID = uePolicyTestOtherID
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var tokenCalls, discoveryCalls int
		gock.New(testNrfUri).Post(uePolicyTestTokenPath).Reply(http.StatusOK).
			JSON(map[string]any{"access_token": "canceled-token", "token_type": "Bearer", "expires_in": 60}).
			Map(func(r *http.Response) *http.Response { tokenCalls++; cancel(); return r })
		gock.New(testNrfUri).Get(uePolicyTestDiscoveryPath).Reply(http.StatusOK).
			JSON(models.Nrf_NFDisc_SearchResult{}).
			Map(func(r *http.Response) *http.Response { discoveryCalls++; return r })
		got, err := c.DiscoverUePolicyPCF(ctx, uePolicyDiscoveryRequest())
		require.ErrorIs(t, err, context.Canceled)
		require.Zero(t, got)
		require.Equal(t, 1, tokenCalls)
		require.Zero(t, discoveryCalls)
	})
}

func TestUePolicyAssociationTokenFailures(t *testing.T) {
	for _, body := range []string{
		"null", "{}", `{"access_token":" "}`, "malformed", strings.Repeat("x", uePolicyResponseLimit+1),
	} {
		t.Run(fmt.Sprintf("bytes=%d/%s", len(body), body[:min(len(body), 12)]), func(t *testing.T) {
			var calls atomic.Int32
			c := uePolicyTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path != uePolicyTestTokenPath {
					t.Error("PCF called after token failure")
				}
				w.Header().Set("Content-Type", "application/json")
				uePolicyWriteBody(t, w, []byte(body))
			})
			c.Context().OAuth2Required.Store(true)
			out := c.UEPolicyControlCreate(t.Context(), uePolicyAssociationPCF(c), uePolicyAssociationRequest(t))
			require.Error(t, out.Err)
			require.Equal(t, amf_context.UePolicyCreateFailed, out.Result.Outcome)
			require.EqualValues(t, 1, calls.Load())
			require.NotContains(t, out.Err.Error(), uePolicyTestSupi)
		})
	}
}
