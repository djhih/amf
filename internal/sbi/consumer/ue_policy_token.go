package consumer

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/oauth2"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/openapi/nrf/AccTok"
	sbi_metrics "github.com/free5gc/util/metrics/sbi"
)

// uePolicyDiscoveryTokenContext is private to the new discovery flow. Unlike
// oauth.GetTokenCtx it passes the caller's deadline to the token HTTP request.
// Tokens are intentionally not cached here; the existing global cache is unchanged.
func uePolicyDiscoveryTokenContext(ctx context.Context, self *amf_context.AMFContext) (context.Context, error) {
	if !self.OAuth2Required.Load() {
		return ctx, nil
	}
	// Preserve GetTokenCtxForNRF's instance-targeted request and ID validation,
	// and oauth.GetTokenCtx's nonblank consumer, NRF URI and access-token checks.
	if !uePolicyNFInstanceID(strings.TrimSpace(self.NrfNfInstanceID)) || strings.TrimSpace(self.NfId) == "" ||
		strings.TrimSpace(self.NrfUri) == "" {
		return nil, fmt.Errorf("%w: invalid NRF token identity", ErrUePolicyDiscoveryInvalid)
	}
	return uePolicyRequestToken(ctx, self, models.Nrf_NFMgmt_NFType_NRF, self.NrfNfInstanceID,
		models.Nrf_NFMgmt_ServiceName_NNRF_DISC, nil)
}

func uePolicyAssociationTokenContext(
	ctx context.Context, self *amf_context.AMFContext, pcfID string, client *http.Client,
) (context.Context, error) {
	if !self.OAuth2Required.Load() {
		return ctx, nil
	}
	if client == nil || !uePolicyNFInstanceID(pcfID) || strings.TrimSpace(self.NfId) == "" ||
		!uePolicyAbsoluteURI(self.NrfUri) {
		return nil, ErrUePolicyInvalidRequest
	}
	return uePolicyRequestToken(ctx, self, models.Nrf_NFMgmt_NFType_PCF, pcfID,
		models.Nrf_NFMgmt_ServiceName_NPCF_UE_POLICY_CONTROL, client)
}

// Only the new association path uses the bounded, no-redirect transport. The
// discovery wrapper retains its original SDK request, target and error semantics.
func uePolicyRequestToken(
	ctx context.Context, self *amf_context.AMFContext, target models.Nrf_NFMgmt_NFType,
	targetID string, scope models.Nrf_NFMgmt_ServiceName, httpClient *http.Client,
) (context.Context, error) {
	configuration := AccTok.NewConfiguration()
	configuration.SetBasePath(self.NrfUri)
	configuration.SetMetrics(sbi_metrics.SbiMetricHook)
	request := &AccTok.AccessTokenRequestRequest{}
	request.SetGrantType("client_credentials")
	request.SetNfInstanceId(self.NfId)
	request.SetNfType(models.Nrf_NFMgmt_NFType_AMF)
	request.SetTargetNfType(target)
	request.SetTargetNfInstanceId(targetID)
	request.SetScope(string(scope))
	var res *AccTok.AccessTokenRequestResponse
	var err error
	if httpClient != nil {
		configuration.SetHTTPClient(httpClient)
		res, err = uePolicyAssociationTokenRequest(ctx, configuration, request)
	} else {
		client := AccTok.NewAPIClient(configuration)
		res, err = client.AccessTokenRequestApi.AccessTokenRequest(ctx, request)
	}
	if err != nil {
		return nil, fmt.Errorf("access token request: %w", err)
	}
	if res == nil || res.Nrf_AccTok_AccessTokenRsp == nil ||
		strings.TrimSpace(res.Nrf_AccTok_AccessTokenRsp.Access_token) == "" {
		return nil, fmt.Errorf("invalid access token response: missing access token")
	}
	response := res.Nrf_AccTok_AccessTokenRsp
	token := &oauth2.Token{
		AccessToken: response.Access_token, TokenType: response.Token_type,
		Expiry: time.Unix(time.Now().Unix()+int64(response.Expires_in), 0),
	}
	return context.WithValue(ctx, openapi.ContextOAuth2, oauth2.StaticTokenSource(token)), nil
}

func uePolicyAssociationTokenRequest(
	ctx context.Context, cfg *AccTok.Configuration, input *AccTok.AccessTokenRequestRequest,
) (*AccTok.AccessTokenRequestResponse, error) {
	form := url.Values{
		"grant_type": {*input.GrantType}, "nfInstanceId": {*input.NfInstanceId}, "scope": {*input.Scope},
		"nfType": {string(*input.NfType)}, "targetNfType": {string(*input.TargetNfType)},
		"targetNfInstanceId": {*input.TargetNfInstanceId},
	}
	if len(form.Encode()) > uePolicyRequestLimit {
		return nil, ErrUePolicyBodyLimit
	}
	configuration := &uePolicyNoRedirectConfiguration{cfg}
	request, err := openapi.PrepareRequest(ctx, configuration, cfg.BasePath()+"/oauth2/token", http.MethodPost, nil,
		map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
		nil, form, "", "", nil)
	if err != nil {
		return nil, uePolicySafeError("token preparation", err)
	}
	response, err := openapi.CallAPI(configuration, request)
	if err != nil || response == nil {
		return nil, uePolicySafeError("token transport", err)
	}
	//nolint:errcheck // Body-read and token validation errors are reported separately.
	defer response.Body.Close()
	body, err := readUePolicyBody(response)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK || !uePolicyJSON(response) {
		return nil, ErrUePolicyProtocol
	}
	var token *models.Nrf_AccTok_AccessTokenRsp
	if json.Unmarshal(body, &token) != nil || token == nil {
		return nil, ErrUePolicyProtocol
	}
	return &AccTok.AccessTokenRequestResponse{Nrf_AccTok_AccessTokenRsp: token}, nil
}
