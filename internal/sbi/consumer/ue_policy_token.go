package consumer

import (
	"context"
	"fmt"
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
	configuration := AccTok.NewConfiguration()
	configuration.SetBasePath(self.NrfUri)
	configuration.SetMetrics(sbi_metrics.SbiMetricHook)
	client := AccTok.NewAPIClient(configuration)
	request := &AccTok.AccessTokenRequestRequest{}
	request.SetGrantType("client_credentials")
	request.SetNfInstanceId(self.NfId)
	request.SetNfType(models.Nrf_NFMgmt_NFType_AMF)
	request.SetTargetNfType(models.Nrf_NFMgmt_NFType_NRF)
	request.SetTargetNfInstanceId(self.NrfNfInstanceID)
	request.SetScope(string(models.Nrf_NFMgmt_ServiceName_NNRF_DISC))
	res, err := client.AccessTokenRequestApi.AccessTokenRequest(ctx, request)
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
