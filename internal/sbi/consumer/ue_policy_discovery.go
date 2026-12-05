package consumer

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/util"
	"github.com/free5gc/openapi/models"
	Nnrf_NFDiscovery "github.com/free5gc/openapi/nrf/NFDisc"
)

const (
	uePolicyDiscoveryTimeout = 5 * time.Second
	uePolicyServicePath      = "/npcf-ue-policy-control/v1"
)

var (
	ErrUePolicyDiscoveryDisabled = errors.New("URSP discovery is disabled")
	ErrUePolicyDiscoveryInvalid  = errors.New("invalid UE policy discovery input")
	ErrUePolicyPCFUnavailable    = errors.New("AM policy PCF has no usable UE policy v1 service")
)

type UePolicyPCFDiscoveryRequest struct {
	Supi          string
	AMPolicyPCFID string
}

// DiscoverUePolicyPCF only discovers the existing AM policy PCF's UE policy service.
// It neither reserves an association operation nor reads or writes any AmfUe.
// Configuration and NF identity must be initialized before concurrent use.
// Query and result NF instance IDs use uuid.UUID.String(): lowercase, hyphenated.
func (s *nnrfService) DiscoverUePolicyPCF(
	ctx context.Context, request UePolicyPCFDiscoveryRequest,
) (amf_context.UePolicyPCF, error) {
	var empty amf_context.UePolicyPCF
	if !s.consumer.Config().GetUrspEnabled() {
		return empty, ErrUePolicyDiscoveryDisabled
	}
	self := s.consumer.Context()
	pcfID, parseErr := uuid.Parse(request.AMPolicyPCFID)
	if ctx == nil || strings.TrimSpace(request.Supi) == "" ||
		parseErr != nil || pcfID.Version() != 4 || !uePolicyAPIRoot(self.NrfUri) {
		return empty, ErrUePolicyDiscoveryInvalid
	}
	// Normalize the value copy, never the existing AM policy field.
	request.AMPolicyPCFID = pcfID.String()
	ctx, cancel := context.WithTimeout(ctx, uePolicyDiscoveryTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	ctx, err := uePolicyDiscoveryTokenContext(ctx, self)
	if err != nil {
		return empty, fmt.Errorf("UE policy NRF token: %w", err)
	}
	if err = ctx.Err(); err != nil {
		return empty, err
	}
	target, requester := models.Nrf_NFMgmt_NFType_PCF, models.Nrf_NFMgmt_NFType_AMF
	query := &Nnrf_NFDiscovery.SearchNFInstancesRequest{
		TargetNfType: &target, RequesterNfType: &requester,
		ServiceNames:       []models.Nrf_NFMgmt_ServiceName{models.Nrf_NFMgmt_ServiceName_NPCF_UE_POLICY_CONTROL},
		TargetNfInstanceId: &request.AMPolicyPCFID, Supi: &request.Supi,
	}
	if self.Locality != "" {
		locality := self.Locality
		query.PreferredLocality = &locality
	}
	client := s.getNFDiscClient(self.NrfUri)
	res, err := client.NFInstancesStoreApi.SearchNFInstances(ctx, query)
	if err != nil {
		return empty, fmt.Errorf("UE policy NRF discovery: %w", err)
	}
	if err = ctx.Err(); err != nil {
		return empty, err
	}
	if res == nil || res.Nrf_NFDisc_SearchResult == nil {
		return empty, fmt.Errorf("UE policy NRF discovery: missing search result")
	}
	return selectUePolicyPCF(res.Nrf_NFDisc_SearchResult.NfInstances, request.AMPolicyPCFID, time.Now())
}

func uePolicyNFInstanceID(raw string) bool {
	id, err := uuid.Parse(raw)
	return err == nil && id.Version() == 4
}

func uePolicyAPIRoot(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") {
		return false
	}
	host := u.Hostname()
	if strings.Contains(host, ":") || strings.HasPrefix(u.Host, "[") {
		// An IP literal must be bracketed IPv6, not an unbracketed address or
		// an arbitrary reg-name enclosed in brackets.
		if !strings.HasPrefix(u.Host, "[") || !strings.Contains(host, ":") || net.ParseIP(host) == nil {
			return false
		}
	}
	if port := u.Port(); port != "" {
		number, parseErr := strconv.ParseUint(port, 10, 16)
		return parseErr == nil && number != 0
	}
	// Omitted ports use the scheme default; an explicit empty port is invalid.
	return !strings.HasSuffix(u.Host, ":")
}

func uePolicyV1Service(service *models.Nrf_NFDisc_NFService, now time.Time) bool {
	if service.ServiceName != models.Nrf_NFMgmt_ServiceName_NPCF_UE_POLICY_CONTROL ||
		service.NfServiceStatus != models.Nrf_NFMgmt_NFServiceStatus_REGISTERED {
		return false
	}
	for _, version := range service.Versions {
		if version.ApiVersionInUri == "v1" && (version.Expiry == nil || version.Expiry.After(now)) {
			return true
		}
	}
	return false
}

func uePolicyUsableService(
	profile *models.Nrf_NFDisc_NFProfile, service *models.Nrf_NFDisc_NFService, now time.Time,
) bool {
	if !uePolicyV1Service(service, now) {
		return false
	}
	// Resolve each candidate independently so a legacy URL with an invalid
	// authority cannot win selection and hide another usable service.
	single := *profile
	single.NfServiceList = nil
	single.NfServices = []models.Nrf_NFDisc_NFService{*service}
	root := util.SearchNFServiceUri(&single, models.Nrf_NFMgmt_ServiceName_NPCF_UE_POLICY_CONTROL)
	if !uePolicyAPIRoot(root) {
		return false
	}
	// Legacy absolute apiPrefix supports {scheme}://{authority}[/deploymentPrefix].
	// A full UE service base URI is ambiguous and unsupported: reject it rather
	// than stripping a path. Standard relative apiPrefix retains resolver semantics.
	if strings.HasPrefix(service.ApiPrefix, "http://") || strings.HasPrefix(service.ApiPrefix, "https://") {
		u, err := url.Parse(root)
		if err != nil || strings.HasSuffix(strings.TrimRight(u.Path, "/"), uePolicyServicePath) {
			return false
		}
	}
	return true
}

func selectUePolicyPCF(
	instances []models.Nrf_NFDisc_NFProfile, requiredID string, now time.Time,
) (amf_context.UePolicyPCF, error) {
	wanted, err := uuid.Parse(requiredID)
	if err != nil || wanted.Version() != 4 {
		return amf_context.UePolicyPCF{}, ErrUePolicyDiscoveryInvalid
	}
	var candidates []models.Nrf_NFDisc_NFProfile
	for i := range instances {
		profile := &instances[i]
		id, parseErr := uuid.Parse(profile.NfInstanceId)
		if parseErr != nil || id != wanted ||
			profile.NfType != models.Nrf_NFMgmt_NFType_PCF ||
			profile.NfStatus != models.Nrf_NFMgmt_NFStatus_REGISTERED {
			continue
		}
		// Copy the containers before filtering. The resolver prefers nfServiceList
		// over nfServices; never expose an unfiltered alternate representation.
		filtered := *profile
		filtered.NfInstanceId = wanted.String()
		filtered.NfServices = nil
		filtered.NfServiceList = nil
		if len(profile.NfServiceList) != 0 {
			filtered.NfServiceList = make(map[string]models.Nrf_NFDisc_NFService)
			for id, service := range profile.NfServiceList {
				if uePolicyUsableService(profile, &service, now) {
					filtered.NfServiceList[id] = service
				}
			}
		} else {
			for j := range profile.NfServices {
				if uePolicyUsableService(profile, &profile.NfServices[j], now) {
					filtered.NfServices = append(filtered.NfServices, profile.NfServices[j])
				}
			}
		}
		candidates = append(candidates, filtered)
	}
	profile, root := util.SelectNFService(candidates, models.Nrf_NFMgmt_ServiceName_NPCF_UE_POLICY_CONTROL)
	if profile == nil || !uePolicyAPIRoot(root) {
		return amf_context.UePolicyPCF{}, ErrUePolicyPCFUnavailable
	}
	return amf_context.UePolicyPCF{NFInstanceID: profile.NfInstanceId, APIRoot: root}, nil
}
