package consumer

import (
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/openapi/models"
)

func uePolicyAbsoluteURI(raw string) bool {
	// net/url accepts raw spaces in paths and escapes them on String(). Require
	// an actual URI at the trust boundary rather than silently repairing it.
	return uePolicyAPIRoot(raw) && !strings.ContainsFunc(raw, unicode.IsSpace)
}

// Origins compare host names case-insensitively and IP literals numerically,
// without DNS lookups or accepting aliases. Only omitted ports use defaults.
func uePolicyOrigin(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == string(models.UriScheme_HTTPS) {
			port = "443"
		}
	} else if number, err := strconv.ParseUint(port, 10, 16); err == nil {
		port = strconv.FormatUint(number, 10)
	}
	return u.Scheme + "://" + net.JoinHostPort(host, port)
}

func uePolicyPathSegmentsValid(escaped string) bool {
	for _, part := range strings.Split(escaped, "/") {
		decoded, err := url.PathUnescape(part)
		if err != nil || decoded == "." || decoded == ".." || !utf8.ValidString(decoded) ||
			strings.ContainsFunc(decoded, unicode.IsControl) {
			return false
		}
	}
	return true
}

func uePolicyCollectionURI(pcf amf_context.UePolicyPCF) (string, error) {
	if !uePolicyNFInstanceID(pcf.NFInstanceID) || !uePolicyAbsoluteURI(pcf.APIRoot) {
		return "", ErrUePolicyInvalidRequest
	}
	u, err := url.Parse(pcf.APIRoot)
	if err != nil || !uePolicyPathSegmentsValid(u.EscapedPath()) {
		return "", ErrUePolicyInvalidRequest
	}
	// Discovery returns apiRoot, including any deployment prefix, not a service base.
	return strings.TrimRight(pcf.APIRoot, "/") + uePolicyServicePath + "/policies", nil
}

// validateUePolicyAssociationURI preserves the URI's escaped spelling. Split
// before decoding, and decode the ID exactly once, as the Context layer does.
func validateUePolicyAssociationURI(
	pcf amf_context.UePolicyPCF, ref amf_context.UePolicyAssociationRef,
) (amf_context.UePolicyAssociationRef, error) {
	empty := amf_context.UePolicyAssociationRef{}
	collection, err := uePolicyCollectionURI(pcf)
	if err != nil || !uePolicyAbsoluteURI(ref.URI) {
		return empty, ErrUePolicyInvalidRequest
	}
	want, err := url.Parse(collection)
	if err != nil {
		return empty, ErrUePolicyInvalidRequest
	}
	u, err := url.Parse(ref.URI)
	if err != nil || uePolicyOrigin(u) != uePolicyOrigin(want) || !uePolicyPathSegmentsValid(u.EscapedPath()) {
		return empty, ErrUePolicyInvalidRequest
	}
	wantParts := strings.Split(want.EscapedPath(), "/")
	parts := strings.Split(u.EscapedPath(), "/")
	if len(parts) != len(wantParts)+1 {
		return empty, ErrUePolicyInvalidRequest
	}
	for i, part := range wantParts {
		decodedWant, wantErr := url.PathUnescape(part)
		decodedActual, actualErr := url.PathUnescape(parts[i])
		if wantErr != nil || actualErr != nil || decodedActual != decodedWant {
			return empty, ErrUePolicyInvalidRequest
		}
	}
	escapedID := parts[len(parts)-1]
	if escapedID == "" {
		return empty, ErrUePolicyInvalidRequest
	}
	id, err := url.PathUnescape(escapedID)
	if err != nil || strings.TrimSpace(id) == "" || (ref.ID != "" && ref.ID != id) {
		return empty, ErrUePolicyInvalidRequest
	}
	return amf_context.UePolicyAssociationRef{ID: id, URI: u.String()}, nil
}

// ValidateUePolicyAssociationRef shares the consumer's canonical resource checks
// with the association callback boundary; it performs no I/O or state changes.
func ValidateUePolicyAssociationRef(pcf amf_context.UePolicyPCF,
	ref amf_context.UePolicyAssociationRef,
) (amf_context.UePolicyAssociationRef, error) {
	return validateUePolicyAssociationURI(pcf, ref)
}
