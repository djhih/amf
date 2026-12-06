package processor

import (
	"testing"

	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/openapi/models"
)

func TestN1N2SubscriptionAPIRoot(t *testing.T) {
	self := amf_context.GetSelf()
	previous := self.NfService
	t.Cleanup(func() { self.NfService = previous })
	for _, tc := range []struct {
		name                           string
		scheme                         models.UriScheme
		fqdn, ipv4, ipv6, prefix, want string
	}{
		{name: "IPv4", scheme: models.UriScheme_HTTP, ipv4: "127.0.0.18", want: "http://127.0.0.18:8000"},
		{
			name: "IPv6 escaped prefix", scheme: models.UriScheme_HTTP, ipv6: "2001:db8::18",
			prefix: "/edge%2Fsite", want: "http://[2001:db8::18]:8000/edge%2Fsite",
		},
		{
			name: "TLS FQDN", scheme: models.UriScheme_HTTPS, fqdn: "amf.example.org",
			prefix: "/operator/sbi/", want: "https://amf.example.org:8000/operator/sbi",
		},
		{name: "TLS IPv4", scheme: models.UriScheme_HTTPS, ipv4: "127.0.0.18", want: "https://127.0.0.18:8000"},
		{
			name: "TLS IPv6", scheme: models.UriScheme_HTTPS, ipv6: "2001:db8::18",
			prefix: "/edge%2Fsite", want: "https://[2001:db8::18]:8000/edge%2Fsite",
		},
		{
			name: "legacy absolute prefix", scheme: models.UriScheme_HTTP,
			prefix: "http://amf.example.org:8000/edge%20site/", want: "http://amf.example.org:8000/edge%20site",
		},
		{name: "bad prefix", scheme: models.UriScheme_HTTP, ipv4: "127.0.0.18", prefix: "//untrusted.invalid/prefix"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			self.NfService = map[models.Nrf_NFMgmt_ServiceName]models.Nrf_NFMgmt_NFService{
				models.Nrf_NFMgmt_ServiceName_NAMF_COMM: {
					ServiceName:     models.Nrf_NFMgmt_ServiceName_NAMF_COMM,
					NfServiceStatus: models.Nrf_NFMgmt_NFServiceStatus_REGISTERED,
					Scheme:          tc.scheme, Fqdn: tc.fqdn, ApiPrefix: tc.prefix,
					IpEndPoints: []models.Nrf_NFMgmt_IpEndPoint{{Ipv4Address: tc.ipv4, Ipv6Address: tc.ipv6, Port: 8000}},
				},
			}
			got, err := n1n2SubscriptionAPIRoot()
			if tc.want == "" {
				require.Error(t, err)
				require.Empty(t, got)
			} else {
				require.NoError(t, err)
				require.Equal(t, tc.want, got)
			}
		})
	}
}
