package consumer

import (
	"testing"

	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
)

func TestUePolicyAssociationURI(t *testing.T) {
	pcf := amf_context.UePolicyPCF{NFInstanceID: uePolicyTestPCFID, APIRoot: "https://pcf.example/operator/%65dge"}
	collection := pcf.APIRoot + uePolicyServicePath + "/policies/"
	for _, tt := range []struct{ segment, id string }{
		{"abc123", "abc123"},
		{"a%2Fb", "a/b"},
		{"a%2fb", "a/b"},
		{"a%252Fb", "a%2Fb"},
		{"a%3Fb%23c%20d", "a?b#c d"},
		{"%61", "a"},
		{"a%20b", "a b"},
	} {
		t.Run(tt.segment, func(t *testing.T) {
			ref := amf_context.UePolicyAssociationRef{ID: tt.id, URI: collection + tt.segment}
			got, err := validateUePolicyAssociationURI(pcf, ref)
			require.NoError(t, err)
			require.Equal(t, ref, got)
			ref.ID = ""
			got, err = validateUePolicyAssociationURI(pcf, ref)
			require.NoError(t, err)
			require.Equal(t, tt.id, got.ID)
		})
	}
	for _, root := range []string{
		"https://PCF.EXAMPLE:443/operator/edge", "https://pcf.example/operator/%65dge",
		"https://pcf.example:00443/operator/edge",
	} {
		ref := amf_context.UePolicyAssociationRef{URI: root + uePolicyServicePath + "/policies/a"}
		got, err := validateUePolicyAssociationURI(pcf, ref)
		require.NoError(t, err)
		require.Equal(t, ref.URI, got.URI)
	}
	for _, uri := range []string{
		"", "/policies/a", collection, collection + "a/b", collection + ".", collection + "%2e%2e",
		collection + "%00", collection + "%20", collection + "%ZZ", collection + "a?x=1", collection + "a b",
		collection + "a?", collection + "a#", collection + "a#frag",
		"https://evil.example/operator/edge" + uePolicyServicePath + "/policies/a",
		"http://pcf.example/operator/edge" + uePolicyServicePath + "/policies/a",
		"https://pcf.example:444/operator/edge" + uePolicyServicePath + "/policies/a",
		"https://pcf.example:/operator/edge" + uePolicyServicePath + "/policies/a",
		"https://pcf.example:0/operator/edge" + uePolicyServicePath + "/policies/a",
		"https://pcf.example:65536/operator/edge" + uePolicyServicePath + "/policies/a",
		"https://user@pcf.example/operator/edge" + uePolicyServicePath + "/policies/a",
		"https://pcf.example/wrong" + uePolicyServicePath + "/policies/a",
		"https://pcf.example/operator/edge/../edge" + uePolicyServicePath + "/policies/a",
		"https://pcf.example/operator/edge%2Fnpcf-ue-policy-control/v1/policies/a",
	} {
		got, err := validateUePolicyAssociationURI(pcf, amf_context.UePolicyAssociationRef{URI: uri})
		require.ErrorIs(t, err, ErrUePolicyInvalidRequest, uri)
		require.Zero(t, got)
	}
	got, err := validateUePolicyAssociationURI(pcf,
		amf_context.UePolicyAssociationRef{ID: "a%2Fb", URI: collection + "a%2Fb"})
	require.ErrorIs(t, err, ErrUePolicyInvalidRequest)
	require.Zero(t, got)
	for _, root := range []string{"http://[::1]", "https://[2001:db8::1]:65535/prefix"} {
		v6 := amf_context.UePolicyPCF{NFInstanceID: uePolicyTestPCFID, APIRoot: root}
		_, err = validateUePolicyAssociationURI(v6,
			amf_context.UePolicyAssociationRef{URI: root + uePolicyServicePath + "/policies/a"})
		require.NoError(t, err)
	}
}
