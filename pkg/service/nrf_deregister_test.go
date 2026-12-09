package service

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/uepolicy"
	"github.com/free5gc/openapi/models"
)

type fakeNFDeregisterer struct {
	calls   int
	problem *models.ProblemDetails
	err     error
}

func (f *fakeNFDeregisterer) SendDeregisterNFInstance() (*models.ProblemDetails, error) {
	f.calls++
	return f.problem, f.err
}

// Before ursp/supi-recovery, terminateProcedure returned before the NRF
// deregistration whenever UE policy cleanup was unresolved, leaving a stale NF
// profile behind (TS 23.502 V17.11.0 clause 4.17.3). The deregistration must be
// sent exactly once whatever the UE policy shutdown result, and its own failure
// is only logged.
func TestDeregisterFromNRFDespiteUnresolvedUePolicy(t *testing.T) {
	for _, policyErr := range []error{
		nil,
		uepolicy.ErrUnresolved,
		errors.Join(context.DeadlineExceeded, uepolicy.ErrUnresolved),
	} {
		for _, nrf := range []*fakeNFDeregisterer{
			{},
			{problem: &models.ProblemDetails{Status: 404, Cause: "RESOURCE_NOT_FOUND"}},
			{err: errors.New("connection refused")},
		} {
			require.NotPanics(t, func() { deregisterFromNRF(nrf, policyErr) })
			require.Equal(t, 1, nrf.calls, "policyErr=%v", policyErr)
		}
	}
}
