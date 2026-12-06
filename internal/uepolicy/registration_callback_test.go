package uepolicy

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/openapi/models"
)

func TestUePolicyRegistrationCallbackAtomicCompletion(t *testing.T) {
	entered, response := make(chan struct{}), make(chan struct{})
	validated, apply := make(chan struct{}), make(chan struct{})
	var releaseResponse, releaseApply sync.Once
	defer releaseResponse.Do(func() { close(response) })
	defer releaseApply.Do(func() { close(apply) })
	amf := &amf_context.AMFContext{
		NfId:            testOtherPCFID,
		ServedGuamiList: []models.Guami{{AmfId: "cafe00", PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}}},
	}
	ue := amf.NewAmfUe(testSUPI)
	t.Cleanup(ue.Remove)
	api := &fakeConsumer{create: func(_ context.Context, request models.Pcf_UEPolCtrl_PolicyAssociationRequest,
	) consumer.UePolicyCreateResponse {
		if request.NotificationUri != "https://amf.example/namf-callback/v1/ue-policy/"+ue.UePolicyCallbackBinding() {
			t.Error("Create began before its immutable callback binding was published")
		}
		close(entered)
		wait(t, response)
		return succeeded(errors.New("successful resource with diagnostic protocol error"))
	}}
	c, err := New(amf, &factory.Config{Configuration: &factory.Configuration{Ursp: &factory.Ursp{Enabled: true}}},
		api, Options{})
	require.NoError(t, err)
	amf.SetUePolicyRegistrationObserver(NewRegistrationDriver(c, "https://amf.example/namf-callback/v1"))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*testBudget)
		defer cancel()
		require.NoError(t, c.Shutdown(ctx))
	})
	access := models.AccessType_3_GPP_ACCESS
	ue.SecurityContextAvailable = true
	ue.NgKsi = models.Amf_Comm_NgKsi{Ksi: 1}
	ue.PcfId = testPCFID
	ue.State[access].Set(amf_context.Registered)
	ue.BeginUePolicyRegistration(access)
	ue.CompleteUePolicyRegistration(access, ue.AcceptUePolicyRegistration(access), true)
	wait(t, entered)
	done := make(chan bool, 1)
	go func() {
		done <- ue.HandleUePolicyCallback(ue.UePolicyCallbackBinding(), true,
			func(amf_context.UePolicyAssociationSnapshot) bool {
				close(validated)
				wait(t, apply)
				return true
			})
	}()
	wait(t, validated)
	releaseResponse.Do(func() { close(response) })
	ctx, cancel := context.WithTimeout(t.Context(), 2*testBudget)
	defer cancel()
	// Confirm that the real completion worker actually contends on the same
	// mutex, rather than passing because it has not yet been scheduled.
	require.NoError(t, waitRegistrationCallbackCompletion(ctx))
	require.Equal(t, amf_context.UePolicyCreating, ue.UePolicyAssociationSnapshot().State)
	releaseApply.Do(func() { close(apply) })
	select {
	case accepted := <-done:
		require.True(t, accepted)
	case <-ctx.Done():
		t.Fatal("callback mutation did not finish")
	}
	require.NoError(t, waitCoordinatorIdle(ctx, c))
	assertCounts(t, api, 1, 1, 1)
	require.Equal(t, amf_context.UePolicyIdle, ue.UePolicyAssociationSnapshot().State)
}

func waitRegistrationCallbackCompletion(ctx context.Context) error {
	buf := make([]byte, 128<<10)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		for _, stack := range strings.Split(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
			if strings.Contains(stack, "(*Coordinator).finishCreate") &&
				(strings.Contains(stack, ".Lock(") || strings.Contains(stack, ".lockSlow(")) {
				return nil
			}
		}
		runtime.Gosched()
	}
}
