package uepolicy

import (
	"context"
	"encoding/base64"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	nas_message "github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
)

func TestUePolicyRegistrationDriver(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		amf := &amf_context.AMFContext{
			NfId:            testOtherPCFID,
			ServedGuamiList: []models.Guami{{AmfId: "cafe00", PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}}},
		}
		ue := amf.NewAmfUe(testSUPI)
		t.Cleanup(ue.Remove)
		api := &fakeConsumer{}
		cfg := &factory.Config{Configuration: &factory.Configuration{Ursp: &factory.Ursp{Enabled: true}}}
		c, err := New(amf, cfg, api, Options{})
		require.NoError(t, err)
		amf.SetUePolicyRegistrationObserver(NewRegistrationDriver(c, "https://amf.example/namf-callback/v1"))
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), testBudget)
			defer cancel()
			require.NoError(t, c.Shutdown(ctx))
		})
		access := models.AccessType_3_GPP_ACCESS
		ue.SecurityContextAvailable = true
		ue.NgKsi = models.Amf_Comm_NgKsi{Ksi: 1}
		ue.PcfId = testPCFID
		ue.State[access].Set(amf_context.ContextSetup)
		ue.SetOnGoing(access, &amf_context.OnGoing{Procedure: amf_context.OnGoingProcedureRegistration})
		ue.BeginUePolicyRegistration(access)
		raw := []byte{0x71, 0, 0xff}
		ue.CaptureUePolicyRegistrationRequest(access, &nas_message.RegReq{
			PayloadCntrType: &ie.PayloadCntrType{Value: ie.PayloadCntrType_UEPolicy},
			PayloadCntr:     &ie.PayloadCntr{Contents: raw},
		}, true)
		token := ue.AcceptUePolicyRegistration(access)
		synctest.Wait()
		assertCounts(t, api, 0, 0, 0)
		ue.State[access].Set(amf_context.Registered)
		ue.SetOnGoing(access, &amf_context.OnGoing{Procedure: amf_context.OnGoingProcedureNothing})
		ue.UePolicyConnectionChanged(access)
		synctest.Wait()
		assertCounts(t, api, 0, 0, 0)
		ue.CompleteUePolicyRegistration(access, token, true)
		synctest.Wait()
		assertCounts(t, api, 1, 1, 0)
		require.Equal(t, base64.StdEncoding.EncodeToString(raw), api.creates[0].UePolReq)
		require.Equal(t, amf.NfId, api.creates[0].ServingNfId)
		require.Equal(t, "0", api.creates[0].SuppFeat)
		oldCallback := api.creates[0].NotificationUri
		ue.BeginUePolicyRegistration(access)
		token = ue.AcceptUePolicyRegistration(access)
		ue.CompleteUePolicyRegistration(access, token, true)
		synctest.Wait()
		assertCounts(t, api, 1, 1, 0)
		require.Contains(t, oldCallback, ue.UePolicyCallbackBinding())
	})
}

func TestUePolicyRegistrationDriverEarlyTerminate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		amf := &amf_context.AMFContext{
			NfId:            testOtherPCFID,
			ServedGuamiList: []models.Guami{{AmfId: "cafe00", PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}}},
		}
		ue := amf.NewAmfUe(testSUPI)
		t.Cleanup(ue.Remove)
		entered, reply := make(chan struct{}), make(chan struct{})
		api := &fakeConsumer{create: func(context.Context, models.Pcf_UEPolCtrl_PolicyAssociationRequest,
		) consumer.UePolicyCreateResponse {
			close(entered)
			wait(t, reply)
			return succeeded(nil)
		}}
		cfg := &factory.Config{Configuration: &factory.Configuration{Ursp: &factory.Ursp{Enabled: true}}}
		c, err := New(amf, cfg, api, Options{})
		require.NoError(t, err)
		amf.SetUePolicyRegistrationObserver(NewRegistrationDriver(c, "https://amf.example/namf-callback/v1"))
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), testBudget)
			defer cancel()
			require.NoError(t, c.Shutdown(ctx))
		})
		access := models.AccessType_3_GPP_ACCESS
		ue.SecurityContextAvailable = true
		ue.NgKsi = models.Amf_Comm_NgKsi{Ksi: 1}
		ue.PcfId = testPCFID
		ue.State[access].Set(amf_context.Registered)
		ue.BeginUePolicyRegistration(access)
		token := ue.AcceptUePolicyRegistration(access)
		ue.CompleteUePolicyRegistration(access, token, true)
		wait(t, entered)
		valid := func(amf_context.UePolicyAssociationSnapshot) bool { return true }
		require.True(t, ue.HandleUePolicyCallback(ue.UePolicyCallbackBinding(), true, valid))
		require.True(t, ue.UePolicyAssociationSnapshot().DeleteAfterCreate)
		close(reply)
		synctest.Wait()
		assertCounts(t, api, 1, 1, 1)
		require.Equal(t, amf_context.UePolicyIdle, ue.UePolicyAssociationSnapshot().State)
	})
}
