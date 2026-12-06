package service

import (
	"testing"

	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/openapi/models"
)

func TestUePolicyAppLifecycle(t *testing.T) {
	for _, ursp := range []*factory.Ursp{nil, {}, {Enabled: true}} {
		cfg := &factory.Config{Configuration: &factory.Configuration{Ursp: ursp}}
		self := &amf_context.AMFContext{
			NfId: "22222222-2222-4222-8222-222222222222",
			NfService: map[models.Nrf_NFMgmt_ServiceName]models.Nrf_NFMgmt_NFService{
				models.Nrf_NFMgmt_ServiceName_NAMF_COMM: {
					ServiceName:     models.Nrf_NFMgmt_ServiceName_NAMF_COMM,
					NfServiceStatus: models.Nrf_NFMgmt_NFServiceStatus_REGISTERED,
					Scheme:          models.UriScheme_HTTP, Fqdn: "amf.example", ApiPrefix: "/deployment",
				},
			},
		}
		a := &AmfApp{cfg: cfg, amfCtx: self}
		if ursp != nil && ursp.Enabled {
			var err error
			a.consumer, err = consumer.NewConsumer(a)
			require.NoError(t, err)
		}
		require.NoError(t, a.startUePolicy())
		if ursp == nil || !ursp.Enabled {
			require.Nil(t, a.uePolicy)
			require.Nil(t, self.UePolicyRegistrationObserver())
		} else {
			require.NotNil(t, a.uePolicy)
			require.Equal(t, "http://amf.example:80/deployment/namf-callback/v1",
				self.UePolicyRegistrationObserver().CallbackRoot())
			require.ErrorIs(t, self.Reset(), amf_context.ErrUePolicyResetBusy)
		}
		require.NoError(t, a.shutdownUePolicy())
		a.wg.Wait()
		require.NoError(t, self.Reset())
	}
}
