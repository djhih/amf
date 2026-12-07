package ngap

import (
	"testing"

	"github.com/stretchr/testify/require"

	ctx "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/gmm"
	ngaptesting "github.com/free5gc/amf/internal/ngap/testing"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	nasmessage "github.com/free5gc/nas/message"
	ngapmessage "github.com/free5gc/ngap/message"
	"github.com/free5gc/openapi/models"
)

type p2ImmediateNGAPCompletion struct {
	*ngaptesting.SctpConnStub
	complete func()
}

func (c *p2ImmediateNGAPCompletion) Write(b []byte) (int, error) {
	msg, err := ngapmessage.Parse(b)
	if err == nil {
		if _, ok := msg.(*ngapmessage.UEContextReleaseCommand); ok {
			c.complete()
		}
	}
	return c.SctpConnStub.Write(b)
}

func TestUePolicyP2EarlyNGAPCompletion(t *testing.T) {
	for _, cfg := range []struct {
		name string
		ursp *factory.Ursp
	}{
		{"enabled", &factory.Ursp{Enabled: true}}, {"disabled", &factory.Ursp{}}, {"omitted", nil},
	} {
		for _, order := range []string{"before FSM commit", "after FSM commit"} {
			t.Run(cfg.name+"/"+order, func(t *testing.T) {
				self := ctx.GetSelf()
				NewAmfContext(self)
				savedConfig := factory.AmfConfig
				factory.AmfConfig = &factory.Config{Configuration: &factory.Configuration{Ursp: cfg.ursp}}
				t.Cleanup(func() { factory.AmfConfig = savedConfig })
				conn := &p2ImmediateNGAPCompletion{SctpConnStub: new(ngaptesting.SctpConnStub)}
				ran := NewAmfRan(conn)
				ranUe, err := ran.NewRanUe(1)
				require.NoError(t, err)
				ue := self.NewAmfUe("imsi-208930000000152")
				t.Cleanup(ue.Remove)
				ue.AttachRanUe(ranUe)
				ue.State[models.AccessType_3_GPP_ACCESS].Set(ctx.Registered)
				ue.BeginUePolicyRegistration(models.AccessType_3_GPP_ACCESS)
				responded := false
				complete := func() { responded = true; handleUEContextReleaseCompleteMain(ran, ranUe, nil, nil, nil, nil) }
				conn.complete = func() {
					if order == "before FSM commit" {
						complete()
					}
				}
				req := &nasmessage.DeregReqUEOrig{DeregType: &ie.DeregType{AccessType: ie.AccessType_3gpp, Switchoff: true}}
				require.NoError(t, gmm.DispatchGmmMessage(ue, models.AccessType_3_GPP_ACCESS, 0, req))
				if order == "after FSM commit" {
					complete()
				}
				require.True(t, responded)
				require.Nil(t, ue.GetRanUe(models.AccessType_3_GPP_ACCESS))
				_, pooled := self.AmfUeFindBySupi(ue.Supi)
				require.False(t, pooled, "both completion orders must remove the last-access UE")
				require.True(t, ue.UePolicyAssociationSnapshot().Retired)
				epoch := ue.UePolicyAssociationSnapshot().Generation
				complete() // An already-consumed completion cannot free IDs or retire again.
				require.Equal(t, epoch, ue.UePolicyAssociationSnapshot().Generation)
				require.Nil(t, self.RanUeFindByAmfUeNgapID(ranUe.AmfUeNgapId))
			})
		}
	}
}
