package ngap

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/pkg/factory"
	nas_message "github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
)

func TestUePolicyRegistrationInvalidNGAPIDAbort(t *testing.T) {
	self := amf_context.GetSelf()
	NewAmfContext(self)
	ran := NewAmfRan(&retransmissionConn{})
	ranUe, err := ran.NewRanUe(991)
	require.NoError(t, err)
	ue := self.NewAmfUe("imsi-208930000007499")
	t.Cleanup(ue.Remove)
	ue.AttachRanUe(ranUe)
	access := models.AccessType_3_GPP_ACCESS
	ue.BeginUePolicyRegistrationProcedure(access)
	ue.State[access].Set(amf_context.ContextSetup)
	ue.RegistrationRequest = &nas_message.RegReq{}
	ue.StartT3550(factory.TimerValue{ExpireTime: time.Hour, MaxRetryTimes: 1},
		func(int32, func() bool) {}, func() {})
	removeRanUeByInvalidId(ran, ranUe, "UE policy registration regression test")
	require.True(t, ue.State[access].Is(amf_context.Registered))
	require.Equal(t, amf_context.OnGoingProcedureNothing, ue.OnGoing(access).Procedure)
	require.False(t, ue.HasT3550())
	require.Nil(t, ue.RegistrationRequest)
	require.Nil(t, ue.GetRanUe(access))
	require.Equal(t, amf_context.UePolicyIdle, ue.UePolicyAssociationSnapshot().State)
}
