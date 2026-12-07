package nas

import (
	"errors"
	"fmt"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/gmm"
	"github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
)

func Dispatch(ue *context.AmfUe, accessType models.AccessType, procedureCode int64, msg message.Message) error {
	if msg == nil {
		return errors.New("GMM message is nil")
	}
	if msg.ExtendedProtocolDiscriminator() != message.Epd5GSMobilityMgmtMsg {
		return errors.New("GSM Message should include in GMM Message")
	}

	if ue.State[accessType] == nil {
		return fmt.Errorf("UE State is empty (accessType=%q). Can't send GSM Message", accessType)
	}

	return gmm.DispatchGmmMessage(ue, accessType, procedureCode, msg)
}
