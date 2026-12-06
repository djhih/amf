package uepolicy

import (
	"errors"
	"strings"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/logger"
)

// RegistrationDriver adapts ordered producer snapshots to the approved
// coordinator. It performs no NF I/O and does not infer GMM readiness itself.
type RegistrationDriver struct {
	coordinator  *Coordinator
	callbackRoot string
}

func NewRegistrationDriver(c *Coordinator, callbackRoot string) *RegistrationDriver {
	root := strings.TrimRight(callbackRoot, "/")
	c.mu.Lock()
	c.callbackRoot = root
	c.mu.Unlock()
	return &RegistrationDriver{coordinator: c, callbackRoot: root}
}

func (d *RegistrationDriver) CallbackRoot() string { return d.callbackRoot }

func (d *RegistrationDriver) ObserveRegistration(ue *amf_context.AmfUe, supi string,
	event amf_context.UePolicyRegistrationEvent,
) {
	err := d.coordinator.Observe(ue, supi, Event{
		Access: event.Access, Revision: event.Revision, RegistrationRevision: event.RegistrationRevision,
		Demand: event.Demand, Ready: event.Ready, AMPolicyPCFID: event.AMPolicyPCFID, Request: event.Request,
	})
	switch {
	case err == nil, errors.Is(err, ErrClosed), errors.Is(err, amf_context.ErrUePolicyOwner):
	case errors.Is(err, ErrQueueFull):
		logger.CtxLog.Warn("UE policy work deferred: queue full; intent remains recorded")
	default:
		// No SUPI, request, opaque payload or callback token in diagnostics.
		logger.CtxLog.Warn("UE policy registration event rejected")
	}
}

// ApplyUePolicyCallback is called under the producer mutex. Owner validation,
// callback validation, completion and demand changes share the admission locks.
func (d *RegistrationDriver) ApplyUePolicyCallback(ue *amf_context.AmfUe, supi string,
	apply func() ([]amf_context.UePolicyRegistrationEvent, bool),
) bool {
	c := d.coordinator
	err := c.amf.WithUePolicyOwner(ue, supi, func(epoch uint64) error {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.closed {
			return ErrClosed
		}
		events, valid := apply()
		if !valid {
			return amf_context.ErrUePolicyStale
		}
		for _, e := range events {
			err := c.observeLocked(ue, supi, epoch, Event{
				Access: e.Access, Revision: e.Revision, RegistrationRevision: e.RegistrationRevision,
				Demand: e.Demand, Ready: e.Ready, AMPolicyPCFID: e.AMPolicyPCFID, Request: e.Request,
			})
			// Queue-full is retained work, not a failed callback or permission to retry.
			if err != nil && !errors.Is(err, ErrQueueFull) {
				return err
			}
		}
		return nil
	})
	return err == nil
}
