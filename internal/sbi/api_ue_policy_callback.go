package sbi

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"

	"github.com/gin-gonic/gin"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/openapi/models"
)

func uePolicyCallbackProblem(c *gin.Context, status int, cause string) {
	c.Header("Content-Type", "application/problem+json")
	c.JSON(status, models.ProblemDetails{Status: int32(status), Cause: cause})
}

func (s *Server) uePolicyCallbackOwner(c *gin.Context, resource string) *amf_context.AmfUe {
	if resource == "" {
		uePolicyCallbackProblem(c, http.StatusBadRequest, "MANDATORY_IE_MISSING")
		return nil
	}
	binding := c.Param("binding")
	var owner *amf_context.AmfUe
	s.Context().UePool.Range(func(_, value interface{}) bool {
		candidate := value.(*amf_context.AmfUe)
		if candidate.UePolicyCallbackBinding() == binding {
			owner = candidate
			return false
		}
		return true
	})
	if owner == nil || binding == "" || s.Context().UePolicyRegistrationObserver() == nil {
		uePolicyCallbackProblem(c, http.StatusNotFound, "CONTEXT_NOT_FOUND")
		return nil
	}
	return owner
}

func validateUePolicyCallback(resource string) func(amf_context.UePolicyAssociationSnapshot) bool {
	return func(snapshot amf_context.UePolicyAssociationSnapshot) bool {
		ref, err := consumer.ValidateUePolicyAssociationRef(snapshot.PCF, amf_context.UePolicyAssociationRef{URI: resource})
		return err == nil && (snapshot.Association.URI == "" || snapshot.Association.ID == ref.ID)
	}
}

func readUePolicyCallback(c *gin.Context, model any) bool {
	// Matches the consumer's 128 KiB request budget. Never log opaque policy data.
	// net/http owns and closes the incoming server request body.
	raw, err := io.ReadAll(io.LimitReader(c.Request.Body, (128<<10)+1))
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var extra any
	if err != nil || len(raw) > 128<<10 || decoder.Decode(model) != nil || decoder.Decode(&extra) != io.EOF {
		uePolicyCallbackProblem(c, http.StatusBadRequest, "INVALID_MSG_FORMAT")
		return false
	}
	return true
}

func (s *Server) HTTPUePolicyUpdate(c *gin.Context) {
	var update models.Pcf_UEPolCtrl_PolicyUpdate
	if !readUePolicyCallback(c, &update) {
		return
	}
	owner := s.uePolicyCallbackOwner(c, update.ResourceUri)
	if owner == nil {
		return
	}
	if !owner.HandleUePolicyCallback(c.Param("binding"), false, validateUePolicyCallback(update.ResourceUri)) {
		uePolicyCallbackProblem(c, http.StatusNotFound, "CONTEXT_NOT_FOUND")
		return
	}
	// MVP negotiates no optional reporting features. Do not acknowledge policy,
	// PC5, location or PRA work which this AMF does not implement.
	if update.UePolicy != "" || update.N2Pc5Pol != nil || update.N2Pc5ProSePol != nil ||
		len(update.Triggers) != 0 || len(update.Pras) != 0 {
		uePolicyCallbackProblem(c, http.StatusNotImplemented, "NOT_IMPLEMENTED")
		return
	}
	c.Status(http.StatusNoContent)
}

func (s *Server) HTTPUePolicyTerminate(c *gin.Context) {
	var notification models.Pcf_UEPolCtrl_TerminationNotification
	if !readUePolicyCallback(c, &notification) {
		return
	}
	switch notification.Cause {
	case models.Pcf_UEPolCtrl_PolicyAssociationReleaseCause_UNSPECIFIED,
		models.Pcf_UEPolCtrl_PolicyAssociationReleaseCause_UE_SUBSCRIPTION,
		models.Pcf_UEPolCtrl_PolicyAssociationReleaseCause_INSUFFICIENT_RES:
	default:
		uePolicyCallbackProblem(c, http.StatusBadRequest, "MANDATORY_IE_INCORRECT")
		return
	}
	owner := s.uePolicyCallbackOwner(c, notification.ResourceUri)
	if owner == nil {
		return
	}
	if !owner.HandleUePolicyCallback(c.Param("binding"), true, validateUePolicyCallback(notification.ResourceUri)) {
		uePolicyCallbackProblem(c, http.StatusNotFound, "CONTEXT_NOT_FOUND")
		return
	}
	c.Status(http.StatusNoContent)
}
