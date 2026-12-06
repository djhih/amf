package sbi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"

	related "github.com/free5gc/openapi/mediatype/multipart"
	"github.com/free5gc/openapi/models"
)

const n1n2JSONMediaType = "application/json"

var errN1N2Mandatory = errors.New("missing mandatory N1/N2 content")

// Match binary parts by reference, rather than order or media type alone. N1
// and mtData share a media type in the SDK model. Never decode their payloads.
func decodeN1N2Transfer(raw []byte, contentType string) (models.N1N2MessageTransferRequestBody, error) {
	return decodeN1N2TransferParts(bytes.NewReader(raw), contentType)
}

// The model has one JSON root, two 5gnas slots (N1 and mtData), and one
// NGAP slot. Reject impossible headers before reading their bodies. Parts are
// views over source: do not Close/drain a rejected part or call NextPart again.
func decodeN1N2TransferParts(source io.Reader, contentType string) (models.N1N2MessageTransferRequestBody, error) {
	var body models.N1N2MessageTransferRequestBody
	media, params, err := mime.ParseMediaType(contentType)
	if err != nil || media != "multipart/related" || params["boundary"] == "" {
		return body, errors.New("expected multipart/related with boundary")
	}
	var start string
	if raw, present := params["start"]; present {
		var valid bool
		start, valid = n1n2ContentID(raw)
		if !valid {
			return body, errors.New("invalid multipart start")
		}
	}
	if raw, present := params["type"]; present {
		rootType, _, parseErr := mime.ParseMediaType(raw)
		if parseErr != nil || rootType != n1n2JSONMediaType {
			return body, errors.New("multipart type does not match JSON root")
		}
	}
	type binaryPart struct {
		media string
		data  *related.RelatedContent
	}
	parts := make(map[string]binaryPart)
	ids := make(map[string]bool)
	reader := multipart.NewReader(source, params["boundary"])
	jsonSeen := false
	nasParts, ngapParts := 0, 0
	for count := 0; ; count++ {
		part, readErr := reader.NextPart()
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return body, errors.New("invalid multipart framing")
		}
		if count >= 4 {
			return body, errors.New("too many multipart parts")
		}
		if len(part.Header.Values("Content-Type")) != 1 || len(part.Header.Values("Content-ID")) > 1 {
			return body, errors.New("ambiguous MIME headers")
		}
		partMedia, _, parseErr := mime.ParseMediaType(part.Header.Get("Content-Type"))
		if parseErr != nil {
			return body, errors.New("invalid part media type")
		}
		switch partMedia {
		case n1n2JSONMediaType:
			if jsonSeen {
				return body, errors.New("duplicate JSON part")
			}
		case "application/vnd.3gpp.5gnas":
			nasParts++
			if nasParts > 2 {
				return body, errors.New("too many NAS parts")
			}
		case "application/vnd.3gpp.ngap":
			ngapParts++
			if ngapParts > 1 {
				return body, errors.New("too many NGAP parts")
			}
		default:
			return body, errors.New("unsupported part media type")
		}
		var id string
		if _, present := part.Header["Content-Id"]; present {
			var valid bool
			id, valid = n1n2ContentID(part.Header.Get("Content-ID"))
			if !valid {
				return body, errors.New("invalid MIME Content-ID")
			}
			if ids[id] {
				return body, errors.New("duplicate MIME Content-ID")
			}
			ids[id] = true
		} else if partMedia != n1n2JSONMediaType {
			return body, errors.New("missing binary Content-ID")
		}
		isRoot := (start == "" && count == 0) || (start != "" && id == start)
		if isRoot != (partMedia == n1n2JSONMediaType) {
			return body, errors.New("multipart root must be the unique JSON part")
		}
		var data []byte
		if partMedia == "application/vnd.3gpp.5gnas" {
			// One sentinel byte distinguishes exactly 65535 from an oversized NAS
			// part without reading/draining its remaining body. Never apply to NGAP.
			data, readErr = io.ReadAll(io.LimitReader(part, 65536))
			if len(data) > 65535 {
				return body, errors.New("NAS payload exceeds container length")
			}
		} else {
			data, readErr = io.ReadAll(part)
		}
		if readErr != nil {
			return body, errors.New("invalid multipart data")
		}
		if partMedia == n1n2JSONMediaType {
			jsonSeen = true
			if decodeErr := json.Unmarshal(data, &body.JsonData); decodeErr != nil {
				return body, errors.New("invalid JSON part")
			}
		} else {
			parts[id] = binaryPart{partMedia, &related.RelatedContent{ContentID: id, Content: data}}
		}
	}
	if body.JsonData == nil {
		return body, errN1N2Mandatory
	}
	data := body.JsonData
	if data.PduSessionId < 0 || data.PduSessionId > 255 || data.Ppi < 0 || data.Ppi > 7 {
		return body, errors.New("invalid PDU session ID or paging policy indicator")
	}
	if data.N2InfoContainer != nil && data.N2InfoContainer.SmInfo != nil {
		id := data.N2InfoContainer.SmInfo.PduSessionId
		if id < 0 || id > 255 {
			return body, errors.New("invalid N2 PDU session ID")
		}
	}
	if data.N1MessageContainer == nil && data.N2InfoContainer == nil {
		return body, errN1N2Mandatory
	}
	used := make(map[string]bool)
	resolve := func(ref *models.RefToBinaryData, media string) (*related.RelatedContent, error) {
		if ref == nil || ref.ContentId == "" {
			return nil, errN1N2Mandatory
		}
		// RefToBinaryData holds the opaque identifier, not a cid: URL or a path.
		id, valid := n1n2ContentID(ref.ContentId)
		if !valid {
			return nil, errors.New("invalid binary content reference")
		}
		part, found := parts[id]
		if !found {
			return nil, errN1N2Mandatory
		}
		if part.media != media || len(part.data.Content) == 0 {
			return nil, errors.New("invalid referenced binary part")
		}
		used[id] = true
		return part.data, nil
	}
	if n1 := data.N1MessageContainer; n1 != nil {
		if n1.N1MessageClass == "" {
			return body, errN1N2Mandatory
		}
		body.BinaryDataN1Message, err = resolve(n1.N1MessageContent, "application/vnd.3gpp.5gnas")
		if err != nil {
			return body, err
		}
		// TS 24.501 9.11.3.39: the NAS payload container has a 16-bit length.
		if len(body.BinaryDataN1Message.Content) > 65535 {
			return body, errors.New("N1 payload exceeds NAS container length")
		}
	}
	if n2 := data.N2InfoContainer; n2 != nil {
		if n2.N2InformationClass == "" {
			return body, errN1N2Mandatory
		}
		content := n1n2NGAPContent(n2)
		if content != nil {
			body.BinaryDataN2Information, err = resolve(content.NgapData, "application/vnd.3gpp.ngap")
			if err != nil {
				return body, err
			}
		} else if n2.N2InformationClass == models.Amf_Comm_N2InformationClass_SM &&
			(n2.SmInfo == nil || data.N1MessageContainer == nil) {
			// n2InfoContent is conditional (TS 29.518 6.1.6.2.26). An N1-only
			// transfer may carry SM metadata without a binary NGAP container.
			return body, errN1N2Mandatory
		}
	}
	if data.MtData != nil {
		body.BinaryMtData, err = resolve(data.MtData, "application/vnd.3gpp.5gnas")
		if err != nil {
			return body, err
		}
	}
	if len(used) != len(parts) {
		return body, fmt.Errorf("unreferenced binary parts: %d", len(parts)-len(used))
	}
	return body, nil
}

// N2InfoContent.ngapData is shared across these schema variants; NAS length
// restrictions do not apply to NGAP. Unsupported classes remain the Processor's
// responsibility (501), rather than being interpreted as UPDP.
func n1n2NGAPContent(n *models.Amf_Comm_N2InfoContainer) *models.Amf_Comm_N2InfoContent {
	switch n.N2InformationClass {
	case models.Amf_Comm_N2InformationClass_SM:
		if n.SmInfo != nil {
			return n.SmInfo.N2InfoContent
		}
	case models.Amf_Comm_N2InformationClass_RAN:
		if n.RanInfo != nil {
			return n.RanInfo.N2InfoContent
		}
	case models.Amf_Comm_N2InformationClass_NRP_PA:
		if n.NrppaInfo != nil {
			return n.NrppaInfo.NrppaPdu
		}
	case models.Amf_Comm_N2InformationClass_PWS, models.Amf_Comm_N2InformationClass_PWS_BCAL,
		models.Amf_Comm_N2InformationClass_PWS_RF:
		if n.PwsInfo != nil {
			return n.PwsInfo.PwsContainer
		}
	case models.Amf_Comm_N2InformationClass_V2_X:
		if n.V2xInfo != nil {
			return n.V2xInfo.N2Pc5Pol
		}
	case models.Amf_Comm_N2InformationClass_PROSE:
		if n.ProseInfo != nil {
			return n.ProseInfo.N2Pc5ProSePol
		}
	}
	return nil
}
