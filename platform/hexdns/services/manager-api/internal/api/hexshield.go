package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/store"
	"hexdns.local/manager-api/internal/validation"
)

const (
	hexShieldApplicationRecordContractVersion = "hexdns-hexshield-application-record-v1"
	hexShieldApplicationRecordIntegrationKind = "hexshield_application_record"
	hexShieldApplicationRecordMinTTL          = 30
	hexShieldApplicationRecordMaxTTL          = 3600
	hexShieldApplicationRecordMaxBodyBytes    = 32 * 1024
	hexShieldApplicationRecordMaxExactText    = 512
	hexShieldApplicationRecordMaxExpiry       = 24 * time.Hour
)

type hexShieldApplicationRecordRequest struct {
	ServiceIdentity       string                   `json:"serviceIdentity"`
	ApplicationID         string                   `json:"applicationId"`
	ApplicationGeneration string                   `json:"applicationGeneration"`
	ApplicationOwner      string                   `json:"applicationOwner"`
	Environment           string                   `json:"environment"`
	Site                  string                   `json:"site"`
	Namespace             string                   `json:"namespace,omitempty"`
	Zone                  string                   `json:"zone"`
	FQDN                  string                   `json:"fqdn"`
	RecordType            models.RecordType        `json:"recordType"`
	Values                []string                 `json:"values"`
	GatewayClusterID      string                   `json:"gatewayClusterId"`
	ApprovedGatewayVIPs   []string                 `json:"approvedGatewayVIPs"`
	TTL                   int                      `json:"ttl"`
	CorrelationID         string                   `json:"correlationId"`
	RequestExpiresAt      string                   `json:"requestExpiresAt"`
	CNAMEApproved         bool                     `json:"cnameApproved,omitempty"`
	ApprovalContext       hexShieldApprovalContext `json:"approvalContext"`
}

type hexShieldApprovalContext struct {
	ApprovalID string `json:"approvalId"`
	ApprovedBy string `json:"approvedBy"`
	ApprovedAt string `json:"approvedAt,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

type hexShieldApplicationRecordResponse struct {
	RequestID                 string                         `json:"requestId"`
	ChangeID                  string                         `json:"changeId"`
	ContractVersion           string                         `json:"contractVersion"`
	ServiceIdentity           string                         `json:"serviceIdentity,omitempty"`
	ApplicationID             string                         `json:"applicationId,omitempty"`
	ApplicationGeneration     string                         `json:"applicationGeneration,omitempty"`
	ApplicationOwner          string                         `json:"applicationOwner,omitempty"`
	Environment               string                         `json:"environment,omitempty"`
	Site                      string                         `json:"site,omitempty"`
	Namespace                 string                         `json:"namespace,omitempty"`
	ZoneID                    string                         `json:"zoneId"`
	Zone                      string                         `json:"zone"`
	FQDN                      string                         `json:"fqdn,omitempty"`
	RecordName                string                         `json:"recordName,omitempty"`
	RecordType                models.RecordType              `json:"recordType,omitempty"`
	TTL                       int                            `json:"ttl,omitempty"`
	Values                    []string                       `json:"values,omitempty"`
	GatewayClusterID          string                         `json:"gatewayClusterId,omitempty"`
	ApprovalState             string                         `json:"approvalState"`
	DesiredGeneration         int64                          `json:"desiredGeneration"`
	DesiredDigest             string                         `json:"desiredDigest"`
	DeliveryStatus            string                         `json:"deliveryStatus"`
	AgentStatus               string                         `json:"agentStatus"`
	AppliedStatus             string                         `json:"appliedStatus"`
	ObservedGeneration        string                         `json:"observedGeneration,omitempty"`
	ObservedDigest            string                         `json:"observedDigest,omitempty"`
	AuthoritativeVerification string                         `json:"authoritativeVerification"`
	ConvergenceState          string                         `json:"convergenceState"`
	DriftResult               string                         `json:"driftResult"`
	FailureCode               string                         `json:"failureCode,omitempty"`
	Retryable                 bool                           `json:"retryable"`
	AuditEvidenceReference    string                         `json:"auditEvidenceReference"`
	CreatedAt                 string                         `json:"createdAt"`
	UpdatedAt                 string                         `json:"updatedAt"`
	Links                     map[string]string              `json:"links"`
	DesiredRecordSet          *hexShieldApplicationRecordSet `json:"desiredRecordSet,omitempty"`
	ObservedState             *hexShieldObservedState        `json:"observedState,omitempty"`
	desiredSOAGeneration      string
}

type hexShieldReadFilter struct {
	FQDN       string
	RecordName string
	RecordType models.RecordType
}

type hexShieldApplicationRecordSet struct {
	Name          string            `json:"name"`
	Type          models.RecordType `json:"type"`
	TTL           int               `json:"ttl"`
	Values        []string          `json:"values"`
	recordSetHash string
}

type hexShieldZoneDesiredState struct {
	ZoneName   string                          `json:"zoneName"`
	RecordSets []hexShieldApplicationRecordSet `json:"recordSets"`
}

type hexShieldObservedState struct {
	ConvergenceState  string   `json:"convergenceState"`
	DriftState        string   `json:"driftState"`
	FQDN              string   `json:"fqdn"`
	ObservationSource string   `json:"observationSource"`
	RecordType        string   `json:"recordType"`
	RRSetDigest       string   `json:"rrsetDigest"`
	Values            []string `json:"values"`
}

type hexShieldIndependentObserverEvidence struct {
	ConvergenceState       string   `json:"convergenceState"`
	DNSDistVIPResult       string   `json:"dnsdistVipResult"`
	DriftState             string   `json:"driftState"`
	FQDN                   string   `json:"fqdn"`
	ObservationSource      string   `json:"observationSource"`
	RecordType             string   `json:"recordType"`
	RRSetDigest            string   `json:"rrsetDigest"`
	SecondaryTransferState string   `json:"secondaryTransferState"`
	SOASerial              int64    `json:"soaSerial"`
	Values                 []string `json:"values"`
}

func (s *Server) hexShieldCapabilities(w http.ResponseWriter, r *http.Request) {
	if !requireNoRequestBody(w, r) {
		return
	}
	if r.URL.RawQuery != "" {
		writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "HexShield capabilities do not accept query parameters", "query")
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"contractVersion": hexShieldApplicationRecordContractVersion,
		"product":         "HexDNS",
		"operations": []string{
			"GetCapabilities",
			"RequestApplicationRecord",
			"RequestApplicationRecordRemoval",
			"GetApplicationRecordChange",
			"GetApplicationRecordDesiredState",
			"GetApplicationRecordObservedState",
			"GetAuthoritativeVerification",
			"GetApplicationRecordTombstone",
			"RequestDNS01Present",
			"GetDNS01Status",
			"RequestDNS01Cleanup",
			"RequestDNS01CleanupStale",
			"CheckDNS01Propagation",
		},
		"applicationRecord": map[string]any{
			"allowedRecordTypes":         []string{"A", "AAAA", "CNAME"},
			"cnameRequiresApproval":      true,
			"completeRRSetRequired":      true,
			"approvedGatewayVIPRequired": true,
			"ttl":                        map[string]int{"min": hexShieldApplicationRecordMinTTL, "max": hexShieldApplicationRecordMaxTTL},
			"forbiddenRecordTypes":       []string{"NS", "SOA", "DNSKEY", "DS", "TXT", "MX", "SRV", "PTR", "CAA"},
			"broadZoneAdministration":    false,
		},
		"dns01": map[string]any{
			"integration":      "acme-dns01",
			"zoneScopePattern": "dns01:zone:<zone-name>",
			"permissions": []string{
				string(rbac.PermissionDNS01Read),
				string(rbac.PermissionDNS01Present),
				string(rbac.PermissionDNS01Cleanup),
				string(rbac.PermissionDNS01Check),
			},
			"routes": map[string]string{
				"RequestDNS01Present":      "/api/v1/integrations/acme-dns01/present",
				"GetDNS01Status":           "/api/v1/integrations/acme-dns01/status/{intentId}",
				"RequestDNS01Cleanup":      "/api/v1/integrations/acme-dns01/cleanup",
				"RequestDNS01CleanupStale": "/api/v1/integrations/acme-dns01/cleanup-stale",
				"CheckDNS01Propagation":    "/api/v1/integrations/acme-dns01/check",
			},
			"truthModel": map[string]any{
				"acceptedIntentStatus":          "intent_recorded",
				"acceptedIntentDoesNotMean":     []string{"agent_applied", "authoritative_dns_live", "dns01_propagated"},
				"dns01SuccessRequires":          []string{"fenced_agent_publication", "authoritative_txt_observation"},
				"cleanupPreservesSiblingTXT":    true,
				"cleanupRequiresExactTXTMatch":  true,
				"rawTXTValueReturnedInStatus":   false,
				"authoritativePollingIsBounded": true,
			},
		},
		"authorization": map[string]any{
			"permissions": []string{string(rbac.PermissionHexShieldRead), string(rbac.PermissionHexShieldApplicationRecordsWrite)},
			"scopePrefixes": []string{
				"hexshield:zone:",
				"hexshield:environment:",
				"hexshield:site:",
				"hexshield:application:",
				"hexshield:fqdn:",
				"hexshield:record-type:",
				"hexshield:gateway:",
				"hexshield:gateway-value:",
				"hexshield:max-ttl:",
			},
		},
		"truthModel": map[string]any{
			"requestAccepted":              "desired_state_recorded",
			"requestAcceptedDoesNotMean":   []string{"agent_applied", "authoritative_dns_live", "converged"},
			"authoritativeSuccessRequires": []string{"agent_delivery", "PowerDNS_readback", "secondary_convergence", "dnsdist_vip_answer", "independent_observer_evidence", "no_prohibited_drift"},
		},
	})
}

func (s *Server) hexShieldRequestApplicationRecord(w http.ResponseWriter, r *http.Request) {
	if rejectHexShieldMutationQuery(w, r) {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	if !s.enableZoneChangeSets {
		writeError(w, r, http.StatusConflict, "HEXSHIELD_APP_RECORD_CHANGE_SETS_DISABLED", "HexShield application records require the zone change-set concurrency path")
		return
	}
	var payload hexShieldApplicationRecordRequest
	if !decodeRequiredJSON(w, r, &payload, hexShieldApplicationRecordMaxBodyBytes) {
		return
	}
	zone, recordName, fqdn, canonicalSet, ok := s.validateHexShieldApplicationRecordRequest(w, r, payload)
	if !ok {
		return
	}
	if !s.authorizeHexShieldApplicationRecord(w, r, rbac.PermissionHexShieldApplicationRecordsWrite, zone, payload, fqdn, canonicalSet.Type) {
		return
	}
	current, err := s.store.GetZoneDesiredState(r.Context(), zone.ID)
	if err != nil {
		s.writeStoreError(w, r, err, "HEXSHIELD_APP_RECORD_DESIRED_STATE_FAILED", "could not read zone desired state")
		return
	}
	operation := models.ZoneChangeSetOperation{
		Action: models.ZoneChangeSetReplace,
		Name:   recordName,
		Type:   canonicalSet.Type,
		TTL:    canonicalSet.TTL,
		Values: canonicalSet.Values,
	}
	operations, err := hexShieldApplicationRecordOperations(current, operation)
	if err != nil {
		writeError(w, r, http.StatusConflict, "HEXSHIELD_APP_RECORD_SOA_UNAVAILABLE", "HexShield application-record publication requires an advanceable SOA desired record set")
		return
	}
	requestHash, err := hexShieldApplicationRecordRequestHash(payload, idempotencyKey, zone, fqdn, operation)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "HEXSHIELD_APP_RECORD_HASH_FAILED", "could not identify HexShield application-record request")
		return
	}
	result, err := s.store.ApplyZoneChangeSet(r.Context(), zone.ID, store.ZoneChangeSetApply{
		SchemaVersion:           models.ZoneChangeSetSchemaVersion,
		CanonicalizerVersion:    dns.CanonicalizerVersion,
		ExpectedZoneGeneration:  current.ZoneGeneration,
		ExpectedDesiredZoneHash: current.DesiredZoneHash,
		Operations:              operations,
		IdempotencyKey:          idempotencyKey,
		RequestHash:             requestHash,
		IntegrationKind:         hexShieldApplicationRecordIntegrationKind,
		IntegrationMetadata:     hexShieldApplicationRecordMetadata(payload, idempotencyKey, zone, recordName, fqdn, canonicalSet),
	}, s.auditEvent(r, idempotencyKey, "hexshield.application_record.request", "zone", zone.ID))
	if err != nil {
		writeHexShieldChangeSetError(w, r, err)
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	if _, enqueueErr := s.enqueueHexShieldApplicationRecordAgentDesiredStateForZone(r.Context(), actor, idempotencyKey, requestID(r), zone, result.ChangeSetID); enqueueErr != nil {
		writeError(w, r, http.StatusInternalServerError, "HEXSHIELD_APP_RECORD_AGENT_ENQUEUE_FAILED", "HexShield application-record desired state was recorded but Agent delivery could not be enqueued")
		return
	}
	response := hexShieldResponseFromChange(result, zone, hexShieldReadFilter{FQDN: fqdn, RecordName: recordName, RecordType: canonicalSet.Type})
	status := http.StatusAccepted
	if result.NoOp || result.Replayed {
		status = http.StatusOK
	}
	writeJSON(w, r, status, response)
}

func (s *Server) hexShieldGetApplicationRecordChange(w http.ResponseWriter, r *http.Request) {
	result, zone, filter, ok := s.hexShieldReadChange(w, r)
	if !ok {
		return
	}
	response := hexShieldResponseFromChange(result, zone, filter)
	if observed, ok := s.hexShieldObservedState(r, zone.ID, filter); ok {
		response = hexShieldResponseWithObserved(response, observed, filter)
	}
	writeJSON(w, r, http.StatusOK, response)
}

func (s *Server) hexShieldGetApplicationRecordDesiredState(w http.ResponseWriter, r *http.Request) {
	result, zone, filter, ok := s.hexShieldReadChange(w, r)
	if !ok {
		return
	}
	response := hexShieldResponseFromChange(result, zone, filter)
	writeJSON(w, r, http.StatusOK, map[string]any{
		"changeId":          result.ChangeSetID,
		"contractVersion":   hexShieldApplicationRecordContractVersion,
		"desiredGeneration": result.ZoneGeneration,
		"desiredDigest":     result.DesiredZoneHash,
		"zoneDesiredState":  hexShieldDesiredStateProjection(zone, response.DesiredRecordSet),
		"applicationRecord": response.DesiredRecordSet,
	})
}

func (s *Server) hexShieldGetApplicationRecordObservedState(w http.ResponseWriter, r *http.Request) {
	result, zone, filter, ok := s.hexShieldReadChange(w, r)
	if !ok {
		return
	}
	response := hexShieldResponseFromChange(result, zone, filter)
	if observed, observedOK := s.hexShieldObservedState(r, zone.ID, filter); observedOK {
		response = hexShieldResponseWithObserved(response, observed, filter)
	}
	writeJSON(w, r, http.StatusOK, response)
}

func (s *Server) hexShieldGetAuthoritativeVerification(w http.ResponseWriter, r *http.Request) {
	result, zone, filter, ok := s.hexShieldReadChange(w, r)
	if !ok {
		return
	}
	response := hexShieldResponseFromChange(result, zone, filter)
	var independentEvidence *hexShieldIndependentObserverEvidence
	if observed, observedOK := s.hexShieldObservedState(r, zone.ID, filter); observedOK {
		response = hexShieldResponseWithObserved(response, observed, filter)
		independentEvidence = hexShieldIndependentObserverEvidenceFromObserved(observed)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"changeId":                    response.ChangeID,
		"contractVersion":             response.ContractVersion,
		"authoritativeVerification":   response.AuthoritativeVerification,
		"convergenceState":            response.ConvergenceState,
		"driftResult":                 response.DriftResult,
		"observedGeneration":          response.ObservedGeneration,
		"observedDigest":              response.ObservedDigest,
		"failureCode":                 response.FailureCode,
		"retryable":                   response.Retryable,
		"auditEvidenceReference":      response.AuditEvidenceReference,
		"independentObserverEvidence": independentEvidence,
	})
}

func (s *Server) hexShieldReadChange(w http.ResponseWriter, r *http.Request) (models.ZoneChangeSetResult, models.Zone, hexShieldReadFilter, bool) {
	if !requireNoRequestBody(w, r) {
		return models.ZoneChangeSetResult{}, models.Zone{}, hexShieldReadFilter{}, false
	}
	if !hexShieldReadQueryPreflight(w, r) {
		return models.ZoneChangeSetResult{}, models.Zone{}, hexShieldReadFilter{}, false
	}
	result, err := s.store.GetZoneChangeSet(r.Context(), r.PathValue("changeId"))
	if err != nil {
		s.writeStoreError(w, r, err, "HEXSHIELD_APP_RECORD_CHANGE_GET_FAILED", "could not get HexShield application-record change")
		return models.ZoneChangeSetResult{}, models.Zone{}, hexShieldReadFilter{}, false
	}
	zone, err := s.store.GetZone(r.Context(), result.ZoneID)
	if err != nil {
		s.writeStoreError(w, r, err, "ZONE_GET_FAILED", "could not get zone")
		return models.ZoneChangeSetResult{}, models.Zone{}, hexShieldReadFilter{}, false
	}
	filter, ok := hexShieldReadFilterFromQuery(w, r, zone)
	if !ok {
		return models.ZoneChangeSetResult{}, models.Zone{}, hexShieldReadFilter{}, false
	}
	metadataFilter := hexShieldReadFilterFromMetadata(result)
	if filter.FQDN == "" && metadataFilter.FQDN != "" {
		filter = metadataFilter
	} else if filter.FQDN != "" && metadataFilter.FQDN != "" &&
		(filter.FQDN != metadataFilter.FQDN || filter.RecordType != metadataFilter.RecordType) {
		writeFieldError(w, r, http.StatusBadRequest, "HEXSHIELD_APP_RECORD_FILTER_MISMATCH", "fqdn and recordType must match the retained HexShield application-record request", "fqdn")
		return models.ZoneChangeSetResult{}, models.Zone{}, hexShieldReadFilter{}, false
	}
	if !s.authorizeHexShieldApplicationRecord(w, r, rbac.PermissionHexShieldRead, zone, hexShieldApplicationRecordRequest{}, filter.FQDN, filter.RecordType) {
		return models.ZoneChangeSetResult{}, models.Zone{}, hexShieldReadFilter{}, false
	}
	return result, zone, filter, true
}

func (s *Server) validateHexShieldApplicationRecordRequest(w http.ResponseWriter, r *http.Request, payload hexShieldApplicationRecordRequest) (models.Zone, string, string, dns.RecordSet, bool) {
	if !hexShieldValidExactText(payload.ServiceIdentity) {
		writeFieldError(w, r, http.StatusBadRequest, "HEXSHIELD_APP_RECORD_SERVICE_IDENTITY_INVALID", "serviceIdentity is required and must not include surrounding whitespace or control characters", "serviceIdentity")
		return models.Zone{}, "", "", dns.RecordSet{}, false
	}
	required := map[string]string{
		"applicationId":         payload.ApplicationID,
		"applicationGeneration": payload.ApplicationGeneration,
		"applicationOwner":      payload.ApplicationOwner,
		"environment":           payload.Environment,
		"site":                  payload.Site,
		"gatewayClusterId":      payload.GatewayClusterID,
		"correlationId":         payload.CorrelationID,
	}
	for field, value := range required {
		if !hexShieldValidExactText(value) {
			writeFieldError(w, r, http.StatusBadRequest, "HEXSHIELD_APP_RECORD_METADATA_INVALID", field+" is required and must not include surrounding whitespace or control characters", field)
			return models.Zone{}, "", "", dns.RecordSet{}, false
		}
	}
	if payload.Namespace != "" && !hexShieldValidExactText(payload.Namespace) {
		writeFieldError(w, r, http.StatusBadRequest, "HEXSHIELD_APP_RECORD_METADATA_INVALID", "namespace must not include surrounding whitespace or control characters", "namespace")
		return models.Zone{}, "", "", dns.RecordSet{}, false
	}
	if !hexShieldValidExactText(payload.ApprovalContext.ApprovalID) || !hexShieldValidExactText(payload.ApprovalContext.ApprovedBy) {
		writeFieldError(w, r, http.StatusBadRequest, "HEXSHIELD_APP_RECORD_APPROVAL_REQUIRED", "approvalContext.approvalId and approvalContext.approvedBy are required", "approvalContext")
		return models.Zone{}, "", "", dns.RecordSet{}, false
	}
	if payload.ApprovalContext.ApprovedAt != "" {
		if _, err := time.Parse(time.RFC3339, payload.ApprovalContext.ApprovedAt); err != nil {
			writeFieldError(w, r, http.StatusBadRequest, "HEXSHIELD_APP_RECORD_METADATA_INVALID", "approvalContext.approvedAt must be an RFC3339 timestamp", "approvalContext.approvedAt")
			return models.Zone{}, "", "", dns.RecordSet{}, false
		}
	}
	if payload.ApprovalContext.Reason != "" && !hexShieldValidExactText(payload.ApprovalContext.Reason) {
		writeFieldError(w, r, http.StatusBadRequest, "HEXSHIELD_APP_RECORD_METADATA_INVALID", "approvalContext.reason must not include surrounding whitespace or control characters", "approvalContext.reason")
		return models.Zone{}, "", "", dns.RecordSet{}, false
	}
	if !hexShieldValidExactTextSlice(payload.Values) {
		writeFieldError(w, r, http.StatusBadRequest, "HEXSHIELD_APP_RECORD_VALUE_INVALID", "values must not include empty values, surrounding whitespace, or control characters", "values")
		return models.Zone{}, "", "", dns.RecordSet{}, false
	}
	if !hexShieldValidExactTextSlice(payload.ApprovedGatewayVIPs) {
		writeFieldError(w, r, http.StatusBadRequest, "HEXSHIELD_APP_RECORD_UNAPPROVED_GATEWAY_VALUE", "approvedGatewayVIPs must not include empty values, surrounding whitespace, or control characters", "approvedGatewayVIPs")
		return models.Zone{}, "", "", dns.RecordSet{}, false
	}
	if payload.TTL < hexShieldApplicationRecordMinTTL || payload.TTL > hexShieldApplicationRecordMaxTTL {
		writeFieldError(w, r, http.StatusBadRequest, "HEXSHIELD_APP_RECORD_TTL_INVALID", "ttl is outside the HexShield application-record bounds", "ttl")
		return models.Zone{}, "", "", dns.RecordSet{}, false
	}
	expiresAt, err := time.Parse(time.RFC3339, payload.RequestExpiresAt)
	if err != nil || !expiresAt.After(time.Now().UTC()) || expiresAt.After(time.Now().UTC().Add(hexShieldApplicationRecordMaxExpiry)) {
		writeFieldError(w, r, http.StatusBadRequest, "HEXSHIELD_APP_RECORD_EXPIRY_INVALID", "requestExpiresAt must be an RFC3339 timestamp in the next 24 hours", "requestExpiresAt")
		return models.Zone{}, "", "", dns.RecordSet{}, false
	}
	recordType := models.RecordType(strings.ToUpper(strings.TrimSpace(string(payload.RecordType))))
	switch recordType {
	case models.RecordTypeA, models.RecordTypeAAAA:
	case models.RecordTypeCNAME:
		if !payload.CNAMEApproved {
			writeFieldError(w, r, http.StatusBadRequest, "HEXSHIELD_APP_RECORD_CNAME_APPROVAL_REQUIRED", "CNAME application records require cnameApproved=true", "cnameApproved")
			return models.Zone{}, "", "", dns.RecordSet{}, false
		}
	default:
		writeFieldError(w, r, http.StatusBadRequest, "HEXSHIELD_APP_RECORD_TYPE_FORBIDDEN", "HexShield application records allow only A, AAAA, and explicitly approved CNAME RRsets", "recordType")
		return models.Zone{}, "", "", dns.RecordSet{}, false
	}
	zone, err := s.zoneByNameOrID(r.Context(), payload.Zone)
	if err != nil {
		s.writeStoreError(w, r, err, "ZONE_GET_FAILED", "could not find zone")
		return models.Zone{}, "", "", dns.RecordSet{}, false
	}
	recordName, fqdn, ok := hexShieldRecordTarget(w, r, payload.FQDN, zone)
	if !ok {
		return models.Zone{}, "", "", dns.RecordSet{}, false
	}
	canonical, err := dns.CanonicalizeRecordSet(dns.RecordSet{Name: recordName, Type: recordType, TTL: payload.TTL, Values: payload.Values})
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "HEXSHIELD_APP_RECORD_RRSET_INVALID", err.Error(), "values")
		return models.Zone{}, "", "", dns.RecordSet{}, false
	}
	if len(canonical.Values) != len(payload.Values) {
		writeFieldError(w, r, http.StatusBadRequest, "HEXSHIELD_APP_RECORD_RRSET_INVALID", "values must not contain duplicate logical RDATA", "values")
		return models.Zone{}, "", "", dns.RecordSet{}, false
	}
	if len(canonical.Values) == 0 {
		writeFieldError(w, r, http.StatusBadRequest, "HEXSHIELD_APP_RECORD_RRSET_INVALID", "values must contain a complete non-empty RRset", "values")
		return models.Zone{}, "", "", dns.RecordSet{}, false
	}
	if recordType == models.RecordTypeCNAME && len(canonical.Values) != 1 {
		writeFieldError(w, r, http.StatusBadRequest, "HEXSHIELD_APP_RECORD_RRSET_INVALID", "CNAME application records require exactly one target", "values")
		return models.Zone{}, "", "", dns.RecordSet{}, false
	}
	if !hexShieldValuesHaveExpectedShape(recordType, canonical.Values) {
		writeFieldError(w, r, http.StatusBadRequest, "HEXSHIELD_APP_RECORD_VALUE_INVALID", "values must match the requested record type and must not be backend literals for a different record type", "values")
		return models.Zone{}, "", "", dns.RecordSet{}, false
	}
	approved, err := dns.CanonicalizeRecordSet(dns.RecordSet{Name: recordName, Type: recordType, TTL: payload.TTL, Values: payload.ApprovedGatewayVIPs})
	if err != nil || len(approved.Values) != len(payload.ApprovedGatewayVIPs) || !slices.Equal(canonical.Values, approved.Values) {
		writeFieldError(w, r, http.StatusBadRequest, "HEXSHIELD_APP_RECORD_UNAPPROVED_GATEWAY_VALUE", "values must exactly match the approved gateway/VIP complete RRset", "approvedGatewayVIPs")
		return models.Zone{}, "", "", dns.RecordSet{}, false
	}
	return zone, recordName, fqdn, canonical, true
}

func hexShieldRecordTarget(w http.ResponseWriter, r *http.Request, fqdnInput string, zone models.Zone) (string, string, bool) {
	if !hexShieldValidExactText(fqdnInput) || fqdnInput != strings.ToLower(fqdnInput) {
		writeFieldError(w, r, http.StatusBadRequest, "HEXSHIELD_APP_RECORD_FQDN_INVALID", "fqdn must be lowercase and must not include surrounding whitespace or control characters", "fqdn")
		return "", "", false
	}
	recordName, err := validation.NormalizeRecordName(fqdnInput, zone.Name)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "HEXSHIELD_APP_RECORD_FQDN_INVALID", err.Error(), "fqdn")
		return "", "", false
	}
	if strings.Contains(recordName, "*") {
		writeFieldError(w, r, http.StatusBadRequest, "HEXSHIELD_APP_RECORD_FQDN_INVALID", "wildcard application records are not permitted through HexShield automation", "fqdn")
		return "", "", false
	}
	fqdn := absoluteRecordName(recordName, zone.Name)
	return recordName, fqdn, true
}

func hexShieldValuesHaveExpectedShape(recordType models.RecordType, values []string) bool {
	for _, value := range values {
		switch recordType {
		case models.RecordTypeA:
			ip := net.ParseIP(value)
			if ip == nil || ip.To4() == nil {
				return false
			}
		case models.RecordTypeAAAA:
			ip := net.ParseIP(value)
			if ip == nil || ip.To4() != nil || ip.To16() == nil {
				return false
			}
		case models.RecordTypeCNAME:
			if strings.TrimSpace(value) == "" || !strings.HasSuffix(value, ".") || net.ParseIP(value) != nil {
				return false
			}
		}
	}
	return true
}

func (s *Server) authorizeHexShieldApplicationRecord(w http.ResponseWriter, r *http.Request, permission rbac.Permission, zone models.Zone, payload hexShieldApplicationRecordRequest, fqdn string, recordType models.RecordType) bool {
	actor, _ := auth.ActorFromContext(r.Context())
	if !rbac.HasAnyRolePermission(actor.Roles, actor.Scopes, permission) {
		s.auditDenied(r, actor, "authz.denied", "permission", string(permission), "FORBIDDEN", "actor is not authorized")
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", "actor is not authorized")
		return false
	}
	if actor.Type != auth.ActorTypeAPIToken {
		return true
	}
	if payload.TTL != 0 && !hexShieldMaxTTLScopeAllows(actor.Scopes, payload.TTL) {
		s.auditDenied(r, actor, "hexshield.application_record.scope.denied", "zone", zone.ID, "HEXSHIELD_APP_RECORD_TTL_SCOPE_FORBIDDEN", "API token TTL scope does not allow this request")
		writeError(w, r, http.StatusForbidden, "HEXSHIELD_APP_RECORD_TTL_SCOPE_FORBIDDEN", "API token TTL scope does not allow this HexShield application-record request")
		return false
	}
	required := []string{"hexshield:zone:" + dns.CanonicalZoneName(zone.Name)}
	if payload.Environment != "" {
		required = append(required, "hexshield:environment:"+strings.ToLower(payload.Environment))
	}
	if payload.Site != "" {
		required = append(required, "hexshield:site:"+strings.ToLower(payload.Site))
	}
	if payload.ApplicationID != "" {
		required = append(required, "hexshield:application:"+strings.ToLower(payload.ApplicationID))
	}
	if payload.GatewayClusterID != "" {
		required = append(required, "hexshield:gateway:"+strings.ToLower(payload.GatewayClusterID))
	}
	if len(payload.ApprovedGatewayVIPs) > 0 && recordType != "" {
		for _, value := range payload.ApprovedGatewayVIPs {
			scope, ok := hexShieldGatewayValueScope(recordType, value)
			if !ok {
				s.auditDenied(r, actor, "hexshield.application_record.scope.denied", "zone", zone.ID, "HEXSHIELD_APP_RECORD_GATEWAY_VALUE_SCOPE_INVALID", "approved gateway value cannot be represented as a HexShield scope")
				writeError(w, r, http.StatusForbidden, "HEXSHIELD_APP_RECORD_GATEWAY_VALUE_SCOPE_INVALID", "approved gateway value cannot be represented as a HexShield scope")
				return false
			}
			required = append(required, scope)
		}
	}
	if fqdn != "" {
		required = append(required, "hexshield:fqdn:"+dns.CanonicalZoneName(fqdn))
	}
	if recordType != "" {
		required = append(required, "hexshield:record-type:"+strings.ToUpper(string(recordType)))
	}
	for _, scope := range required {
		if !hexShieldScopeAllows(actor.Scopes, scope) {
			s.auditDenied(r, actor, "hexshield.application_record.scope.denied", "zone", zone.ID, "HEXSHIELD_APP_RECORD_SCOPE_FORBIDDEN", "API token is not allowed for this HexShield application-record request")
			writeError(w, r, http.StatusForbidden, "HEXSHIELD_APP_RECORD_SCOPE_FORBIDDEN", "API token is not allowed for this HexShield application-record request")
			return false
		}
	}
	return true
}

func hexShieldApplicationRecordOperations(current models.ZoneDesiredState, applicationOperation models.ZoneChangeSetOperation) ([]models.ZoneChangeSetOperation, error) {
	soa, err := hexShieldAdvancedSOAOperation(current)
	if err != nil {
		return nil, err
	}
	if dns.RecordSetKey(applicationOperation.Name, applicationOperation.Type) == dns.RecordSetKey(soa.Name, soa.Type) {
		return nil, errors.New("HexShield application record cannot target SOA")
	}
	return []models.ZoneChangeSetOperation{applicationOperation, soa}, nil
}

func hexShieldAdvancedSOAOperation(current models.ZoneDesiredState) (models.ZoneChangeSetOperation, error) {
	canonicalZone := dns.CanonicalZoneName(current.ZoneName)
	for _, recordSet := range current.RecordSets {
		if recordSet.Type != models.RecordTypeSOA || (recordSet.Name != "@" && dns.CanonicalZoneName(recordSet.Name) != canonicalZone) || len(recordSet.Values) != 1 {
			continue
		}
		fields := strings.Fields(recordSet.Values[0])
		if len(fields) < 7 {
			return models.ZoneChangeSetOperation{}, errors.New("SOA record set is malformed")
		}
		serial, err := strconv.ParseUint(fields[2], 10, 32)
		if err != nil || serial == uint64(^uint32(0)) {
			return models.ZoneChangeSetOperation{}, errors.New("SOA serial is not advanceable")
		}
		fields[2] = strconv.FormatUint(serial+1, 10)
		return models.ZoneChangeSetOperation{
			Action: models.ZoneChangeSetReplace,
			Name:   recordSet.Name,
			Type:   models.RecordTypeSOA,
			TTL:    recordSet.TTL,
			Values: []string{strings.Join(fields, " ")},
		}, nil
	}
	return models.ZoneChangeSetOperation{}, errors.New("SOA record set not found")
}

func hexShieldApplicationRecordRequestHash(payload hexShieldApplicationRecordRequest, idempotencyKey string, zone models.Zone, fqdn string, operation models.ZoneChangeSetOperation) (string, error) {
	requestIdentity := struct {
		ContractVersion       string                        `json:"contractVersion"`
		IdempotencyKey        string                        `json:"idempotencyKey"`
		ServiceIdentity       string                        `json:"serviceIdentity"`
		ApplicationID         string                        `json:"applicationId"`
		ApplicationGeneration string                        `json:"applicationGeneration"`
		ApplicationOwner      string                        `json:"applicationOwner"`
		Environment           string                        `json:"environment"`
		Site                  string                        `json:"site"`
		Namespace             string                        `json:"namespace,omitempty"`
		ZoneID                string                        `json:"zoneId"`
		ZoneName              string                        `json:"zoneName"`
		FQDN                  string                        `json:"fqdn"`
		GatewayClusterID      string                        `json:"gatewayClusterId"`
		CorrelationID         string                        `json:"correlationId"`
		RequestExpiresAt      string                        `json:"requestExpiresAt"`
		ApprovalContext       hexShieldApprovalContext      `json:"approvalContext"`
		Operation             models.ZoneChangeSetOperation `json:"operation"`
	}{
		ContractVersion:       hexShieldApplicationRecordContractVersion,
		IdempotencyKey:        idempotencyKey,
		ServiceIdentity:       payload.ServiceIdentity,
		ApplicationID:         payload.ApplicationID,
		ApplicationGeneration: payload.ApplicationGeneration,
		ApplicationOwner:      payload.ApplicationOwner,
		Environment:           payload.Environment,
		Site:                  payload.Site,
		Namespace:             payload.Namespace,
		ZoneID:                zone.ID,
		ZoneName:              dns.CanonicalZoneName(zone.Name),
		FQDN:                  fqdn,
		GatewayClusterID:      payload.GatewayClusterID,
		CorrelationID:         payload.CorrelationID,
		RequestExpiresAt:      payload.RequestExpiresAt,
		ApprovalContext:       payload.ApprovalContext,
		Operation:             operation,
	}
	encoded, err := json.Marshal(requestIdentity)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

func hexShieldApplicationRecordMetadata(payload hexShieldApplicationRecordRequest, idempotencyKey string, zone models.Zone, recordName string, fqdn string, canonical dns.RecordSet) map[string]any {
	values := append([]string(nil), canonical.Values...)
	approved := append([]string(nil), canonical.Values...)
	slices.Sort(approved)
	return map[string]any{
		"contractVersion":       hexShieldApplicationRecordContractVersion,
		"requestId":             idempotencyKey,
		"serviceIdentity":       payload.ServiceIdentity,
		"applicationId":         payload.ApplicationID,
		"applicationGeneration": payload.ApplicationGeneration,
		"applicationOwner":      payload.ApplicationOwner,
		"environment":           payload.Environment,
		"site":                  payload.Site,
		"namespace":             payload.Namespace,
		"zoneId":                zone.ID,
		"zone":                  dns.CanonicalZoneName(zone.Name),
		"fqdn":                  fqdn,
		"recordName":            recordName,
		"recordType":            string(canonical.Type),
		"ttl":                   canonical.TTL,
		"values":                values,
		"gatewayClusterId":      payload.GatewayClusterID,
		"approvedGatewayVIPs":   approved,
		"correlationId":         payload.CorrelationID,
		"requestExpiresAt":      payload.RequestExpiresAt,
		"approvalId":            payload.ApprovalContext.ApprovalID,
		"approvedBy":            payload.ApprovalContext.ApprovedBy,
		"approvedAt":            payload.ApprovalContext.ApprovedAt,
	}
}

func hexShieldResponseFromChange(result models.ZoneChangeSetResult, zone models.Zone, filter hexShieldReadFilter) hexShieldApplicationRecordResponse {
	response := hexShieldApplicationRecordResponse{
		ChangeID:                  result.ChangeSetID,
		ContractVersion:           hexShieldApplicationRecordContractVersion,
		ZoneID:                    result.ZoneID,
		Zone:                      dns.CanonicalZoneName(zone.Name),
		FQDN:                      filter.FQDN,
		RecordName:                filter.RecordName,
		RecordType:                filter.RecordType,
		ApprovalState:             "preapproved_by_policy",
		DesiredGeneration:         result.ZoneGeneration,
		DesiredDigest:             result.DesiredZoneHash,
		DeliveryStatus:            "desired_state_recorded",
		AgentStatus:               "pending_agent_delivery",
		AppliedStatus:             "not_applied",
		AuthoritativeVerification: "not_observed",
		ConvergenceState:          "not_observed",
		DriftResult:               "unknown",
		Retryable:                 true,
		AuditEvidenceReference:    "zone_change_set:" + result.ChangeSetID,
		CreatedAt:                 result.CreatedAt,
		UpdatedAt:                 result.CreatedAt,
		desiredSOAGeneration:      hexShieldDesiredSOAGeneration(result.RecordSets),
		Links: map[string]string{
			"change":                    "/api/v1/integrations/hexshield/application-records/" + result.ChangeSetID,
			"desiredState":              "/api/v1/integrations/hexshield/application-records/" + result.ChangeSetID + "/desired-state",
			"observedState":             "/api/v1/integrations/hexshield/application-records/" + result.ChangeSetID + "/observed-state",
			"authoritativeVerification": "/api/v1/integrations/hexshield/application-records/" + result.ChangeSetID + "/authoritative-verification",
		},
	}
	hexShieldResponseApplyMetadata(&response, result)
	if filter.RecordName != "" && filter.RecordType != "" {
		for _, recordSet := range result.RecordSets {
			if dns.RecordSetKey(recordSet.Name, recordSet.Type) == dns.RecordSetKey(filter.RecordName, filter.RecordType) {
				compact := hexShieldApplicationRecordSetFromDesired(recordSet)
				response.DesiredRecordSet = &compact
				response.TTL = recordSet.TTL
				response.Values = append([]string(nil), recordSet.Values...)
				break
			}
		}
		if response.DesiredRecordSet == nil && result.IntegrationKind != hexShieldApplicationRecordRemovalIntegrationKind {
			response.FailureCode = "HEXSHIELD_APP_RECORD_DESIRED_RRSET_NOT_FOUND"
			response.DriftResult = "desired_rrset_absent"
			response.Retryable = false
		}
	}
	return response
}

func (s *Server) enqueueHexShieldApplicationRecordAgentDesiredStateForZone(ctx context.Context, actor auth.Actor, idempotencyKey string, correlationID string, zone models.Zone, changeID string) (bool, error) {
	if !s.requireAgentZoneDeliveryFences || !s.enableAgentZoneRecordSets {
		return false, nil
	}
	normalizedZone, err := validation.NormalizeZoneName(zone.Name)
	if err != nil {
		return false, err
	}
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		return false, err
	}
	enqueued := false
	for _, node := range nodes {
		if node.Status == models.NodeStatusDisabled || !containsNodeRole(node.Roles, models.NodeRoleAuthPrimary) {
			continue
		}
		desired, err := s.store.GetNodeDesiredState(ctx, node.ID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			return false, err
		}
		if desired.Generation <= 0 || desired.Nonce == "" || !containsNodeRole(desired.Roles, models.NodeRoleAuthPrimary) || !nodeDesiredStateIncludesZone(desired.InternalZones, normalizedZone.Name) {
			continue
		}
		input := nodeDesiredStateSetFromExisting(desired)
		input.ConfigVersion = hexShieldApplicationRecordAgentDesiredStateConfigVersion(changeID)
		input.CreatedBy = actor.ID
		input, err = s.prepareDesiredStateForStorageWithZoneDeliveryFences(ctx, node.ID, input, nil, desiredStatePrepareContext{
			Actor: actor, IdempotencyKey: idempotencyKey, CorrelationID: correlationID,
		})
		if err != nil {
			return false, err
		}
		if _, err := s.store.SetNodeDesiredState(ctx, node.ID, input, audit.Event{
			CorrelationID:    correlationID,
			EventType:        "manager_api.mutation",
			ActorUserID:      actorUserID(actor),
			ActorID:          actor.ID,
			ActorType:        actor.Type,
			ActorDisplayName: actor.DisplayName,
			Action:           "node.desired_state.set",
			ObjectType:       "node",
			ObjectID:         node.ID,
			IdempotencyKey:   idempotencyKey,
			Result:           "success",
		}); err != nil {
			return false, err
		}
		enqueued = true
	}
	return enqueued, nil
}

func hexShieldApplicationRecordAgentDesiredStateConfigVersion(changeID string) string {
	suffix := strings.ReplaceAll(changeID, "-", "")
	if len(suffix) > 12 {
		suffix = suffix[:12]
	}
	if suffix == "" {
		suffix = "unknown"
	}
	return "hexshield-app-record-" + suffix
}

func hexShieldApplicationRecordSetFromDesired(recordSet models.ZoneDesiredRecordSet) hexShieldApplicationRecordSet {
	return hexShieldApplicationRecordSet{
		Name:          recordSet.Name,
		Type:          recordSet.Type,
		TTL:           recordSet.TTL,
		Values:        append([]string(nil), recordSet.Values...),
		recordSetHash: recordSet.RecordSetHash,
	}
}

func hexShieldDesiredStateProjection(zone models.Zone, recordSet *hexShieldApplicationRecordSet) hexShieldZoneDesiredState {
	projection := hexShieldZoneDesiredState{
		ZoneName:   dns.CanonicalZoneName(zone.Name),
		RecordSets: []hexShieldApplicationRecordSet{},
	}
	if recordSet != nil {
		copy := *recordSet
		copy.Values = append([]string(nil), recordSet.Values...)
		projection.RecordSets = append(projection.RecordSets, copy)
	}
	return projection
}

func hexShieldResponseApplyMetadata(response *hexShieldApplicationRecordResponse, result models.ZoneChangeSetResult) {
	if result.IntegrationKind != hexShieldApplicationRecordIntegrationKind && result.IntegrationKind != hexShieldApplicationRecordRemovalIntegrationKind {
		return
	}
	metadata := result.IntegrationMetadata
	response.RequestID = hexShieldMetadataString(metadata, "requestId")
	response.ServiceIdentity = hexShieldMetadataString(metadata, "serviceIdentity")
	response.ApplicationID = hexShieldMetadataString(metadata, "applicationId")
	response.ApplicationGeneration = hexShieldMetadataString(metadata, "applicationGeneration")
	response.ApplicationOwner = hexShieldMetadataString(metadata, "applicationOwner")
	response.Environment = hexShieldMetadataString(metadata, "environment")
	response.Site = hexShieldMetadataString(metadata, "site")
	response.Namespace = hexShieldMetadataString(metadata, "namespace")
	response.FQDN = hexShieldMetadataString(metadata, "fqdn")
	response.RecordName = hexShieldMetadataString(metadata, "recordName")
	if recordType := hexShieldMetadataString(metadata, "recordType"); recordType != "" {
		response.RecordType = models.RecordType(recordType)
	}
	response.TTL = hexShieldMetadataInt(metadata, "ttl")
	response.Values = hexShieldMetadataStringSlice(metadata, "values")
	response.GatewayClusterID = hexShieldMetadataString(metadata, "gatewayClusterId")
}

func hexShieldReadFilterFromMetadata(result models.ZoneChangeSetResult) hexShieldReadFilter {
	if result.IntegrationKind != hexShieldApplicationRecordIntegrationKind && result.IntegrationKind != hexShieldApplicationRecordRemovalIntegrationKind {
		return hexShieldReadFilter{}
	}
	fqdn := hexShieldMetadataString(result.IntegrationMetadata, "fqdn")
	recordName := hexShieldMetadataString(result.IntegrationMetadata, "recordName")
	recordType := models.RecordType(hexShieldMetadataString(result.IntegrationMetadata, "recordType"))
	if fqdn == "" || recordName == "" || recordType == "" {
		return hexShieldReadFilter{}
	}
	return hexShieldReadFilter{FQDN: fqdn, RecordName: recordName, RecordType: recordType}
}

func hexShieldMetadataString(metadata map[string]any, key string) string {
	value, _ := metadata[key].(string)
	return value
}

func hexShieldMetadataInt(metadata map[string]any, key string) int {
	switch value := metadata[key].(type) {
	case int:
		return value
	case int64:
		return int(value)
	case float64:
		return int(value)
	case json.Number:
		n, _ := strconv.Atoi(value.String())
		return n
	default:
		return 0
	}
}

func hexShieldMetadataStringSlice(metadata map[string]any, key string) []string {
	switch values := metadata[key].(type) {
	case []string:
		return append([]string(nil), values...)
	case []any:
		out := make([]string, 0, len(values))
		for _, value := range values {
			text, ok := value.(string)
			if !ok {
				return nil
			}
			out = append(out, text)
		}
		return out
	default:
		return nil
	}
}

func (s *Server) hexShieldObservedState(r *http.Request, zoneID string, filter hexShieldReadFilter) (models.ZoneObservedState, bool) {
	if filter.FQDN != "" && filter.RecordType != "" {
		history, err := s.store.ListZoneObservedStateHistory(r.Context(), zoneID, 200)
		if err == nil {
			for _, observed := range history {
				if strings.EqualFold(dns.CanonicalZoneName(observed.FQDN), dns.CanonicalZoneName(filter.FQDN)) &&
					observed.RecordType == string(filter.RecordType) {
					return observed, true
				}
			}
		}
	}
	observed, err := s.store.GetZoneObservedState(r.Context(), zoneID)
	if err != nil {
		return models.ZoneObservedState{}, false
	}
	if filter.FQDN != "" && !strings.EqualFold(dns.CanonicalZoneName(observed.FQDN), dns.CanonicalZoneName(filter.FQDN)) {
		return models.ZoneObservedState{}, false
	}
	if filter.RecordType != "" && observed.RecordType != string(filter.RecordType) {
		return models.ZoneObservedState{}, false
	}
	return observed, true
}

func hexShieldResponseWithObserved(response hexShieldApplicationRecordResponse, observed models.ZoneObservedState, filter hexShieldReadFilter) hexShieldApplicationRecordResponse {
	response.ObservedGeneration = observed.BestKnownObservedGeneration
	if response.ObservedGeneration == "" {
		response.ObservedGeneration = observed.DesiredGeneration
	}
	response.ObservedDigest = observed.RRSetDigest
	response.ConvergenceState = observed.ConvergenceState
	response.DriftResult = observed.DriftState
	response.AgentStatus = "agent_state_not_proven_by_observer"
	response.AuthoritativeVerification = "mismatch"
	response.Retryable = true
	if !hexShieldObservedGenerationMatches(response.DesiredGeneration, response.desiredSOAGeneration, observed) {
		response.FailureCode = "HEXSHIELD_APP_RECORD_OBSERVED_GENERATION_MISMATCH"
		return response
	}
	if filter.RecordName != "" && response.DesiredRecordSet != nil && observed.RRSetDigest != response.DesiredRecordSet.recordSetHash {
		response.FailureCode = "HEXSHIELD_APP_RECORD_OBSERVED_RRSET_MISMATCH"
		return response
	}
	if !hexShieldObservedStateHasAuthoritativePath(observed) {
		response.FailureCode = "HEXSHIELD_APP_RECORD_OBSERVED_INCOMPLETE"
		return response
	}
	observedState, ok := hexShieldObservedStateFromObserved(observed)
	if !ok {
		response.FailureCode = "HEXSHIELD_APP_RECORD_OBSERVED_INCOMPLETE"
		return response
	}
	response.ObservedState = &observedState
	if !hexShieldObservedStateIsConverged(observed) {
		response.FailureCode = "HEXSHIELD_APP_RECORD_OBSERVED_DRIFT"
		return response
	}
	response.AuthoritativeVerification = "observed"
	response.AppliedStatus = "independently_observed"
	response.Retryable = false
	return response
}

func hexShieldObservedStateFromObserved(observed models.ZoneObservedState) (hexShieldObservedState, bool) {
	values, ok := hexShieldObservedRRSetValues(observed)
	if !ok {
		return hexShieldObservedState{}, false
	}
	return hexShieldObservedState{
		ConvergenceState:  observed.ConvergenceState,
		DriftState:        observed.DriftState,
		FQDN:              observed.FQDN,
		ObservationSource: "independent-authoritative-observer",
		RecordType:        observed.RecordType,
		RRSetDigest:       observed.RRSetDigest,
		Values:            values,
	}, true
}

func hexShieldIndependentObserverEvidenceFromObserved(observed models.ZoneObservedState) *hexShieldIndependentObserverEvidence {
	values, ok := hexShieldObservedRRSetValues(observed)
	if !ok {
		return nil
	}
	soaSerial, err := strconv.ParseInt(strings.TrimSpace(observed.SOASerial), 10, 64)
	if err != nil || soaSerial <= 0 {
		return nil
	}
	return &hexShieldIndependentObserverEvidence{
		ConvergenceState:       observed.ConvergenceState,
		DNSDistVIPResult:       observed.DNSDistVIPResult,
		DriftState:             observed.DriftState,
		FQDN:                   observed.FQDN,
		ObservationSource:      "independent-authoritative-observer",
		RecordType:             observed.RecordType,
		RRSetDigest:            observed.RRSetDigest,
		SecondaryTransferState: observed.SecondaryTransferState,
		SOASerial:              soaSerial,
		Values:                 values,
	}
}

func hexShieldObservedRRSetValues(observed models.ZoneObservedState) ([]string, bool) {
	for _, observation := range observed.Artifact.Observations {
		if !strings.EqualFold(dns.CanonicalZoneName(observation.FQDN), dns.CanonicalZoneName(observed.FQDN)) {
			continue
		}
		if observation.RecordType != observed.RecordType || observation.RRSetDigest != observed.RRSetDigest {
			continue
		}
		values := append([]string(nil), observation.CompleteObservedRRSet...)
		slices.Sort(values)
		return values, true
	}
	return nil, false
}

func hexShieldDesiredSOAGeneration(recordSets []models.ZoneDesiredRecordSet) string {
	for _, recordSet := range recordSets {
		if recordSet.Type != models.RecordTypeSOA || len(recordSet.Values) != 1 {
			continue
		}
		fields := strings.Fields(recordSet.Values[0])
		if len(fields) < 3 {
			continue
		}
		if _, err := strconv.ParseUint(fields[2], 10, 32); err != nil {
			continue
		}
		return "soa:" + fields[2]
	}
	return ""
}

func hexShieldObservedGenerationMatches(desiredGeneration int64, desiredSOAGeneration string, observed models.ZoneObservedState) bool {
	expected := strconv.FormatInt(desiredGeneration, 10)
	if hexShieldObservedGenerationEquals(expected, observed) {
		return true
	}
	if desiredSOAGeneration != "" && hexShieldObservedGenerationEquals(desiredSOAGeneration, observed) {
		return true
	}
	return false
}

func hexShieldObservedGenerationEquals(expected string, observed models.ZoneObservedState) bool {
	if observed.DesiredGeneration != expected {
		return false
	}
	if observed.BestKnownObservedGeneration != "" && observed.BestKnownObservedGeneration != expected {
		return false
	}
	return true
}

func hexShieldObservedStateIsConverged(observed models.ZoneObservedState) bool {
	convergence := strings.ToLower(strings.TrimSpace(observed.ConvergenceState))
	drift := strings.ToLower(strings.TrimSpace(observed.DriftState))
	dnsdistResult := strings.ToLower(strings.TrimSpace(observed.DNSDistVIPResult))
	secondaryResult := strings.ToLower(strings.TrimSpace(observed.SecondaryTransferState))
	return (convergence == "converged" || convergence == "matched" || convergence == "rrset_converged") &&
		(drift == "in_sync" || drift == "none" || drift == "no_drift") &&
		(dnsdistResult == "dnsdist_vip_ok" || dnsdistResult == "matched" || dnsdistResult == "match") &&
		(secondaryResult == "secondaries_converged" || secondaryResult == "converged" || secondaryResult == "matched")
}

func hexShieldObservedStateHasAuthoritativePath(observed models.ZoneObservedState) bool {
	dnsdistResult := strings.ToLower(strings.TrimSpace(observed.DNSDistVIPResult))
	secondaryResult := strings.ToLower(strings.TrimSpace(observed.SecondaryTransferState))
	soaSerial, err := strconv.ParseInt(strings.TrimSpace(observed.SOASerial), 10, 64)
	return dnsdistResult != "" && secondaryResult != "" && err == nil && soaSerial > 0
}

func hexShieldReadQueryPreflight(w http.ResponseWriter, r *http.Request) bool {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "query parameters must be valid URL-encoded values", "query")
		return false
	}
	for name, values := range query {
		if name != "fqdn" && name != "recordType" {
			writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "unsupported HexShield read query parameter", name)
			return false
		}
		if len(values) > 1 {
			writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "HexShield read query parameter must be provided at most once", name)
			return false
		}
	}
	if value := strings.TrimSpace(query.Get("recordType")); value != "" {
		switch models.RecordType(strings.ToUpper(value)) {
		case models.RecordTypeA, models.RecordTypeAAAA, models.RecordTypeCNAME:
		default:
			writeFieldError(w, r, http.StatusBadRequest, "HEXSHIELD_APP_RECORD_TYPE_FORBIDDEN", "recordType filter must be A, AAAA, or CNAME", "recordType")
			return false
		}
	}
	if value := query.Get("fqdn"); value != "" && (!hexShieldValidExactText(value) || value != strings.ToLower(value)) {
		writeFieldError(w, r, http.StatusBadRequest, "HEXSHIELD_APP_RECORD_FQDN_INVALID", "fqdn must be lowercase and must not include surrounding whitespace or control characters", "fqdn")
		return false
	}
	hasFQDN := query.Get("fqdn") != ""
	hasRecordType := strings.TrimSpace(query.Get("recordType")) != ""
	if hasFQDN != hasRecordType {
		writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "fqdn and recordType filters must be supplied together", "fqdn")
		return false
	}
	return true
}

func hexShieldReadFilterFromQuery(w http.ResponseWriter, r *http.Request, zone models.Zone) (hexShieldReadFilter, bool) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "query parameters must be valid URL-encoded values", "query")
		return hexShieldReadFilter{}, false
	}
	for name, values := range query {
		if name != "fqdn" && name != "recordType" {
			writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "unsupported HexShield read query parameter", name)
			return hexShieldReadFilter{}, false
		}
		if len(values) > 1 {
			writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "HexShield read query parameter must be provided at most once", name)
			return hexShieldReadFilter{}, false
		}
	}
	var filter hexShieldReadFilter
	if value := strings.TrimSpace(query.Get("recordType")); value != "" {
		recordType := models.RecordType(strings.ToUpper(value))
		switch recordType {
		case models.RecordTypeA, models.RecordTypeAAAA, models.RecordTypeCNAME:
			filter.RecordType = recordType
		default:
			writeFieldError(w, r, http.StatusBadRequest, "HEXSHIELD_APP_RECORD_TYPE_FORBIDDEN", "recordType filter must be A, AAAA, or CNAME", "recordType")
			return hexShieldReadFilter{}, false
		}
	}
	if value := query.Get("fqdn"); value != "" {
		recordName, fqdn, ok := hexShieldRecordTarget(w, r, value, zone)
		if !ok {
			return hexShieldReadFilter{}, false
		}
		filter.FQDN = fqdn
		filter.RecordName = recordName
	}
	if (filter.FQDN == "") != (filter.RecordType == "") {
		writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "fqdn and recordType filters must be supplied together", "fqdn")
		return hexShieldReadFilter{}, false
	}
	return filter, true
}

func validateHexShieldScope(w http.ResponseWriter, r *http.Request, actor auth.Actor, scope string) (string, bool) {
	if !rbac.HasAnyRolePermission(actor.Roles, nil, rbac.PermissionHexShieldApplicationRecordsWrite) && !rbac.HasAnyRolePermission(actor.Roles, nil, rbac.PermissionHexShieldRead) {
		writeFieldError(w, r, http.StatusForbidden, "TOKEN_SCOPE_FORBIDDEN", "actor cannot grant HexShield scopes", "scopes")
		return "", false
	}
	canonical, ok := canonicalHexShieldScope(scope)
	if !ok {
		writeFieldError(w, r, http.StatusBadRequest, "TOKEN_SCOPE_INVALID", "HexShield scope is invalid", "scopes")
		return "", false
	}
	return canonical, true
}

func hasHexShieldScopePrefix(scope string) bool {
	value := strings.TrimSpace(scope)
	for _, prefix := range hexShieldScopePrefixes() {
		if len(value) >= len(prefix) && strings.EqualFold(value[:len(prefix)], prefix) {
			return true
		}
	}
	return false
}

func canonicalHexShieldScope(scope string) (string, bool) {
	value := strings.TrimSpace(scope)
	for _, prefix := range hexShieldScopePrefixes() {
		if len(value) < len(prefix) || !strings.EqualFold(value[:len(prefix)], prefix) {
			continue
		}
		raw := strings.TrimSpace(value[len(prefix):])
		if raw == "" || raw == "*" || !hexShieldValidExactText(raw) {
			return "", false
		}
		switch prefix {
		case "hexshield:zone:", "hexshield:fqdn:":
			zone, err := validation.NormalizeZoneName(raw)
			if err != nil {
				return "", false
			}
			return prefix + zone.Name, true
		case "hexshield:record-type:":
			recordType := strings.ToUpper(raw)
			if recordType != "A" && recordType != "AAAA" && recordType != "CNAME" {
				return "", false
			}
			return prefix + recordType, true
		case "hexshield:gateway-value:":
			parts := strings.SplitN(raw, ":", 2)
			if len(parts) != 2 {
				return "", false
			}
			return hexShieldGatewayValueScope(models.RecordType(strings.ToUpper(parts[0])), parts[1])
		case "hexshield:max-ttl:":
			ttl, err := strconv.Atoi(raw)
			if err != nil || ttl < hexShieldApplicationRecordMinTTL || ttl > hexShieldApplicationRecordMaxTTL {
				return "", false
			}
			return prefix + strconv.Itoa(ttl), true
		default:
			normalized := strings.ToLower(raw)
			if strings.ContainsAny(normalized, " \t\r\n") || strings.Contains(normalized, ":") {
				return "", false
			}
			return prefix + normalized, true
		}
	}
	return "", false
}

func hexShieldScopeAllows(scopes []string, required string) bool {
	canonicalRequired, ok := canonicalHexShieldScope(required)
	if !ok {
		return false
	}
	for _, scope := range scopes {
		canonical, ok := canonicalHexShieldScope(scope)
		if ok && canonical == canonicalRequired {
			return true
		}
	}
	return false
}

func hexShieldScopePrefixes() []string {
	return []string{
		"hexshield:zone:",
		"hexshield:environment:",
		"hexshield:site:",
		"hexshield:application:",
		"hexshield:fqdn:",
		"hexshield:record-type:",
		"hexshield:gateway:",
		"hexshield:gateway-value:",
		"hexshield:max-ttl:",
	}
}

func hexShieldGatewayValueScope(recordType models.RecordType, value string) (string, bool) {
	recordType = models.RecordType(strings.ToUpper(strings.TrimSpace(string(recordType))))
	switch recordType {
	case models.RecordTypeA, models.RecordTypeAAAA, models.RecordTypeCNAME:
	default:
		return "", false
	}
	canonical, err := dns.CanonicalRecordValue(recordType, value)
	if err != nil {
		return "", false
	}
	return "hexshield:gateway-value:" + string(recordType) + ":" + canonical, true
}

func hexShieldValidExactText(value string) bool {
	return value != "" &&
		utf8.RuneCountInString(value) <= hexShieldApplicationRecordMaxExactText &&
		utf8.ValidString(value) &&
		!strings.ContainsRune(value, utf8.RuneError) &&
		value == strings.TrimSpace(value) &&
		!strings.ContainsFunc(value, unicode.IsControl)
}

func hexShieldValidExactTextSlice(values []string) bool {
	for _, value := range values {
		if !hexShieldValidExactText(value) {
			return false
		}
	}
	return true
}

func rejectHexShieldMutationQuery(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.RawQuery == "" {
		return false
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "query parameters must be valid URL-encoded values", "query")
		return true
	}
	names := make([]string, 0, len(query))
	for name := range query {
		names = append(names, name)
	}
	sort.Strings(names)
	field := "query"
	if len(names) > 0 {
		field = names[0]
	}
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "HexShield application-record mutation does not support query parameters", field)
	return true
}

func writeHexShieldChangeSetError(w http.ResponseWriter, r *http.Request, err error) {
	var stale *store.ZoneDesiredStateConflictError
	if errors.As(err, &stale) {
		writeErrorData(w, r, http.StatusConflict, stale.Current, "HEXSHIELD_APP_RECORD_DESIRED_STATE_STALE", "expected zone generation and desired hash do not match current desired state")
		return
	}
	if errors.Is(err, store.ErrZoneChangeSetIdempotency) {
		writeError(w, r, http.StatusConflict, "HEXSHIELD_APP_RECORD_IDEMPOTENCY_CONFLICT", "Idempotency-Key was already used for a different HexShield application-record request")
		return
	}
	var invalid *store.ZoneChangeSetValidationError
	if errors.As(err, &invalid) {
		writeError(w, r, http.StatusBadRequest, "HEXSHIELD_APP_RECORD_RRSET_INVALID", "HexShield application-record request would create an invalid desired zone")
		return
	}
	if errors.Is(err, store.ErrZoneDesiredStateDrift) {
		writeError(w, r, http.StatusConflict, "HEXSHIELD_APP_RECORD_DESIRED_STATE_DRIFT", "stored zone projection does not match the persisted desired state; operator reconciliation is required")
		return
	}
	if errors.Is(err, store.ErrZoneProviderMutationUnresolved) {
		writeError(w, r, http.StatusConflict, "HEXSHIELD_APP_RECORD_PROVIDER_MUTATION_UNRESOLVED", "zone has an unresolved provider mutation and cannot accept a HexShield application-record change")
		return
	}
	writeError(w, r, http.StatusInternalServerError, "HEXSHIELD_APP_RECORD_APPLY_FAILED", fmt.Sprintf("could not apply HexShield application-record change: %v", err))
}

func hexShieldMaxTTLScopeAllows(scopes []string, ttl int) bool {
	for _, scope := range scopes {
		canonical, ok := canonicalHexShieldScope(scope)
		if !ok || !strings.HasPrefix(canonical, "hexshield:max-ttl:") {
			continue
		}
		limit, err := strconv.Atoi(strings.TrimPrefix(canonical, "hexshield:max-ttl:"))
		if err == nil && ttl <= limit {
			return true
		}
	}
	return false
}
