package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/store"
)

const hexShieldApplicationRecordRemovalIntegrationKind = "hexshield_application_record_removal"

type hexShieldApplicationRecordRemovalRequest struct {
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
	ExpectedValues        []string                 `json:"expectedValues"`
	ExpectedTTL           int                      `json:"expectedTtl"`
	GatewayClusterID      string                   `json:"gatewayClusterId"`
	ApprovedGatewayVIPs   []string                 `json:"approvedGatewayVIPs"`
	CorrelationID         string                   `json:"correlationId"`
	RequestExpiresAt      string                   `json:"requestExpiresAt"`
	CNAMEApproved         bool                     `json:"cnameApproved,omitempty"`
	ApprovalContext       hexShieldApprovalContext `json:"approvalContext"`
}

func (s *Server) hexShieldRequestApplicationRecordRemoval(w http.ResponseWriter, r *http.Request) {
	if rejectHexShieldMutationQuery(w, r) {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	if !s.enableZoneChangeSets {
		writeError(w, r, http.StatusConflict, "HEXSHIELD_APP_RECORD_CHANGE_SETS_DISABLED", "HexShield application-record removals require the zone change-set concurrency path")
		return
	}
	var payload hexShieldApplicationRecordRemovalRequest
	if !decodeRequiredJSON(w, r, &payload, hexShieldApplicationRecordMaxBodyBytes) {
		return
	}
	publication := payload.asPublicationRequest()
	zone, recordName, fqdn, expected, ok := s.validateHexShieldApplicationRecordRequest(w, r, publication)
	if !ok {
		return
	}
	if !s.authorizeHexShieldApplicationRecord(w, r, rbac.PermissionHexShieldApplicationRecordsWrite, zone, publication, fqdn, expected.Type) {
		return
	}
	operation := models.ZoneChangeSetOperation{Action: models.ZoneChangeSetDelete, Name: recordName, Type: expected.Type}
	requestHash, err := hexShieldApplicationRecordRemovalRequestHash(payload, idempotencyKey, zone, fqdn, operation)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "HEXSHIELD_APP_RECORD_REMOVAL_HASH_FAILED", "could not identify HexShield application-record removal request")
		return
	}
	if replay, found, replayErr := s.store.GetZoneChangeSetReplay(r.Context(), zone.ID, idempotencyKey, requestHash); replayErr != nil {
		writeHexShieldChangeSetError(w, r, replayErr)
		return
	} else if found {
		writeHexShieldApplicationRecordRemovalResponse(w, r, http.StatusOK, payload, expected, replay)
		return
	}
	current, err := s.store.GetZoneDesiredState(r.Context(), zone.ID)
	if err != nil {
		s.writeStoreError(w, r, err, "HEXSHIELD_APP_RECORD_DESIRED_STATE_FAILED", "could not read zone desired state")
		return
	}
	retained, found := findHexShieldDesiredRecordSet(current, recordName, expected.Type)
	if !found || retained.TTL != expected.TTL || !slices.Equal(retained.Values, expected.Values) {
		writeError(w, r, http.StatusConflict, "HEXSHIELD_APP_RECORD_REMOVAL_EXPECTATION_CONFLICT", "expectedValues and expectedTtl must exactly match the retained complete application RRset")
		return
	}
	operations, err := hexShieldApplicationRecordOperations(current, operation)
	if err != nil {
		writeError(w, r, http.StatusConflict, "HEXSHIELD_APP_RECORD_SOA_UNAVAILABLE", "HexShield application-record removal requires an advanceable SOA desired record set")
		return
	}
	metadata := hexShieldApplicationRecordMetadata(publication, idempotencyKey, zone, recordName, fqdn, expected)
	metadata["expectedValues"] = append([]string(nil), expected.Values...)
	metadata["expectedTtl"] = expected.TTL
	metadata["removalRequestedAt"] = secureTransmissionTimestamp(time.Now().UTC())
	result, err := s.store.ApplyZoneChangeSet(r.Context(), zone.ID, store.ZoneChangeSetApply{
		SchemaVersion:           models.ZoneChangeSetSchemaVersion,
		CanonicalizerVersion:    dns.CanonicalizerVersion,
		ExpectedZoneGeneration:  current.ZoneGeneration,
		ExpectedDesiredZoneHash: current.DesiredZoneHash,
		Operations:              operations,
		IdempotencyKey:          idempotencyKey,
		RequestHash:             requestHash,
		IntegrationKind:         hexShieldApplicationRecordRemovalIntegrationKind,
		IntegrationMetadata:     metadata,
	}, s.auditEvent(r, idempotencyKey, "hexshield.application_record.removal.request", "zone", zone.ID))
	if err != nil {
		writeHexShieldChangeSetError(w, r, err)
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	if _, enqueueErr := s.enqueueHexShieldApplicationRecordAgentDesiredStateForZone(r.Context(), actor, idempotencyKey, requestID(r), zone, result.ChangeSetID); enqueueErr != nil {
		writeError(w, r, http.StatusInternalServerError, "HEXSHIELD_APP_RECORD_REMOVAL_AGENT_ENQUEUE_FAILED", "HexShield application-record removal was recorded but Agent delivery could not be enqueued")
		return
	}
	writeHexShieldApplicationRecordRemovalResponse(w, r, http.StatusAccepted, payload, expected, result)
}

func writeHexShieldApplicationRecordRemovalResponse(w http.ResponseWriter, r *http.Request, status int, payload hexShieldApplicationRecordRemovalRequest, expected dns.RecordSet, result models.ZoneChangeSetResult) {
	writeJSON(w, r, status, map[string]any{
		"requestId":             hexShieldMetadataString(result.IntegrationMetadata, "requestId"),
		"changeId":              result.ChangeSetID,
		"contractVersion":       hexShieldApplicationRecordContractVersion,
		"applicationId":         payload.ApplicationID,
		"applicationGeneration": payload.ApplicationGeneration,
		"fqdn":                  dns.CanonicalZoneName(payload.FQDN),
		"recordType":            string(expected.Type),
		"expectedValues":        append([]string(nil), expected.Values...),
		"expectedTtl":           expected.TTL,
		"sourceGeneration":      result.IntegrationSourceGeneration,
		"removalStatus":         "desired_absence_recorded",
		"retired":               false,
		"tombstone":             "/api/v1/integrations/hexshield/application-records/" + result.ChangeSetID + "/tombstone",
	})
}

func (payload hexShieldApplicationRecordRemovalRequest) asPublicationRequest() hexShieldApplicationRecordRequest {
	return hexShieldApplicationRecordRequest{
		ServiceIdentity: payload.ServiceIdentity, ApplicationID: payload.ApplicationID,
		ApplicationGeneration: payload.ApplicationGeneration, ApplicationOwner: payload.ApplicationOwner,
		Environment: payload.Environment, Site: payload.Site, Namespace: payload.Namespace,
		Zone: payload.Zone, FQDN: payload.FQDN, RecordType: payload.RecordType,
		Values: append([]string(nil), payload.ExpectedValues...), GatewayClusterID: payload.GatewayClusterID,
		ApprovedGatewayVIPs: append([]string(nil), payload.ApprovedGatewayVIPs...), TTL: payload.ExpectedTTL,
		CorrelationID: payload.CorrelationID, RequestExpiresAt: payload.RequestExpiresAt,
		CNAMEApproved: payload.CNAMEApproved, ApprovalContext: payload.ApprovalContext,
	}
}

func hexShieldApplicationRecordRemovalRequestHash(payload hexShieldApplicationRecordRemovalRequest, idempotencyKey string, zone models.Zone, fqdn string, operation models.ZoneChangeSetOperation) (string, error) {
	identity := struct {
		ContractVersion string                                   `json:"contractVersion"`
		IdempotencyKey  string                                   `json:"idempotencyKey"`
		Payload         hexShieldApplicationRecordRemovalRequest `json:"payload"`
		ZoneID          string                                   `json:"zoneId"`
		ZoneName        string                                   `json:"zoneName"`
		FQDN            string                                   `json:"fqdn"`
		Operation       models.ZoneChangeSetOperation            `json:"operation"`
	}{hexShieldApplicationRecordContractVersion, idempotencyKey, payload, zone.ID, dns.CanonicalZoneName(zone.Name), fqdn, operation}
	encoded, err := json.Marshal(identity)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

func findHexShieldDesiredRecordSet(current models.ZoneDesiredState, name string, recordType models.RecordType) (models.ZoneDesiredRecordSet, bool) {
	key := dns.RecordSetKey(name, recordType)
	for _, recordSet := range current.RecordSets {
		if dns.RecordSetKey(recordSet.Name, recordSet.Type) == key {
			return recordSet, true
		}
	}
	return models.ZoneDesiredRecordSet{}, false
}

func (s *Server) hexShieldGetApplicationRecordTombstone(w http.ResponseWriter, r *http.Request) {
	result, _, _, ok := s.hexShieldReadChange(w, r)
	if !ok {
		return
	}
	if result.IntegrationKind != hexShieldApplicationRecordRemovalIntegrationKind {
		writeError(w, r, http.StatusConflict, "HEXSHIELD_APP_RECORD_NOT_A_REMOVAL", "the retained change is not an application-record removal")
		return
	}
	var observed *models.ZoneObservedState
	if candidate, err := s.store.GetZoneObservedState(r.Context(), result.ZoneID); err == nil && candidate.FQDN == hexShieldMetadataString(result.IntegrationMetadata, "fqdn") && candidate.RecordType == hexShieldMetadataString(result.IntegrationMetadata, "recordType") {
		observed = &candidate
	}
	tombstone, _ := secureTransmissionRemovalTombstone(result, observed)
	writeJSON(w, r, http.StatusOK, tombstone)
}

func secureTransmissionRemovalTombstone(result models.ZoneChangeSetResult, observed *models.ZoneObservedState) (map[string]any, bool) {
	metadata := result.IntegrationMetadata
	verified := observed != nil && secureTransmissionRemovalObserved(result, *observed)
	status := "pending_observation"
	observedAt := ""
	evidence := "zone_change_set:" + result.ChangeSetID
	if verified {
		status = "authoritatively_removed"
		observedAt = observed.ObservationTimestamp
		evidence = "zone_observed_state:" + observed.ID
	}
	return map[string]any{
		"applicationId":         hexShieldMetadataString(metadata, "applicationId"),
		"applicationGeneration": hexShieldMetadataString(metadata, "applicationGeneration"),
		"fqdn":                  hexShieldMetadataString(metadata, "fqdn"),
		"recordType":            hexShieldMetadataString(metadata, "recordType"),
		"expectedValues":        hexShieldMetadataStringSlice(metadata, "expectedValues"),
		"expectedTtl":           hexShieldMetadataInt(metadata, "expectedTtl"),
		"changeId":              result.ChangeSetID,
		"sourceGeneration":      result.IntegrationSourceGeneration,
		"status":                status,
		"removed":               verified,
		"observedAt":            observedAt,
		"correlationId":         hexShieldMetadataString(metadata, "correlationId"),
		"evidenceReference":     evidence,
	}, verified
}

func secureTransmissionRemovalObserved(result models.ZoneChangeSetResult, observed models.ZoneObservedState) bool {
	if len(observed.Artifact.ExpectedRRSet) != 0 || !hexShieldObservedGenerationMatches(result.ZoneGeneration, hexShieldDesiredSOAGeneration(result.RecordSets), observed) || !hexShieldObservedStateHasAuthoritativePath(observed) || !hexShieldObservedStateIsConverged(observed) {
		return false
	}
	requestedAt, err := time.Parse("2006-01-02T15:04:05.000Z", hexShieldMetadataString(result.IntegrationMetadata, "removalRequestedAt"))
	if err != nil {
		return false
	}
	observedAt, err := time.Parse(time.RFC3339Nano, observed.ObservationTimestamp)
	if err != nil || observedAt.Before(requestedAt.Add(time.Duration(hexShieldMetadataInt(result.IntegrationMetadata, "expectedTtl"))*time.Second)) {
		return false
	}
	resolverObserved := false
	for _, observation := range observed.Artifact.Observations {
		if len(observation.CompleteObservedRRSet) != 0 || (observation.RCode != "NOERROR" && observation.RCode != "NXDOMAIN") {
			return false
		}
		if strings.Contains(strings.ToLower(observation.Role), "resolver") {
			resolverObserved = true
		}
	}
	return resolverObserved && len(observed.Artifact.FailedObservations) == 0
}
