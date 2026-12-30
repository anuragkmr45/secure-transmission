package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/pki"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/signing"
)

type secureTransmissionBufferedResponse struct {
	header http.Header
	body   bytes.Buffer
	status int
}

func (response *secureTransmissionBufferedResponse) Header() http.Header {
	return response.header
}

func (response *secureTransmissionBufferedResponse) WriteHeader(status int) {
	if response.status == 0 {
		response.status = status
	}
}

func (response *secureTransmissionBufferedResponse) Write(data []byte) (int, error) {
	if response.status == 0 {
		response.status = http.StatusOK
	}
	return response.body.Write(data)
}

func (s *Server) secureTransmissionSnapshotProviderHandler() http.HandlerFunc {
	guarded := s.requirePermission(rbac.PermissionSecureTransmissionSnapshotRead, s.secureTransmissionSnapshot)
	return func(w http.ResponseWriter, r *http.Request) {
		buffered := &secureTransmissionBufferedResponse{header: make(http.Header)}
		guarded(buffered, r)
		status := buffered.status
		if status == 0 {
			status = http.StatusInternalServerError
		}
		if status == http.StatusOK {
			for name, values := range buffered.header {
				for _, value := range values {
					w.Header().Add(name, value)
				}
			}
			w.WriteHeader(status)
			_, _ = w.Write(buffered.body.Bytes())
			return
		}
		code, message := secureTransmissionProviderFailure(buffered.body.Bytes(), status)
		writeSecureTransmissionProviderError(w, r, status, code, message)
	}
}

func secureTransmissionProviderFailure(body []byte, status int) (string, string) {
	var envelope struct {
		Errors []struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
	}
	if json.Unmarshal(body, &envelope) == nil && len(envelope.Errors) > 0 && envelope.Errors[0].Code != "" && envelope.Errors[0].Message != "" {
		return envelope.Errors[0].Code, envelope.Errors[0].Message
	}
	switch status {
	case http.StatusUnauthorized:
		return "SECURE_TRANSMISSION_SNAPSHOT_UNAUTHENTICATED", "snapshot reader authentication is required"
	case http.StatusForbidden:
		return "SECURE_TRANSMISSION_SNAPSHOT_UNAUTHORIZED", "snapshot reader authorization was denied"
	case http.StatusTooManyRequests:
		return "SECURE_TRANSMISSION_SNAPSHOT_RATE_LIMITED", "snapshot reader rate limit exceeded"
	case http.StatusServiceUnavailable:
		return "SECURE_TRANSMISSION_SNAPSHOT_TEMPORARY_UNAVAILABLE", "snapshot provider is temporarily unavailable"
	default:
		return "SECURE_TRANSMISSION_SNAPSHOT_UNEXPECTED_FAILURE", "snapshot provider request failed"
	}
}

func writeSecureTransmissionProviderError(w http.ResponseWriter, r *http.Request, status int, code string, message string) {
	if len(message) > 256 {
		message = message[:256]
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"code":      code,
		"message":   message,
		"requestId": requestID(r),
		"retryable": status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable || status >= 500,
	})
}

const (
	secureTransmissionSnapshotSource   = "hexdns"
	secureTransmissionSnapshotMaxBytes = 1024 * 1024
)

type secureTransmissionProjectionScope struct {
	Sites          []string `json:"sites"`
	Environments   []string `json:"environments"`
	Zones          []string `json:"zones"`
	ApplicationIDs []string `json:"applicationIds"`
	Tenants        []string `json:"tenants"`
}

type secureTransmissionSnapshotEnvelope struct {
	Source              string                             `json:"source"`
	SchemaVersion       int                                `json:"schemaVersion"`
	SourceGeneration    int64                              `json:"sourceGeneration"`
	ObservedAt          string                             `json:"observedAt"`
	ValidUntil          *string                            `json:"validUntil"`
	PayloadDigestSHA256 string                             `json:"payloadDigestSha256"`
	ProjectionScope     *secureTransmissionProjectionScope `json:"projectionScope,omitempty"`
	Signature           map[string]any                     `json:"signature"`
	Data                map[string]any                     `json:"data"`
}

func (s *Server) secureTransmissionSnapshot(w http.ResponseWriter, r *http.Request) {
	if !requireNoRequestBody(w, r) {
		return
	}
	afterGeneration, schemaVersion, ok := s.secureTransmissionSnapshotQuery(w, r)
	if !ok {
		return
	}
	if !secureTransmissionSnapshotHeaders(w, r, afterGeneration) {
		return
	}
	if !s.secureTransmissionSnapshotClientCertificateAllowed(w, r) {
		return
	}
	projection, err := s.store.GetSecureTransmissionProjection(r.Context(), secureTransmissionSnapshotSource)
	if err != nil {
		s.writeStoreError(w, r, err, "SECURE_TRANSMISSION_SNAPSHOT_PROJECTION_UNAVAILABLE", "could not read Secure Transmission projection")
		return
	}
	if afterGeneration > projection.SourceGeneration {
		writeError(w, r, http.StatusConflict, "SECURE_TRANSMISSION_SNAPSHOT_CURSOR_AHEAD", "after_generation is ahead of the current HexDNS integration source generation")
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	records := []map[string]any{}
	resolverViews := []map[string]any{}
	sites := map[string]struct{}{}
	environments := map[string]struct{}{}
	zones := map[string]struct{}{}
	applicationIDs := map[string]struct{}{}
	for _, projected := range projection.Records {
		if secureTransmissionSnapshotBindingKey(projected.ChangeSet) == "" {
			writeError(w, r, http.StatusConflict, "SECURE_TRANSMISSION_SNAPSHOT_INCONSISTENT_PROJECTION", "retained application-record projection is missing binding metadata")
			return
		}
		if !secureTransmissionSnapshotScopeAllows(actor, projected.Zone, projected.ChangeSet) {
			continue
		}
		record, err := secureTransmissionSnapshotRecord(projected.Zone, projected.ChangeSet, projected.ObservedState)
		if err != nil {
			writeError(w, r, http.StatusConflict, "SECURE_TRANSMISSION_SNAPSHOT_INCONSISTENT_PROJECTION", err.Error())
			return
		}
		records = append(records, record)
		resolverViews = append(resolverViews, secureTransmissionResolverViews(projected.Zone, projected.ChangeSet, projected.ObservedState)...)
		metadata := projected.ChangeSet.IntegrationMetadata
		zones[dns.CanonicalZoneName(projected.Zone.Name)] = struct{}{}
		applicationIDs[hexShieldMetadataString(metadata, "applicationId")] = struct{}{}
		sites[strings.ToLower(hexShieldMetadataString(metadata, "site"))] = struct{}{}
		environments[strings.ToLower(hexShieldMetadataString(metadata, "environment"))] = struct{}{}
	}
	secureTransmissionSortRecords(records)
	secureTransmissionSortResolverViews(resolverViews)
	if projection.SourceGeneration <= 0 || len(records) == 0 {
		writeError(w, r, http.StatusConflict, "SECURE_TRANSMISSION_SNAPSHOT_BOOTSTRAP_UNAVAILABLE", "a positive nonempty authorized snapshot projection is not yet available")
		return
	}
	data := map[string]any{
		"records":       records,
		"resolverViews": resolverViews,
	}
	canonical, err := signing.CanonicalJSON(data)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "SECURE_TRANSMISSION_SNAPSHOT_DIGEST_FAILED", "could not canonicalize Secure Transmission snapshot")
		return
	}
	sum := sha256.Sum256(canonical)
	digest := hex.EncodeToString(sum[:])
	clock := s.snapshotClock
	if clock == nil {
		clock = time.Now
	}
	observedAt := secureTransmissionTimestamp(clock().UTC())
	var projectionScope *secureTransmissionProjectionScope
	if schemaVersion == 2 {
		delete(sites, "")
		delete(environments, "")
		delete(applicationIDs, "")
		if len(sites) == 0 || len(environments) == 0 || len(zones) == 0 || len(applicationIDs) == 0 {
			writeError(w, r, http.StatusConflict, "SECURE_TRANSMISSION_SNAPSHOT_SCOPE_INCOMPLETE", "snapshot v2 projection scope is incomplete")
			return
		}
		projectionScope = &secureTransmissionProjectionScope{
			Sites: sortedSet(sites), Environments: sortedSet(environments), Zones: sortedSet(zones),
			ApplicationIDs: sortedSet(applicationIDs), Tenants: []string{},
		}
	}
	signature, ok := s.secureTransmissionSnapshotSignature(w, r, data, digest, observedAt, schemaVersion, projection.SourceGeneration, projectionScope)
	if !ok {
		return
	}
	envelope := secureTransmissionSnapshotEnvelope{
		Source:              secureTransmissionSnapshotSource,
		SchemaVersion:       schemaVersion,
		SourceGeneration:    projection.SourceGeneration,
		ObservedAt:          observedAt,
		ValidUntil:          nil,
		PayloadDigestSHA256: digest,
		ProjectionScope:     projectionScope,
		Signature:           signature,
		Data:                data,
	}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "SECURE_TRANSMISSION_SNAPSHOT_ENCODE_FAILED", "could not encode Secure Transmission snapshot")
		return
	}
	if len(encoded) > secureTransmissionSnapshotMaxBytes {
		writeError(w, r, http.StatusRequestEntityTooLarge, "SECURE_TRANSMISSION_SNAPSHOT_TOO_LARGE", "Secure Transmission snapshot exceeds the supported complete-snapshot size")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(encoded)
}

func (s *Server) secureTransmissionSnapshotClientCertificateAllowed(w http.ResponseWriter, r *http.Request) bool {
	if len(s.secureTransmissionSnapshotClientCertificateSHA256) == 0 {
		return true
	}
	if r.TLS == nil || len(r.TLS.PeerCertificates) != 1 {
		writeError(w, r, http.StatusUnauthorized, "SECURE_TRANSMISSION_SNAPSHOT_CLIENT_CERT_REQUIRED", "a pinned Secure Transmission snapshot reader client certificate is required")
		return false
	}
	fingerprint := strings.ToLower(pki.FingerprintCertificate(r.TLS.PeerCertificates[0]))
	if _, allowed := s.secureTransmissionSnapshotClientCertificateSHA256[fingerprint]; !allowed {
		writeError(w, r, http.StatusForbidden, "SECURE_TRANSMISSION_SNAPSHOT_CLIENT_CERT_FORBIDDEN", "the client certificate is not authorized for Secure Transmission snapshot reads")
		return false
	}
	return true
}

func secureTransmissionFingerprintSet(values []string) map[string]struct{} {
	result := make(map[string]struct{}, len(values))
	for _, value := range values {
		result[strings.ToLower(value)] = struct{}{}
	}
	return result
}

func secureTransmissionSnapshotHeaders(w http.ResponseWriter, r *http.Request, afterGeneration int64) bool {
	if r.Header.Get("X-Secure-Transmission-Source") != secureTransmissionSnapshotSource {
		writeError(w, r, http.StatusBadRequest, "SECURE_TRANSMISSION_SNAPSHOT_SOURCE_HEADER_INVALID", "X-Secure-Transmission-Source must be hexdns")
		return false
	}
	if r.Header.Get("X-Secure-Transmission-After-Generation") != strconv.FormatInt(afterGeneration, 10) {
		writeError(w, r, http.StatusBadRequest, "SECURE_TRANSMISSION_SNAPSHOT_CURSOR_HEADER_INVALID", "X-Secure-Transmission-After-Generation must equal after_generation")
		return false
	}
	if accept := strings.TrimSpace(r.Header.Get("Accept")); accept != "application/json" {
		writeError(w, r, http.StatusNotAcceptable, "SECURE_TRANSMISSION_SNAPSHOT_ACCEPT_INVALID", "Accept must be application/json")
		return false
	}
	return true
}

func (s *Server) secureTransmissionSnapshotQuery(w http.ResponseWriter, r *http.Request) (int64, int, bool) {
	query := r.URL.Query()
	for name, values := range query {
		if name != "after_generation" && name != "schema_version" {
			writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "unsupported Secure Transmission snapshot query parameter", name)
			return 0, 0, false
		}
		if len(values) != 1 {
			writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "Secure Transmission snapshot query parameter must be provided exactly once", name)
			return 0, 0, false
		}
	}
	schemaVersion, err := strconv.Atoi(query.Get("schema_version"))
	if err != nil || (schemaVersion != 1 && schemaVersion != 2) {
		writeFieldError(w, r, http.StatusBadRequest, "SECURE_TRANSMISSION_SNAPSHOT_SCHEMA_UNSUPPORTED", "schema_version must be 1 or explicitly approved 2", "schema_version")
		return 0, 0, false
	}
	if schemaVersion == 2 && !s.secureTransmissionSnapshotV2SecurityApproved {
		writeFieldError(w, r, http.StatusConflict, "SECURE_TRANSMISSION_SNAPSHOT_SCHEMA_PENDING_APPROVAL", "snapshot schema v2 is not approved for this deployment", "schema_version")
		return 0, 0, false
	}
	afterRaw := strings.TrimSpace(query.Get("after_generation"))
	if afterRaw == "" {
		afterRaw = "0"
	}
	after, err := strconv.ParseInt(afterRaw, 10, 64)
	if err != nil || after < 0 || strconv.FormatInt(after, 10) != afterRaw {
		writeFieldError(w, r, http.StatusBadRequest, "SECURE_TRANSMISSION_SNAPSHOT_CURSOR_INVALID", "after_generation must be a non-negative integer", "after_generation")
		return 0, 0, false
	}
	return after, schemaVersion, true
}

func secureTransmissionSnapshotRecord(zone models.Zone, change models.ZoneChangeSetResult, observed *models.ZoneObservedState) (map[string]any, error) {
	filter := hexShieldReadFilterFromMetadata(change)
	if filter.FQDN == "" || filter.RecordType == "" {
		return nil, errText("application-record binding metadata is incomplete")
	}
	// V1 readers derive the cursor from signed records, not the envelope.
	// An observation is a new projection even when the desired RRset did not change.
	generation := change.IntegrationSourceGeneration
	observedAt := ""
	if observed != nil {
		if observed.IntegrationSourceGeneration <= generation {
			return nil, errText("observation does not follow its application-record change")
		}
		generation = observed.IntegrationSourceGeneration
		observedAt = observed.ObservationTimestamp
	}
	if change.IntegrationKind == hexShieldApplicationRecordRemovalIntegrationKind {
		tombstone, removed := secureTransmissionRemovalTombstone(change, observed)
		state := "removal_pending"
		if removed {
			state = "authoritatively_removed"
		}
		observedStatus := "not_observed"
		driftState := "unknown"
		if observed != nil {
			observedStatus = observed.ConvergenceState
			driftState = observed.DriftState
		}
		failureState := "REMOVAL_NOT_YET_OBSERVED"
		if removed {
			failureState = ""
		}
		metadata := change.IntegrationMetadata
		return map[string]any{
			"owner":                           dns.CanonicalZoneName(filter.FQDN),
			"fqdn":                            dns.CanonicalZoneName(filter.FQDN),
			"type":                            string(filter.RecordType),
			"recordType":                      string(filter.RecordType),
			"ttl":                             hexShieldMetadataInt(metadata, "expectedTtl"),
			"values":                          []string{},
			"rrset":                           []string{},
			"canonicalRRset":                  []string{},
			"expectedValues":                  hexShieldMetadataStringSlice(metadata, "expectedValues"),
			"state":                           state,
			"sourceApplicationId":             hexShieldMetadataString(metadata, "applicationId"),
			"applicationId":                   hexShieldMetadataString(metadata, "applicationId"),
			"applicationGeneration":           hexShieldMetadataString(metadata, "applicationGeneration"),
			"changeId":                        change.ChangeSetID,
			"sourceGeneration":                generation,
			"observationTimestamp":            observedAt,
			"desiredStateStatus":              "absence_recorded",
			"deliveryStatus":                  "removal_pending_agent_delivery",
			"publicationStatus":               state,
			"observedStateStatus":             observedStatus,
			"authoritativeVerificationStatus": state,
			"driftState":                      driftState,
			"degraded":                        !removed,
			"failureState":                    failureState,
			"removed":                         removed,
			"tombstone":                       tombstone,
			"correlationId":                   hexShieldMetadataString(metadata, "correlationId"),
			"requestId":                       hexShieldMetadataString(metadata, "requestId"),
			"idempotencyKey":                  hexShieldMetadataString(metadata, "requestId"),
			"auditEvidenceReference":          tombstone["evidenceReference"],
		}, nil
	}
	response := hexShieldResponseFromChange(change, zone, filter)
	if observed != nil {
		response = hexShieldResponseWithObserved(response, *observed, filter)
		if response.AuthoritativeVerification == "observed" {
			if at, ok := verifiedSnapshotObservation(response, *observed); ok {
				observedAt = at
			} else {
				response.AuthoritativeVerification = "mismatch"
				response.AppliedStatus = "not_observed"
				response.FailureCode = "HEXSHIELD_APP_RECORD_OBSERVED_INCOMPLETE"
			}
		}
	}
	if response.DesiredRecordSet == nil {
		return nil, errText("application-record desired RRset is absent")
	}
	state := "desired_state_recorded"
	if response.AuthoritativeVerification == "observed" {
		state = "authoritatively_observed"
		if strings.EqualFold(strings.TrimSpace(response.ConvergenceState), "RRSET_CONVERGED") {
			response.ConvergenceState = "converged"
		}
	} else if response.DriftResult != "" && response.DriftResult != "unknown" {
		state = "degraded_or_drifted"
	}
	return map[string]any{
		"owner":                           dns.CanonicalZoneName(response.FQDN),
		"fqdn":                            dns.CanonicalZoneName(response.FQDN),
		"type":                            string(response.RecordType),
		"recordType":                      string(response.RecordType),
		"ttl":                             response.TTL,
		"values":                          append([]string(nil), response.Values...),
		"rrset":                           append([]string(nil), response.Values...),
		"canonicalRRset":                  append([]string(nil), response.Values...),
		"state":                           state,
		"sourceApplicationId":             response.ApplicationID,
		"applicationId":                   response.ApplicationID,
		"applicationGeneration":           response.ApplicationGeneration,
		"changeId":                        response.ChangeID,
		"sourceGeneration":                generation,
		"observationTimestamp":            observedAt,
		"desiredStateStatus":              "recorded",
		"deliveryStatus":                  response.DeliveryStatus,
		"publicationStatus":               response.AppliedStatus,
		"observedStateStatus":             response.ConvergenceState,
		"authoritativeVerificationStatus": response.AuthoritativeVerification,
		"driftState":                      response.DriftResult,
		"degraded":                        response.FailureCode != "",
		"failureState":                    response.FailureCode,
		"removed":                         false,
		"tombstone":                       nil,
		"correlationId":                   hexShieldMetadataString(change.IntegrationMetadata, "correlationId"),
		"requestId":                       response.RequestID,
		"idempotencyKey":                  response.RequestID,
		"auditEvidenceReference":          response.AuditEvidenceReference,
	}, nil
}

// A matching aggregate flag or digest cannot overrule a conflicting probe.
// Use the oldest observation so republishing the artifact cannot extend access.
func verifiedSnapshotObservation(response hexShieldApplicationRecordResponse, observed models.ZoneObservedState) (string, bool) {
	oldest, err := time.Parse(time.RFC3339Nano, observed.ObservationTimestamp)
	if err != nil || len(observed.Artifact.FailedObservations) != 0 ||
		(response.desiredSOAGeneration != "" && "soa:"+observed.SOASerial != response.desiredSOAGeneration) {
		return "", false
	}
	authority := false
	for _, sample := range observed.Artifact.Observations {
		at, err := time.Parse(time.RFC3339Nano, sample.ObservationTimestamp)
		if err != nil || sample.SOASerial != observed.SOASerial || sample.SOASerialState != "MATCH" ||
			sample.RCode != "NOERROR" || sample.RRSetState != "MATCH" ||
			sample.FQDN != observed.FQDN || sample.RecordType != observed.RecordType ||
			sample.DesiredGeneration != observed.DesiredGeneration || sample.BestKnownObservedGeneration != observed.BestKnownObservedGeneration ||
			!sameRRSet(response.Values, sample.CompleteObservedRRSet) {
			return "", false
		}
		if at.Before(oldest) {
			oldest = at
		}
		switch sample.Role {
		case "authoritative-vip", "hidden-primary", "primary", "secondary", "authoritative":
			if sample.ObservedTTL != response.TTL || sample.RRSetDigest != observed.RRSetDigest {
				return "", false
			}
			authority = true
		}
	}
	return oldest.UTC().Format(time.RFC3339Nano), authority
}

func (s *Server) secureTransmissionSnapshotSignature(w http.ResponseWriter, r *http.Request, data map[string]any, digest string, observedAt string, schemaVersion int, sourceGeneration int64, projectionScope *secureTransmissionProjectionScope) (map[string]any, bool) {
	if s.secureTransmissionSnapshotSigner == nil || !s.secureTransmissionSnapshotSigner.Enabled() {
		if schemaVersion == 2 {
			writeError(w, r, http.StatusConflict, "SECURE_TRANSMISSION_SNAPSHOT_SIGNING_UNAVAILABLE", "snapshot v2 requires Ed25519 signing")
			return nil, false
		}
		return map[string]any{
			"algorithm":    "external",
			"keyId":        "hexdns-signing-v1",
			"digestSha256": digest,
		}, true
	}
	signedAt, err := time.Parse("2006-01-02T15:04:05.000Z", observedAt)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "SECURE_TRANSMISSION_SNAPSHOT_SIGNING_TIME_INVALID", "could not prepare Secure Transmission snapshot signing time")
		return nil, false
	}
	var metadata signing.Metadata
	if schemaVersion == 2 {
		canonical, canonicalErr := secureTransmissionSnapshotV2SignatureInput(sourceGeneration, observedAt, digest, projectionScope, data)
		if canonicalErr != nil {
			writeError(w, r, http.StatusInternalServerError, "SECURE_TRANSMISSION_SNAPSHOT_DIGEST_FAILED", "could not canonicalize Secure Transmission snapshot v2")
			return nil, false
		}
		metadata, err = s.secureTransmissionSnapshotSigner.SignBytesAt(canonical, signedAt)
	} else {
		metadata, err = s.secureTransmissionSnapshotSigner.SignAt(data, signedAt)
	}
	if err != nil {
		writeError(w, r, http.StatusConflict, "SECURE_TRANSMISSION_SNAPSHOT_SIGNING_UNAVAILABLE", "Secure Transmission snapshot signing is unavailable")
		return nil, false
	}
	return map[string]any{
		"algorithm":    metadata.Algorithm,
		"keyId":        metadata.KeyID,
		"digestSha256": digest,
		"signature":    metadata.Signature,
		"signedAt":     observedAt,
		"publicKey":    metadata.PublicKey,
	}, true
}

func secureTransmissionSnapshotV2SignatureInput(sourceGeneration int64, observedAt string, digest string, projectionScope *secureTransmissionProjectionScope, data map[string]any) ([]byte, error) {
	canonical, err := signing.CanonicalJSON(map[string]any{
		"source": secureTransmissionSnapshotSource, "schemaVersion": 2,
		"sourceGeneration": sourceGeneration, "observedAt": observedAt, "validUntil": nil,
		"payloadDigestSha256": digest, "projectionScope": projectionScope, "data": data,
	})
	if err != nil {
		return nil, err
	}
	return append([]byte("secure-transmission.provider-snapshot.v2\x00"), canonical...), nil
}

func sortedSet(values map[string]struct{}) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func secureTransmissionSnapshotBindingKey(change models.ZoneChangeSetResult) string {
	metadata := change.IntegrationMetadata
	applicationID := hexShieldMetadataString(metadata, "applicationId")
	fqdn := hexShieldMetadataString(metadata, "fqdn")
	recordType := hexShieldMetadataString(metadata, "recordType")
	if applicationID == "" || fqdn == "" || recordType == "" {
		return ""
	}
	return strings.ToLower(applicationID) + "\x00" + dns.CanonicalZoneName(fqdn) + "\x00" + strings.ToUpper(recordType)
}

func secureTransmissionSnapshotScopeAllows(actor auth.Actor, zone models.Zone, change models.ZoneChangeSetResult) bool {
	if actor.Type != auth.ActorTypeAPIToken {
		return true
	}
	metadata := change.IntegrationMetadata
	required := []string{
		"hexshield:zone:" + dns.CanonicalZoneName(zone.Name),
		"hexshield:application:" + strings.ToLower(hexShieldMetadataString(metadata, "applicationId")),
		"hexshield:fqdn:" + dns.CanonicalZoneName(hexShieldMetadataString(metadata, "fqdn")),
		"hexshield:record-type:" + strings.ToUpper(hexShieldMetadataString(metadata, "recordType")),
	}
	for _, optional := range []struct {
		key    string
		prefix string
	}{
		{key: "environment", prefix: "hexshield:environment:"},
		{key: "site", prefix: "hexshield:site:"},
	} {
		if value := hexShieldMetadataString(metadata, optional.key); value != "" {
			required = append(required, optional.prefix+strings.ToLower(value))
		}
	}
	for _, scope := range required {
		if strings.HasSuffix(scope, ":") || !hexShieldScopeAllows(actor.Scopes, scope) {
			return false
		}
	}
	return true
}

func secureTransmissionResolverViews(zone models.Zone, change models.ZoneChangeSetResult, observed *models.ZoneObservedState) []map[string]any {
	if observed == nil {
		return []map[string]any{}
	}
	metadata := change.IntegrationMetadata
	views := map[string]map[string]any{}
	for _, observation := range observed.Artifact.Observations {
		if !strings.Contains(strings.ToLower(observation.Role), "resolver") {
			continue
		}
		key := observation.ObservationSource + "\x00" + observation.Server
		view, ok := views[key]
		if !ok {
			view = secureTransmissionResolverViewBase(zone, change, *observed, observation.ObservationSource, observation.Server)
			views[key] = view
		}
		result := map[string]any{
			"rcode":         observation.RCode,
			"rrsetState":    observation.RRSetState,
			"observedRRset": append([]string(nil), observation.CompleteObservedRRSet...),
			"observedTtl":   observation.ObservedTTL,
		}
		switch strings.ToLower(observation.Protocol) {
		case "udp":
			view["udpSupported"] = true
			view["udpResult"] = result
		case "tcp":
			view["tcpSupported"] = true
			view["tcpResult"] = result
		}
	}
	for _, failure := range observed.Artifact.FailedObservations {
		if !strings.Contains(strings.ToLower(failure.Role), "resolver") {
			continue
		}
		key := failure.ObservationSource + "\x00" + failure.Server
		view, ok := views[key]
		if !ok {
			view = secureTransmissionResolverViewBase(zone, change, *observed, failure.ObservationSource, failure.Server)
			views[key] = view
		}
		view["status"] = "failed"
		view["failure"] = failure.Message
	}
	out := make([]map[string]any, 0, len(views))
	for _, view := range views {
		view["site"] = hexShieldMetadataString(metadata, "site")
		view["environment"] = hexShieldMetadataString(metadata, "environment")
		out = append(out, view)
	}
	return out
}

func secureTransmissionResolverViewBase(zone models.Zone, change models.ZoneChangeSetResult, observed models.ZoneObservedState, viewID string, resolverIdentity string) map[string]any {
	return map[string]any{
		"viewId":            viewID,
		"scope":             map[string]any{"zone": dns.CanonicalZoneName(zone.Name), "fqdn": observed.FQDN, "recordType": observed.RecordType},
		"resolverIdentity":  resolverIdentity,
		"udpSupported":      false,
		"udpResult":         nil,
		"tcpSupported":      false,
		"tcpResult":         nil,
		"expectedRRset":     append([]string(nil), observed.Artifact.ExpectedRRSet...),
		"observedAt":        observed.ObservationTimestamp,
		"status":            observed.ConvergenceState,
		"driftState":        observed.DriftState,
		"failure":           "",
		"evidenceReference": "zone_observed_state:" + observed.ID + ":source_generation:" + strconv.FormatInt(change.IntegrationSourceGeneration, 10),
	}
}

func secureTransmissionSortResolverViews(views []map[string]any) {
	sort.SliceStable(views, func(i, j int) bool {
		left, _ := views[i]["viewId"].(string)
		right, _ := views[j]["viewId"].(string)
		if left != right {
			return left < right
		}
		left, _ = views[i]["resolverIdentity"].(string)
		right, _ = views[j]["resolverIdentity"].(string)
		return left < right
	})
}

func secureTransmissionSortRecords(records []map[string]any) {
	sortFunc := func(index int) string {
		owner, _ := records[index]["owner"].(string)
		recordType, _ := records[index]["type"].(string)
		app, _ := records[index]["applicationId"].(string)
		return owner + "\x00" + recordType + "\x00" + app
	}
	for i := 1; i < len(records); i++ {
		for j := i; j > 0 && sortFunc(j) < sortFunc(j-1); j-- {
			records[j], records[j-1] = records[j-1], records[j]
		}
	}
}

func secureTransmissionTimestamp(value time.Time) string {
	return value.UTC().Truncate(time.Millisecond).Format("2006-01-02T15:04:05.000Z")
}

type errText string

func (e errText) Error() string { return string(e) }
