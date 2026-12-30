package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"unicode/utf8"

	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/store"
)

const maxProviderMutationReconciliationBodyBytes int64 = 4 * 1024

var errProviderMutationReconciliationMismatch = errors.New("provider state does not match the retained expected state")

type providerMutationReconciliationRequest struct {
	Reason string `json:"reason"`
}

func (request *providerMutationReconciliationRequest) UnmarshalJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok || delim != '{' {
		return errors.New("provider mutation reconciliation request must be a JSON object")
	}

	seenReason := false
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return err
		}
		key, ok := keyToken.(string)
		if !ok {
			return errors.New("provider mutation reconciliation member name must be a string")
		}
		if key != "reason" {
			return fmt.Errorf("unknown provider mutation reconciliation member %q", key)
		}
		if seenReason {
			return errors.New("duplicate provider mutation reconciliation reason member")
		}

		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return err
		}
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return errors.New("provider mutation reconciliation reason must be a string")
		}
		if err := json.Unmarshal(raw, &request.Reason); err != nil {
			return errors.New("provider mutation reconciliation reason must be a string")
		}
		seenReason = true
	}

	token, err = decoder.Token()
	if err != nil {
		return err
	}
	if delim, ok = token.(json.Delim); !ok || delim != '}' {
		return errors.New("provider mutation reconciliation request must end with a JSON object")
	}
	return nil
}

type providerMutationAttemptView struct {
	AttemptID      string                           `json:"attemptId"`
	ZoneID         string                           `json:"zoneId"`
	ZoneName       string                           `json:"zoneName"`
	Provider       string                           `json:"provider"`
	Operation      string                           `json:"operation"`
	Scope          string                           `json:"scope"`
	RecordName     string                           `json:"recordName,omitempty"`
	RecordType     models.RecordType                `json:"recordType,omitempty"`
	Status         store.ZoneProviderMutationStatus `json:"status"`
	ErrorCode      string                           `json:"errorCode,omitempty"`
	ObservedSerial int64                            `json:"observedSerial"`
	StartedAt      string                           `json:"startedAt"`
	FinishedAt     string                           `json:"finishedAt,omitempty"`
	CreatedAt      string                           `json:"createdAt"`
	UpdatedAt      string                           `json:"updatedAt"`
	ReadbackStatus string                           `json:"readbackStatus,omitempty"`
}

func (s *Server) listZoneProviderMutations(w http.ResponseWriter, r *http.Request) {
	if rejectProviderMutationInventoryQuery(w, r) {
		return
	}
	zoneID := r.PathValue("id")
	if rejectProviderMutationPathIdentity(w, r, "zoneId", zoneID) {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	attempts, err := s.store.ListUnresolvedZoneProviderMutations(r.Context(), zoneID)
	if err != nil {
		s.writeStoreError(w, r, err, "ZONE_PROVIDER_MUTATION_LIST_FAILED", "could not list unresolved provider mutations")
		return
	}
	data := make([]providerMutationAttemptView, 0, len(attempts))
	for _, attempt := range attempts {
		data = append(data, providerMutationView(attempt, ""))
	}
	writeJSON(w, r, http.StatusOK, data)
}

func rejectProviderMutationInventoryQuery(w http.ResponseWriter, r *http.Request) bool {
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
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "provider mutation inventory does not support query parameters", field)
	return true
}

func rejectProviderMutationReconciliationQuery(w http.ResponseWriter, r *http.Request) bool {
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
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "provider mutation reconciliation does not support query parameters; supply the reconciliation reason in the JSON body", field)
	return true
}

func (s *Server) reconcileZoneProviderMutation(w http.ResponseWriter, r *http.Request) {
	if rejectProviderMutationReconciliationQuery(w, r) {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	zoneID := r.PathValue("id")
	if rejectProviderMutationPathIdentity(w, r, "zoneId", zoneID) {
		return
	}
	attemptID := r.PathValue("attemptId")
	if rejectProviderMutationPathIdentity(w, r, "attemptId", attemptID) {
		return
	}
	var payload providerMutationReconciliationRequest
	if !decodeRequiredJSON(w, r, &payload, maxProviderMutationReconciliationBodyBytes) {
		return
	}
	if err := store.ValidateZoneProviderMutationReconciliationReason(payload.Reason); err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "ZONE_PROVIDER_MUTATION_RECONCILIATION_REASON_INVALID", err.Error(), "reason")
		return
	}

	attempt, err := s.store.GetZoneProviderMutation(r.Context(), attemptID)
	if err != nil || attempt.ZoneID != zoneID {
		if err == nil {
			err = store.ErrNotFound
		}
		s.writeStoreError(w, r, err, "ZONE_PROVIDER_MUTATION_GET_FAILED", "could not get provider mutation")
		return
	}

	// A successful attempt can only be an exact retained reconciliation replay.
	// Avoid a second provider observation and let the immutable store ledger
	// validate the idempotency key, reason, hash, and serial tuple.
	if attempt.Status == store.ZoneProviderMutationSucceeded {
		s.replayProviderMutationReconciliation(w, r, attempt, payload.Reason, idempotencyKey)
		return
	}
	if attempt.Status != store.ZoneProviderMutationAmbiguous {
		s.auditProviderMutationReconciliationFailure(r, attempt, idempotencyKey, "ZONE_PROVIDER_MUTATION_RECONCILIATION_CONFLICT")
		writeError(w, r, http.StatusConflict, "ZONE_PROVIDER_MUTATION_RECONCILIATION_CONFLICT", "only an ambiguous provider mutation can be reconciled")
		return
	}
	if attempt.Provider != s.dnsProvider.Name() {
		s.auditProviderMutationReconciliationFailure(r, attempt, idempotencyKey, "ZONE_PROVIDER_MUTATION_PROVIDER_MISMATCH")
		writeError(w, r, http.StatusConflict, "ZONE_PROVIDER_MUTATION_PROVIDER_MISMATCH", "the configured DNS provider does not match the retained mutation attempt")
		return
	}

	observedHash, observedSerial, err := s.observeProviderMutationForReconciliation(r.Context(), attempt)
	if err != nil {
		if errors.Is(err, errProviderMutationReconciliationMismatch) {
			s.auditProviderMutationReconciliationFailure(r, attempt, idempotencyKey, "ZONE_PROVIDER_MUTATION_RECONCILIATION_MISMATCH")
			writeError(w, r, http.StatusConflict, "ZONE_PROVIDER_MUTATION_RECONCILIATION_MISMATCH", "fresh provider state does not match the retained expected state; the zone remains quarantined")
			return
		}
		s.logger.Warn("provider mutation reconciliation read-back unavailable",
			"zone_id", attempt.ZoneID, "attempt_id", attempt.ID, "provider", attempt.Provider)
		s.auditProviderMutationReconciliationFailure(r, attempt, idempotencyKey, "ZONE_PROVIDER_MUTATION_RECONCILIATION_UNAVAILABLE")
		writeError(w, r, http.StatusBadGateway, "ZONE_PROVIDER_MUTATION_RECONCILIATION_UNAVAILABLE", "fresh provider read-back is unavailable; the zone remains quarantined")
		return
	}
	if observedHash != attempt.ExpectedStateHash {
		s.auditProviderMutationReconciliationFailure(r, attempt, idempotencyKey, "ZONE_PROVIDER_MUTATION_RECONCILIATION_MISMATCH")
		writeError(w, r, http.StatusConflict, "ZONE_PROVIDER_MUTATION_RECONCILIATION_MISMATCH", "fresh provider state does not match the retained expected state; the zone remains quarantined")
		return
	}
	if providerMutationReconciliationRequiresSerialEvidence(attempt.Operation) && observedSerial <= 0 {
		s.auditProviderMutationReconciliationFailure(r, attempt, idempotencyKey, "ZONE_PROVIDER_MUTATION_RECONCILIATION_MISMATCH")
		writeError(w, r, http.StatusConflict, "ZONE_PROVIDER_MUTATION_RECONCILIATION_MISMATCH", "fresh provider state lacks serial evidence; the zone remains quarantined")
		return
	}

	event := s.auditEvent(r, idempotencyKey, "zone.provider_mutation.reconciled", "zone", zoneID)
	event.EventType = "dns_provider_mutation.reconciliation"
	reconciled, err := s.store.ReconcileZoneProviderMutation(r.Context(), zoneID, attempt.ID, store.ZoneProviderMutationReconciliation{
		Reason: payload.Reason, ObservedStateHash: observedHash, ObservedSerial: observedSerial,
	}, event)
	if err != nil {
		s.writeProviderMutationReconciliationError(w, r, attempt, idempotencyKey, err)
		return
	}
	writeJSON(w, r, http.StatusOK, providerMutationView(reconciled, "verified"))
}

func (s *Server) clearZoneProviderMutation(w http.ResponseWriter, r *http.Request) {
	if rejectProviderMutationReconciliationQuery(w, r) {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	zoneID := r.PathValue("id")
	if rejectProviderMutationPathIdentity(w, r, "zoneId", zoneID) {
		return
	}
	attemptID := r.PathValue("attemptId")
	if rejectProviderMutationPathIdentity(w, r, "attemptId", attemptID) {
		return
	}
	var payload providerMutationReconciliationRequest
	if !decodeRequiredJSON(w, r, &payload, maxProviderMutationReconciliationBodyBytes) {
		return
	}
	if err := store.ValidateZoneProviderMutationClear(store.ZoneProviderMutationClear{Reason: payload.Reason}); err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "ZONE_PROVIDER_MUTATION_CLEAR_REASON_INVALID", err.Error(), "reason")
		return
	}

	attempt, err := s.store.GetZoneProviderMutation(r.Context(), attemptID)
	if err != nil || attempt.ZoneID != zoneID {
		if err == nil {
			err = store.ErrNotFound
		}
		s.writeStoreError(w, r, err, "ZONE_PROVIDER_MUTATION_GET_FAILED", "could not get provider mutation")
		return
	}
	if attempt.Status != store.ZoneProviderMutationAmbiguous && attempt.Status != store.ZoneProviderMutationFailed {
		s.auditProviderMutationClearFailure(r, attempt, idempotencyKey, "ZONE_PROVIDER_MUTATION_CLEAR_CONFLICT")
		writeError(w, r, http.StatusConflict, "ZONE_PROVIDER_MUTATION_CLEAR_CONFLICT", "only an ambiguous provider mutation can be operator-cleared")
		return
	}

	event := s.auditEvent(r, idempotencyKey, "zone.provider_mutation.cleared", "zone", zoneID)
	event.EventType = "dns_provider_mutation.reconciliation"
	cleared, err := s.store.ClearZoneProviderMutation(r.Context(), zoneID, attempt.ID, store.ZoneProviderMutationClear{
		Reason: payload.Reason,
	}, event)
	if err != nil {
		s.writeProviderMutationClearError(w, r, attempt, idempotencyKey, err)
		return
	}
	writeJSON(w, r, http.StatusOK, providerMutationView(cleared, "operator_cleared"))
}

func rejectProviderMutationPathIdentity(w http.ResponseWriter, r *http.Request, field string, value string) bool {
	if validProviderMutationPathIdentity(value) {
		return false
	}
	writeFieldError(w, r, http.StatusBadRequest, "ZONE_PROVIDER_MUTATION_IDENTITY_INVALID", "provider mutation path identity is invalid", field)
	return true
}

func validProviderMutationPathIdentity(value string) bool {
	if value == "" || value == "." || value == ".." || value != strings.TrimSpace(value) || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) || utf8.RuneCountInString(value) > 512 {
		return false
	}
	for _, char := range value {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9') || char == '-' || char == '_' || char == '.' {
			continue
		}
		return false
	}
	return true
}

func (s *Server) replayProviderMutationReconciliation(w http.ResponseWriter, r *http.Request, attempt store.ZoneProviderMutationAttempt, reason string, idempotencyKey string) {
	event := s.auditEvent(r, idempotencyKey, "zone.provider_mutation.reconciled", "zone", attempt.ZoneID)
	event.EventType = "dns_provider_mutation.reconciliation"
	reconciled, err := s.store.ReconcileZoneProviderMutation(r.Context(), attempt.ZoneID, attempt.ID, store.ZoneProviderMutationReconciliation{
		Reason: reason, ObservedStateHash: attempt.ObservedStateHash, ObservedSerial: attempt.ObservedSerial,
	}, event)
	if err != nil {
		s.writeProviderMutationReconciliationError(w, r, attempt, idempotencyKey, err)
		return
	}
	writeJSON(w, r, http.StatusOK, providerMutationView(reconciled, "verified"))
}

func (s *Server) observeProviderMutationForReconciliation(ctx context.Context, attempt store.ZoneProviderMutationAttempt) (string, int64, error) {
	switch attempt.Scope {
	case store.ZoneProviderMutationScopeZone:
		return s.observeProviderZoneForReconciliation(ctx, attempt)
	case store.ZoneProviderMutationScopeRRSet:
		return s.observeProviderRecordSetForReconciliation(ctx, attempt)
	default:
		return "", 0, errProviderMutationReconciliationMismatch
	}
}

func providerMutationReconciliationRequiresSerialEvidence(operation string) bool {
	return operation != string(dns.OperationDeleteZone)
}

func (s *Server) observeProviderZoneForReconciliation(ctx context.Context, attempt store.ZoneProviderMutationAttempt) (string, int64, error) {
	if attempt.Operation == string(dns.OperationEnableDNSSEC) || attempt.Operation == string(dns.OperationDisableDNSSEC) {
		return s.observeDNSSECMutationForReconciliation(ctx, attempt)
	}
	if attempt.Operation == string(dns.OperationDeleteZone) {
		zones, err := s.dnsProvider.ListZones(ctx)
		if err != nil {
			return "", 0, err
		}
		for _, zone := range zones {
			if dns.CanonicalZoneName(zone.Name) == dns.CanonicalZoneName(attempt.ZoneName) {
				return "", zone.Serial, errProviderMutationReconciliationMismatch
			}
		}
		hash, err := dns.CanonicalZoneAbsenceHash(attempt.ZoneName)
		if err != nil {
			return "", 0, errProviderMutationReconciliationMismatch
		}
		return hash, 0, nil
	}

	zone, err := s.dnsProvider.ReadZone(ctx, attempt.ZoneName)
	if err != nil {
		return "", 0, err
	}
	if zone.Name != attempt.ZoneName {
		return "", zone.Serial, errProviderMutationReconciliationMismatch
	}
	hash, err := dns.CanonicalZoneMetadataHash(zone)
	if err != nil || hash != attempt.ExpectedStateHash {
		return "", zone.Serial, errProviderMutationReconciliationMismatch
	}
	return hash, zone.Serial, nil
}

func (s *Server) observeProviderRecordSetForReconciliation(ctx context.Context, attempt store.ZoneProviderMutationAttempt) (string, int64, error) {
	zone, err := s.dnsProvider.ReadZone(ctx, attempt.ZoneName)
	if err != nil {
		return "", 0, err
	}
	if zone.Name != attempt.ZoneName {
		return "", zone.Serial, errProviderMutationReconciliationMismatch
	}
	zoneMetadataHash, err := dns.CanonicalZoneMetadataHash(zone)
	if err != nil || zoneMetadataHash != attempt.ManagerZoneMetadataHash {
		return "", zone.Serial, errProviderMutationReconciliationMismatch
	}

	matching := make([]dns.RecordSet, 0, 1)
	for _, candidate := range zone.Records {
		matchesTarget, exactTarget := providerMutationReconciliationRRSetTargetMatch(candidate, attempt)
		if !matchesTarget {
			continue
		}
		if !exactTarget {
			return "", zone.Serial, errProviderMutationReconciliationMismatch
		}
		canonical, err := dns.CanonicalizeReadbackRecordSet(candidate)
		if err != nil {
			return "", zone.Serial, errProviderMutationReconciliationMismatch
		}
		matching = append(matching, canonical)
	}
	if len(matching) > 1 {
		return "", zone.Serial, errProviderMutationReconciliationMismatch
	}
	var observed *dns.RecordSet
	if len(matching) == 1 {
		observed = &matching[0]
	}
	hash, err := dns.CanonicalRecordSetStateHash(attempt.ZoneName, attempt.RecordName, attempt.RecordType, observed)
	if err != nil {
		return "", zone.Serial, errProviderMutationReconciliationMismatch
	}
	return hash, zone.Serial, nil
}

func providerMutationReconciliationRRSetTargetMatch(candidate dns.RecordSet, attempt store.ZoneProviderMutationAttempt) (bool, bool) {
	canonicalName := dns.RelativeRecordName(candidate.Name)
	canonicalType := strings.ToUpper(strings.TrimSpace(string(candidate.Type)))
	targetName := dns.RelativeRecordName(attempt.RecordName)
	targetType := string(attempt.RecordType)
	if canonicalName != targetName || canonicalType != targetType {
		return false, false
	}
	return true, candidate.Name == targetName && string(candidate.Type) == targetType
}

func (s *Server) writeProviderMutationReconciliationError(w http.ResponseWriter, r *http.Request, attempt store.ZoneProviderMutationAttempt, idempotencyKey string, err error) {
	if errors.Is(err, store.ErrConflict) {
		s.auditProviderMutationReconciliationFailure(r, attempt, idempotencyKey, "ZONE_PROVIDER_MUTATION_RECONCILIATION_CONFLICT")
		writeError(w, r, http.StatusConflict, "ZONE_PROVIDER_MUTATION_RECONCILIATION_CONFLICT", "reconciliation conflicts with the retained attempt or idempotency decision")
		return
	}
	s.auditProviderMutationReconciliationFailure(r, attempt, idempotencyKey, "ZONE_PROVIDER_MUTATION_RECONCILIATION_FAILED")
	s.writeStoreError(w, r, err, "ZONE_PROVIDER_MUTATION_RECONCILIATION_FAILED", "could not reconcile provider mutation")
}

func (s *Server) writeProviderMutationClearError(w http.ResponseWriter, r *http.Request, attempt store.ZoneProviderMutationAttempt, idempotencyKey string, err error) {
	if errors.Is(err, store.ErrConflict) {
		s.auditProviderMutationClearFailure(r, attempt, idempotencyKey, "ZONE_PROVIDER_MUTATION_CLEAR_CONFLICT")
		writeError(w, r, http.StatusConflict, "ZONE_PROVIDER_MUTATION_CLEAR_CONFLICT", "operator clear conflicts with the retained attempt or idempotency decision")
		return
	}
	s.auditProviderMutationClearFailure(r, attempt, idempotencyKey, "ZONE_PROVIDER_MUTATION_CLEAR_FAILED")
	s.writeStoreError(w, r, err, "ZONE_PROVIDER_MUTATION_CLEAR_FAILED", "could not clear provider mutation")
}

func (s *Server) auditProviderMutationReconciliationFailure(r *http.Request, attempt store.ZoneProviderMutationAttempt, idempotencyKey string, errorCode string) {
	event := s.auditEvent(r, idempotencyKey, "zone.provider_mutation.reconciliation_failed", "zone", attempt.ZoneID)
	event.EventType = "dns_provider_mutation.reconciliation"
	event.Result = "failure"
	event.ErrorCode = errorCode
	event.AfterValue = map[string]any{
		"attemptId": attempt.ID, "provider": attempt.Provider, "operation": attempt.Operation,
		"scope": attempt.Scope, "status": attempt.Status,
	}
	_, _ = s.store.AppendAudit(r.Context(), event)
}

func (s *Server) auditProviderMutationClearFailure(r *http.Request, attempt store.ZoneProviderMutationAttempt, idempotencyKey string, errorCode string) {
	event := s.auditEvent(r, idempotencyKey, "zone.provider_mutation.clear_failed", "zone", attempt.ZoneID)
	event.EventType = "dns_provider_mutation.reconciliation"
	event.Result = "failure"
	event.ErrorCode = errorCode
	event.AfterValue = map[string]any{
		"attemptId": attempt.ID, "provider": attempt.Provider, "operation": attempt.Operation,
		"scope": attempt.Scope, "status": attempt.Status,
	}
	_, _ = s.store.AppendAudit(r.Context(), event)
}

func providerMutationView(attempt store.ZoneProviderMutationAttempt, readbackStatus string) providerMutationAttemptView {
	return providerMutationAttemptView{
		AttemptID: attempt.ID, ZoneID: attempt.ZoneID, ZoneName: attempt.ZoneName,
		Provider: attempt.Provider, Operation: attempt.Operation, Scope: attempt.Scope,
		RecordName: attempt.RecordName, RecordType: attempt.RecordType, Status: attempt.Status,
		ErrorCode: attempt.ErrorCode, ObservedSerial: attempt.ObservedSerial,
		StartedAt: attempt.StartedAt, FinishedAt: attempt.FinishedAt,
		CreatedAt: attempt.CreatedAt, UpdatedAt: attempt.UpdatedAt, ReadbackStatus: readbackStatus,
	}
}
