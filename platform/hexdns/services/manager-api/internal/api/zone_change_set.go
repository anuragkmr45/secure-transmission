package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/store"
	"hexdns.local/manager-api/internal/validation"
)

const (
	maxZoneChangeSetBodyBytes int64 = 256 * 1024
)

var zoneChangeSetHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (s *Server) getZoneDesiredState(w http.ResponseWriter, r *http.Request) {
	if !requireNoRequestBody(w, r) {
		return
	}
	state, err := s.store.GetZoneDesiredState(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "ZONE_DESIRED_STATE_GET_FAILED", "could not get zone desired state")
		return
	}
	writeJSON(w, r, http.StatusOK, state)
}

func (s *Server) applyZoneChangeSet(w http.ResponseWriter, r *http.Request) {
	if rejectZoneChangeSetMutationQuery(w, r) {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	if !s.enableZoneChangeSets {
		writeError(w, r, http.StatusConflict, "ZONE_CHANGE_SETS_DISABLED", "zone change-set mutation is disabled; set HEXDNS_ENABLE_ZONE_CHANGE_SETS=true for a controlled canary")
		return
	}
	zone, err := s.store.GetZone(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "ZONE_GET_FAILED", "could not get zone")
		return
	}

	var payload models.ZoneChangeSetRequest
	if !decodeRequiredJSON(w, r, &payload, maxZoneChangeSetBodyBytes) {
		return
	}
	input, ok := s.validateZoneChangeSet(w, r, zone, payload, idempotencyKey)
	if !ok {
		return
	}
	result, err := s.store.ApplyZoneChangeSet(
		r.Context(),
		zone.ID,
		input,
		s.auditEvent(r, idempotencyKey, "zone.change_set.apply", "zone", zone.ID),
	)
	if err != nil {
		s.writeZoneChangeSetError(w, r, err)
		return
	}
	status := http.StatusCreated
	if result.NoOp || result.Replayed {
		status = http.StatusOK
	}
	writeJSON(w, r, status, result)
}

func (s *Server) validateZoneChangeSet(w http.ResponseWriter, r *http.Request, zone models.Zone, payload models.ZoneChangeSetRequest, idempotencyKey string) (store.ZoneChangeSetApply, bool) {
	if payload.SchemaVersion != models.ZoneChangeSetSchemaVersion {
		writeFieldError(w, r, http.StatusBadRequest, "ZONE_CHANGE_SET_SCHEMA_UNSUPPORTED", "schemaVersion is not supported", "schemaVersion")
		return store.ZoneChangeSetApply{}, false
	}
	if payload.CanonicalizerVersion != dns.CanonicalizerVersion {
		writeFieldError(w, r, http.StatusBadRequest, "ZONE_CHANGE_SET_CANONICALIZER_UNSUPPORTED", "canonicalizerVersion is not supported", "canonicalizerVersion")
		return store.ZoneChangeSetApply{}, false
	}
	if payload.ExpectedZoneGeneration == nil || *payload.ExpectedZoneGeneration < 0 {
		writeFieldError(w, r, http.StatusBadRequest, "ZONE_GENERATION_INVALID", "expectedZoneGeneration must be a non-negative integer", "expectedZoneGeneration")
		return store.ZoneChangeSetApply{}, false
	}
	if !zoneChangeSetHashPattern.MatchString(payload.ExpectedDesiredZoneHash) {
		writeFieldError(w, r, http.StatusBadRequest, "ZONE_DESIRED_HASH_INVALID", "expectedDesiredZoneHash must be a lowercase SHA-256 digest", "expectedDesiredZoneHash")
		return store.ZoneChangeSetApply{}, false
	}
	operationLimit := s.maxChangeItems
	if operationLimit <= 0 || operationLimit > models.ZoneChangeSetMaxOperations {
		operationLimit = models.ZoneChangeSetMaxOperations
	}
	if len(payload.Operations) == 0 || len(payload.Operations) > operationLimit {
		writeFieldError(w, r, http.StatusBadRequest, "ZONE_CHANGE_SET_OPERATIONS_INVALID", fmt.Sprintf("operations must contain between 1 and %d entries", operationLimit), "operations")
		return store.ZoneChangeSetApply{}, false
	}

	operations := make([]models.ZoneChangeSetOperation, 0, len(payload.Operations))
	seen := make(map[string]struct{}, len(payload.Operations))
	for index, operation := range payload.Operations {
		field := fmt.Sprintf("operations[%d]", index)
		operation.Type = models.RecordType(strings.ToUpper(strings.TrimSpace(string(operation.Type))))
		if !validRecordType(operation.Type) {
			writeFieldError(w, r, http.StatusBadRequest, "ZONE_CHANGE_SET_INVALID", "operation record type is invalid", field+".type")
			return store.ZoneChangeSetApply{}, false
		}
		name, err := validation.NormalizeRecordName(operation.Name, zone.Name)
		if err != nil {
			writeFieldError(w, r, http.StatusBadRequest, "ZONE_CHANGE_SET_INVALID", "operation record name is invalid", field+".name")
			return store.ZoneChangeSetApply{}, false
		}
		operation.Name = name
		key := dns.RecordSetKey(operation.Name, operation.Type)
		if _, duplicate := seen[key]; duplicate {
			writeFieldError(w, r, http.StatusBadRequest, "ZONE_CHANGE_SET_INVALID", "operations contain a duplicate record-set identity", field)
			return store.ZoneChangeSetApply{}, false
		}
		seen[key] = struct{}{}

		switch operation.Action {
		case models.ZoneChangeSetReplace:
			if err := validation.ValidateTTL(operation.TTL); err != nil {
				writeFieldError(w, r, http.StatusBadRequest, "ZONE_CHANGE_SET_INVALID", err.Error(), field+".ttl")
				return store.ZoneChangeSetApply{}, false
			}
			if len(operation.Values) == 0 || len(operation.Values) > models.ZoneChangeSetMaxValues {
				writeFieldError(w, r, http.StatusBadRequest, "ZONE_CHANGE_SET_INVALID", fmt.Sprintf("values must contain between 1 and %d entries", models.ZoneChangeSetMaxValues), field+".values")
				return store.ZoneChangeSetApply{}, false
			}
			canonical, err := dns.CanonicalizeRecordSet(dns.RecordSet{Name: operation.Name, Type: operation.Type, TTL: operation.TTL, Values: operation.Values})
			if err != nil {
				writeFieldError(w, r, http.StatusBadRequest, "ZONE_CHANGE_SET_INVALID", "operation contains an invalid DNS value", field+".values")
				return store.ZoneChangeSetApply{}, false
			}
			if len(canonical.Values) != len(operation.Values) {
				writeFieldError(w, r, http.StatusBadRequest, "ZONE_CHANGE_SET_INVALID", "operation values contain canonical duplicates", field+".values")
				return store.ZoneChangeSetApply{}, false
			}
			operation.Name = canonical.Name
			operation.Type = canonical.Type
			operation.Values = canonical.Values
		case models.ZoneChangeSetDelete:
			if operation.TTL != 0 || len(operation.Values) != 0 {
				writeFieldError(w, r, http.StatusBadRequest, "ZONE_CHANGE_SET_INVALID", "delete operations must omit ttl and values", field)
				return store.ZoneChangeSetApply{}, false
			}
			operation.Values = nil
		default:
			writeFieldError(w, r, http.StatusBadRequest, "ZONE_CHANGE_SET_INVALID", "operation action must be replace or delete", field+".action")
			return store.ZoneChangeSetApply{}, false
		}
		operations = append(operations, operation)
	}

	requestIdentity := struct {
		SchemaVersion           string                          `json:"schemaVersion"`
		CanonicalizerVersion    string                          `json:"canonicalizerVersion"`
		ExpectedZoneGeneration  int64                           `json:"expectedZoneGeneration"`
		ExpectedDesiredZoneHash string                          `json:"expectedDesiredZoneHash"`
		Operations              []models.ZoneChangeSetOperation `json:"operations"`
	}{
		SchemaVersion:           payload.SchemaVersion,
		CanonicalizerVersion:    payload.CanonicalizerVersion,
		ExpectedZoneGeneration:  *payload.ExpectedZoneGeneration,
		ExpectedDesiredZoneHash: payload.ExpectedDesiredZoneHash,
		Operations:              operations,
	}
	encoded, err := json.Marshal(requestIdentity)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "ZONE_CHANGE_SET_HASH_FAILED", "could not identify zone change set")
		return store.ZoneChangeSetApply{}, false
	}
	digest := sha256.Sum256(encoded)
	return store.ZoneChangeSetApply{
		SchemaVersion:           payload.SchemaVersion,
		CanonicalizerVersion:    payload.CanonicalizerVersion,
		ExpectedZoneGeneration:  *payload.ExpectedZoneGeneration,
		ExpectedDesiredZoneHash: payload.ExpectedDesiredZoneHash,
		Operations:              operations,
		IdempotencyKey:          idempotencyKey,
		RequestHash:             hex.EncodeToString(digest[:]),
	}, true
}

func rejectZoneChangeSetMutationQuery(w http.ResponseWriter, r *http.Request) bool {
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
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "zone change-set mutation does not support query parameters; supply concurrency and operation fields in the JSON body", field)
	return true
}

func (s *Server) writeZoneChangeSetError(w http.ResponseWriter, r *http.Request, err error) {
	var stale *store.ZoneDesiredStateConflictError
	if errors.As(err, &stale) {
		writeErrorData(w, r, http.StatusConflict, stale.Current, "ZONE_DESIRED_STATE_STALE", "expected zone generation and desired hash do not match current desired state")
		return
	}
	if errors.Is(err, store.ErrZoneChangeSetIdempotency) {
		writeError(w, r, http.StatusConflict, "ZONE_CHANGE_SET_IDEMPOTENCY_CONFLICT", "Idempotency-Key was already used for a different zone change-set request")
		return
	}
	var invalid *store.ZoneChangeSetValidationError
	if errors.As(err, &invalid) {
		writeError(w, r, http.StatusBadRequest, "ZONE_CHANGE_SET_INVALID", "zone change set would create an invalid desired zone")
		return
	}
	if errors.Is(err, store.ErrZoneDesiredStateDrift) {
		writeError(w, r, http.StatusConflict, "ZONE_DESIRED_STATE_DRIFT", "stored zone projection does not match the persisted desired state; operator reconciliation is required")
		return
	}
	s.writeStoreError(w, r, err, "ZONE_CHANGE_SET_APPLY_FAILED", "could not apply zone change set")
}
