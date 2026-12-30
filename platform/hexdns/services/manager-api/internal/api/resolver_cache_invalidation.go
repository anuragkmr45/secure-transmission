package api

import (
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/store"
)

const (
	agentResolverCacheInvalidationClaimLease = 30 * time.Second
	maxResolverCacheInvalidationResultBody   = int64(16 * 1024)
	maxResolverCacheInvalidationRenewBody    = int64(4 * 1024)
)

type resolverCacheInvalidationClaimRenewalRequest struct {
	TaskID     string `json:"taskId"`
	ClaimToken string `json:"claimToken"`
}

func (s *Server) agentResolverCacheInvalidationClaim(w http.ResponseWriter, r *http.Request) {
	if rejectResolverCacheAgentQuery(w, r) || !requireNoRequestBody(w, r) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if !s.enableResolverCacheInvalidation {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	credential, _ := nodeCredentialFromContext(r.Context())
	if !resolverInvalidationNodeEligible(credential.Node) {
		writeError(w, r, http.StatusForbidden, "RESOLVER_CACHE_INVALIDATION_UNSUPPORTED", "node is not an eligible resolver cache invalidation target")
		return
	}
	now, ok := s.agentDesiredStateLeaseTime(w, r, actor, credential.NodeID)
	if !ok {
		return
	}
	claim, err := s.store.ClaimResolverCacheInvalidation(
		r.Context(), credential.NodeID, now, agentResolverCacheInvalidationClaimLease,
		s.nodeAuditEvent(r, actor, "", "resolver_cache.invalidation.claimed", credential.NodeID, "success", "", ""),
	)
	if errors.Is(err, store.ErrNotFound) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		s.writeStoreError(w, r, err, "RESOLVER_CACHE_INVALIDATION_CLAIM_FAILED", "could not claim resolver cache invalidation")
		return
	}
	writeJSON(w, r, http.StatusOK, claim)
}

func (s *Server) agentResolverCacheInvalidationClaimRenew(w http.ResponseWriter, r *http.Request) {
	if rejectResolverCacheAgentQuery(w, r) {
		return
	}
	var payload resolverCacheInvalidationClaimRenewalRequest
	if !decodeRequiredJSON(w, r, &payload, maxResolverCacheInvalidationRenewBody) {
		return
	}
	if !validAgentDesiredStateClaimIdentity(payload.TaskID) {
		writeFieldError(w, r, http.StatusBadRequest, "RESOLVER_CACHE_INVALIDATION_TASK_INVALID", "taskId is invalid", "taskId")
		return
	}
	if !validAgentDesiredStateClaimIdentity(payload.ClaimToken) {
		writeFieldError(w, r, http.StatusBadRequest, "RESOLVER_CACHE_INVALIDATION_CLAIM_TOKEN_INVALID", "claimToken is invalid", "claimToken")
		return
	}
	if !s.enableResolverCacheInvalidation {
		writeError(w, r, http.StatusConflict, "RESOLVER_CACHE_INVALIDATION_DISABLED", "resolver cache invalidation is disabled")
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	credential, _ := nodeCredentialFromContext(r.Context())
	if !resolverInvalidationNodeEligible(credential.Node) {
		writeError(w, r, http.StatusForbidden, "RESOLVER_CACHE_INVALIDATION_UNSUPPORTED", "node is not an eligible resolver cache invalidation target")
		return
	}
	now, ok := s.agentDesiredStateLeaseTime(w, r, actor, credential.NodeID)
	if !ok {
		return
	}
	renewal, err := s.store.RenewResolverCacheInvalidationClaim(
		r.Context(), credential.NodeID, payload.TaskID, payload.ClaimToken, now, agentResolverCacheInvalidationClaimLease,
		s.nodeAuditEvent(r, actor, "", "resolver_cache.invalidation.claim_renewed", credential.NodeID, "success", "", ""),
	)
	if errors.Is(err, store.ErrDeliveryClaim) {
		writeError(w, r, http.StatusConflict, "RESOLVER_CACHE_INVALIDATION_CLAIM_INVALID", "invalidation claim is absent, expired, or invalid")
		return
	}
	if err != nil {
		s.writeStoreError(w, r, err, "RESOLVER_CACHE_INVALIDATION_RENEW_FAILED", "could not renew resolver cache invalidation claim")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, r, http.StatusOK, renewal)
}

func (s *Server) agentResolverCacheInvalidationResult(w http.ResponseWriter, r *http.Request) {
	if rejectResolverCacheAgentQuery(w, r) {
		return
	}
	taskID := strings.TrimSpace(r.PathValue("id"))
	if !validAgentDesiredStateClaimIdentity(taskID) {
		writeFieldError(w, r, http.StatusBadRequest, "RESOLVER_CACHE_INVALIDATION_TASK_INVALID", "task id is invalid", "id")
		return
	}
	var payload store.ResolverCacheInvalidationResult
	if !decodeRequiredJSON(w, r, &payload, maxResolverCacheInvalidationResultBody) {
		return
	}
	payload.ClaimToken = strings.TrimSpace(payload.ClaimToken)
	payload.Status = strings.TrimSpace(payload.Status)
	payload.ObservedStateHash = strings.TrimSpace(payload.ObservedStateHash)
	payload.RCode = strings.TrimSpace(payload.RCode)
	payload.ErrorCode = strings.TrimSpace(payload.ErrorCode)
	if err := store.ValidateResolverCacheInvalidationResult(payload); err != nil {
		writeError(w, r, http.StatusBadRequest, "RESOLVER_CACHE_INVALIDATION_RESULT_INVALID", "resolver cache invalidation result is invalid")
		return
	}
	if !s.enableResolverCacheInvalidation {
		writeError(w, r, http.StatusConflict, "RESOLVER_CACHE_INVALIDATION_DISABLED", "resolver cache invalidation is disabled")
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	credential, _ := nodeCredentialFromContext(r.Context())
	if !resolverInvalidationNodeEligible(credential.Node) {
		writeError(w, r, http.StatusForbidden, "RESOLVER_CACHE_INVALIDATION_UNSUPPORTED", "node is not an eligible resolver cache invalidation target")
		return
	}
	now, ok := s.agentDesiredStateLeaseTime(w, r, actor, credential.NodeID)
	if !ok {
		return
	}
	result, err := s.store.RecordResolverCacheInvalidationResult(
		r.Context(), credential.NodeID, taskID, payload, now,
		s.nodeAuditEvent(r, actor, "", "resolver_cache.invalidation.result", credential.NodeID, "success", "", ""),
	)
	if errors.Is(err, store.ErrDeliveryClaim) {
		writeError(w, r, http.StatusConflict, "RESOLVER_CACHE_INVALIDATION_CLAIM_INVALID", "invalidation claim is absent, expired, or invalid")
		return
	}
	if errors.Is(err, store.ErrConflict) {
		writeError(w, r, http.StatusConflict, "RESOLVER_CACHE_INVALIDATION_RESULT_CONFLICT", "invalidation result conflicts with the claimed task")
		return
	}
	if err != nil {
		s.writeStoreError(w, r, err, "RESOLVER_CACHE_INVALIDATION_RESULT_FAILED", "could not record resolver cache invalidation result")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, r, http.StatusOK, result)
}

func (s *Server) listZoneResolverCacheInvalidations(w http.ResponseWriter, r *http.Request) {
	limit, ok := resolverCacheInventoryLimit(w, r)
	if !ok {
		return
	}
	zoneID := strings.TrimSpace(r.PathValue("id"))
	if _, err := s.store.GetZone(r.Context(), zoneID); err != nil {
		s.writeStoreError(w, r, err, "ZONE_NOT_FOUND", "zone was not found")
		return
	}
	items, err := s.store.ListZoneResolverCacheInvalidations(r.Context(), zoneID, limit)
	if err != nil {
		s.writeStoreError(w, r, err, "RESOLVER_CACHE_INVALIDATIONS_LIST_FAILED", "could not list resolver cache invalidations")
		return
	}
	writeJSON(w, r, http.StatusOK, items)
}

func resolverInvalidationNodeEligible(node models.Node) bool {
	if node.Status == models.NodeStatusDisabled {
		return false
	}
	resolver := false
	for _, role := range node.Roles {
		resolver = resolver || role == models.NodeRoleResolver
	}
	if !resolver {
		return false
	}
	for _, capability := range node.Capabilities {
		if capability == models.NodeCapabilityResolverCacheInvalidation {
			return true
		}
	}
	return false
}

func rejectResolverCacheAgentQuery(w http.ResponseWriter, r *http.Request) bool {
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
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "resolver cache invalidation Agent endpoints do not support query parameters", field)
	return true
}

func resolverCacheInventoryLimit(w http.ResponseWriter, r *http.Request) (int, bool) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "query parameters must be valid URL-encoded values", "query")
		return 0, false
	}
	for name, values := range query {
		if name != "limit" || len(values) != 1 {
			writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "only one limit query parameter is supported", name)
			return 0, false
		}
	}
	if query.Get("limit") == "" {
		return 100, true
	}
	limit, err := strconv.Atoi(query.Get("limit"))
	if err != nil || limit < 1 || limit > 500 {
		writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "limit must be an integer from 1 to 500", "limit")
		return 0, false
	}
	return limit, true
}
