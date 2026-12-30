package api

import (
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/store"
)

type dnssecPlanRequest struct {
	Mode      string `json:"mode"`
	Algorithm string `json:"algorithm"`
	NSECMode  string `json:"nsecMode"`
}

const maxDNSSECPlanBodyBytes int64 = 16 * 1024

func (s *Server) getZoneDNSSEC(w http.ResponseWriter, r *http.Request) {
	if rejectDNSSECQuery(w, r, "DNSSEC status read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	zone, err := s.store.GetZone(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "ZONE_GET_FAILED", "could not get zone")
		return
	}
	policy, err := s.store.GetDNSSECPolicy(r.Context(), zone.ID)
	if err != nil {
		s.writeStoreError(w, r, err, "DNSSEC_POLICY_GET_FAILED", "could not get DNSSEC policy")
		return
	}
	status, err := s.store.GetDNSSECZoneStatus(r.Context(), zone.ID)
	if err != nil {
		s.writeStoreError(w, r, err, "DNSSEC_STATUS_GET_FAILED", "could not get DNSSEC status")
		return
	}
	keys, err := s.store.ListDNSSECKeys(r.Context(), zone.ID)
	if err != nil {
		s.writeStoreError(w, r, err, "DNSSEC_KEY_LIST_FAILED", "could not list DNSSEC key metadata")
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"policy":        policy,
		"status":        status,
		"keys":          keys,
		"configEnabled": s.dnssecEnabled,
	})
}

func (s *Server) planZoneDNSSEC(w http.ResponseWriter, r *http.Request) {
	if rejectDNSSECQuery(w, r, "DNSSEC plan") {
		return
	}
	zone, err := s.store.GetZone(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "ZONE_GET_FAILED", "could not get zone")
		return
	}
	payload := dnssecPlanRequest{}
	if !decodeOptionalJSONWithLimit(w, r, &payload, maxDNSSECPlanBodyBytes) {
		return
	}
	policy := dnssecPolicyFromPlan(zone, payload, s.dnssecEnabled)
	validation := s.dnssecValidationFromProvider(r, zone)
	plan := dnssecPlan(zone, policy, validation, s.dnssecEnabled)
	writeJSON(w, r, http.StatusOK, plan)
}

func (s *Server) enableZoneDNSSEC(w http.ResponseWriter, r *http.Request) {
	if rejectDNSSECQuery(w, r, "DNSSEC enable") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	zone, err := s.store.GetZone(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "ZONE_GET_FAILED", "could not get zone")
		return
	}
	if !s.dnssecEnabled {
		event := s.auditEventForActor(r, actor, idempotencyKey, "dnssec.enable.denied", "zone", zone.ID)
		event.Result = "denied"
		event.ErrorCode = "DNSSEC_DISABLED"
		event.ErrorMessage = "DNSSEC is disabled by default"
		_, _ = s.store.AppendAudit(r.Context(), event)
		writeError(w, r, http.StatusConflict, "DNSSEC_DISABLED", "DNSSEC is disabled by default; set HEXDNS_DNSSEC_ENABLED=true before enabling zone signing")
		return
	}
	if s.requireAgentZoneDeliveryFences {
		event := s.auditEventForActor(r, actor, idempotencyKey, "dnssec.enable.denied", "zone", zone.ID)
		event.Result = "denied"
		event.ErrorCode = "DNSSEC_AGENT_REQUIRED"
		event.ErrorMessage = "DNSSEC provider mutation requires the fenced Agent delivery path"
		_, _ = s.store.AppendAudit(r.Context(), event)
		writeError(w, r, http.StatusConflict, "DNSSEC_AGENT_REQUIRED", "DNSSEC provider mutation requires the fenced Agent delivery path")
		return
	}
	outcome, err := s.executeDNSSECProviderMutation(r, actor, idempotencyKey, zone, true)
	if errors.Is(err, dns.ErrNotImplemented) {
		writeJSON(w, r, http.StatusNotImplemented, map[string]any{"result": outcome.Result, "status": outcome.Status})
		return
	}
	if err != nil {
		s.writeDNSError(w, r, err, "DNSSEC_ENABLE_FAILED", "could not enable DNSSEC")
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"result":        outcome.Result,
		"policy":        outcome.Policy,
		"status":        outcome.Status,
		"keys":          outcome.Keys,
		"trustAnchor":   outcome.TrustAnchor,
		"resolverCache": outcome.ResolverCache,
	})
}

func (s *Server) disableZoneDNSSEC(w http.ResponseWriter, r *http.Request) {
	if rejectDNSSECQuery(w, r, "DNSSEC disable") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	zone, err := s.store.GetZone(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "ZONE_GET_FAILED", "could not get zone")
		return
	}
	if !s.dnssecEnabled {
		event := s.auditEventForActor(r, actor, idempotencyKey, "dnssec.disable.denied", "zone", zone.ID)
		event.Result = "denied"
		event.ErrorCode = "DNSSEC_DISABLED"
		event.ErrorMessage = "DNSSEC is disabled by default"
		_, _ = s.store.AppendAudit(r.Context(), event)
		writeError(w, r, http.StatusConflict, "DNSSEC_DISABLED", "DNSSEC management is disabled by default; set HEXDNS_DNSSEC_ENABLED=true for explicit lab/dev operation")
		return
	}
	if s.requireAgentZoneDeliveryFences {
		event := s.auditEventForActor(r, actor, idempotencyKey, "dnssec.disable.denied", "zone", zone.ID)
		event.Result = "denied"
		event.ErrorCode = "DNSSEC_AGENT_REQUIRED"
		event.ErrorMessage = "DNSSEC provider mutation requires the fenced Agent delivery path"
		_, _ = s.store.AppendAudit(r.Context(), event)
		writeError(w, r, http.StatusConflict, "DNSSEC_AGENT_REQUIRED", "DNSSEC provider mutation requires the fenced Agent delivery path")
		return
	}
	outcome, err := s.executeDNSSECProviderMutation(r, actor, idempotencyKey, zone, false)
	if errors.Is(err, dns.ErrNotImplemented) {
		writeJSON(w, r, http.StatusNotImplemented, map[string]any{"result": outcome.Result, "status": outcome.Status})
		return
	}
	if err != nil {
		s.writeDNSError(w, r, err, "DNSSEC_DISABLE_FAILED", "could not disable DNSSEC")
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"result": outcome.Result, "policy": outcome.Policy, "status": outcome.Status, "resolverCache": outcome.ResolverCache})
}

func (s *Server) validateZoneDNSSEC(w http.ResponseWriter, r *http.Request) {
	if rejectDNSSECQuery(w, r, "DNSSEC validate") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	zone, err := s.store.GetZone(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "ZONE_GET_FAILED", "could not get zone")
		return
	}
	validation := s.dnssecValidationFromProvider(r, zone)
	status := models.DNSSECZoneStatus{
		ZoneID:               zone.ID,
		ZoneName:             zone.Name,
		Enabled:              validation.Enabled,
		Signed:               validation.Signed,
		ProviderSupported:    validation.Supported,
		ProviderStatus:       providerStatusFromValidation(validation),
		TrustAnchorPublished: validation.TrustAnchor != nil,
		KeyCount:             0,
		ValidationStatus:     validation.Status,
		LastValidatedAt:      validation.ValidatedAt,
		Warnings:             validation.Warnings,
	}
	if validation.Status == "failed" || validation.Status == "unsupported" {
		status.Warnings = append(status.Warnings, validation.Errors...)
	}
	saved, err := s.store.SaveDNSSECZoneStatus(r.Context(), status, s.auditEventForActor(r, actor, idempotencyKey, "dnssec.validate", "zone", zone.ID))
	if err != nil {
		s.writeStoreError(w, r, err, "DNSSEC_STATUS_SAVE_FAILED", "could not save DNSSEC validation status")
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"validation": validation, "status": saved})
}

func (s *Server) getZoneDNSSECTrustAnchor(w http.ResponseWriter, r *http.Request) {
	if rejectDNSSECQuery(w, r, "DNSSEC trust-anchor read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	zone, err := s.store.GetZone(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "ZONE_GET_FAILED", "could not get zone")
		return
	}
	anchor, err := s.store.GetTrustAnchor(r.Context(), zone.ID)
	if err == nil {
		writeJSON(w, r, http.StatusOK, anchor)
		return
	}
	if !errors.Is(err, store.ErrNotFound) {
		s.writeStoreError(w, r, err, "DNSSEC_TRUST_ANCHOR_GET_FAILED", "could not get DNSSEC trust anchor")
		return
	}
	providerAnchor, providerErr := s.dnsProvider.ExportTrustAnchor(r.Context(), zone.Name)
	if providerErr != nil {
		writeError(w, r, http.StatusNotFound, "DNSSEC_TRUST_ANCHOR_UNAVAILABLE", "DNSSEC trust anchor is not available for this zone")
		return
	}
	writeJSON(w, r, http.StatusOK, trustAnchorFromProvider(zone, providerAnchor))
}

func rejectDNSSECQuery(w http.ResponseWriter, r *http.Request, endpoint string) bool {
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
	if len(names) > 0 && names[0] != "" {
		field = names[0]
	}
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", endpoint+" does not support query parameters", field)
	return true
}

func (s *Server) dnssecValidationFromProvider(r *http.Request, zone models.Zone) models.DNSSECValidationResult {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	status, err := s.dnsProvider.DNSSECStatus(r.Context(), zone.Name)
	if err != nil {
		return models.DNSSECValidationResult{
			Status:      "failed",
			Provider:    s.dnsProvider.Name(),
			Supported:   false,
			Warnings:    []string{"DNSSEC provider status could not be checked"},
			Errors:      []string{safeAuditMessage(err.Error())},
			ValidatedAt: now,
		}
	}
	result := models.DNSSECValidationResult{
		Status:      "valid",
		Provider:    status.Provider,
		Supported:   status.Supported,
		Enabled:     status.Enabled,
		Signed:      status.Signed,
		ValidatedAt: now,
	}
	if status.TrustAnchor != nil {
		anchor := trustAnchorFromProvider(zone, *status.TrustAnchor)
		result.TrustAnchor = &anchor
	}
	if !status.Supported {
		result.Status = "unsupported"
		result.Warnings = append(result.Warnings, firstNonEmpty(status.Message, "DNSSEC is not supported or not enabled by this provider"))
		return result
	}
	if !status.Enabled || !status.Signed {
		result.Status = "not_signed"
		result.Warnings = append(result.Warnings, "DNSSEC is not currently signed for this zone")
	}
	return result
}

func dnssecPolicyFromPlan(zone models.Zone, payload dnssecPlanRequest, enabled bool) models.DNSSECPolicy {
	status := "planned"
	if !enabled {
		status = "disabled"
	}
	return models.DNSSECPolicy{
		ID:        "dnssec-policy-" + zone.ID,
		ZoneID:    zone.ID,
		ZoneName:  zone.Name,
		Enabled:   enabled,
		Mode:      firstNonEmpty(payload.Mode, "provider-managed"),
		Algorithm: firstNonEmpty(payload.Algorithm, "ecdsa256"),
		NSECMode:  firstNonEmpty(payload.NSECMode, "nsec"),
		Status:    status,
		Warnings:  dnssecPolicyWarnings(enabled),
		CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
		UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
}

func dnssecPlan(zone models.Zone, policy models.DNSSECPolicy, validation models.DNSSECValidationResult, configEnabled bool) models.DNSSECPlan {
	steps := []string{
		"validate provider DNSSEC capability for " + zone.Name,
		"enable provider-managed signing only after explicit HEXDNS_DNSSEC_ENABLED=true",
		"export DNSKEY/DS trust anchor",
		"publish trust anchor to resolver desired state",
		"validate signed internal resolution without public DNS dependency",
		"plan key rollover before operational expiry",
	}
	warnings := append([]string(nil), policy.Warnings...)
	if validation.Status == "unsupported" {
		warnings = append(warnings, validation.Warnings...)
	}
	return models.DNSSECPlan{
		ZoneID:        zone.ID,
		ZoneName:      zone.Name,
		Action:        "enable_dnssec",
		ConfigEnabled: configEnabled,
		Risk:          models.RiskHigh,
		Policy:        policy,
		RolloverPlan: models.DNSSECRolloverPlan{
			ZoneID:   zone.ID,
			ZoneName: zone.Name,
			Status:   "planned",
			Risk:     models.RiskHigh,
			Steps: []string{
				"pre-publish replacement DNSKEY",
				"validate resolver trust anchor update",
				"activate replacement key",
				"retire old key after resolver cache safety window",
			},
			CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
			UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano),
		},
		Validation: validation,
		Steps:      steps,
		Warnings:   warnings,
	}
}

func (s *Server) persistDNSSECProviderState(r *http.Request, actor auth.Actor, idempotencyKey string, zone models.Zone, status dns.DNSSECProviderStatus, enabled bool, action string) (models.DNSSECPolicy, models.DNSSECZoneStatus, []models.DNSSECKey, *models.TrustAnchor, error) {
	warnings := []string{}
	if status.Message != "" {
		warnings = append(warnings, status.Message)
	}
	policy, err := s.store.SaveDNSSECPolicy(r.Context(), store.DNSSECPolicySet{
		ZoneID:         zone.ID,
		ZoneName:       zone.Name,
		Enabled:        enabled && status.Supported,
		Mode:           "provider-managed",
		Algorithm:      "provider-managed",
		NSECMode:       "unknown",
		Status:         dnssecPolicyStatus(status),
		ProviderStatus: providerStatusFromProvider(status),
		Warnings:       warnings,
	}, s.auditEventForActor(r, actor, idempotencyKey, action, "zone", zone.ID))
	if err != nil {
		return models.DNSSECPolicy{}, models.DNSSECZoneStatus{}, nil, nil, err
	}
	keys := providerKeysToModels(zone.ID, status.Keys)
	keys, err = s.store.ReplaceDNSSECKeys(r.Context(), zone.ID, keys, s.auditEventForActor(r, actor, idempotencyKey, "dnssec.keys.updated", "zone", zone.ID))
	if err != nil {
		return policy, models.DNSSECZoneStatus{}, nil, nil, err
	}
	var anchor *models.TrustAnchor
	if status.TrustAnchor != nil {
		converted := trustAnchorFromProvider(zone, *status.TrustAnchor)
		saved, err := s.store.SaveTrustAnchor(r.Context(), converted, s.auditEventForActor(r, actor, idempotencyKey, "dnssec.trust_anchor.updated", "zone", zone.ID))
		if err != nil {
			return policy, models.DNSSECZoneStatus{}, keys, nil, err
		}
		anchor = &saved
	}
	savedStatus, err := s.store.SaveDNSSECZoneStatus(r.Context(), models.DNSSECZoneStatus{
		ZoneID:               zone.ID,
		ZoneName:             zone.Name,
		Enabled:              status.Enabled,
		Signed:               status.Signed,
		ProviderSupported:    status.Supported,
		ProviderStatus:       providerStatusFromProvider(status),
		TrustAnchorPublished: status.TrustAnchor != nil,
		KeyCount:             len(status.Keys),
		ValidationStatus:     validationStatusFromProvider(status),
		LastValidatedAt:      status.At,
		Warnings:             warnings,
	}, s.auditEventForActor(r, actor, idempotencyKey, "dnssec.status.updated", "zone", zone.ID))
	if err != nil {
		return policy, models.DNSSECZoneStatus{}, keys, anchor, err
	}
	return policy, savedStatus, keys, anchor, nil
}

func providerKeysToModels(zoneID string, keys []dns.DNSSECProviderKey) []models.DNSSECKey {
	out := make([]models.DNSSECKey, 0, len(keys))
	for _, key := range keys {
		out = append(out, models.DNSSECKey{
			ZoneID:    zoneID,
			KeyType:   firstNonEmpty(key.KeyType, "unknown"),
			Algorithm: firstNonEmpty(key.Algorithm, "unknown"),
			KeyTag:    key.KeyTag,
			DNSKEY:    key.DNSKEY,
			DS:        key.DS,
			Status:    firstNonEmpty(key.Status, "unknown"),
			Active:    key.Active,
			CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
		})
	}
	return out
}

func trustAnchorFromProvider(zone models.Zone, anchor dns.DNSSECTrustAnchor) models.TrustAnchor {
	anchorName := dns.CanonicalZoneName(firstNonEmpty(anchor.Name, zone.Name))
	return models.TrustAnchor{
		ZoneID:   zone.ID,
		ZoneName: zone.Name,
		Name:     anchorName,
		Type:     strings.ToUpper(firstNonEmpty(anchor.Type, "DS")),
		DNSKEY:   anchor.DNSKEY,
		DS:       anchor.DS,
		Status:   firstNonEmpty(anchor.Status, "published"),
	}
}

func dnssecStatusFromAction(zone models.Zone, result dns.DNSSECProviderActionResult, validationStatus string) models.DNSSECZoneStatus {
	warnings := []string{}
	if result.Message != "" {
		warnings = append(warnings, result.Message)
	}
	return models.DNSSECZoneStatus{
		ZoneID:            zone.ID,
		ZoneName:          zone.Name,
		Enabled:           result.Applied,
		Signed:            false,
		ProviderSupported: result.Supported,
		ProviderStatus:    providerStatusFromAction(result),
		ValidationStatus:  validationStatus,
		Warnings:          warnings,
		UpdatedAt:         time.Now().UTC().Format(time.RFC3339Nano),
	}
}

func providerStatusFromAction(result dns.DNSSECProviderActionResult) string {
	if !result.Supported {
		return "unsupported"
	}
	if result.Applied {
		return "enabled"
	}
	if result.Status == "failed" {
		return "failed"
	}
	return "unknown"
}

func providerStatusFromProvider(status dns.DNSSECProviderStatus) string {
	if !status.Supported {
		return "unsupported"
	}
	if status.Status == "failed" {
		return "failed"
	}
	if status.Enabled {
		return "enabled"
	}
	return "disabled"
}

func providerStatusFromValidation(validation models.DNSSECValidationResult) string {
	if !validation.Supported {
		return "unsupported"
	}
	if validation.Enabled {
		return "enabled"
	}
	return "disabled"
}

func validationStatusFromProvider(status dns.DNSSECProviderStatus) string {
	if !status.Supported {
		return "unsupported"
	}
	if status.Enabled && status.Signed {
		return "valid"
	}
	return "not_signed"
}

func dnssecPolicyStatus(status dns.DNSSECProviderStatus) string {
	if !status.Supported {
		return "unsupported"
	}
	if status.Enabled {
		return "enabled"
	}
	return "disabled"
}

func dnssecPolicyWarnings(enabled bool) []string {
	if enabled {
		return nil
	}
	return []string{"DNSSEC is disabled by default; this plan is non-mutating until explicitly enabled"}
}
