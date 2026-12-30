package api

import (
	"context"
	"errors"
	"net/http"

	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/store"
)

type dnssecProviderMutationOutcome struct {
	Result         dns.DNSSECProviderActionResult
	ProviderStatus dns.DNSSECProviderStatus
	Policy         models.DNSSECPolicy
	Status         models.DNSSECZoneStatus
	Keys           []models.DNSSECKey
	TrustAnchor    *models.TrustAnchor
	ResolverCache  *models.ResolverCacheConvergence
}

type dnssecManagerProjection struct {
	Policy      models.DNSSECPolicy
	Status      models.DNSSECZoneStatus
	Keys        []models.DNSSECKey
	TrustAnchor *models.TrustAnchor
}

func (s *Server) executeDNSSECProviderMutation(r *http.Request, actor auth.Actor, idempotencyKey string, zone models.Zone, enabled bool) (dnssecProviderMutationOutcome, error) {
	operation := dns.OperationDisableDNSSEC
	reason := "dnssec disable"
	action := "dnssec.disable"
	if enabled {
		operation = dns.OperationEnableDNSSEC
		reason = "dnssec enable"
		action = "dnssec.enable"
	}
	opts := dns.ApplyOptions{
		CorrelationID: requestID(r), IdempotencyKey: idempotencyKey, Reason: reason,
	}
	attempt, err := s.beginDNSSECProviderMutation(r.Context(), zone, operation, enabled, opts)
	if err != nil {
		return dnssecProviderMutationOutcome{}, err
	}
	if attempt.Replayed {
		projection, projectionErr := s.loadVerifiedDNSSECManagerProjection(r.Context(), zone, attempt, enabled)
		if projectionErr != nil {
			return dnssecProviderMutationOutcome{}, store.ErrConflict
		}
		outcome := dnssecProviderMutationOutcome{
			Result:         verifiedDNSSECProviderActionResult(attempt),
			ProviderStatus: dnssecProviderStatusFromProjection(attempt.Provider, projection.Status),
			Policy:         projection.Policy,
			Status:         projection.Status,
			Keys:           projection.Keys,
			TrustAnchor:    projection.TrustAnchor,
		}
		outcome.ResolverCache = s.attachZoneResolverCacheInvalidation(r.Context(), dns.ApplyResult{Readback: &models.ProviderReadbackEvidence{ObservedSerial: attempt.ObservedSerial}}, attempt, zone.ID, zone.Name, zone.DefaultTTL, opts).ResolverCache
		return outcome, nil
	}

	var result dns.DNSSECProviderActionResult
	if enabled {
		result, err = s.dnsProvider.EnableDNSSEC(r.Context(), zone.Name, opts)
	} else {
		result, err = s.dnsProvider.DisableDNSSEC(r.Context(), zone.Name, opts)
	}
	outcome := dnssecProviderMutationOutcome{Result: result}
	if err != nil {
		if errors.Is(err, dns.ErrCatalogZoneMutation) && !result.Applied {
			_, finishErr := s.store.FinishZoneProviderMutation(r.Context(), attempt.ID, store.ZoneProviderMutationFinish{
				Status: store.ZoneProviderMutationFailed, ErrorCode: "DNS_CATALOG_ZONE_DISABLED",
			}, s.zoneProviderMutationEvent(r.Context(), opts, "zone.provider_mutation.failed", zone.ID, "failure", "DNS_CATALOG_ZONE_DISABLED"))
			if finishErr != nil {
				return outcome, dns.MutationOutcomeUnknownError{Cause: errors.New("provider mutation ledger finalization failed; reconciliation is required")}
			}
			return outcome, err
		}
		if errors.Is(err, dns.ErrNotImplemented) && !result.Applied {
			return s.finishUnsupportedDNSSECProviderMutation(r, actor, idempotencyKey, zone, attempt, result, outcome)
		}
		return outcome, s.quarantineDNSSECProviderMutation(r.Context(), attempt, opts, "DNS_PROVIDER_DISPATCH_OUTCOME_UNKNOWN", "", 0)
	}
	if !result.Supported {
		if result.Applied {
			return outcome, s.quarantineDNSSECProviderMutation(r.Context(), attempt, opts, "DNS_APPLY_OUTCOME_UNKNOWN", "", 0)
		}
		return s.finishUnsupportedDNSSECProviderMutation(r, actor, idempotencyKey, zone, attempt, result, outcome)
	}
	if result.Provider != s.dnsProvider.Name() || dns.CanonicalZoneName(result.ZoneName) != dns.CanonicalZoneName(zone.Name) || result.Operation != string(operation) {
		return outcome, s.quarantineDNSSECProviderMutation(r.Context(), attempt, opts, "DNS_APPLY_OUTCOME_UNKNOWN", "", 0)
	}

	providerStatus, observedHash, observedSerial, err := s.observeDNSSECProviderState(r.Context(), zone, enabled)
	outcome.ProviderStatus = providerStatus
	if err != nil || observedHash != attempt.ExpectedStateHash {
		return outcome, s.quarantineDNSSECProviderMutation(r.Context(), attempt, opts, "DNS_APPLY_OUTCOME_UNKNOWN", observedHash, observedSerial)
	}

	policy, status, keys, anchor, err := s.persistDNSSECProviderState(r, actor, idempotencyKey, zone, providerStatus, enabled, action)
	outcome.Policy = policy
	outcome.Status = status
	outcome.Keys = keys
	outcome.TrustAnchor = anchor
	if err != nil {
		s.logger.Error("could not persist verified DNSSEC provider state",
			"error", safeAuditMessage(err.Error()), "zone_id", zone.ID, "operation", operation)
		return outcome, s.quarantineDNSSECProviderMutation(r.Context(), attempt, opts, "DNS_MANAGER_STATE_PERSISTENCE_UNKNOWN", observedHash, observedSerial)
	}

	finished, err := s.store.FinishZoneProviderMutation(r.Context(), attempt.ID, store.ZoneProviderMutationFinish{
		Status: store.ZoneProviderMutationSucceeded, ObservedStateHash: observedHash, ObservedSerial: observedSerial,
	}, s.zoneProviderMutationEvent(r.Context(), opts, "zone.provider_mutation.succeeded", zone.ID, "success", ""))
	if err != nil {
		return outcome, dns.MutationOutcomeUnknownError{Cause: errors.New("provider mutation ledger finalization failed; reconciliation is required")}
	}
	outcome.Result = verifiedDNSSECProviderActionResult(finished)
	outcome.ResolverCache = s.attachZoneResolverCacheInvalidation(r.Context(), dns.ApplyResult{Readback: &models.ProviderReadbackEvidence{ObservedSerial: observedSerial}}, finished, zone.ID, zone.Name, zone.DefaultTTL, opts).ResolverCache
	return outcome, nil
}

func (s *Server) beginDNSSECProviderMutation(ctx context.Context, zone models.Zone, operation dns.Operation, enabled bool, opts dns.ApplyOptions) (store.ZoneProviderMutationAttempt, error) {
	managerState, err := s.store.GetZoneDesiredState(ctx, zone.ID)
	if err != nil {
		return store.ZoneProviderMutationAttempt{}, err
	}
	managerZoneMetadataHash, err := dns.CanonicalZoneMetadataHash(dns.Zone{Name: zone.Name, Kind: zone.Type})
	if err != nil {
		return store.ZoneProviderMutationAttempt{}, err
	}
	expectedStateHash, err := dns.CanonicalDNSSECStateHash(zone.Name, enabled, enabled)
	if err != nil {
		return store.ZoneProviderMutationAttempt{}, err
	}
	return s.store.BeginZoneProviderMutation(ctx, store.ZoneProviderMutationStart{
		ZoneID: zone.ID, ZoneName: zone.Name, Provider: s.dnsProvider.Name(), Operation: string(operation),
		Lane: store.ZoneProviderMutationLaneDNSSEC, Scope: store.ZoneProviderMutationScopeZone, ManagerStateHash: managerState.DesiredZoneHash,
		ManagerZoneMetadataHash: managerZoneMetadataHash, ExpectedStateHash: expectedStateHash,
		IdempotencyKey: opts.IdempotencyKey,
	}, s.zoneProviderMutationEvent(ctx, opts, "zone.provider_mutation.started", zone.ID, "success", ""))
}

func (s *Server) observeDNSSECProviderState(ctx context.Context, zone models.Zone, enabled bool) (dns.DNSSECProviderStatus, string, int64, error) {
	status, err := s.dnsProvider.DNSSECStatus(ctx, zone.Name)
	if err != nil {
		return dns.DNSSECProviderStatus{}, "", 0, err
	}
	if status.Provider != s.dnsProvider.Name() || dns.CanonicalZoneName(status.ZoneName) != dns.CanonicalZoneName(zone.Name) ||
		!status.Supported || status.Enabled != enabled || status.Signed != enabled {
		return status, "", 0, errProviderMutationReconciliationMismatch
	}
	observedHash, err := dns.CanonicalDNSSECStateHash(status.ZoneName, status.Enabled, status.Signed)
	if err != nil {
		return status, "", 0, errProviderMutationReconciliationMismatch
	}
	observedZone, err := s.dnsProvider.ReadZone(ctx, zone.Name)
	if err != nil {
		return status, observedHash, 0, err
	}
	expectedMetadataHash, err := dns.CanonicalZoneMetadataHash(dns.Zone{Name: zone.Name, Kind: zone.Type})
	if err != nil {
		return status, observedHash, observedZone.Serial, errProviderMutationReconciliationMismatch
	}
	observedMetadataHash, err := dns.CanonicalZoneMetadataHash(observedZone)
	if err != nil || expectedMetadataHash != observedMetadataHash {
		return status, observedHash, observedZone.Serial, errProviderMutationReconciliationMismatch
	}
	return status, observedHash, observedZone.Serial, nil
}

func (s *Server) finishUnsupportedDNSSECProviderMutation(r *http.Request, actor auth.Actor, idempotencyKey string, zone models.Zone, attempt store.ZoneProviderMutationAttempt, result dns.DNSSECProviderActionResult, outcome dnssecProviderMutationOutcome) (dnssecProviderMutationOutcome, error) {
	opts := dns.ApplyOptions{CorrelationID: requestID(r), IdempotencyKey: idempotencyKey}
	_, err := s.store.FinishZoneProviderMutation(r.Context(), attempt.ID, store.ZoneProviderMutationFinish{
		Status: store.ZoneProviderMutationFailed, ErrorCode: "DNSSEC_PROVIDER_UNSUPPORTED",
	}, s.zoneProviderMutationEvent(r.Context(), opts, "zone.provider_mutation.failed", zone.ID, "failure", "DNSSEC_PROVIDER_UNSUPPORTED"))
	if err != nil {
		return outcome, dns.MutationOutcomeUnknownError{Cause: errors.New("provider mutation ledger finalization failed; reconciliation is required")}
	}
	status := dnssecStatusFromAction(zone, result, "unsupported")
	action := "dnssec.disable.unsupported"
	if result.Operation == string(dns.OperationEnableDNSSEC) {
		action = "dnssec.enable.unsupported"
	}
	saved, saveErr := s.store.SaveDNSSECZoneStatus(r.Context(), status,
		s.auditEventForActor(r, actor, idempotencyKey, action, "zone", zone.ID))
	if saveErr != nil {
		return outcome, saveErr
	}
	outcome.Status = saved
	return outcome, dns.ErrNotImplemented
}

func (s *Server) quarantineDNSSECProviderMutation(ctx context.Context, attempt store.ZoneProviderMutationAttempt, opts dns.ApplyOptions, errorCode string, observedHash string, observedSerial int64) error {
	_, err := s.store.FinishZoneProviderMutation(ctx, attempt.ID, store.ZoneProviderMutationFinish{
		Status: store.ZoneProviderMutationAmbiguous, ObservedStateHash: observedHash,
		ObservedSerial: observedSerial, ErrorCode: errorCode,
	}, s.zoneProviderMutationEvent(ctx, opts, "zone.provider_mutation.ambiguous", attempt.ZoneID, "failure", errorCode))
	if err != nil {
		s.logger.Error("could not quarantine DNSSEC provider mutation",
			"error", safeAuditMessage(err.Error()), "zone_id", attempt.ZoneID, "operation", attempt.Operation)
	}
	return dns.MutationOutcomeUnknownError{Cause: errors.New("DNS provider mutation outcome is unknown; reconciliation is required")}
}

func (s *Server) observeDNSSECMutationForReconciliation(ctx context.Context, attempt store.ZoneProviderMutationAttempt) (string, int64, error) {
	enabled := attempt.Operation == string(dns.OperationEnableDNSSEC)
	if !enabled && attempt.Operation != string(dns.OperationDisableDNSSEC) {
		return "", 0, errProviderMutationReconciliationMismatch
	}
	zone, err := s.store.GetZone(ctx, attempt.ZoneID)
	if err != nil {
		return "", 0, err
	}
	_, observedHash, observedSerial, err := s.observeDNSSECProviderState(ctx, zone, enabled)
	if err != nil || observedHash != attempt.ExpectedStateHash {
		return observedHash, observedSerial, err
	}
	if _, err := s.loadVerifiedDNSSECManagerProjection(ctx, zone, attempt, enabled); err != nil {
		return "", observedSerial, err
	}
	return observedHash, observedSerial, nil
}

func (s *Server) loadVerifiedDNSSECManagerProjection(ctx context.Context, zone models.Zone, attempt store.ZoneProviderMutationAttempt, enabled bool) (dnssecManagerProjection, error) {
	policy, err := s.store.GetDNSSECPolicy(ctx, attempt.ZoneID)
	if err != nil {
		return dnssecManagerProjection{}, err
	}
	status, err := s.store.GetDNSSECZoneStatus(ctx, attempt.ZoneID)
	if err != nil {
		return dnssecManagerProjection{}, err
	}
	keys, err := s.store.ListDNSSECKeys(ctx, attempt.ZoneID)
	if err != nil {
		return dnssecManagerProjection{}, err
	}
	expectedProviderStatus := "disabled"
	expectedPolicyStatus := "disabled"
	expectedValidationStatus := "not_signed"
	if enabled {
		expectedProviderStatus = "enabled"
		expectedPolicyStatus = "enabled"
		expectedValidationStatus = "valid"
	}
	if dns.CanonicalZoneName(policy.ZoneName) != dns.CanonicalZoneName(zone.Name) ||
		dns.CanonicalZoneName(status.ZoneName) != dns.CanonicalZoneName(zone.Name) ||
		policy.Enabled != enabled || policy.Status != expectedPolicyStatus || policy.ProviderStatus != expectedProviderStatus ||
		status.Enabled != enabled || status.Signed != enabled || !status.ProviderSupported ||
		status.ProviderStatus != expectedProviderStatus || status.ValidationStatus != expectedValidationStatus ||
		status.KeyCount != len(keys) {
		return dnssecManagerProjection{}, errProviderMutationReconciliationMismatch
	}
	managerHash, err := dns.CanonicalDNSSECStateHash(zone.Name, status.Enabled, status.Signed)
	if err != nil || managerHash != attempt.ExpectedStateHash {
		return dnssecManagerProjection{}, errProviderMutationReconciliationMismatch
	}
	projection := dnssecManagerProjection{Policy: policy, Status: status, Keys: keys}
	if status.TrustAnchorPublished {
		anchor, anchorErr := s.store.GetTrustAnchor(ctx, attempt.ZoneID)
		if anchorErr != nil || dns.CanonicalZoneName(anchor.ZoneName) != dns.CanonicalZoneName(zone.Name) {
			return dnssecManagerProjection{}, errProviderMutationReconciliationMismatch
		}
		projection.TrustAnchor = &anchor
	}
	return projection, nil
}

func verifiedDNSSECProviderActionResult(attempt store.ZoneProviderMutationAttempt) dns.DNSSECProviderActionResult {
	return dns.DNSSECProviderActionResult{
		Provider: attempt.Provider, ZoneName: attempt.ZoneName, Operation: attempt.Operation,
		Applied: true, Supported: true, Status: "applied",
		Message: "verified DNSSEC provider state retained", At: attempt.FinishedAt,
	}
}

func dnssecProviderStatusFromProjection(provider string, status models.DNSSECZoneStatus) dns.DNSSECProviderStatus {
	return dns.DNSSECProviderStatus{
		Provider: provider, ZoneName: status.ZoneName, Supported: status.ProviderSupported,
		Enabled: status.Enabled, Signed: status.Signed, Status: status.ProviderStatus,
		At: status.LastValidatedAt,
	}
}
