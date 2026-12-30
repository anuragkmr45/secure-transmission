package store

import (
	"context"
	"strings"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/models"
)

func (s *SeedStore) GetDNSSECPolicy(ctx context.Context, zoneID string) (models.DNSSECPolicy, error) {
	if err := ctx.Err(); err != nil {
		return models.DNSSECPolicy{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, policy := range s.dnssecPolicies {
		if policy.ZoneID == zoneID {
			return cloneDNSSECPolicy(policy), nil
		}
	}
	zone, ok := s.zoneByIDLocked(zoneID)
	if !ok {
		return models.DNSSECPolicy{}, ErrNotFound
	}
	return defaultDNSSECPolicy(zone), nil
}

func (s *SeedStore) SaveDNSSECPolicy(ctx context.Context, input DNSSECPolicySet, event audit.Event) (models.DNSSECPolicy, error) {
	if err := ctx.Err(); err != nil {
		return models.DNSSECPolicy{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	zone, ok := s.zoneByIDLocked(input.ZoneID)
	if !ok {
		return models.DNSSECPolicy{}, ErrNotFound
	}
	policy := models.DNSSECPolicy{
		ID:             nextID("dnssec-policy", len(s.dnssecPolicies)+1),
		ZoneID:         zone.ID,
		ZoneName:       firstNonEmptyStore(input.ZoneName, zone.Name),
		Enabled:        input.Enabled,
		Mode:           firstNonEmptyStore(input.Mode, "planned"),
		Algorithm:      firstNonEmptyStore(input.Algorithm, "ecdsa256"),
		KSKAlgorithm:   input.KSKAlgorithm,
		ZSKAlgorithm:   input.ZSKAlgorithm,
		NSECMode:       firstNonEmptyStore(input.NSECMode, "nsec"),
		Status:         firstNonEmptyStore(input.Status, "planned"),
		ProviderStatus: input.ProviderStatus,
		Warnings:       append([]string(nil), input.Warnings...),
		CreatedAt:      nowString(),
		UpdatedAt:      nowString(),
	}
	for i := range s.dnssecPolicies {
		if s.dnssecPolicies[i].ZoneID == zone.ID {
			before := cloneDNSSECPolicy(s.dnssecPolicies[i])
			policy.ID = s.dnssecPolicies[i].ID
			policy.CreatedAt = s.dnssecPolicies[i].CreatedAt
			s.dnssecPolicies[i] = policy
			event.ObjectID = policy.ID
			event.BeforeValue = before
			event.AfterValue = policy
			s.appendAuditLocked(event)
			return cloneDNSSECPolicy(policy), nil
		}
	}
	s.dnssecPolicies = append(s.dnssecPolicies, policy)
	event.ObjectID = policy.ID
	event.AfterValue = policy
	s.appendAuditLocked(event)
	return cloneDNSSECPolicy(policy), nil
}

func (s *SeedStore) GetDNSSECZoneStatus(ctx context.Context, zoneID string) (models.DNSSECZoneStatus, error) {
	if err := ctx.Err(); err != nil {
		return models.DNSSECZoneStatus{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, status := range s.dnssecStatuses {
		if status.ZoneID == zoneID {
			return cloneDNSSECStatus(status), nil
		}
	}
	zone, ok := s.zoneByIDLocked(zoneID)
	if !ok {
		return models.DNSSECZoneStatus{}, ErrNotFound
	}
	return defaultDNSSECStatus(zone), nil
}

func (s *SeedStore) ListDNSSECZoneStatus(ctx context.Context) ([]models.DNSSECZoneStatus, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]models.DNSSECZoneStatus, 0, len(s.dnssecStatuses))
	for _, status := range s.dnssecStatuses {
		out = append(out, cloneDNSSECStatus(status))
	}
	return out, nil
}

func (s *SeedStore) SaveDNSSECZoneStatus(ctx context.Context, input models.DNSSECZoneStatus, event audit.Event) (models.DNSSECZoneStatus, error) {
	if err := ctx.Err(); err != nil {
		return models.DNSSECZoneStatus{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	zone, ok := s.zoneByIDLocked(input.ZoneID)
	if !ok {
		return models.DNSSECZoneStatus{}, ErrNotFound
	}
	status := input
	status.ZoneID = zone.ID
	status.ZoneName = firstNonEmptyStore(status.ZoneName, zone.Name)
	status.ProviderStatus = firstNonEmptyStore(status.ProviderStatus, "unknown")
	status.ValidationStatus = firstNonEmptyStore(status.ValidationStatus, "not_validated")
	status.Warnings = append([]string(nil), status.Warnings...)
	status.UpdatedAt = nowString()
	for i := range s.dnssecStatuses {
		if s.dnssecStatuses[i].ZoneID == zone.ID {
			before := cloneDNSSECStatus(s.dnssecStatuses[i])
			s.dnssecStatuses[i] = status
			event.ObjectID = zone.ID
			event.BeforeValue = before
			event.AfterValue = status
			s.appendAuditLocked(event)
			return cloneDNSSECStatus(status), nil
		}
	}
	s.dnssecStatuses = append(s.dnssecStatuses, status)
	event.ObjectID = zone.ID
	event.AfterValue = status
	s.appendAuditLocked(event)
	return cloneDNSSECStatus(status), nil
}

func (s *SeedStore) ListDNSSECKeys(ctx context.Context, zoneID string) ([]models.DNSSECKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.zoneExistsLocked(zoneID) {
		return nil, ErrNotFound
	}
	out := []models.DNSSECKey{}
	for _, key := range s.dnssecKeys {
		if key.ZoneID == zoneID {
			out = append(out, key)
		}
	}
	return out, nil
}

func (s *SeedStore) ReplaceDNSSECKeys(ctx context.Context, zoneID string, keys []models.DNSSECKey, event audit.Event) ([]models.DNSSECKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.zoneExistsLocked(zoneID) {
		return nil, ErrNotFound
	}
	filtered := s.dnssecKeys[:0]
	for _, key := range s.dnssecKeys {
		if key.ZoneID != zoneID {
			filtered = append(filtered, key)
		}
	}
	s.dnssecKeys = filtered
	now := nowString()
	out := make([]models.DNSSECKey, 0, len(keys))
	for _, key := range keys {
		key.ID = firstNonEmptyStore(key.ID, nextID("dnssec-key", len(s.dnssecKeys)+1))
		key.ZoneID = zoneID
		key.Status = firstNonEmptyStore(key.Status, "active")
		key.CreatedAt = firstNonEmptyStore(key.CreatedAt, now)
		s.dnssecKeys = append(s.dnssecKeys, key)
		out = append(out, key)
	}
	event.ObjectID = zoneID
	event.AfterValue = out
	s.appendAuditLocked(event)
	return out, nil
}

func (s *SeedStore) GetTrustAnchor(ctx context.Context, zoneID string) (models.TrustAnchor, error) {
	if err := ctx.Err(); err != nil {
		return models.TrustAnchor{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, anchor := range s.trustAnchors {
		if anchor.ZoneID == zoneID {
			return anchor, nil
		}
	}
	return models.TrustAnchor{}, ErrNotFound
}

func (s *SeedStore) SaveTrustAnchor(ctx context.Context, input models.TrustAnchor, event audit.Event) (models.TrustAnchor, error) {
	if err := ctx.Err(); err != nil {
		return models.TrustAnchor{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	zone, ok := s.zoneByIDLocked(input.ZoneID)
	if !ok {
		return models.TrustAnchor{}, ErrNotFound
	}
	anchor := input
	anchor.ID = firstNonEmptyStore(anchor.ID, nextID("trust-anchor", len(s.trustAnchors)+1))
	anchor.ZoneID = zone.ID
	anchor.ZoneName = firstNonEmptyStore(anchor.ZoneName, zone.Name)
	anchor.Name = firstNonEmptyStore(anchor.Name, zone.Name+".")
	anchor.Type = strings.ToUpper(firstNonEmptyStore(anchor.Type, "DS"))
	anchor.Status = firstNonEmptyStore(anchor.Status, "published")
	anchor.UpdatedAt = nowString()
	if anchor.CreatedAt == "" {
		anchor.CreatedAt = anchor.UpdatedAt
	}
	for i := range s.trustAnchors {
		if s.trustAnchors[i].ZoneID == zone.ID {
			before := s.trustAnchors[i]
			anchor.ID = s.trustAnchors[i].ID
			anchor.CreatedAt = s.trustAnchors[i].CreatedAt
			s.trustAnchors[i] = anchor
			event.ObjectID = anchor.ID
			event.BeforeValue = before
			event.AfterValue = anchor
			s.appendAuditLocked(event)
			return anchor, nil
		}
	}
	s.trustAnchors = append(s.trustAnchors, anchor)
	event.ObjectID = anchor.ID
	event.AfterValue = anchor
	s.appendAuditLocked(event)
	return anchor, nil
}

func (s *SeedStore) zoneByIDLocked(zoneID string) (models.Zone, bool) {
	for _, zone := range s.zones {
		if zone.ID == zoneID {
			return zone, true
		}
	}
	return models.Zone{}, false
}

func cloneDNSSECPolicy(policy models.DNSSECPolicy) models.DNSSECPolicy {
	policy.Warnings = append([]string(nil), policy.Warnings...)
	return policy
}

func cloneDNSSECStatus(status models.DNSSECZoneStatus) models.DNSSECZoneStatus {
	status.Warnings = append([]string(nil), status.Warnings...)
	return status
}

func defaultDNSSECPolicy(zone models.Zone) models.DNSSECPolicy {
	now := nowString()
	return models.DNSSECPolicy{
		ID:        "dnssec-policy-" + zone.ID,
		ZoneID:    zone.ID,
		ZoneName:  zone.Name,
		Enabled:   false,
		Mode:      "planned",
		Algorithm: "ecdsa256",
		NSECMode:  "nsec",
		Status:    "disabled",
		Warnings:  []string{"DNSSEC is disabled by default until HEXDNS_DNSSEC_ENABLED=true and provider support are configured"},
		CreatedAt: now,
		UpdatedAt: now,
	}
}

func defaultDNSSECStatus(zone models.Zone) models.DNSSECZoneStatus {
	return models.DNSSECZoneStatus{
		ZoneID:            zone.ID,
		ZoneName:          zone.Name,
		Enabled:           false,
		Signed:            false,
		ProviderSupported: false,
		ProviderStatus:    "not_checked",
		ValidationStatus:  "not_validated",
		Warnings:          []string{"DNSSEC has not been enabled or validated for this zone"},
		UpdatedAt:         nowString(),
	}
}

func firstNonEmptyStore(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}
