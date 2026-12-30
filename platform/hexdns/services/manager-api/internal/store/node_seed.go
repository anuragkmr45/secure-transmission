package store

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/models"
)

func (s *SeedStore) CreateNodeEnrollmentToken(ctx context.Context, input NodeEnrollmentTokenCreate, event audit.Event) (models.NodeEnrollmentToken, error) {
	if err := ctx.Err(); err != nil {
		return models.NodeEnrollmentToken{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := nowString()
	token := models.NodeEnrollmentToken{
		ID:           nextID("net", len(s.nodeEnrollmentTokens)+1),
		TokenPrefix:  input.TokenPrefix,
		AllowedRoles: append([]models.NodeRole(nil), input.AllowedRoles...),
		AllowedSite:  strings.TrimSpace(input.AllowedSite),
		CreatedBy:    input.CreatedBy,
		CreatedAt:    now,
	}
	if input.ExpiresAt != nil {
		token.ExpiresAt = input.ExpiresAt.UTC().Format(time.RFC3339Nano)
	}
	s.nodeEnrollmentTokens = append(s.nodeEnrollmentTokens, token)
	s.nodeEnrollmentHashes[token.ID] = input.TokenHash
	event.ObjectID = token.ID
	event.AfterValue = token
	s.appendAuditLocked(event)
	return token, nil
}

func (s *SeedStore) AllocateNodeDesiredStateGeneration(ctx context.Context, nodeID string) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.nodeByIDLocked(nodeID); !ok {
		return 0, ErrNotFound
	}
	current := s.desiredStateGenerations[nodeID]
	for _, desired := range s.nodeDesiredStates {
		if desired.NodeID == nodeID && desired.Generation > current {
			current = desired.Generation
		}
	}
	for _, delivery := range s.nodeDesiredStateDeliveries {
		if delivery.NodeID == nodeID && delivery.Generation > current {
			current = delivery.Generation
		}
	}
	if current == math.MaxInt64 {
		return 0, ErrConflict
	}
	current++
	s.desiredStateGenerations[nodeID] = current
	return current, nil
}

func (s *SeedStore) AllocateNodeDesiredStateZoneDeliveryFences(ctx context.Context, nodeID string, requests []NodeDesiredStateZoneDeliveryFenceRequest, notBefore time.Time, expiresAt time.Time) ([]models.DesiredStateZoneDeliveryFence, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	normalized, err := normalizeNodeDesiredStateZoneDeliveryFenceRequests(requests, notBefore, expiresAt)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	node, ok := s.nodeByIDLocked(nodeID)
	if !ok {
		return nil, ErrNotFound
	}
	if !nodeHasRole(node.Roles, models.NodeRoleAuthPrimary) {
		return nil, zoneDeliveryFenceError(ErrZoneDeliveryFenceNodeRole)
	}
	updates := make(map[string]seedZoneDeliveryFenceSequence, len(normalized))
	for _, request := range normalized {
		current, stateErr := s.zoneDesiredStateLocked(request.ZoneID)
		if stateErr != nil {
			return nil, stateErr
		}
		if !current.Managed || current.ZoneGeneration <= 0 || current.ZoneName != request.ZoneName ||
			current.ZoneGeneration != request.ZoneGeneration || current.DesiredZoneHash != request.DesiredZoneHash {
			return nil, zoneDeliveryFenceError(ErrZoneDeliveryFenceStale)
		}
		sequence, exists := s.zoneDeliveryFenceSequences[request.ZoneID]
		if !exists {
			sequence = seedZoneDeliveryFenceSequence{
				ZoneID: request.ZoneID, AssignedNodeID: nodeID,
				ZoneEpoch: 1, RecoveryEpoch: 1,
			}
		}
		if sequence.AssignedNodeID != nodeID {
			if !notBefore.After(sequence.LeaseExpiresAt) {
				return nil, zoneDeliveryFenceError(ErrZoneDeliveryFenceOwnership)
			}
			if sequence.ZoneEpoch == math.MaxInt64 || sequence.RecoveryEpoch == math.MaxInt64 {
				return nil, ErrConflict
			}
			sequence.AssignedNodeID = nodeID
			sequence.ZoneEpoch++
			sequence.RecoveryEpoch++
		} else if exists && notBefore.After(sequence.LeaseExpiresAt) {
			if sequence.RecoveryEpoch == math.MaxInt64 {
				return nil, ErrConflict
			}
			sequence.RecoveryEpoch++
		}
		if sequence.LastFencingToken == math.MaxInt64 {
			return nil, ErrConflict
		}
		sequence.LastFencingToken++
		if expiresAt.After(sequence.LeaseExpiresAt) {
			sequence.LeaseExpiresAt = expiresAt
		}
		updates[request.ZoneID] = sequence
	}
	if s.zoneDeliveryFenceSequences == nil {
		s.zoneDeliveryFenceSequences = map[string]seedZoneDeliveryFenceSequence{}
	}
	out := make([]models.DesiredStateZoneDeliveryFence, 0, len(normalized))
	for _, request := range normalized {
		sequence := updates[request.ZoneID]
		s.zoneDeliveryFenceSequences[request.ZoneID] = sequence
		out = append(out, desiredStateZoneDeliveryFence(request, sequence, notBefore, expiresAt))
	}
	return out, nil
}

func (s *SeedStore) ListNodeEnrollmentTokens(ctx context.Context) ([]models.NodeEnrollmentToken, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]models.NodeEnrollmentToken, len(s.nodeEnrollmentTokens))
	copy(out, s.nodeEnrollmentTokens)
	return out, nil
}

func (s *SeedStore) RevokeNodeEnrollmentToken(ctx context.Context, id string, event audit.Event) (models.NodeEnrollmentToken, error) {
	if err := ctx.Err(); err != nil {
		return models.NodeEnrollmentToken{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.nodeEnrollmentTokens {
		if s.nodeEnrollmentTokens[i].ID != id {
			continue
		}
		if s.nodeEnrollmentTokens[i].RevokedAt == "" {
			s.nodeEnrollmentTokens[i].RevokedAt = nowString()
		}
		event.ObjectID = id
		event.AfterValue = s.nodeEnrollmentTokens[i]
		s.appendAuditLocked(event)
		return s.nodeEnrollmentTokens[i], nil
	}
	return models.NodeEnrollmentToken{}, ErrNotFound
}

func (s *SeedStore) EnrollNode(ctx context.Context, input NodeEnroll, event audit.Event) (models.Node, NodeCredential, error) {
	if err := ctx.Err(); err != nil {
		return models.Node{}, NodeCredential{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	tokenIndex := -1
	for i, token := range s.nodeEnrollmentTokens {
		if s.nodeEnrollmentHashes[token.ID] != input.TokenHash {
			continue
		}
		if token.UsedAt != "" || token.RevokedAt != "" || expiredString(token.ExpiresAt, now) {
			return models.Node{}, NodeCredential{}, ErrConflict
		}
		tokenIndex = i
		break
	}
	if tokenIndex < 0 {
		return models.Node{}, NodeCredential{}, ErrNotFound
	}
	token := s.nodeEnrollmentTokens[tokenIndex]
	roles := input.Roles
	if len(roles) == 0 {
		roles = token.AllowedRoles
	}
	if len(token.AllowedRoles) > 0 && !nodeRolesAllowed(roles, token.AllowedRoles) {
		return models.Node{}, NodeCredential{}, ErrConflict
	}
	site := strings.TrimSpace(input.Site)
	if site == "" {
		site = token.AllowedSite
	}
	if token.AllowedSite != "" && !strings.EqualFold(site, token.AllowedSite) {
		return models.Node{}, NodeCredential{}, ErrConflict
	}
	for _, existing := range s.nodes {
		if strings.EqualFold(existing.Hostname, input.Hostname) {
			return models.Node{}, NodeCredential{}, ErrDuplicate
		}
	}
	nowText := now.Format(time.RFC3339Nano)
	node := models.Node{
		ID:              nextID("node", len(s.nodes)+1),
		Hostname:        strings.TrimSpace(input.Hostname),
		Site:            site,
		ManagementIP:    strings.TrimSpace(input.ManagementIP),
		Roles:           append([]models.NodeRole(nil), roles...),
		Capabilities:    append([]string(nil), input.Capabilities...),
		Status:          models.NodeStatusHealthy,
		AgentVersion:    strings.TrimSpace(input.AgentVersion),
		LastHeartbeatAt: nowText,
		CertFingerprint: strings.TrimSpace(input.CertFingerprint),
		CertSubject:     strings.TrimSpace(input.CertSubject),
		CreatedAt:       nowText,
		UpdatedAt:       nowText,
	}
	credential := NodeCredential{
		ID:          nextID("ncred", len(s.nodeCredentials)+1),
		NodeID:      node.ID,
		TokenPrefix: input.CredentialPrefix,
		TokenHash:   input.CredentialHash,
		Node:        node,
		CreatedAt:   nowText,
	}
	if input.CredentialExpiresAt != nil {
		credential.ExpiresAt = input.CredentialExpiresAt.UTC().Format(time.RFC3339Nano)
		node.CredentialExpiresAt = credential.ExpiresAt
	}
	if input.CertExpiresAt != nil {
		node.CertExpiresAt = input.CertExpiresAt.UTC().Format(time.RFC3339Nano)
	}
	s.nodeEnrollmentTokens[tokenIndex].UsedAt = nowText
	s.nodes = append(s.nodes, node)
	s.nodeCredentials = append(s.nodeCredentials, credential)
	event.ObjectID = node.ID
	event.AfterValue = node
	s.appendAuditLocked(event)
	return cloneNode(node), safeNodeCredential(credential), nil
}

func (s *SeedStore) GetNodeCredentialByHash(ctx context.Context, tokenHash string) (NodeCredential, error) {
	if err := ctx.Err(); err != nil {
		return NodeCredential{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now().UTC()
	for _, credential := range s.nodeCredentials {
		if credential.TokenHash != tokenHash || credential.RevokedAt != "" || nodeCredentialExpiredString(credential.ExpiresAt, now) {
			continue
		}
		node, ok := s.nodeByIDLocked(credential.NodeID)
		if !ok || node.Status == models.NodeStatusDisabled {
			return NodeCredential{}, ErrNotFound
		}
		credential.Node = node
		return credential, nil
	}
	return NodeCredential{}, ErrNotFound
}

func (s *SeedStore) RotateNodeCredential(ctx context.Context, input NodeCredentialRotate, event audit.Event) (NodeCredential, error) {
	if err := ctx.Err(); err != nil {
		return NodeCredential{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	nodeIndex := -1
	for i, node := range s.nodes {
		if node.ID == input.NodeID {
			nodeIndex = i
			break
		}
	}
	if nodeIndex < 0 || s.nodes[nodeIndex].Status == models.NodeStatusDisabled {
		return NodeCredential{}, ErrNotFound
	}
	currentIndex := -1
	for i, credential := range s.nodeCredentials {
		if credential.ID != input.CurrentCredentialID || credential.NodeID != input.NodeID || credential.RevokedAt != "" || nodeCredentialExpiredString(credential.ExpiresAt, now) {
			continue
		}
		currentIndex = i
		break
	}
	if currentIndex < 0 {
		return NodeCredential{}, ErrNotFound
	}
	for _, existing := range s.nodeCredentials {
		if existing.TokenHash == input.CredentialHash {
			return NodeCredential{}, ErrDuplicate
		}
	}
	nowText := now.Format(time.RFC3339Nano)
	previousExpiresAt := input.PreviousExpiresAt.UTC().Format(time.RFC3339Nano)
	if currentExpiry, err := time.Parse(time.RFC3339Nano, s.nodeCredentials[currentIndex].ExpiresAt); s.nodeCredentials[currentIndex].ExpiresAt == "" || err != nil || currentExpiry.After(input.PreviousExpiresAt) {
		s.nodeCredentials[currentIndex].ExpiresAt = previousExpiresAt
	}
	node := s.nodes[nodeIndex]
	credential := NodeCredential{
		ID:          nextID("ncred", len(s.nodeCredentials)+1),
		NodeID:      node.ID,
		TokenPrefix: input.CredentialPrefix,
		TokenHash:   input.CredentialHash,
		Node:        node,
		CreatedAt:   nowText,
	}
	if input.CredentialExpiresAt != nil {
		credential.ExpiresAt = input.CredentialExpiresAt.UTC().Format(time.RFC3339Nano)
		node.CredentialExpiresAt = credential.ExpiresAt
	}
	node.UpdatedAt = nowText
	credential.Node = node
	s.nodes[nodeIndex] = node
	s.nodeCredentials = append(s.nodeCredentials, credential)
	event.ObjectID = node.ID
	event.AfterValue = map[string]any{
		"nodeId":                      node.ID,
		"credentialPrefix":            credential.TokenPrefix,
		"credentialExpiresAt":         credential.ExpiresAt,
		"previousCredentialId":        input.CurrentCredentialID,
		"previousCredentialExpiresAt": s.nodeCredentials[currentIndex].ExpiresAt,
	}
	s.appendAuditLocked(event)
	return safeNodeCredential(credential), nil
}

func nodeCredentialExpiredString(value string, now time.Time) bool {
	if value == "" {
		return false
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || expiresAt.UTC().Format(time.RFC3339Nano) != value {
		return true
	}
	return now.After(expiresAt)
}

func (s *SeedStore) GetNodeByCertificateFingerprint(ctx context.Context, fingerprint string) (models.Node, error) {
	if err := ctx.Err(); err != nil {
		return models.Node{}, err
	}
	if !validCanonicalNodeCertificateFingerprint(fingerprint) {
		return models.Node{}, ErrNotFound
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now().UTC()
	for _, node := range s.nodes {
		if node.CertFingerprint != "" && node.CertFingerprint == fingerprint && node.Status != models.NodeStatusDisabled && activeNodeCertificateNotExpired(node, now) {
			return cloneNode(node), nil
		}
	}
	for _, overlap := range s.nodeCertificateOverlaps {
		if overlap.Fingerprint != fingerprint || overlap.RevokedAt != nil || !overlap.ValidUntil.After(now) {
			continue
		}
		node, ok := s.nodeByIDLocked(overlap.NodeID)
		if ok && node.Status != models.NodeStatusDisabled {
			return cloneNode(node), nil
		}
	}
	return models.Node{}, ErrNotFound
}

// activeNodeCertificateNotExpired keeps certificate authentication fail-closed
// once Manager has recorded an expiry. Empty legacy metadata remains compatible;
// malformed populated metadata is rejected rather than treated as valid.
func activeNodeCertificateNotExpired(node models.Node, now time.Time) bool {
	if strings.TrimSpace(node.CertExpiresAt) == "" {
		return true
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, node.CertExpiresAt)
	if err != nil || expiresAt.UTC().Format(time.RFC3339Nano) != node.CertExpiresAt {
		return false
	}
	return expiresAt.After(now)
}

func (s *SeedStore) ListNodes(ctx context.Context) ([]models.Node, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneNodes(s.nodes), nil
}

func (s *SeedStore) GetNode(ctx context.Context, id string) (models.Node, error) {
	if err := ctx.Err(); err != nil {
		return models.Node{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	node, ok := s.nodeByIDLocked(id)
	if !ok {
		return models.Node{}, ErrNotFound
	}
	return cloneNode(node), nil
}

func (s *SeedStore) UpdateNode(ctx context.Context, id string, input NodeUpdate, event audit.Event) (models.Node, error) {
	if err := ctx.Err(); err != nil {
		return models.Node{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.nodes {
		if s.nodes[i].ID != id {
			continue
		}
		before := cloneNode(s.nodes[i])
		if input.Hostname != nil {
			s.nodes[i].Hostname = strings.TrimSpace(*input.Hostname)
		}
		if input.Site != nil {
			s.nodes[i].Site = strings.TrimSpace(*input.Site)
		}
		if input.ManagementIP != nil {
			s.nodes[i].ManagementIP = strings.TrimSpace(*input.ManagementIP)
		}
		if input.Roles != nil {
			s.nodes[i].Roles = append([]models.NodeRole(nil), (*input.Roles)...)
		}
		if input.Status != nil {
			s.nodes[i].Status = *input.Status
		}
		s.nodes[i].UpdatedAt = nowString()
		event.ObjectID = id
		event.BeforeValue = before
		event.AfterValue = s.nodes[i]
		s.appendAuditLocked(event)
		return cloneNode(s.nodes[i]), nil
	}
	return models.Node{}, ErrNotFound
}

func (s *SeedStore) DisableNode(ctx context.Context, id string, event audit.Event) (models.Node, error) {
	status := models.NodeStatusDisabled
	return s.UpdateNode(ctx, id, NodeUpdate{Status: &status}, event)
}

func (s *SeedStore) UpdateNodeCertificate(ctx context.Context, nodeID string, input NodeCertificateUpdate, event audit.Event) (models.Node, error) {
	if err := ctx.Err(); err != nil {
		return models.Node{}, err
	}
	if !validCanonicalNodeCertificateFingerprint(input.Fingerprint) {
		return models.Node{}, ErrConflict
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.nodes {
		if s.nodes[i].ID != nodeID {
			continue
		}
		now := time.Now().UTC()
		activeOverlaps := s.nodeCertificateOverlaps[:0]
		for _, overlap := range s.nodeCertificateOverlaps {
			if overlap.NodeID != nodeID || (overlap.RevokedAt == nil && overlap.ValidUntil.After(now)) {
				activeOverlaps = append(activeOverlaps, overlap)
			}
		}
		s.nodeCertificateOverlaps = activeOverlaps
		before := cloneNode(s.nodes[i])
		if before.CertFingerprint != "" && input.OverlapUntil != nil && input.OverlapUntil.After(now) {
			if !validCanonicalNodeCertificateFingerprint(before.CertFingerprint) {
				return models.Node{}, ErrConflict
			}
			s.nodeCertificateOverlaps = append(s.nodeCertificateOverlaps, nodeCertificateOverlap{
				NodeID:      nodeID,
				Fingerprint: before.CertFingerprint,
				ValidUntil:  input.OverlapUntil.UTC(),
			})
		}
		s.nodes[i].CertFingerprint = strings.TrimSpace(input.Fingerprint)
		s.nodes[i].CertSubject = strings.TrimSpace(input.Subject)
		if input.ExpiresAt != nil {
			s.nodes[i].CertExpiresAt = input.ExpiresAt.UTC().Format(time.RFC3339Nano)
		}
		s.nodes[i].UpdatedAt = nowString()
		event.ObjectID = nodeID
		event.BeforeValue = before
		event.AfterValue = s.nodes[i]
		s.appendAuditLocked(event)
		return cloneNode(s.nodes[i]), nil
	}
	return models.Node{}, ErrNotFound
}

func (s *SeedStore) RevokeNodeCertificateOverlap(ctx context.Context, nodeID string, fingerprint string, event audit.Event) (models.Node, error) {
	if err := ctx.Err(); err != nil {
		return models.Node{}, err
	}
	if !validCanonicalNodeCertificateFingerprint(fingerprint) {
		return models.Node{}, ErrConflict
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	nodeIndex := -1
	for i := range s.nodes {
		if s.nodes[i].ID == nodeID {
			nodeIndex = i
			break
		}
	}
	if nodeIndex < 0 {
		return models.Node{}, ErrNotFound
	}
	if s.nodes[nodeIndex].CertFingerprint == fingerprint {
		return models.Node{}, ErrConflict
	}
	now := time.Now().UTC()
	var revoked bool
	var validUntil time.Time
	for i := range s.nodeCertificateOverlaps {
		overlap := &s.nodeCertificateOverlaps[i]
		if overlap.NodeID != nodeID || overlap.Fingerprint != fingerprint || overlap.RevokedAt != nil || !overlap.ValidUntil.After(now) {
			continue
		}
		revokedAt := now
		overlap.RevokedAt = &revokedAt
		validUntil = overlap.ValidUntil
		revoked = true
	}
	if !revoked {
		return models.Node{}, ErrNotFound
	}
	event.ObjectID = nodeID
	event.BeforeValue = map[string]any{"fingerprintPrefix": nodeCertificateFingerprintAuditPrefix(fingerprint), "validUntil": validUntil.UTC().Format(time.RFC3339Nano)}
	event.AfterValue = map[string]any{"fingerprintPrefix": nodeCertificateFingerprintAuditPrefix(fingerprint), "revokedAt": now.Format(time.RFC3339Nano)}
	s.appendAuditLocked(event)
	return cloneNode(s.nodes[nodeIndex]), nil
}

func (s *SeedStore) ListNodeCertificateOverlaps(ctx context.Context, nodeID string) ([]models.NodeCertificateOverlap, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.nodeByIDLocked(nodeID); !ok {
		return nil, ErrNotFound
	}
	now := time.Now().UTC()
	out := []models.NodeCertificateOverlap{}
	for _, overlap := range s.nodeCertificateOverlaps {
		if overlap.NodeID != nodeID || overlap.RevokedAt != nil || !overlap.ValidUntil.After(now) {
			continue
		}
		if !validCanonicalNodeCertificateFingerprint(overlap.Fingerprint) {
			continue
		}
		out = append(out, models.NodeCertificateOverlap{
			NodeID:      overlap.NodeID,
			Fingerprint: overlap.Fingerprint,
			ValidUntil:  overlap.ValidUntil.UTC().Format(time.RFC3339Nano),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ValidUntil == out[j].ValidUntil {
			return out[i].Fingerprint < out[j].Fingerprint
		}
		return out[i].ValidUntil < out[j].ValidUntil
	})
	return out, nil
}

func nodeCertificateFingerprintAuditPrefix(fingerprint string) string {
	const prefixLength = 12
	if len(fingerprint) < prefixLength || !validCanonicalNodeCertificateFingerprint(fingerprint) {
		return "[redacted]"
	}
	return fingerprint[:prefixLength]
}

func (s *SeedStore) PurgeExpiredNodeCertificateOverlaps(ctx context.Context) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	activeOverlaps := s.nodeCertificateOverlaps[:0]
	var purged int64
	for _, overlap := range s.nodeCertificateOverlaps {
		if overlap.RevokedAt != nil || !overlap.ValidUntil.After(now) {
			purged++
			continue
		}
		activeOverlaps = append(activeOverlaps, overlap)
	}
	s.nodeCertificateOverlaps = activeOverlaps
	return purged, nil
}

func (s *SeedStore) SetNodeDesiredState(ctx context.Context, nodeID string, input NodeDesiredStateSet, event audit.Event) (models.NodeDesiredState, error) {
	if err := ctx.Err(); err != nil {
		return models.NodeDesiredState{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	node, ok := s.nodeByIDLocked(nodeID)
	if !ok {
		return models.NodeDesiredState{}, ErrNotFound
	}
	if input.Generation <= 0 || strings.TrimSpace(input.Nonce) == "" {
		return models.NodeDesiredState{}, ErrConflict
	}
	if input.ConfigVersion != "" && !validNodeConfigVersion(input.ConfigVersion) {
		return models.NodeDesiredState{}, ErrConflict
	}
	if input.NotBefore == "" {
		input.NotBefore = input.IssuedAt
	} else if input.NotBefore != input.IssuedAt {
		return models.NodeDesiredState{}, ErrConflict
	}
	if err := validateNodeDesiredStateEnvelopeForStorage(input); err != nil {
		return models.NodeDesiredState{}, err
	}
	if len(input.ZoneDeliveryFences) > 0 && len(input.ZoneEpochs) == 0 {
		input.ZoneEpochs = normalizeNodeDesiredStateZoneEpochsFromFences(input.ZoneDeliveryFences)
	}
	if len(input.ZoneDeliveryFences) > 0 && len(input.RecoveryEpochs) == 0 {
		input.RecoveryEpochs = normalizeNodeDesiredStateRecoveryEpochsFromFences(input.ZoneDeliveryFences)
	}
	if len(input.ZoneDeliveryFences) > 0 && len(input.FencingTokens) == 0 {
		input.FencingTokens = normalizeNodeDesiredStateFencingTokensFromFences(input.ZoneDeliveryFences)
	}
	if len(input.ZoneRecordSets) > 0 && len(input.ZoneDigests) == 0 {
		input.ZoneDigests = normalizeNodeDesiredStateZoneDigestsFromRecordSets(input.ZoneRecordSets)
	}
	if len(input.ZoneRecordSets) > 0 && len(input.RecordSetDigests) == 0 {
		input.RecordSetDigests = normalizeNodeDesiredStateRecordSetDigestsFromRecordSets(input.ZoneRecordSets)
	}
	if err := validateNodeDesiredStateZoneDeliveryFencesForStorage(input); err != nil {
		return models.NodeDesiredState{}, fmt.Errorf("validate node desired-state zone delivery fences: %w", err)
	}
	if err := validateNodeDesiredStateZoneRecordSetsForStorage(input); err != nil {
		return models.NodeDesiredState{}, fmt.Errorf("validate node desired-state zone record sets: %w", err)
	}
	if err := validateNodeDesiredStateSignedPayloadForStorage(nodeID, input); err != nil {
		return models.NodeDesiredState{}, err
	}
	if len(input.ZoneDeliveryFences) > 0 && !nodeHasRole(node.Roles, models.NodeRoleAuthPrimary) {
		return models.NodeDesiredState{}, zoneDeliveryFenceError(ErrZoneDeliveryFenceNodeRole)
	}
	for _, fence := range input.ZoneDeliveryFences {
		current, err := s.zoneDesiredStateLocked(fence.ZoneID)
		if err != nil {
			return models.NodeDesiredState{}, err
		}
		if !current.Managed || current.ZoneName != fence.ZoneName || current.ZoneGeneration != fence.ZoneGeneration || current.DesiredZoneHash != fence.DesiredZoneHash {
			return models.NodeDesiredState{}, zoneDeliveryFenceError(ErrZoneDeliveryFenceStale)
		}
		sequence, ok := s.zoneDeliveryFenceSequences[fence.ZoneID]
		if !ok || sequence.AssignedNodeID != nodeID {
			return models.NodeDesiredState{}, zoneDeliveryFenceError(ErrZoneDeliveryFenceOwnership)
		}
		if sequence.ZoneEpoch != fence.ZoneEpoch || sequence.RecoveryEpoch != fence.RecoveryEpoch || sequence.LastFencingToken != fence.FencingToken {
			return models.NodeDesiredState{}, zoneDeliveryFenceError(ErrZoneDeliveryFenceStale)
		}
	}
	now := nowString()
	desired := models.NodeDesiredState{
		ID:                 nextID("nds", len(s.nodeDesiredStates)+1),
		NodeID:             nodeID,
		SchemaVersion:      input.SchemaVersion,
		ContractVersion:    input.ContractVersion,
		Environment:        input.Environment,
		ConfigVersion:      strings.TrimSpace(input.ConfigVersion),
		Generation:         input.Generation,
		Roles:              append([]models.NodeRole(nil), input.Roles...),
		Site:               strings.TrimSpace(input.Site),
		InternalZones:      append([]string(nil), input.InternalZones...),
		TrustedCIDRs:       append([]string(nil), input.TrustedCIDRs...),
		AuthServers:        append([]string(nil), input.AuthServers...),
		ResolverPool:       append([]string(nil), input.ResolverPool...),
		TrustAnchors:       append([]models.TrustAnchor(nil), input.TrustAnchors...),
		SecureDNSListeners: append([]models.SecureDNSListener(nil), input.SecureDNSListeners...),
		ActivationProbes:   cloneActivationProbes(input.ActivationProbes),
		ZoneEpochs:         append([]models.DesiredStateZoneEpoch(nil), input.ZoneEpochs...),
		RecoveryEpochs:     append([]models.DesiredStateRecoveryEpoch(nil), input.RecoveryEpochs...),
		FencingTokens:      append([]models.DesiredStateFencingToken(nil), input.FencingTokens...),
		ZoneDigests:        append([]models.DesiredStateZoneDigest(nil), input.ZoneDigests...),
		RecordSetDigests:   append([]models.DesiredStateRecordSetDigest(nil), input.RecordSetDigests...),
		ZoneDeliveryFences: append([]models.DesiredStateZoneDeliveryFence(nil), input.ZoneDeliveryFences...),
		ZoneRecordSets:     cloneNodeDesiredStateZones(input.ZoneRecordSets),
		ServicePorts:       cloneStringIntMap(input.ServicePorts),
		StrictAirgap:       input.StrictAirgap,
		RenderedConfig:     cloneStringMap(input.RenderedConfig),
		Checksum:           input.Checksum,
		IssuedAt:           input.IssuedAt,
		NotBefore:          input.NotBefore,
		ExpiresAt:          input.ExpiresAt,
		Nonce:              input.Nonce,
		SigningKeyID:       input.SigningKeyID,
		PayloadHash:        input.PayloadHash,
		Signature:          cloneDesiredStateSignature(input.Signature),
		CreatedBy:          input.CreatedBy,
		CreatedAt:          now,
		UpdatedAt:          now,
	}
	for _, current := range s.nodeDesiredStates {
		if current.NodeID == nodeID && desired.Generation <= current.Generation {
			return models.NodeDesiredState{}, ErrConflict
		}
	}
	if desired.Nonce != "" {
		for _, delivery := range s.nodeDesiredStateDeliveries {
			if delivery.NodeID == nodeID && delivery.DeliveryID == desired.Nonce {
				return models.NodeDesiredState{}, ErrConflict
			}
		}
		s.nodeDesiredStateDeliveries = append(s.nodeDesiredStateDeliveries, models.NodeDesiredStateDelivery{
			ID:            nextID("ndsd", len(s.nodeDesiredStateDeliveries)+1),
			NodeID:        nodeID,
			DeliveryID:    desired.Nonce,
			ConfigVersion: desired.ConfigVersion,
			Generation:    desired.Generation,
			PayloadHash:   desired.PayloadHash,
			DesiredState:  nodeDesiredStateSetDeliveryModel(nodeID, input),
			IssuedAt:      desired.IssuedAt,
			CreatedBy:     desired.CreatedBy,
			CreatedAt:     now,
		})
		createdAt := time.Now().UTC()
		s.nodeDesiredStateTasks = append(s.nodeDesiredStateTasks, seedNodeDesiredStateDeliveryTask{
			ID:          nextID("ndst", len(s.nodeDesiredStateTasks)+1),
			NodeID:      nodeID,
			DeliveryID:  desired.Nonce,
			Generation:  desired.Generation,
			Status:      NodeDesiredStateTaskPending,
			AvailableAt: createdAt,
			MaxAttempts: DefaultNodeDesiredStateDeliveryMaxAttempts,
			CreatedAt:   createdAt,
			UpdatedAt:   createdAt,
		})
		if len(desired.ZoneRecordSets) > 0 {
			s.supersedeOlderNodeDesiredStateDeliveryTasksLocked(nodeID, desired.Generation, createdAt)
		}
	}
	for i := range s.nodeDesiredStates {
		if s.nodeDesiredStates[i].NodeID == nodeID {
			desired.ID = s.nodeDesiredStates[i].ID
			desired.CreatedAt = s.nodeDesiredStates[i].CreatedAt
			s.nodeDesiredStates[i] = desired
			event.ObjectID = nodeID
			event.AfterValue = nodeDesiredStateAuditValue(desired)
			s.appendAuditLocked(event)
			return cloneDesiredState(desired), nil
		}
	}
	s.nodeDesiredStates = append(s.nodeDesiredStates, desired)
	event.ObjectID = nodeID
	event.AfterValue = nodeDesiredStateAuditValue(desired)
	s.appendAuditLocked(event)
	return cloneDesiredState(desired), nil
}

func (s *SeedStore) supersedeOlderNodeDesiredStateDeliveryTasksLocked(nodeID string, generation int64, now time.Time) {
	for i := range s.nodeDesiredStateTasks {
		task := &s.nodeDesiredStateTasks[i]
		if task.NodeID != nodeID || task.Generation >= generation {
			continue
		}
		if task.Status != NodeDesiredStateTaskPending && task.Status != NodeDesiredStateTaskRetryWait {
			continue
		}
		task.Status = NodeDesiredStateTaskSuperseded
		task.ClaimTokenHash = ""
		task.ClaimExpiresAt = time.Time{}
		task.SupersededAt = now
		task.LastErrorCode = "SUPERSEDED_BY_COMPLETE_ZONE_RECORD_SET_SNAPSHOT"
		task.UpdatedAt = now
	}
}

func (s *SeedStore) supersedeOlderPendingTasksCoveredByLatestZoneSnapshotLocked(nodeID string, now time.Time) {
	latestGeneration := int64(0)
	for _, task := range s.nodeDesiredStateTasks {
		if task.NodeID != nodeID || (task.Status != NodeDesiredStateTaskPending && task.Status != NodeDesiredStateTaskRetryWait) || task.AvailableAt.After(now) || task.AttemptCount >= task.MaxAttempts {
			continue
		}
		if !s.nodeDesiredStateDeliveryHasZoneRecordSetsLocked(nodeID, task.DeliveryID) {
			continue
		}
		if task.Generation > latestGeneration {
			latestGeneration = task.Generation
		}
	}
	if latestGeneration == 0 {
		return
	}
	s.supersedeOlderNodeDesiredStateDeliveryTasksLocked(nodeID, latestGeneration, now)
}

func (s *SeedStore) nodeDesiredStateDeliveryHasZoneRecordSetsLocked(nodeID string, deliveryID string) bool {
	for _, delivery := range s.nodeDesiredStateDeliveries {
		if delivery.NodeID == nodeID && delivery.DeliveryID == deliveryID {
			return len(delivery.DesiredState.ZoneRecordSets) > 0
		}
	}
	return false
}

func (s *SeedStore) ClaimNodeDesiredStateDelivery(ctx context.Context, nodeID string, now time.Time, leaseDuration time.Duration, event audit.Event) (NodeDesiredStateClaim, error) {
	if err := ctx.Err(); err != nil {
		return NodeDesiredStateClaim{}, err
	}
	if strings.TrimSpace(nodeID) == "" || leaseDuration <= 0 {
		return NodeDesiredStateClaim{}, ErrConflict
	}
	now = now.UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.nodeByIDLocked(nodeID); !ok {
		return NodeDesiredStateClaim{}, ErrNotFound
	}
	for i := range s.nodeDesiredStateTasks {
		task := &s.nodeDesiredStateTasks[i]
		if task.NodeID != nodeID || task.Status != NodeDesiredStateTaskClaimed || task.ClaimExpiresAt.After(now) {
			continue
		}
		task.ClaimTokenHash = ""
		task.ClaimExpiresAt = time.Time{}
		if task.AttemptCount >= task.MaxAttempts {
			task.Status = NodeDesiredStateTaskDeadLetter
			task.LastErrorCode = "DESIRED_STATE_CLAIM_EXPIRED_MAX_ATTEMPTS"
			task.DeadLetteredAt = now
		} else {
			task.Status = NodeDesiredStateTaskRetryWait
			task.LastErrorCode = "DESIRED_STATE_CLAIM_EXPIRED"
			task.AvailableAt = now.Add(nodeDesiredStateRetryBackoff(task.ID, task.AttemptCount))
		}
		task.UpdatedAt = now
	}
	s.supersedeOlderPendingTasksCoveredByLatestZoneSnapshotLocked(nodeID, now)

	candidate := -1
	for i := range s.nodeDesiredStateTasks {
		task := s.nodeDesiredStateTasks[i]
		if task.NodeID != nodeID || (task.Status != NodeDesiredStateTaskPending && task.Status != NodeDesiredStateTaskRetryWait) || task.AvailableAt.After(now) || task.AttemptCount >= task.MaxAttempts {
			continue
		}
		blocked := false
		for j := range s.nodeDesiredStateTasks {
			earlier := s.nodeDesiredStateTasks[j]
			if earlier.NodeID == nodeID && earlier.Generation < task.Generation && (earlier.Status == NodeDesiredStateTaskPending || earlier.Status == NodeDesiredStateTaskClaimed || earlier.Status == NodeDesiredStateTaskRetryWait) {
				blocked = true
				break
			}
		}
		if blocked {
			continue
		}
		if candidate < 0 || task.Generation < s.nodeDesiredStateTasks[candidate].Generation || (task.Generation == s.nodeDesiredStateTasks[candidate].Generation && task.CreatedAt.Before(s.nodeDesiredStateTasks[candidate].CreatedAt)) {
			candidate = i
		}
	}
	if candidate < 0 {
		return NodeDesiredStateClaim{}, ErrNotFound
	}
	task := &s.nodeDesiredStateTasks[candidate]
	queuedACMEIntents, err := s.markACMEDNS01ChallengeIntentsQueuedForDeliveryLocked(task.DeliveryID, task.Generation, now, event)
	if err != nil {
		return NodeDesiredStateClaim{}, err
	}
	rawToken, tokenHash, err := newNodeDesiredStateClaimToken()
	if err != nil {
		return NodeDesiredStateClaim{}, err
	}
	task.Status = NodeDesiredStateTaskClaimed
	task.AttemptCount++
	task.ClaimTokenHash = tokenHash
	task.ClaimExpiresAt = now.Add(leaseDuration)
	task.LastErrorCode = ""
	task.UpdatedAt = now

	var desired models.NodeDesiredState
	for _, delivery := range s.nodeDesiredStateDeliveries {
		if delivery.NodeID == nodeID && delivery.DeliveryID == task.DeliveryID {
			desired = cloneDesiredState(delivery.DesiredState)
			break
		}
	}
	if desired.Nonce == "" {
		return NodeDesiredStateClaim{}, ErrUnknownDelivery
	}
	event.ObjectID = nodeID
	event.AfterValue = map[string]any{
		"taskId": task.ID, "deliveryId": task.DeliveryID, "generation": task.Generation,
		"attempt": task.AttemptCount, "maxAttempts": task.MaxAttempts,
		"claimExpiresAt":         task.ClaimExpiresAt.Format(time.RFC3339Nano),
		"acmeDNS01IntentsQueued": queuedACMEIntents,
	}
	s.appendAuditLocked(event)
	return NodeDesiredStateClaim{
		TaskID: task.ID, ClaimToken: rawToken, ServerTime: now.Format(time.RFC3339Nano), ClaimExpiresAt: task.ClaimExpiresAt.Format(time.RFC3339Nano),
		Attempt: task.AttemptCount, MaxAttempts: task.MaxAttempts, DesiredState: desired,
	}, nil
}

func (s *SeedStore) RenewNodeDesiredStateDeliveryClaim(ctx context.Context, nodeID string, taskID string, claimToken string, now time.Time, leaseDuration time.Duration, event audit.Event) (NodeDesiredStateClaimRenewal, error) {
	if err := ctx.Err(); err != nil {
		return NodeDesiredStateClaimRenewal{}, err
	}
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" || !validNodeDesiredStateClaimIdentity(taskID) || !validNodeDesiredStateClaimIdentity(claimToken) || leaseDuration <= 0 {
		return NodeDesiredStateClaimRenewal{}, ErrDeliveryClaim
	}
	now = now.UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.nodeByIDLocked(nodeID); !ok {
		return NodeDesiredStateClaimRenewal{}, ErrDeliveryClaim
	}
	for index := range s.nodeDesiredStateTasks {
		task := &s.nodeDesiredStateTasks[index]
		if task.ID != taskID || task.NodeID != nodeID {
			continue
		}
		if task.Status != NodeDesiredStateTaskClaimed || !task.ClaimExpiresAt.After(now) || !nodeDesiredStateClaimTokenMatches(task.ClaimTokenHash, claimToken) {
			return NodeDesiredStateClaimRenewal{}, ErrDeliveryClaim
		}
		previousExpiry := task.ClaimExpiresAt
		newExpiry := now.Add(leaseDuration)
		if !newExpiry.After(previousExpiry) {
			return NodeDesiredStateClaimRenewal{}, ErrDeliveryClaim
		}
		task.ClaimExpiresAt = newExpiry
		task.UpdatedAt = now
		event.ObjectID = nodeID
		event.AfterValue = map[string]any{
			"taskId": task.ID, "deliveryId": task.DeliveryID, "generation": task.Generation,
			"attempt": task.AttemptCount, "previousClaimExpiresAt": previousExpiry.Format(time.RFC3339Nano),
			"claimExpiresAt": task.ClaimExpiresAt.Format(time.RFC3339Nano),
		}
		s.appendAuditLocked(event)
		return NodeDesiredStateClaimRenewal{TaskID: task.ID, ServerTime: now.Format(time.RFC3339Nano), ClaimExpiresAt: task.ClaimExpiresAt.Format(time.RFC3339Nano)}, nil
	}
	return NodeDesiredStateClaimRenewal{}, ErrDeliveryClaim
}

func (s *SeedStore) ListNodeDesiredStateDeliveryTasks(ctx context.Context, nodeID string, filter NodeDesiredStateDeliveryTaskFilter) ([]NodeDesiredStateDeliveryTask, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(nodeID) == "" {
		return nil, ErrNotFound
	}
	normalized, err := normalizeNodeDesiredStateDeliveryTaskFilter(filter)
	if err != nil {
		return nil, ErrConflict
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.nodeByIDLocked(nodeID); !ok {
		return nil, ErrNotFound
	}
	items := make([]NodeDesiredStateDeliveryTask, 0)
	for _, task := range s.nodeDesiredStateTasks {
		if task.NodeID != nodeID || (normalized.Status != "" && task.Status != normalized.Status) {
			continue
		}
		items = append(items, seedNodeDesiredStateDeliveryTaskProjection(task))
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Generation != items[j].Generation {
			return items[i].Generation < items[j].Generation
		}
		if items[i].CreatedAt != items[j].CreatedAt {
			return items[i].CreatedAt < items[j].CreatedAt
		}
		return items[i].ID < items[j].ID
	})
	if len(items) > normalized.Limit {
		items = items[:normalized.Limit]
	}
	return items, nil
}

func (s *SeedStore) DispositionNodeDesiredStateDelivery(ctx context.Context, nodeID string, taskID string, input NodeDesiredStateDeliveryDisposition, event audit.Event) (NodeDesiredStateDeliveryTask, error) {
	if err := ctx.Err(); err != nil {
		return NodeDesiredStateDeliveryTask{}, err
	}
	if strings.TrimSpace(nodeID) == "" || strings.TrimSpace(taskID) == "" || strings.TrimSpace(event.IdempotencyKey) == "" {
		return NodeDesiredStateDeliveryTask{}, ErrConflict
	}
	if err := ValidateNodeDesiredStateDeliveryDisposition(input); err != nil {
		return NodeDesiredStateDeliveryTask{}, ErrConflict
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.nodeByIDLocked(nodeID); !ok {
		return NodeDesiredStateDeliveryTask{}, ErrNotFound
	}
	for _, disposition := range s.nodeDesiredStateDispositions {
		if disposition.TaskID == taskID && disposition.IdempotencyKey == event.IdempotencyKey {
			return NodeDesiredStateDeliveryTask{}, ErrConflict
		}
	}
	for index := range s.nodeDesiredStateTasks {
		task := &s.nodeDesiredStateTasks[index]
		if task.ID != taskID || task.NodeID != nodeID {
			continue
		}
		if task.Status != NodeDesiredStateTaskDeadLetter {
			return NodeDesiredStateDeliveryTask{}, ErrConflict
		}
		now := time.Now().UTC()
		previousStatus := task.Status
		task.ClaimTokenHash = ""
		task.ClaimExpiresAt = time.Time{}
		task.LastErrorCode = ""
		task.DeadLetteredAt = time.Time{}
		task.UpdatedAt = now
		switch input.Action {
		case NodeDesiredStateDispositionRetry:
			task.Status = NodeDesiredStateTaskPending
			task.AvailableAt = now
			task.AttemptCount = 0
			task.DeliveredAt = time.Time{}
			task.SupersededAt = time.Time{}
		case NodeDesiredStateDispositionSupersede:
			task.Status = NodeDesiredStateTaskSuperseded
			task.SupersededAt = now
		}
		s.nodeDesiredStateDispositions = append(s.nodeDesiredStateDispositions, seedNodeDesiredStateDeliveryDisposition{
			TaskID: task.ID, NodeID: nodeID, Action: input.Action, Reason: input.Reason,
			PreviousStatus: previousStatus, ResultingStatus: task.Status,
			ActorID: event.ActorID, ActorType: event.ActorType, IdempotencyKey: event.IdempotencyKey, CreatedAt: now,
		})
		projection := seedNodeDesiredStateDeliveryTaskProjection(*task)
		event.ObjectID = task.ID
		event.BeforeValue = map[string]any{
			"taskId": task.ID, "nodeId": nodeID, "deliveryId": task.DeliveryID,
			"generation": task.Generation, "status": previousStatus,
		}
		event.AfterValue = map[string]any{
			"taskId": task.ID, "nodeId": nodeID, "deliveryId": task.DeliveryID,
			"generation": task.Generation, "status": task.Status,
			"action": input.Action, "reason": input.Reason,
		}
		s.appendAuditLocked(event)
		return projection, nil
	}
	return NodeDesiredStateDeliveryTask{}, ErrNotFound
}

func (s *SeedStore) GetNodeDesiredState(ctx context.Context, nodeID string) (models.NodeDesiredState, error) {
	if err := ctx.Err(); err != nil {
		return models.NodeDesiredState{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, desired := range s.nodeDesiredStates {
		if desired.NodeID == nodeID {
			return cloneDesiredState(desired), nil
		}
	}
	if node, ok := s.nodeByIDLocked(nodeID); ok {
		return defaultDesiredState(node), nil
	}
	return models.NodeDesiredState{}, ErrNotFound
}

func (s *SeedStore) RecordNodeHeartbeat(ctx context.Context, nodeID string, input models.NodeHeartbeat, event audit.Event) (models.NodeHeartbeat, error) {
	if err := ctx.Err(); err != nil {
		return models.NodeHeartbeat{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	nodeIndex := -1
	for i := range s.nodes {
		if s.nodes[i].ID == nodeID {
			nodeIndex = i
			break
		}
	}
	if nodeIndex < 0 {
		return models.NodeHeartbeat{}, ErrNotFound
	}
	now := nowString()
	input.ID = nextID("nhb", len(s.nodeHeartbeats)+1)
	input.NodeID = nodeID
	if input.CurrentTime == "" {
		input.CurrentTime = now
	}
	input.CreatedAt = now
	s.nodeHeartbeats = append(s.nodeHeartbeats, cloneHeartbeat(input))
	s.nodes[nodeIndex].LastHeartbeatAt = now
	s.nodes[nodeIndex].AgentVersion = input.AgentVersion
	s.nodes[nodeIndex].Capabilities = append([]string(nil), input.Capabilities...)
	s.nodes[nodeIndex].ConfigVersion = input.ActiveConfigVersion
	s.nodes[nodeIndex].LastKnownGoodVersion = input.LastKnownGoodVersion
	if len(input.Errors) > 0 {
		s.nodes[nodeIndex].Status = models.NodeStatusCritical
	} else if len(input.Warnings) > 0 {
		s.nodes[nodeIndex].Status = models.NodeStatusWarning
	} else {
		s.nodes[nodeIndex].Status = models.NodeStatusHealthy
	}
	s.nodes[nodeIndex].UpdatedAt = now
	event.ObjectID = nodeID
	event.AfterValue = input
	s.appendAuditLocked(event)
	return cloneHeartbeat(input), nil
}

func (s *SeedStore) RecordNodePreflight(ctx context.Context, nodeID string, input models.NodePreflightResult, event audit.Event) (models.NodePreflightResult, error) {
	if err := ctx.Err(); err != nil {
		return models.NodePreflightResult{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.nodeByIDLocked(nodeID); !ok {
		return models.NodePreflightResult{}, ErrNotFound
	}
	input.ID = nextID("npr", len(s.nodePreflights)+1)
	input.NodeID = nodeID
	input.CreatedAt = nowString()
	s.nodePreflights = append(s.nodePreflights, input)
	event.ObjectID = nodeID
	event.AfterValue = input
	s.appendAuditLocked(event)
	return input, nil
}

func (s *SeedStore) RecordNodeConfigApply(ctx context.Context, nodeID string, input NodeConfigApplyResult, event audit.Event) (models.NodeConfigApply, error) {
	if err := ctx.Err(); err != nil {
		return models.NodeConfigApply{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.nodeByIDLocked(nodeID); !ok {
		return models.NodeConfigApply{}, ErrNotFound
	}
	if err := validateNodeConfigApplyIdentities(input); err != nil {
		return models.NodeConfigApply{}, err
	}
	if err := validateNodeConfigApplyCertFingerprint(input); err != nil {
		return models.NodeConfigApply{}, err
	}
	if err := validateNodeConfigApplyTimestamps(input); err != nil {
		return models.NodeConfigApply{}, err
	}
	if err := validateNodeConfigApplyUnboundEvidence(input); err != nil {
		return models.NodeConfigApply{}, err
	}
	if input.DeliveryID == "" {
		return models.NodeConfigApply{}, ErrDeliveryClaim
	}
	input = normalizeNodeConfigApplyInput(input)
	if err := validateNodeConfigApplyStatusFields(input); err != nil {
		return models.NodeConfigApply{}, err
	}
	if err := validateNodeConfigApplyResultMetadata(input); err != nil {
		return models.NodeConfigApply{}, err
	}
	var matchedDelivery models.NodeDesiredStateDelivery
	deliveryMatched := false
	if input.DeliveryID != "" {
		deliveryFound := false
		for _, delivery := range s.nodeDesiredStateDeliveries {
			if delivery.NodeID != nodeID || delivery.DeliveryID != input.DeliveryID {
				continue
			}
			deliveryFound = true
			matchedDelivery = delivery
			if delivery.ConfigVersion != input.ConfigVersion {
				return models.NodeConfigApply{}, ErrDeliveryMismatch
			}
			break
		}
		if !deliveryFound {
			return models.NodeConfigApply{}, ErrUnknownDelivery
		}
		if input.DeliveryClaimToken == "" {
			return models.NodeConfigApply{}, ErrDeliveryClaim
		}
		claimFound := false
		for _, task := range s.nodeDesiredStateTasks {
			if task.NodeID != nodeID || task.DeliveryID != input.DeliveryID {
				continue
			}
			claimFound = (task.Status == NodeDesiredStateTaskClaimed || task.Status == NodeDesiredStateTaskDelivered || task.Status == NodeDesiredStateTaskDeadLetter) && nodeDesiredStateClaimTokenMatches(task.ClaimTokenHash, input.DeliveryClaimToken)
			break
		}
		if !claimFound {
			return models.NodeConfigApply{}, ErrDeliveryClaim
		}
		if err := validateNodeConfigApplyDeliveryResult(input, matchedDelivery); err != nil {
			return models.NodeConfigApply{}, err
		}
		deliveryMatched = true
		for _, existing := range s.nodeConfigApplies {
			if existing.NodeID != nodeID || existing.DeliveryID != input.DeliveryID {
				continue
			}
			if !nodeConfigApplyMatchesInput(existing, input) {
				return models.NodeConfigApply{}, ErrConflict
			}
			return cloneNodeConfigApply(existing), nil
		}
	}
	now := nowString()
	apply := models.NodeConfigApply{
		ID:                  nextID("nca", len(s.nodeConfigApplies)+1),
		NodeID:              nodeID,
		DeliveryID:          input.DeliveryID,
		ConfigVersion:       input.ConfigVersion,
		Status:              input.Status,
		Result:              cloneAnyMap(input.Result),
		SignatureStatus:     input.SignatureStatus,
		HealthGateStatus:    input.HealthGateStatus,
		ServiceReloadStatus: input.ServiceReloadStatus,
		RollbackStatus:      input.RollbackStatus,
		ValidationStatus:    input.ValidationStatus,
		DNSProbeStatus:      input.DNSProbeStatus,
		CertFingerprint:     input.CertFingerprint,
		StartedAt:           input.StartedAt,
		FinishedAt:          input.FinishedAt,
		CreatedAt:           now,
	}
	s.nodeConfigApplies = append(s.nodeConfigApplies, apply)
	if input.DeliveryID != "" {
		for i := range s.nodeDesiredStateTasks {
			task := &s.nodeDesiredStateTasks[i]
			if task.NodeID != nodeID || task.DeliveryID != input.DeliveryID {
				continue
			}
			if input.Status == "succeeded" {
				task.Status = NodeDesiredStateTaskDelivered
				task.DeliveredAt = time.Now().UTC()
				task.DeadLetteredAt = time.Time{}
				task.LastErrorCode = ""
			} else {
				task.Status = NodeDesiredStateTaskDeadLetter
				task.DeliveredAt = time.Time{}
				task.DeadLetteredAt = time.Now().UTC()
				task.LastErrorCode = "DESIRED_STATE_APPLY_FAILED"
			}
			task.SupersededAt = time.Time{}
			task.UpdatedAt = time.Now().UTC()
			break
		}
	}
	acknowledgedACMEIntents := 0
	observationPendingACMEIntents := 0
	cleanupDeliveredACMEIntents := 0
	if deliveryMatched && apply.Status == "succeeded" && len(matchedDelivery.DesiredState.ZoneRecordSets) > 0 {
		proofTime := time.Now().UTC()
		acknowledged, err := s.markACMEDNS01ChallengeIntentsAgentAcknowledgedForDeliveryLocked(apply.DeliveryID, matchedDelivery.Generation, proofTime, event)
		if err != nil {
			return models.NodeConfigApply{}, err
		}
		acknowledgedACMEIntents = acknowledged
		pending, err := s.markACMEDNS01ChallengeIntentsObservationPendingForDeliveryLocked(apply.DeliveryID, matchedDelivery.Generation, proofTime.Add(time.Microsecond), event)
		if err != nil {
			return models.NodeConfigApply{}, err
		}
		observationPendingACMEIntents = pending
		cleanupDelivered, err := s.markACMEDNS01ChallengeIntentsCleanupDeliveredForDeliveryLocked(apply.DeliveryID, matchedDelivery.Generation, proofTime.Add(2*time.Microsecond), event)
		if err != nil {
			return models.NodeConfigApply{}, err
		}
		cleanupDeliveredACMEIntents = cleanupDelivered
	}
	if apply.Status == "succeeded" {
		for i := range s.nodes {
			if s.nodes[i].ID == nodeID {
				s.nodes[i].ConfigVersion = apply.ConfigVersion
				s.nodes[i].LastKnownGoodVersion = apply.ConfigVersion
				s.nodes[i].UpdatedAt = now
			}
		}
	}
	event.ObjectID = nodeID
	event.AfterValue = apply
	if acknowledgedACMEIntents > 0 || cleanupDeliveredACMEIntents > 0 {
		event.AfterValue = map[string]any{
			"apply":                              apply,
			"acmeDNS01IntentsAcknowledged":       acknowledgedACMEIntents,
			"acmeDNS01IntentsObservationPending": observationPendingACMEIntents,
			"acmeDNS01IntentsCleanupDelivered":   cleanupDeliveredACMEIntents,
		}
	}
	s.appendAuditLocked(event)
	return apply, nil
}

func (s *SeedStore) RecordNodeServiceHealth(ctx context.Context, nodeID string, input []models.NodeServiceHealth, event audit.Event) ([]models.NodeServiceHealth, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.nodeByIDLocked(nodeID); !ok {
		return nil, ErrNotFound
	}
	copied := cloneServiceHealth(input)
	s.nodeServiceHealth[nodeID] = copied
	event.ObjectID = nodeID
	event.AfterValue = copied
	s.appendAuditLocked(event)
	return copied, nil
}

func (s *SeedStore) GetNodeHealth(ctx context.Context, nodeID string) (NodeHealth, error) {
	if err := ctx.Err(); err != nil {
		return NodeHealth{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	node, ok := s.nodeByIDLocked(nodeID)
	if !ok {
		return NodeHealth{}, ErrNotFound
	}
	health := NodeHealth{
		Node:          cloneNode(node),
		ServiceHealth: cloneServiceHealth(s.nodeServiceHealth[nodeID]),
	}
	for i := len(s.nodeHeartbeats) - 1; i >= 0; i-- {
		if s.nodeHeartbeats[i].NodeID == nodeID {
			hb := cloneHeartbeat(s.nodeHeartbeats[i])
			health.Heartbeat = &hb
			break
		}
	}
	for i := len(s.nodePreflights) - 1; i >= 0; i-- {
		if s.nodePreflights[i].NodeID == nodeID {
			pf := s.nodePreflights[i]
			health.Preflight = &pf
			break
		}
	}
	for _, apply := range s.nodeConfigApplies {
		if apply.NodeID == nodeID {
			health.ConfigApplies = append(health.ConfigApplies, cloneNodeConfigApply(apply))
		}
	}
	return health, nil
}

func (s *SeedStore) ListNodeConfigApplies(ctx context.Context, nodeID string) ([]models.NodeConfigApply, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.nodeByIDLocked(nodeID); !ok {
		return nil, ErrNotFound
	}
	out := []models.NodeConfigApply{}
	for _, apply := range s.nodeConfigApplies {
		if apply.NodeID == nodeID {
			out = append(out, cloneNodeConfigApply(apply))
		}
	}
	return out, nil
}

func (s *SeedStore) nodeByIDLocked(id string) (models.Node, bool) {
	for _, node := range s.nodes {
		if node.ID == id {
			return node, true
		}
	}
	return models.Node{}, false
}

func nodeRolesAllowed(requested []models.NodeRole, allowed []models.NodeRole) bool {
	allowedSet := map[models.NodeRole]struct{}{}
	for _, role := range allowed {
		allowedSet[role] = struct{}{}
	}
	for _, role := range requested {
		if _, ok := allowedSet[role]; !ok {
			return false
		}
	}
	return true
}

func defaultDesiredState(node models.Node) models.NodeDesiredState {
	return models.NodeDesiredState{
		NodeID:        node.ID,
		ConfigVersion: "none",
		Roles:         append([]models.NodeRole(nil), node.Roles...),
		Site:          node.Site,
		InternalZones: []string{
			"corp.internal.",
			"prod.corp.internal.",
			"dev.corp.internal.",
			"infra.corp.internal.",
			"0.10.in-addr.arpa.",
		},
		TrustedCIDRs:       []string{"10.0.0.0/8", "fd00::/8"},
		AuthServers:        []string{"127.0.0.1@5300"},
		ResolverPool:       []string{"127.0.0.1@5301"},
		TrustAnchors:       []models.TrustAnchor{},
		SecureDNSListeners: []models.SecureDNSListener{},
		ServicePorts: map[string]int{
			"powerdns": 5300,
			"unbound":  5301,
			"dnsdist":  5302,
		},
		StrictAirgap: true,
	}
}

func cloneNode(node models.Node) models.Node {
	node.Roles = append([]models.NodeRole(nil), node.Roles...)
	node.Capabilities = append([]string(nil), node.Capabilities...)
	return node
}

func cloneNodes(nodes []models.Node) []models.Node {
	out := make([]models.Node, len(nodes))
	for i, node := range nodes {
		out[i] = cloneNode(node)
	}
	return out
}

func safeNodeCredential(credential NodeCredential) NodeCredential {
	credential.TokenHash = ""
	credential.Node = cloneNode(credential.Node)
	return credential
}

func cloneDesiredState(input models.NodeDesiredState) models.NodeDesiredState {
	input.Roles = append([]models.NodeRole(nil), input.Roles...)
	input.InternalZones = append([]string(nil), input.InternalZones...)
	input.TrustedCIDRs = append([]string(nil), input.TrustedCIDRs...)
	input.AuthServers = append([]string(nil), input.AuthServers...)
	input.ResolverPool = append([]string(nil), input.ResolverPool...)
	input.TrustAnchors = append([]models.TrustAnchor(nil), input.TrustAnchors...)
	input.SecureDNSListeners = append([]models.SecureDNSListener(nil), input.SecureDNSListeners...)
	input.ActivationProbes = cloneActivationProbes(input.ActivationProbes)
	input.ZoneEpochs = append([]models.DesiredStateZoneEpoch(nil), input.ZoneEpochs...)
	input.RecoveryEpochs = append([]models.DesiredStateRecoveryEpoch(nil), input.RecoveryEpochs...)
	input.FencingTokens = append([]models.DesiredStateFencingToken(nil), input.FencingTokens...)
	input.ZoneDigests = append([]models.DesiredStateZoneDigest(nil), input.ZoneDigests...)
	input.RecordSetDigests = append([]models.DesiredStateRecordSetDigest(nil), input.RecordSetDigests...)
	input.ZoneDeliveryFences = append([]models.DesiredStateZoneDeliveryFence(nil), input.ZoneDeliveryFences...)
	input.ZoneRecordSets = cloneNodeDesiredStateZones(input.ZoneRecordSets)
	input.ServicePorts = cloneStringIntMap(input.ServicePorts)
	input.RenderedConfig = cloneStringMap(input.RenderedConfig)
	input.Signature = cloneDesiredStateSignature(input.Signature)
	return input
}

func nodeDesiredStateSetDeliveryModel(nodeID string, input NodeDesiredStateSet) models.NodeDesiredState {
	return models.NodeDesiredState{
		NodeID:             nodeID,
		SchemaVersion:      input.SchemaVersion,
		ContractVersion:    input.ContractVersion,
		Environment:        input.Environment,
		ConfigVersion:      strings.TrimSpace(input.ConfigVersion),
		Generation:         input.Generation,
		Roles:              append([]models.NodeRole(nil), input.Roles...),
		Site:               strings.TrimSpace(input.Site),
		InternalZones:      append([]string(nil), input.InternalZones...),
		TrustedCIDRs:       append([]string(nil), input.TrustedCIDRs...),
		AuthServers:        append([]string(nil), input.AuthServers...),
		ResolverPool:       append([]string(nil), input.ResolverPool...),
		TrustAnchors:       append([]models.TrustAnchor(nil), input.TrustAnchors...),
		SecureDNSListeners: append([]models.SecureDNSListener(nil), input.SecureDNSListeners...),
		ActivationProbes:   cloneActivationProbes(input.ActivationProbes),
		ZoneEpochs:         append([]models.DesiredStateZoneEpoch(nil), input.ZoneEpochs...),
		RecoveryEpochs:     append([]models.DesiredStateRecoveryEpoch(nil), input.RecoveryEpochs...),
		FencingTokens:      append([]models.DesiredStateFencingToken(nil), input.FencingTokens...),
		ZoneDigests:        append([]models.DesiredStateZoneDigest(nil), input.ZoneDigests...),
		RecordSetDigests:   append([]models.DesiredStateRecordSetDigest(nil), input.RecordSetDigests...),
		ZoneDeliveryFences: append([]models.DesiredStateZoneDeliveryFence(nil), input.ZoneDeliveryFences...),
		ZoneRecordSets:     cloneNodeDesiredStateZones(input.ZoneRecordSets),
		ServicePorts:       cloneStringIntMap(input.ServicePorts),
		StrictAirgap:       input.StrictAirgap,
		RenderedConfig:     cloneStringMap(input.RenderedConfig),
		Checksum:           input.Checksum,
		IssuedAt:           input.IssuedAt,
		NotBefore:          input.NotBefore,
		ExpiresAt:          input.ExpiresAt,
		Nonce:              input.Nonce,
		SigningKeyID:       input.SigningKeyID,
		PayloadHash:        input.PayloadHash,
		Signature:          cloneDesiredStateSignature(input.Signature),
	}
}

func cloneNodeDesiredStateZones(input []models.NodeDesiredStateZone) []models.NodeDesiredStateZone {
	if input == nil {
		return nil
	}
	out := make([]models.NodeDesiredStateZone, len(input))
	for index, zone := range input {
		out[index] = zone
		out[index].RecordSets = make([]models.ZoneDesiredRecordSet, len(zone.RecordSets))
		for recordIndex, recordSet := range zone.RecordSets {
			out[index].RecordSets[recordIndex] = recordSet
			out[index].RecordSets[recordIndex].Values = append([]string(nil), recordSet.Values...)
		}
	}
	return out
}

func cloneActivationProbes(input []models.DesiredStateActivationProbe) []models.DesiredStateActivationProbe {
	if input == nil {
		return nil
	}
	out := make([]models.DesiredStateActivationProbe, len(input))
	for index, probe := range input {
		out[index] = probe
		out[index].ExpectedAnswers = append([]string(nil), probe.ExpectedAnswers...)
	}
	return out
}

func cloneDesiredStateSignature(input *models.DesiredStateSignature) *models.DesiredStateSignature {
	if input == nil {
		return nil
	}
	out := *input
	return &out
}

func cloneHeartbeat(input models.NodeHeartbeat) models.NodeHeartbeat {
	input.Roles = append([]models.NodeRole(nil), input.Roles...)
	input.Capabilities = append([]string(nil), input.Capabilities...)
	input.ServiceHealth = cloneServiceHealth(input.ServiceHealth)
	input.Warnings = append([]string(nil), input.Warnings...)
	input.Errors = append([]string(nil), input.Errors...)
	input.Metadata = cloneAnyMap(input.Metadata)
	return input
}

func cloneServiceHealth(input []models.NodeServiceHealth) []models.NodeServiceHealth {
	out := make([]models.NodeServiceHealth, len(input))
	copy(out, input)
	return out
}

func cloneStringMap(input map[string]string) map[string]string {
	if len(input) == 0 {
		return nil
	}
	out := make(map[string]string, len(input))
	for k, v := range input {
		out[k] = v
	}
	return out
}

func cloneStringIntMap(input map[string]int) map[string]int {
	if len(input) == 0 {
		return nil
	}
	out := make(map[string]int, len(input))
	for k, v := range input {
		out[k] = v
	}
	return out
}

func cloneAnyMap(input map[string]any) map[string]any {
	if len(input) == 0 {
		return nil
	}
	out := make(map[string]any, len(input))
	for k, v := range input {
		out[k] = v
	}
	return out
}
