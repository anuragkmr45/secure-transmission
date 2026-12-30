package store

import (
	"context"
	"strings"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/models"
	topologydomain "hexdns.local/manager-api/internal/topology"
)

func (s *SeedStore) CreateTopologySite(ctx context.Context, input TopologySiteCreate, event audit.Event) (models.Site, error) {
	if err := ctx.Err(); err != nil {
		return models.Site{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	code := strings.ToUpper(strings.TrimSpace(input.Code))
	for _, site := range s.topologySites {
		if strings.EqualFold(site.Code, code) || strings.EqualFold(site.Name, input.Name) {
			return models.Site{}, ErrDuplicate
		}
	}
	status := input.Status
	if status == "" {
		status = models.SiteStatusActive
	}
	site := models.Site{
		ID:           nextID("site", len(s.topologySites)+1),
		Name:         strings.TrimSpace(input.Name),
		Code:         code,
		Location:     strings.TrimSpace(input.Location),
		NetworkCIDRs: append([]string(nil), input.NetworkCIDRs...),
		Status:       status,
		Production:   input.Production,
		CreatedAt:    nowString(),
		UpdatedAt:    nowString(),
	}
	s.topologySites = append(s.topologySites, site)
	event.ObjectID = site.ID
	event.AfterValue = site
	s.appendAuditLocked(event)
	return cloneSite(site), nil
}

func (s *SeedStore) ListTopologySites(ctx context.Context) ([]models.Site, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneSites(s.topologySites), nil
}

func (s *SeedStore) GetTopologySite(ctx context.Context, id string) (models.Site, error) {
	if err := ctx.Err(); err != nil {
		return models.Site{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, site := range s.topologySites {
		if site.ID == id || strings.EqualFold(site.Code, id) {
			return cloneSite(site), nil
		}
	}
	return models.Site{}, ErrNotFound
}

func (s *SeedStore) UpdateTopologySite(ctx context.Context, id string, input TopologySiteUpdate, event audit.Event) (models.Site, error) {
	if err := ctx.Err(); err != nil {
		return models.Site{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.topologySites {
		if s.topologySites[i].ID != id && !strings.EqualFold(s.topologySites[i].Code, id) {
			continue
		}
		before := cloneSite(s.topologySites[i])
		if input.Name != nil {
			s.topologySites[i].Name = strings.TrimSpace(*input.Name)
		}
		if input.Code != nil {
			s.topologySites[i].Code = strings.ToUpper(strings.TrimSpace(*input.Code))
		}
		if input.Location != nil {
			s.topologySites[i].Location = strings.TrimSpace(*input.Location)
		}
		if input.NetworkCIDRs != nil {
			s.topologySites[i].NetworkCIDRs = append([]string(nil), (*input.NetworkCIDRs)...)
		}
		if input.Status != nil {
			s.topologySites[i].Status = *input.Status
		}
		if input.Production != nil {
			s.topologySites[i].Production = *input.Production
		}
		s.topologySites[i].UpdatedAt = nowString()
		event.ObjectID = s.topologySites[i].ID
		event.BeforeValue = before
		event.AfterValue = s.topologySites[i]
		s.appendAuditLocked(event)
		return cloneSite(s.topologySites[i]), nil
	}
	return models.Site{}, ErrNotFound
}

func (s *SeedStore) DisableTopologySite(ctx context.Context, id string, event audit.Event) (models.Site, error) {
	status := models.SiteStatusDisabled
	return s.UpdateTopologySite(ctx, id, TopologySiteUpdate{Status: &status}, event)
}

func (s *SeedStore) GetTopology(ctx context.Context) (models.TopologySnapshot, error) {
	if err := ctx.Err(); err != nil {
		return models.TopologySnapshot{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.topologySnapshotLocked(), nil
}

func (s *SeedStore) CreateAuthoritativeCluster(ctx context.Context, input AuthoritativeClusterCreate, event audit.Event) (models.AuthoritativeCluster, error) {
	if err := ctx.Err(); err != nil {
		return models.AuthoritativeCluster{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cluster := models.AuthoritativeCluster{
		ID:            nextID("authcluster", len(s.authoritativeClusters)+1),
		Name:          strings.TrimSpace(input.Name),
		ZoneNames:     append([]string(nil), input.ZoneNames...),
		PrimaryNodeID: strings.TrimSpace(input.PrimaryNodeID),
		HiddenPrimary: input.HiddenPrimary,
		Members:       append([]models.AuthoritativeClusterMember(nil), input.Members...),
		TSIGKeyID:     strings.TrimSpace(input.TSIGKeyID),
		Status:        defaultString(input.Status, "active"),
		CreatedAt:     nowString(),
		UpdatedAt:     nowString(),
	}
	s.authoritativeClusters = append(s.authoritativeClusters, cluster)
	event.ObjectID = cluster.ID
	event.AfterValue = cluster
	s.appendAuditLocked(event)
	return cloneAuthoritativeCluster(cluster), nil
}

func (s *SeedStore) ListAuthoritativeClusters(ctx context.Context) ([]models.AuthoritativeCluster, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneAuthoritativeClusters(s.authoritativeClusters), nil
}

func (s *SeedStore) GetAuthoritativeCluster(ctx context.Context, id string) (models.AuthoritativeCluster, error) {
	if err := ctx.Err(); err != nil {
		return models.AuthoritativeCluster{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, cluster := range s.authoritativeClusters {
		if cluster.ID == id || cluster.Name == id {
			return cloneAuthoritativeCluster(cluster), nil
		}
	}
	return models.AuthoritativeCluster{}, ErrNotFound
}

func (s *SeedStore) CreateResolverPool(ctx context.Context, input ResolverPoolCreate, event audit.Event) (models.ResolverPool, error) {
	if err := ctx.Err(); err != nil {
		return models.ResolverPool{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	pool := models.ResolverPool{
		ID:           nextID("resolverpool", len(s.resolverPools)+1),
		Name:         strings.TrimSpace(input.Name),
		Site:         strings.TrimSpace(input.Site),
		Members:      append([]models.ResolverPoolMember(nil), input.Members...),
		AuthServers:  append([]string(nil), input.AuthServers...),
		TrustedCIDRs: append([]string(nil), input.TrustedCIDRs...),
		StrictAirgap: input.StrictAirgap,
		Status:       defaultString(input.Status, "active"),
		CreatedAt:    nowString(),
		UpdatedAt:    nowString(),
	}
	s.resolverPools = append(s.resolverPools, pool)
	event.ObjectID = pool.ID
	event.AfterValue = pool
	s.appendAuditLocked(event)
	return cloneResolverPool(pool), nil
}

func (s *SeedStore) ListResolverPools(ctx context.Context) ([]models.ResolverPool, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneResolverPools(s.resolverPools), nil
}

func (s *SeedStore) CreateEdgePool(ctx context.Context, input EdgePoolCreate, event audit.Event) (models.EdgePool, error) {
	if err := ctx.Err(); err != nil {
		return models.EdgePool{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	pool := models.EdgePool{
		ID:             nextID("edgepool", len(s.edgePools)+1),
		Name:           strings.TrimSpace(input.Name),
		Site:           strings.TrimSpace(input.Site),
		Members:        append([]models.EdgePoolMember(nil), input.Members...),
		ResolverPoolID: strings.TrimSpace(input.ResolverPoolID),
		Backends:       append([]string(nil), input.Backends...),
		Status:         defaultString(input.Status, "active"),
		CreatedAt:      nowString(),
		UpdatedAt:      nowString(),
	}
	s.edgePools = append(s.edgePools, pool)
	event.ObjectID = pool.ID
	event.AfterValue = pool
	s.appendAuditLocked(event)
	return cloneEdgePool(pool), nil
}

func (s *SeedStore) ListEdgePools(ctx context.Context) ([]models.EdgePool, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneEdgePools(s.edgePools), nil
}

func (s *SeedStore) SetZoneReplicationPolicy(ctx context.Context, zoneID string, input ZoneReplicationPolicySet, event audit.Event) (models.ZoneReplicationPolicy, error) {
	if err := ctx.Err(); err != nil {
		return models.ZoneReplicationPolicy{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	policy := models.ZoneReplicationPolicy{
		ID:            "replication-" + zoneID,
		ZoneID:        zoneID,
		ZoneName:      input.ZoneName,
		SourceNodeID:  input.SourceNodeID,
		TargetNodeIDs: append([]string(nil), input.TargetNodeIDs...),
		TSIGKeyID:     input.TSIGKeyID,
		Mode:          defaultString(input.Mode, "axfr-ixfr"),
		Status:        defaultString(input.Status, "planned"),
		CreatedAt:     nowString(),
		UpdatedAt:     nowString(),
	}
	for i := range s.replicationPolicies {
		if s.replicationPolicies[i].ZoneID == zoneID {
			policy.ID = s.replicationPolicies[i].ID
			policy.CreatedAt = s.replicationPolicies[i].CreatedAt
			s.replicationPolicies[i] = policy
			event.ObjectID = policy.ID
			event.AfterValue = policy
			s.appendAuditLocked(event)
			return cloneReplicationPolicy(policy), nil
		}
	}
	s.replicationPolicies = append(s.replicationPolicies, policy)
	event.ObjectID = policy.ID
	event.AfterValue = policy
	s.appendAuditLocked(event)
	return cloneReplicationPolicy(policy), nil
}

func (s *SeedStore) GetZoneReplicationPolicy(ctx context.Context, zoneID string) (models.ZoneReplicationPolicy, error) {
	if err := ctx.Err(); err != nil {
		return models.ZoneReplicationPolicy{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, policy := range s.replicationPolicies {
		if policy.ZoneID == zoneID {
			return cloneReplicationPolicy(policy), nil
		}
	}
	return models.ZoneReplicationPolicy{}, ErrNotFound
}

func (s *SeedStore) GetZoneReplicationStatus(ctx context.Context, zoneID string) ([]models.ZoneReplicationStatus, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []models.ZoneReplicationStatus{}
	for _, status := range s.replicationStatuses {
		if status.ZoneID == zoneID {
			out = append(out, status)
		}
	}
	return out, nil
}

func (s *SeedStore) ListZoneReplicationStatus(ctx context.Context) ([]models.ZoneReplicationStatus, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]models.ZoneReplicationStatus(nil), s.replicationStatuses...), nil
}

func (s *SeedStore) RecordZoneReplicationStatus(ctx context.Context, input models.ZoneReplicationStatus, event audit.Event) (models.ZoneReplicationStatus, error) {
	if err := ctx.Err(); err != nil {
		return models.ZoneReplicationStatus{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	status := input
	if status.ID == "" {
		status.ID = nextID("replication-status", len(s.replicationStatuses)+1)
	}
	if status.CreatedAt == "" {
		status.CreatedAt = nowString()
	}
	status.UpdatedAt = nowString()
	if status.LastCheckedAt == "" {
		status.LastCheckedAt = nowString()
	}
	s.replicationStatuses = append(s.replicationStatuses, status)
	event.ObjectID = status.ID
	event.AfterValue = status
	s.appendAuditLocked(event)
	return status, nil
}

func (s *SeedStore) RecordZoneObservedState(ctx context.Context, zoneID string, input models.ZoneObservedStateArtifact, event audit.Event) (models.ZoneObservedState, error) {
	if err := ctx.Err(); err != nil {
		return models.ZoneObservedState{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	zone, ok := s.zoneByIDLocked(zoneID)
	if !ok {
		return models.ZoneObservedState{}, ErrNotFound
	}
	var integrationGeneration int64
	if s.zoneObservedStateMatchesIntegrationApplicationRecordLocked(zoneID, input.FQDN, input.RecordType) {
		integrationGeneration = s.allocateSeedIntegrationGenerationLocked("hexshield_application_record")
	}
	observed := models.ZoneObservedState{
		IntegrationSourceGeneration: integrationGeneration,
		ID:                          nextID("observed-state", len(s.zoneObservedStates)+1),
		ZoneID:                      zone.ID,
		ZoneName:                    firstNonEmptyStore(input.Zone, zone.Name),
		FQDN:                        input.FQDN,
		RecordType:                  input.RecordType,
		RRSetDigest:                 input.RRSetDigest,
		ZoneDigest:                  input.ZoneDigest,
		SOASerial:                   input.SOASerial,
		DesiredGeneration:           input.DesiredGeneration,
		BestKnownObservedGeneration: input.BestKnownObservedGeneration,
		ConvergenceState:            input.ConvergenceState,
		DriftState:                  input.DriftState,
		DNSSECState:                 input.DNSSECState,
		SecondaryTransferState:      input.SecondaryTransferState,
		DNSDistVIPResult:            input.DNSDistVIPResult,
		ResolverResult:              input.ResolverResult,
		ObservationTimestamp:        input.ObservationTimestamp,
		Artifact:                    input,
		CreatedAt:                   nowString(),
	}
	s.zoneObservedStates = append(s.zoneObservedStates, observed)
	event.ObjectID = observed.ID
	event.AfterValue = observed
	s.appendAuditLocked(event)
	return observed, nil
}

func (s *SeedStore) zoneObservedStateMatchesIntegrationApplicationRecordLocked(zoneID string, fqdn string, recordType string) bool {
	for _, prior := range s.zoneChangeSets {
		result := prior.Result
		if result.ZoneID != zoneID || !isSecureTransmissionIntegrationKind(result.IntegrationKind) {
			continue
		}
		if hexStringFromMetadata(result.IntegrationMetadata, "fqdn") == fqdn &&
			hexStringFromMetadata(result.IntegrationMetadata, "recordType") == recordType {
			return true
		}
	}
	return false
}

func hexStringFromMetadata(metadata map[string]any, key string) string {
	value, _ := metadata[key].(string)
	return value
}

func (s *SeedStore) GetZoneObservedState(ctx context.Context, zoneID string) (models.ZoneObservedState, error) {
	if err := ctx.Err(); err != nil {
		return models.ZoneObservedState{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := len(s.zoneObservedStates) - 1; i >= 0; i-- {
		if s.zoneObservedStates[i].ZoneID == zoneID {
			return s.zoneObservedStates[i], nil
		}
	}
	return models.ZoneObservedState{}, ErrNotFound
}

func (s *SeedStore) ListZoneObservedStates(ctx context.Context) ([]models.ZoneObservedState, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := append([]models.ZoneObservedState(nil), s.zoneObservedStates...)
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

func (s *SeedStore) ListZoneObservedStateHistory(ctx context.Context, zoneID string, limit int) ([]models.ZoneObservedState, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 || limit > 200 {
		limit = 200
	}
	out := []models.ZoneObservedState{}
	for i := len(s.zoneObservedStates) - 1; i >= 0 && len(out) < limit; i-- {
		if s.zoneObservedStates[i].ZoneID == zoneID {
			out = append(out, s.zoneObservedStates[i])
		}
	}
	return out, nil
}

func (s *SeedStore) CreateTSIGKey(ctx context.Context, input TSIGKeyCreate, event audit.Event) (models.TSIGKey, error) {
	if err := ctx.Err(); err != nil {
		return models.TSIGKey{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := models.TSIGKey{
		ID:               nextID("tsig", len(s.tsigKeys)+1),
		Name:             strings.TrimSpace(input.Name),
		Algorithm:        defaultString(input.Algorithm, "hmac-sha256"),
		Status:           defaultString(input.Status, "active"),
		Secret:           input.Secret,
		SecretRedacted:   true,
		EncryptionStatus: defaultString(input.EncryptionStatus, "unencrypted"),
		EncryptionKeyID:  input.EncryptionKeyID,
		CustodyWarning:   input.CustodyWarning,
		RotationDueAt:    input.RotationDueAt,
		CreatedAt:        nowString(),
		UpdatedAt:        nowString(),
	}
	key.SecretPreview = secretPreview(key.Secret)
	s.tsigKeys = append(s.tsigKeys, key)
	event.ObjectID = key.ID
	event.AfterValue = topologydomain.RedactTSIGKey(key)
	s.appendAuditLocked(event)
	return topologydomain.RedactTSIGKey(key), nil
}

func (s *SeedStore) ListTSIGKeys(ctx context.Context) ([]models.TSIGKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return topologydomain.RedactTSIGKeys(s.tsigKeys), nil
}

func (s *SeedStore) RotateTSIGKey(ctx context.Context, id string, input TSIGKeyRotate, event audit.Event) (models.TSIGKey, error) {
	if err := ctx.Err(); err != nil {
		return models.TSIGKey{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.tsigKeys {
		if s.tsigKeys[i].ID != id {
			continue
		}
		before := topologydomain.RedactTSIGKey(s.tsigKeys[i])
		s.tsigKeys[i].Status = "deprecated"
		s.tsigKeys[i].RotatedAt = nowString()
		s.tsigKeys[i].DeprecatedAt = nowString()
		s.tsigKeys[i].UpdatedAt = nowString()
		algorithm := defaultString(input.Algorithm, s.tsigKeys[i].Algorithm)
		key := models.TSIGKey{
			ID:               nextID("tsig", len(s.tsigKeys)+1),
			Name:             s.tsigKeys[i].Name + "-rotated-" + strings.ReplaceAll(strings.ReplaceAll(nowString(), ":", ""), ".", ""),
			Algorithm:        algorithm,
			Status:           "active",
			Secret:           input.Secret,
			SecretPreview:    secretPreview(input.Secret),
			SecretRedacted:   true,
			EncryptionStatus: defaultString(input.EncryptionStatus, "unencrypted"),
			EncryptionKeyID:  input.EncryptionKeyID,
			CustodyWarning:   input.CustodyWarning,
			RotationDueAt:    input.RotationDueAt,
			PreviousKeyID:    s.tsigKeys[i].ID,
			CreatedAt:        nowString(),
			UpdatedAt:        nowString(),
		}
		s.tsigKeys = append(s.tsigKeys, key)
		event.ObjectID = key.ID
		event.BeforeValue = before
		event.AfterValue = topologydomain.RedactTSIGKey(key)
		s.appendAuditLocked(event)
		return topologydomain.RedactTSIGKey(key), nil
	}
	return models.TSIGKey{}, ErrNotFound
}

func (s *SeedStore) DeprecateTSIGKey(ctx context.Context, id string, event audit.Event) (models.TSIGKey, error) {
	if err := ctx.Err(); err != nil {
		return models.TSIGKey{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.tsigKeys {
		if s.tsigKeys[i].ID != id {
			continue
		}
		s.tsigKeys[i].Status = "deprecated"
		s.tsigKeys[i].DeprecatedAt = nowString()
		s.tsigKeys[i].UpdatedAt = nowString()
		event.ObjectID = id
		event.AfterValue = topologydomain.RedactTSIGKey(s.tsigKeys[i])
		s.appendAuditLocked(event)
		return topologydomain.RedactTSIGKey(s.tsigKeys[i]), nil
	}
	return models.TSIGKey{}, ErrNotFound
}

func (s *SeedStore) RevokeTSIGKey(ctx context.Context, id string, event audit.Event) (models.TSIGKey, error) {
	if err := ctx.Err(); err != nil {
		return models.TSIGKey{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.tsigKeys {
		if s.tsigKeys[i].ID != id {
			continue
		}
		s.tsigKeys[i].Status = "revoked"
		s.tsigKeys[i].RevokedAt = nowString()
		s.tsigKeys[i].UpdatedAt = nowString()
		event.ObjectID = id
		event.AfterValue = topologydomain.RedactTSIGKey(s.tsigKeys[i])
		s.appendAuditLocked(event)
		return topologydomain.RedactTSIGKey(s.tsigKeys[i]), nil
	}
	return models.TSIGKey{}, ErrNotFound
}

func (s *SeedStore) CreateTopologyVersion(ctx context.Context, input TopologyVersionCreate, event audit.Event) (models.TopologyPlan, error) {
	if err := ctx.Err(); err != nil {
		return models.TopologyPlan{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	plan := input.Plan
	s.topologyVersions = append(s.topologyVersions, plan)
	event.ObjectID = plan.Version
	event.AfterValue = plan
	s.appendAuditLocked(event)
	return plan, nil
}

func (s *SeedStore) CreateFailoverEvent(ctx context.Context, input FailoverEventCreate, event audit.Event) (models.FailoverEvent, error) {
	if err := ctx.Err(); err != nil {
		return models.FailoverEvent{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	failover := models.FailoverEvent{
		ID:         nextID("failover", len(s.failoverEvents)+1),
		SiteID:     input.SiteID,
		EventType:  input.EventType,
		Result:     input.Result,
		Detail:     input.Detail,
		Metadata:   cloneMap(input.Metadata),
		RecordedBy: input.RecordedBy,
		RecordedAt: nowString(),
		CreatedAt:  nowString(),
	}
	s.failoverEvents = append(s.failoverEvents, failover)
	event.ObjectID = failover.ID
	event.AfterValue = failover
	s.appendAuditLocked(event)
	return cloneFailoverEvent(failover), nil
}

func (s *SeedStore) ListFailoverEvents(ctx context.Context) ([]models.FailoverEvent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]models.FailoverEvent, len(s.failoverEvents))
	for i, event := range s.failoverEvents {
		out[i] = cloneFailoverEvent(event)
	}
	return out, nil
}

func (s *SeedStore) topologySnapshotLocked() models.TopologySnapshot {
	nodes := make([]models.TopologyNode, 0, len(s.nodes))
	for _, node := range s.nodes {
		nodes = append(nodes, topologyNodeFromNode(node))
	}
	return models.TopologySnapshot{
		Sites:                   cloneSites(s.topologySites),
		Nodes:                   nodes,
		AuthoritativeClusters:   cloneAuthoritativeClusters(s.authoritativeClusters),
		ResolverPools:           cloneResolverPools(s.resolverPools),
		EdgePools:               cloneEdgePools(s.edgePools),
		ZoneReplicationPolicies: cloneReplicationPolicies(s.replicationPolicies),
		ZoneReplicationStatus:   append([]models.ZoneReplicationStatus(nil), s.replicationStatuses...),
		TSIGKeys:                topologydomain.RedactTSIGKeys(s.tsigKeys),
		FailoverEvents:          cloneFailoverEvents(s.failoverEvents),
		Health:                  siteHealthLocked(s.topologySites, s.nodes, s.resolverPools, s.edgePools),
	}
}

func topologyNodeFromNode(node models.Node) models.TopologyNode {
	return models.TopologyNode{
		NodeID:        node.ID,
		Hostname:      node.Hostname,
		Site:          node.Site,
		ManagementIP:  node.ManagementIP,
		Roles:         append([]models.NodeRole(nil), node.Roles...),
		Status:        node.Status,
		ClientFacing:  hasNodeRole(node.Roles, models.NodeRoleResolver) || hasNodeRole(node.Roles, models.NodeRoleEdge) || hasNodeRole(node.Roles, models.NodeRoleAuthSecondary),
		HiddenPrimary: hasNodeRole(node.Roles, models.NodeRoleAuthPrimary),
	}
}

func hasNodeRole(roles []models.NodeRole, role models.NodeRole) bool {
	for _, candidate := range roles {
		if candidate == role {
			return true
		}
	}
	return false
}

func siteHealthLocked(sites []models.Site, nodes []models.Node, resolverPools []models.ResolverPool, edgePools []models.EdgePool) []models.SiteHealthSummary {
	out := []models.SiteHealthSummary{}
	for _, site := range sites {
		summary := models.SiteHealthSummary{SiteID: site.ID, SiteCode: site.Code, Status: "healthy"}
		for _, node := range nodes {
			if !strings.EqualFold(node.Site, site.Code) && !strings.EqualFold(node.Site, site.ID) {
				continue
			}
			switch node.Status {
			case models.NodeStatusHealthy:
				summary.HealthyNodes++
			case models.NodeStatusWarning:
				summary.WarningNodes++
			case models.NodeStatusCritical:
				summary.CriticalNodes++
			case models.NodeStatusOffline, models.NodeStatusDisabled:
				summary.OfflineNodes++
			}
			if hasNodeRole(node.Roles, models.NodeRoleAuthPrimary) || hasNodeRole(node.Roles, models.NodeRoleAuthSecondary) {
				summary.AuthoritativeNodes++
			}
		}
		for _, pool := range resolverPools {
			if strings.EqualFold(pool.Site, site.Code) || strings.EqualFold(pool.Site, site.ID) {
				summary.ResolverPools++
			}
		}
		for _, pool := range edgePools {
			if strings.EqualFold(pool.Site, site.Code) || strings.EqualFold(pool.Site, site.ID) {
				summary.EdgePools++
			}
		}
		if summary.CriticalNodes > 0 || summary.OfflineNodes > 0 {
			summary.Status = "critical"
		} else if summary.WarningNodes > 0 || summary.ResolverPools == 0 || summary.EdgePools == 0 {
			summary.Status = "warning"
		}
		out = append(out, summary)
	}
	return out
}

func defaultString(value string, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return strings.TrimSpace(value)
}

func secretPreview(secret string) string {
	if len(secret) <= 8 {
		return "redacted"
	}
	return secret[:4] + "..." + secret[len(secret)-4:]
}

func cloneSite(site models.Site) models.Site {
	site.NetworkCIDRs = append([]string(nil), site.NetworkCIDRs...)
	return site
}

func cloneSites(sites []models.Site) []models.Site {
	out := make([]models.Site, len(sites))
	for i, site := range sites {
		out[i] = cloneSite(site)
	}
	return out
}

func cloneAuthoritativeCluster(cluster models.AuthoritativeCluster) models.AuthoritativeCluster {
	cluster.ZoneNames = append([]string(nil), cluster.ZoneNames...)
	cluster.Members = append([]models.AuthoritativeClusterMember(nil), cluster.Members...)
	return cluster
}

func cloneAuthoritativeClusters(clusters []models.AuthoritativeCluster) []models.AuthoritativeCluster {
	out := make([]models.AuthoritativeCluster, len(clusters))
	for i, cluster := range clusters {
		out[i] = cloneAuthoritativeCluster(cluster)
	}
	return out
}

func cloneResolverPool(pool models.ResolverPool) models.ResolverPool {
	pool.Members = append([]models.ResolverPoolMember(nil), pool.Members...)
	pool.AuthServers = append([]string(nil), pool.AuthServers...)
	pool.TrustedCIDRs = append([]string(nil), pool.TrustedCIDRs...)
	return pool
}

func cloneResolverPools(pools []models.ResolverPool) []models.ResolverPool {
	out := make([]models.ResolverPool, len(pools))
	for i, pool := range pools {
		out[i] = cloneResolverPool(pool)
	}
	return out
}

func cloneEdgePool(pool models.EdgePool) models.EdgePool {
	pool.Members = append([]models.EdgePoolMember(nil), pool.Members...)
	pool.Backends = append([]string(nil), pool.Backends...)
	return pool
}

func cloneEdgePools(pools []models.EdgePool) []models.EdgePool {
	out := make([]models.EdgePool, len(pools))
	for i, pool := range pools {
		out[i] = cloneEdgePool(pool)
	}
	return out
}

func cloneReplicationPolicy(policy models.ZoneReplicationPolicy) models.ZoneReplicationPolicy {
	policy.TargetNodeIDs = append([]string(nil), policy.TargetNodeIDs...)
	return policy
}

func cloneReplicationPolicies(policies []models.ZoneReplicationPolicy) []models.ZoneReplicationPolicy {
	out := make([]models.ZoneReplicationPolicy, len(policies))
	for i, policy := range policies {
		out[i] = cloneReplicationPolicy(policy)
	}
	return out
}

func cloneFailoverEvent(event models.FailoverEvent) models.FailoverEvent {
	event.Metadata = cloneMap(event.Metadata)
	return event
}

func cloneFailoverEvents(events []models.FailoverEvent) []models.FailoverEvent {
	out := make([]models.FailoverEvent, len(events))
	for i, event := range events {
		out[i] = cloneFailoverEvent(event)
	}
	return out
}
