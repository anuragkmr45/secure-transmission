package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/dnsprobe"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/validation"
)

type ObservedStateWorkerConfig struct {
	WorkerID                    string
	PollInterval                time.Duration
	Timeout                     time.Duration
	ZoneID                      string
	ZoneName                    string
	FQDN                        string
	RecordType                  string
	ExpectedRRSet               []string
	ExpectedTTL                 int
	DesiredGeneration           string
	BestKnownObservedGeneration string
	Targets                     []ObservedStateProbeTarget
}

type ObservedStateProbeTarget struct {
	ObservationSource string
	Role              string
	Server            string
	Port              int
	Protocol          string
}

type ObservedStateWatchSpec struct {
	ZoneID        string
	ZoneName      string
	FQDN          string
	RecordType    string
	ExpectedRRSet []string
	ExpectedTTL   int
}

type ObservedStateWorkerRunResult struct {
	Recorded         bool
	ObservationCount int
	FailedTargets    int
	ConvergenceState string
	DriftState       string
	ObservedStateID  string
}

type HexShieldApplicationRecordObservedStateRunResult struct {
	WatchedChanges int
	Recorded       int
	Failed         int
}

func ParseObservedStateExpectedRRSet(value string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return canonicalRRSet(strings.Split(value, ","))
}

func ParseObservedStateProbeTargets(value string) ([]ObservedStateProbeTarget, error) {
	if strings.TrimSpace(value) == "" {
		return nil, errors.New("observed state probe targets are required")
	}
	rawTargets := strings.Split(value, ";")
	targets := make([]ObservedStateProbeTarget, 0, len(rawTargets))
	for _, rawTarget := range rawTargets {
		rawTarget = strings.TrimSpace(rawTarget)
		if rawTarget == "" {
			continue
		}
		parts := strings.Split(rawTarget, ",")
		if len(parts) != 5 {
			return nil, errors.New("observed state probe target must be source,role,server,port,protocol")
		}
		port, err := strconv.Atoi(strings.TrimSpace(parts[3]))
		if err != nil {
			return nil, errors.New("observed state probe target port must be numeric")
		}
		if port < 1 || port > 65535 {
			return nil, errors.New("observed state probe target port must be between 1 and 65535")
		}
		source := strings.TrimSpace(parts[0])
		role := strings.TrimSpace(parts[1])
		server := strings.TrimSpace(parts[2])
		protocol := strings.TrimSpace(parts[4])
		if source == "" || role == "" || server == "" || protocol == "" {
			return nil, errors.New("observed state probe target source, role, server, and protocol are required")
		}
		targets = append(targets, ObservedStateProbeTarget{
			ObservationSource: source,
			Role:              role,
			Server:            server,
			Port:              port,
			Protocol:          protocol,
		})
	}
	if len(targets) == 0 {
		return nil, errors.New("observed state probe targets are required")
	}
	return targets, nil
}

func ParseObservedStateWatchSpecs(value string) ([]ObservedStateWatchSpec, error) {
	if strings.TrimSpace(value) == "" {
		return nil, nil
	}
	rawWatches := strings.Split(value, ";")
	watches := make([]ObservedStateWatchSpec, 0, len(rawWatches))
	for _, rawWatch := range rawWatches {
		rawWatch = strings.TrimSpace(rawWatch)
		if rawWatch == "" {
			continue
		}
		parts := strings.Split(rawWatch, "|")
		if len(parts) != 6 {
			return nil, errors.New("observed state watch must be zoneID|zoneName|fqdn|recordType|expectedRRset|expectedTTL")
		}
		expectedTTL, err := strconv.Atoi(strings.TrimSpace(parts[5]))
		if err != nil {
			return nil, errors.New("observed state watch expected TTL must be numeric")
		}
		if expectedTTL < 0 || expectedTTL > 86400 {
			return nil, errors.New("observed state watch expected TTL must be between 0 and 86400")
		}
		zoneID := strings.TrimSpace(parts[0])
		zoneName := strings.TrimSpace(parts[1])
		fqdn := strings.TrimSpace(parts[2])
		recordType := strings.TrimSpace(parts[3])
		if zoneID == "" || zoneName == "" || fqdn == "" || recordType == "" {
			return nil, errors.New("observed state watch zoneID, zoneName, fqdn, and recordType are required")
		}
		watches = append(watches, ObservedStateWatchSpec{
			ZoneID:        zoneID,
			ZoneName:      zoneName,
			FQDN:          fqdn,
			RecordType:    recordType,
			ExpectedRRSet: ParseObservedStateExpectedRRSet(parts[4]),
			ExpectedTTL:   expectedTTL,
		})
	}
	if len(watches) > 64 {
		return nil, errors.New("observed state watches exceed the maximum of 64")
	}
	if len(watches) == 0 {
		return nil, errors.New("observed state watches are required when HEXDNS_OBSERVED_STATE_WATCHES is set")
	}
	return watches, nil
}

func (s *Server) RunObservedStateWorker(ctx context.Context, cfg ObservedStateWorkerConfig) error {
	cfg, err := normalizeObservedStateWorkerConfig(cfg)
	if err != nil {
		return err
	}
	if _, err := s.RunObservedStateWorkerOnce(ctx, cfg); err != nil {
		return err
	}
	ticker := time.NewTicker(cfg.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			result, err := s.RunObservedStateWorkerOnce(ctx, cfg)
			if err != nil {
				if errors.Is(err, context.Canceled) {
					return err
				}
				s.logger.Error("observed state worker iteration failed", "worker_id", cfg.WorkerID, "error", safeAuditMessage(err.Error()))
				continue
			}
			s.logger.Info("observed state worker iteration completed",
				"worker_id", cfg.WorkerID,
				"recorded", result.Recorded,
				"observations", result.ObservationCount,
				"failed_targets", result.FailedTargets,
				"convergence_state", result.ConvergenceState,
				"drift_state", result.DriftState,
			)
		}
	}
}

func (s *Server) RunHexShieldApplicationRecordObservedStateWorker(ctx context.Context, cfg ObservedStateWorkerConfig) error {
	cfg.WorkerID = strings.TrimSpace(cfg.WorkerID)
	if cfg.WorkerID == "" {
		return errors.New("observed state worker ID is required")
	}
	if cfg.PollInterval < time.Second || cfg.PollInterval > 24*time.Hour {
		return errors.New("observed state poll interval must be between 1s and 24h")
	}
	if cfg.Timeout < 500*time.Millisecond || cfg.Timeout > 10*time.Second {
		return errors.New("observed state timeout must be between 500ms and 10s")
	}
	if len(cfg.Targets) == 0 || len(cfg.Targets) > 64 {
		return errors.New("observed state worker requires between 1 and 64 targets")
	}
	if _, err := s.RunHexShieldApplicationRecordObservedStateWorkerOnce(ctx, cfg); err != nil {
		return err
	}
	ticker := time.NewTicker(cfg.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			result, err := s.RunHexShieldApplicationRecordObservedStateWorkerOnce(ctx, cfg)
			if err != nil {
				if errors.Is(err, context.Canceled) {
					return err
				}
				s.logger.Error("HexShield application-record observed state worker iteration failed", "worker_id", cfg.WorkerID, "error", safeAuditMessage(err.Error()))
				continue
			}
			s.logger.Info("HexShield application-record observed state worker iteration completed",
				"worker_id", cfg.WorkerID,
				"watched_changes", result.WatchedChanges,
				"recorded", result.Recorded,
				"failed", result.Failed,
			)
		}
	}
}

func (s *Server) RunHexShieldApplicationRecordObservedStateWorkerOnce(ctx context.Context, cfg ObservedStateWorkerConfig) (HexShieldApplicationRecordObservedStateRunResult, error) {
	var result HexShieldApplicationRecordObservedStateRunResult
	changes, err := s.store.ListIntegrationApplicationRecordChangeSets(ctx, "hexdns")
	if err != nil {
		return result, fmt.Errorf("list HexShield application-record changes: %w", err)
	}
	watches := latestHexShieldApplicationRecordObservedStateWatches(changes)
	result.WatchedChanges = len(watches)
	for index, watch := range watches {
		run, err := s.RunObservedStateWorkerOnce(ctx, ObservedStateWorkerConfig{
			WorkerID:                    fmt.Sprintf("%s-%d", cfg.WorkerID, index+1),
			PollInterval:                cfg.PollInterval,
			Timeout:                     cfg.Timeout,
			ZoneID:                      watch.ZoneID,
			ZoneName:                    watch.ZoneName,
			FQDN:                        watch.FQDN,
			RecordType:                  watch.RecordType,
			ExpectedRRSet:               watch.ExpectedRRSet,
			ExpectedTTL:                 watch.ExpectedTTL,
			DesiredGeneration:           watch.DesiredGeneration,
			BestKnownObservedGeneration: watch.BestKnownObservedGeneration,
			Targets:                     cfg.Targets,
		})
		if err != nil {
			result.Failed++
			s.logger.Error("HexShield application-record observed state failed", "worker_id", cfg.WorkerID, "change_id", watch.ChangeID, "error", safeAuditMessage(err.Error()))
			continue
		}
		if run.Recorded {
			result.Recorded++
		}
	}
	return result, ctx.Err()
}

type hexShieldApplicationRecordObservedStateWatch struct {
	ObservedStateWatchSpec
	ChangeID                    string
	DesiredGeneration           string
	BestKnownObservedGeneration string
}

func latestHexShieldApplicationRecordObservedStateWatches(changes []models.ZoneChangeSetResult) []hexShieldApplicationRecordObservedStateWatch {
	latest := map[string]hexShieldApplicationRecordObservedStateWatch{}
	keys := []string{}
	for _, change := range changes {
		if change.IntegrationKind != hexShieldApplicationRecordIntegrationKind && change.IntegrationKind != hexShieldApplicationRecordRemovalIntegrationKind {
			continue
		}
		filter := hexShieldReadFilterFromMetadata(change)
		if filter.FQDN == "" || filter.RecordName == "" || filter.RecordType == "" {
			continue
		}
		recordSet, hasRecordSet := hexShieldDesiredRecordSet(change, filter)
		if change.IntegrationKind == hexShieldApplicationRecordIntegrationKind && !hasRecordSet {
			continue
		}
		expectedRRSet := append([]string(nil), recordSet.Values...)
		expectedTTL := recordSet.TTL
		if change.IntegrationKind == hexShieldApplicationRecordRemovalIntegrationKind {
			expectedRRSet = []string{}
			expectedTTL = hexShieldMetadataInt(change.IntegrationMetadata, "expectedTtl")
		}
		key := strings.Join([]string{change.ZoneID, dns.CanonicalZoneName(filter.FQDN), string(filter.RecordType)}, "|")
		if _, exists := latest[key]; !exists {
			keys = append(keys, key)
		}
		latest[key] = hexShieldApplicationRecordObservedStateWatch{
			ObservedStateWatchSpec: ObservedStateWatchSpec{
				ZoneID:        change.ZoneID,
				ZoneName:      change.ZoneName,
				FQDN:          filter.FQDN,
				RecordType:    string(filter.RecordType),
				ExpectedRRSet: expectedRRSet,
				ExpectedTTL:   expectedTTL,
			},
			ChangeID:          change.ChangeSetID,
			DesiredGeneration: strconv.FormatInt(change.ZoneGeneration, 10),
		}
	}
	sort.Strings(keys)
	out := make([]hexShieldApplicationRecordObservedStateWatch, 0, len(keys))
	for _, key := range keys {
		out = append(out, latest[key])
	}
	return out
}

func hexShieldDesiredRecordSet(change models.ZoneChangeSetResult, filter hexShieldReadFilter) (models.ZoneDesiredRecordSet, bool) {
	for _, recordSet := range change.RecordSets {
		if dns.RecordSetKey(recordSet.Name, recordSet.Type) == dns.RecordSetKey(filter.RecordName, filter.RecordType) {
			return recordSet, true
		}
	}
	return models.ZoneDesiredRecordSet{}, false
}

func (s *Server) RunObservedStateWorkerOnce(ctx context.Context, cfg ObservedStateWorkerConfig) (ObservedStateWorkerRunResult, error) {
	var result ObservedStateWorkerRunResult
	cfg, err := normalizeObservedStateWorkerConfig(cfg)
	if err != nil {
		return result, err
	}
	zone, err := s.store.GetZone(ctx, cfg.ZoneID)
	if err != nil {
		return result, fmt.Errorf("load observed-state zone: %w", err)
	}
	zoneName := dns.CanonicalZoneName(observedFirstNonEmpty(cfg.ZoneName, zone.Name))
	timestamp := time.Now().UTC().Format(time.RFC3339Nano)
	observations := []models.ZoneObservedStateObservation{}
	failedObservations := []models.ZoneObservedStateFailure{}
	observedTTL := map[string]int{}
	soaSerials := []string{}
	targetRoles := map[string]bool{}
	failedRoles := map[string]bool{}
	for _, target := range cfg.Targets {
		targetRoles[target.Role] = true
		probe := dnsprobe.Probe{
			Server:          target.Server,
			Port:            target.Port,
			Protocol:        target.Protocol,
			QueryName:       cfg.FQDN,
			QueryType:       cfg.RecordType,
			ExpectedAnswers: cfg.ExpectedRRSet,
			TimeoutMS:       int(cfg.Timeout.Milliseconds()),
		}
		rrset := dnsprobe.Run(ctx, probe)
		soa := dnsprobe.Run(ctx, dnsprobe.Probe{
			Server:    target.Server,
			Port:      target.Port,
			Protocol:  target.Protocol,
			QueryName: zoneName,
			QueryType: "SOA",
			TimeoutMS: int(cfg.Timeout.Milliseconds()),
		})
		serial := soaSerialFromProbe(soa)
		answers := canonicalRRSet(rrset.Answers)
		emptyExpectedRRSet := len(cfg.ExpectedRRSet) == 0
		emptyObservedRRSet := len(answers) == 0
		if rrset.Status != "passed" || (!emptyExpectedRRSet && emptyObservedRRSet) ||
			(!emptyObservedRRSet && rrset.ObservedTTL <= 0) || (emptyObservedRRSet && rrset.ObservedTTL != 0) {
			result.FailedTargets++
			failedRoles[target.Role] = true
			failedObservations = append(failedObservations, models.ZoneObservedStateFailure{
				ObservationSource:    target.ObservationSource,
				Role:                 target.Role,
				Server:               target.Server,
				Port:                 target.Port,
				Protocol:             target.Protocol,
				ZoneID:               cfg.ZoneID,
				Zone:                 zoneName,
				FQDN:                 cfg.FQDN,
				RecordType:           cfg.RecordType,
				RCode:                rrset.RCode,
				Message:              observedFirstNonEmpty(rrset.Message, "complete RRset observation failed"),
				ObservationTimestamp: timestamp,
			})
			continue
		}
		observedRecordTTL := rrset.ObservedTTL
		if observedRecordTTL <= 0 {
			observedRecordTTL = cfg.ExpectedTTL
		}
		rrsetDigest := observedRRSetDigest(zoneName, cfg.FQDN, cfg.RecordType, observedRecordTTL, answers)
		zoneDigest := digestLines([]string{zoneName, cfg.FQDN, cfg.RecordType, serial, rrsetDigest})
		observedTTL[target.ObservationSource] = rrset.ObservedTTL
		if serial != "" {
			soaSerials = append(soaSerials, serial)
		}
		observations = append(observations, models.ZoneObservedStateObservation{
			ObservationSource:           target.ObservationSource,
			Role:                        target.Role,
			Server:                      target.Server,
			Port:                        target.Port,
			Protocol:                    target.Protocol,
			ZoneID:                      cfg.ZoneID,
			Zone:                        zoneName,
			FQDN:                        cfg.FQDN,
			RecordType:                  cfg.RecordType,
			RCode:                       rrset.RCode,
			CompleteObservedRRSet:       answers,
			ObservedTTL:                 rrset.ObservedTTL,
			RRSetDigest:                 rrsetDigest,
			ZoneDigest:                  zoneDigest,
			SOASerial:                   observedFirstNonEmpty(serial, "UNKNOWN"),
			RRSetState:                  rrsetState(cfg.ExpectedRRSet, answers),
			DesiredGeneration:           cfg.DesiredGeneration,
			BestKnownObservedGeneration: cfg.BestKnownObservedGeneration,
			ObservationTimestamp:        timestamp,
			ConvergenceState:            convergenceState(cfg.ExpectedRRSet, answers),
			DriftState:                  "PENDING_AGGREGATION",
			SOASerialState:              "PENDING_AGGREGATION",
			DNSSECState:                 "DNSSEC_NOT_OBSERVED",
			SecondaryTransferState:      roleState(target.Role, "secondary", targetRoles, failedRoles),
			DNSDistVIPResult:            roleState(target.Role, "vip", targetRoles, failedRoles),
			ResolverResult:              roleState(target.Role, "resolver", targetRoles, failedRoles),
		})
	}
	if len(observations) == 0 {
		return result, errors.New("observed state worker produced no complete DNS observations")
	}
	topRRSet := canonicalRRSet(observations[0].CompleteObservedRRSet)
	topTTL := cfg.ExpectedTTL
	if topTTL <= 0 && len(observations) > 0 {
		topTTL = observations[0].ObservedTTL
	}
	topRRSetDigest := observedRRSetDigest(zoneName, cfg.FQDN, cfg.RecordType, topTTL, topRRSet)
	topSerial := aggregateSOASerial(soaSerials)
	topZoneDigest := digestLines([]string{zoneName, cfg.FQDN, cfg.RecordType, topSerial, topRRSetDigest})
	topConvergence := aggregateConvergenceState(cfg.ExpectedRRSet, observations, result.FailedTargets)
	topDrift := aggregateDriftState(soaSerials)
	for i := range observations {
		observations[i].DriftState = topDrift
		if observations[i].SOASerial == topSerial {
			observations[i].SOASerialState = "MATCH"
		} else if topSerial == "UNKNOWN" {
			observations[i].SOASerialState = "UNKNOWN"
		} else {
			observations[i].SOASerialState = "DIVERGED"
		}
	}
	artifact := models.ZoneObservedStateArtifact{
		SchemaVersion:               "hexdns-observed-state-v1",
		ZoneID:                      cfg.ZoneID,
		Zone:                        zoneName,
		FQDN:                        cfg.FQDN,
		RecordType:                  cfg.RecordType,
		ExpectedRRSet:               canonicalRRSet(cfg.ExpectedRRSet),
		ExpectedTTL:                 cfg.ExpectedTTL,
		ObservedTTL:                 observedTTL,
		RRSetDigest:                 topRRSetDigest,
		ZoneDigest:                  topZoneDigest,
		SOASerial:                   topSerial,
		DesiredGeneration:           cfg.DesiredGeneration,
		BestKnownObservedGeneration: cfg.BestKnownObservedGeneration,
		ObservationTimestamp:        timestamp,
		ConvergenceState:            topConvergence,
		DriftState:                  topDrift,
		DNSSECState:                 "DNSSEC_NOT_OBSERVED",
		SecondaryTransferState:      aggregateRoleState("secondary", targetRoles, failedRoles),
		DNSDistVIPResult:            aggregateRoleState("vip", targetRoles, failedRoles),
		ResolverResult:              aggregateRoleState("resolver", targetRoles, failedRoles),
		Observations:                observations,
		FailedObservations:          failedObservations,
	}
	if field, message, ok := validateZoneObservedStateArtifact(cfg.ZoneID, artifact); !ok {
		return result, fmt.Errorf("observed state worker generated invalid artifact field %s: %s", field, message)
	}
	actor := auth.SystemActor()
	event := audit.Event{
		EventType:        "topology.observed_state.worker",
		ActorID:          actor.ID,
		ActorType:        actor.Type,
		ActorDisplayName: actor.DisplayName,
		SourceIP:         "internal",
		UserAgent:        "HexDNS-Observed-State-Worker/1",
		Action:           "topology.observed_state.record",
		ObjectType:       "zone",
		ObjectID:         cfg.ZoneID,
		CorrelationID:    cfg.WorkerID,
		IdempotencyKey:   cfg.WorkerID + ":" + timestamp,
		Result:           "success",
	}
	recorded, err := s.store.RecordZoneObservedState(ctx, cfg.ZoneID, artifact, event)
	if err != nil {
		return result, fmt.Errorf("record observed state worker artifact: %w", err)
	}
	return ObservedStateWorkerRunResult{
		Recorded:         true,
		ObservationCount: len(observations),
		FailedTargets:    result.FailedTargets,
		ConvergenceState: topConvergence,
		DriftState:       topDrift,
		ObservedStateID:  recorded.ID,
	}, nil
}

func normalizeObservedStateWorkerConfig(cfg ObservedStateWorkerConfig) (ObservedStateWorkerConfig, error) {
	cfg.WorkerID = strings.TrimSpace(cfg.WorkerID)
	if cfg.WorkerID == "" {
		return cfg, errors.New("observed state worker ID is required")
	}
	if cfg.PollInterval < time.Second || cfg.PollInterval > 24*time.Hour {
		return cfg, errors.New("observed state poll interval must be between 1s and 24h")
	}
	if cfg.Timeout < 500*time.Millisecond || cfg.Timeout > 10*time.Second {
		return cfg, errors.New("observed state timeout must be between 500ms and 10s")
	}
	cfg.ZoneID = strings.TrimSpace(cfg.ZoneID)
	if strings.TrimSpace(cfg.ZoneName) != "" {
		cfg.ZoneName = dns.CanonicalZoneName(cfg.ZoneName)
	}
	cfg.FQDN = dns.CanonicalZoneName(cfg.FQDN)
	cfg.RecordType = strings.ToUpper(observedFirstNonEmpty(cfg.RecordType, "A"))
	if cfg.ZoneID == "" || cfg.FQDN == "" {
		return cfg, errors.New("observed state zone ID and FQDN are required")
	}
	if len(cfg.Targets) == 0 || len(cfg.Targets) > 64 {
		return cfg, errors.New("observed state worker requires between 1 and 64 targets")
	}
	cfg.ExpectedRRSet = canonicalRRSet(cfg.ExpectedRRSet)
	seenSources := map[string]struct{}{}
	for i := range cfg.Targets {
		target := &cfg.Targets[i]
		target.ObservationSource = strings.TrimSpace(target.ObservationSource)
		target.Role = strings.ToLower(strings.TrimSpace(target.Role))
		target.Server = strings.TrimSpace(target.Server)
		target.Protocol = strings.ToLower(observedFirstNonEmpty(target.Protocol, "udp"))
		if target.Port < 0 {
			return cfg, errors.New("observed state target port must be between 1 and 65535")
		}
		if target.Port == 0 {
			target.Port = 53
		}
		if target.ObservationSource == "" || target.Role == "" || target.Server == "" {
			return cfg, errors.New("observed state target source, role, and server are required")
		}
		if _, ok := seenSources[target.ObservationSource]; ok {
			return cfg, errors.New("observed state target observation sources must be unique")
		}
		seenSources[target.ObservationSource] = struct{}{}
		if target.Protocol != "udp" && target.Protocol != "tcp" {
			return cfg, errors.New("observed state target protocol must be udp or tcp")
		}
		if target.Port < 1 || target.Port > 65535 {
			return cfg, errors.New("observed state target port must be between 1 and 65535")
		}
	}
	return cfg, nil
}

func canonicalRRSet(values []string) []string {
	out := []string{}
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	sort.Strings(out)
	return out
}

func digestLines(values []string) string {
	sum := sha256.Sum256([]byte(strings.Join(values, "\n")))
	return hex.EncodeToString(sum[:])
}

func observedRRSetDigest(zoneName string, fqdn string, recordType string, ttl int, values []string) string {
	recordName, err := validation.NormalizeRecordName(fqdn, zoneName)
	if err != nil {
		return digestLines(values)
	}
	hash, err := dns.CanonicalRecordSetHash(dns.RecordSet{
		Name:   recordName,
		Type:   models.RecordType(strings.ToUpper(recordType)),
		TTL:    ttl,
		Values: values,
	})
	if err != nil {
		return digestLines(values)
	}
	return hash
}

func sameRRSet(expected []string, actual []string) bool {
	expected = canonicalRRSet(expected)
	actual = canonicalRRSet(actual)
	if len(expected) != len(actual) {
		return false
	}
	for i := range expected {
		if expected[i] != actual[i] {
			return false
		}
	}
	return true
}

func rrsetState(expected []string, actual []string) string {
	if len(expected) == 0 {
		return "OBSERVED"
	}
	if sameRRSet(expected, actual) {
		return "MATCH"
	}
	return "MISMATCH"
}

func convergenceState(expected []string, actual []string) string {
	if len(expected) == 0 {
		return "RRSET_OBSERVED_NO_EXPECTATION"
	}
	if sameRRSet(expected, actual) {
		return "RRSET_CONVERGED"
	}
	return "RRSET_DIVERGED"
}

func aggregateConvergenceState(expected []string, observations []models.ZoneObservedStateObservation, failedTargets int) string {
	if failedTargets > 0 {
		return "RRSET_OBSERVATION_INCOMPLETE"
	}
	if len(expected) == 0 {
		return "RRSET_OBSERVED_NO_EXPECTATION"
	}
	for _, observation := range observations {
		if !sameRRSet(expected, observation.CompleteObservedRRSet) {
			return "RRSET_DIVERGED"
		}
	}
	return "RRSET_CONVERGED"
}

func aggregateSOASerial(serials []string) string {
	serials = canonicalRRSet(serials)
	if len(serials) == 0 {
		return "UNKNOWN"
	}
	return serials[len(serials)-1]
}

func aggregateDriftState(serials []string) string {
	serials = canonicalRRSet(serials)
	if len(serials) == 0 {
		return "SOA_SERIAL_UNKNOWN"
	}
	first := serials[0]
	for _, serial := range serials[1:] {
		if serial != first {
			return "SOA_SERIAL_DIVERGED"
		}
	}
	return "NO_DRIFT"
}

func soaSerialFromProbe(result dnsprobe.Result) string {
	if result.Status != "passed" || len(result.Answers) == 0 {
		return ""
	}
	fields := strings.Fields(result.Answers[0])
	if len(fields) < 3 {
		return ""
	}
	if _, err := strconv.ParseUint(fields[2], 10, 32); err != nil {
		return ""
	}
	return fields[2]
}

func roleState(role string, matcher string, targetRoles map[string]bool, failedRoles map[string]bool) string {
	if !strings.Contains(role, matcher) {
		return "NOT_APPLICABLE"
	}
	return aggregateRoleState(matcher, targetRoles, failedRoles)
}

func aggregateRoleState(matcher string, targetRoles map[string]bool, failedRoles map[string]bool) string {
	seen := false
	failed := false
	for role := range targetRoles {
		if strings.Contains(role, matcher) {
			seen = true
			if failedRoles[role] {
				failed = true
			}
		}
	}
	if !seen {
		return "NOT_APPLICABLE"
	}
	if failed {
		return strings.ToUpper(matcher) + "_OBSERVATION_FAILED"
	}
	switch matcher {
	case "secondary":
		return "SECONDARIES_CONVERGED"
	case "vip":
		return "DNSDIST_VIP_OK"
	case "resolver":
		return "RESOLVER_OK"
	default:
		return "OBSERVED"
	}
}

func observedFirstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
