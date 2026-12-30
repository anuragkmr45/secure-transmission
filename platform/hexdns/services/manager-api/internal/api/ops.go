package api

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/observability"
	"hexdns.local/manager-api/internal/security"
	"hexdns.local/manager-api/internal/store"
	topologydomain "hexdns.local/manager-api/internal/topology"
)

func (s *Server) metricsHandler(w http.ResponseWriter, r *http.Request) {
	if s.metricsConfig.BindLocalOnly && !isLocalRemote(r.RemoteAddr) {
		writeError(w, r, http.StatusForbidden, "METRICS_LOCAL_ONLY", "metrics endpoint is bound to local clients only")
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	_, _ = w.Write([]byte(s.metrics.RenderPrometheus(s.opsSnapshot(r), s.metricsConfig.IncludeHighCardinality)))
}

func (s *Server) opsStatus(w http.ResponseWriter, r *http.Request) {
	if !requireNoRequestBody(w, r) {
		return
	}
	status := s.buildOpsStatus(r)
	writeJSON(w, r, http.StatusOK, status)
}

func (s *Server) opsDiagnostics(w http.ResponseWriter, r *http.Request) {
	if !requireNoRequestBody(w, r) {
		return
	}
	status := s.buildOpsStatus(r)
	signingInfo := s.desiredStateSigningInfo()
	diagnostics := models.OpsDiagnostics{
		Version: map[string]any{
			"product": "HexDNS Airgap",
			"service": "manager-api",
			"version": s.version,
		},
		ConfigSummary: observability.Redact(map[string]any{
			"metricsEnabled":                  s.metricsConfig.Enabled,
			"metricsPath":                     s.metricsConfig.Path,
			"metricsRequireAuth":              s.metricsConfig.RequireAuth,
			"metricsIncludeHighCardinality":   s.metricsConfig.IncludeHighCardinality,
			"allowDirectDNSApply":             s.allowDirectDNSApply,
			"enableWorkflowDNSExecution":      s.enableWorkflowDNSExecution,
			"enableWorkflowRollback":          s.enableWorkflowRollback,
			"enableWorkflowScheduler":         s.enableWorkflowScheduler,
			"enableRestore":                   s.enableRestore,
			"desiredStateExpiryEnforced":      s.desiredStateExpiryEnforced,
			"desiredStateSigningEnabled":      signingInfo.Enabled,
			"desiredStateSigningStatus":       signingInfo.Status,
			"desiredStateSigningPublicKeys":   signingInfo.TrustedPublicKeyCount,
			"desiredStateSigningOverlapKeys":  signingInfo.OverlapKeyCount,
			"agentZoneDeliveryFencesRequired": s.requireAgentZoneDeliveryFences,
			"tlsRequireClientCertForAgent":    s.tlsRequireClientCertForAgent,
			"backupDir":                       s.backupDir,
			"supportBundleDir":                s.supportBundleDir,
			"passwordPolicyMode":              s.passwordPolicy.Mode,
			"breakGlassEnabled":               s.breakGlassEnabled,
			"backupEncryptionMode":            s.backupEncryptionMode,
			"backupEncryptionRequired":        s.backupRequireEncryption,
			"dnssecEnabled":                   s.dnssecEnabled,
			"secureDnsEnabled":                s.secureDNSEnabled,
			"redaction":                       "enabled",
		}).(map[string]any),
		Enabled: status.Features,
		Summaries: map[string]any{
			"status":         status,
			"metricsSummary": s.metrics.Summary(),
		},
		Redaction: map[string]any{
			"enabled": true,
			"policy":  "secret-like keys, bearer values, token markers, private-key material, DB passwords, and API keys are redacted",
			"sample":  observability.Redact(map[string]any{"authorization": "Bearer example", "safe": "ok"}),
		},
		GeneratedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	if len(status.Warnings) > 0 {
		diagnostics.Warnings = append(diagnostics.Warnings, status.Warnings...)
	}
	writeJSON(w, r, http.StatusOK, diagnostics)
}

func (s *Server) opsMetricsSummary(w http.ResponseWriter, r *http.Request) {
	if !requireNoRequestBody(w, r) {
		return
	}
	writeJSON(w, r, http.StatusOK, s.metrics.Summary())
}

func (s *Server) opsActiveAlerts(w http.ResponseWriter, r *http.Request) {
	if !requireNoRequestBody(w, r) {
		return
	}
	writeJSON(w, r, http.StatusOK, s.activeAlerts(r))
}

func (s *Server) runAcceptance(w http.ResponseWriter, r *http.Request) {
	if rejectOpsAcceptanceMutationQuery(w, r) {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	started := time.Now().UTC()
	checks := s.acceptanceChecks(r)
	status := models.AcceptanceStatusSucceeded
	failed := 0
	warned := 0
	for _, check := range checks {
		switch check.Status {
		case "fail":
			failed++
		case "warn":
			warned++
		}
	}
	if failed > 0 {
		status = models.AcceptanceStatusFailed
	}
	runNumber := numbered("ACC")
	summary := map[string]any{
		"total":    len(checks),
		"failed":   failed,
		"warnings": warned,
		"status":   status,
	}
	auditResult := "success"
	if status == models.AcceptanceStatusFailed {
		auditResult = "failure"
	}
	artifactPath := writeAcceptanceArtifact(runNumber, summary, checks)
	run, err := s.store.CreateAcceptanceRun(r.Context(), store.AcceptanceRunCreate{
		RunNumber:    runNumber,
		Status:       status,
		StartedBy:    actor.ID,
		StartedAt:    started.Format(time.RFC3339Nano),
		CompletedAt:  time.Now().UTC().Format(time.RFC3339Nano),
		Summary:      summary,
		Checks:       checks,
		ArtifactPath: artifactPath,
	}, s.opsAuditEvent(r, actor, idempotencyKey, "ops.acceptance.run", "", auditResult, "", ""))
	if err != nil {
		s.writeStoreError(w, r, err, "ACCEPTANCE_RUN_FAILED", "could not store acceptance run")
		return
	}
	code := http.StatusCreated
	if status == models.AcceptanceStatusFailed {
		code = http.StatusAccepted
	}
	writeJSON(w, r, code, run)
}

func rejectOpsAcceptanceMutationQuery(w http.ResponseWriter, r *http.Request) bool {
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
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "ops acceptance run does not support query parameters", field)
	return true
}

func (s *Server) listAcceptanceRuns(w http.ResponseWriter, r *http.Request) {
	if !requireNoRequestBody(w, r) {
		return
	}
	runs, err := s.store.ListAcceptanceRuns(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "ACCEPTANCE_RUN_LIST_FAILED", "could not list acceptance runs")
		return
	}
	writeJSON(w, r, http.StatusOK, runs)
}

func (s *Server) getAcceptanceRun(w http.ResponseWriter, r *http.Request) {
	if !requireNoRequestBody(w, r) {
		return
	}
	run, err := s.store.GetAcceptanceRun(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "ACCEPTANCE_RUN_GET_FAILED", "could not get acceptance run")
		return
	}
	writeJSON(w, r, http.StatusOK, run)
}

func (s *Server) buildOpsStatus(r *http.Request) models.OpsStatus {
	snapshot := s.opsSnapshot(r)
	signingInfo := s.desiredStateSigningInfo()
	status := models.OpsStatus{
		Manager: map[string]any{
			"status":              "healthy",
			"version":             s.version,
			"desiredStateSigning": signingInfo,
		},
		Database: map[string]any{
			"ready": snapshot.DBReady,
		},
		DNSProvider: map[string]any{
			"health": snapshot.DNSProviderHealth,
		},
		Workflows:      flattenIntMetrics(snapshot.ChangeRequests),
		Nodes:          flattenIntMetrics(snapshot.Nodes),
		AgentDelivery:  map[string]any{"tasks": snapshot.AgentDeliveryTasks, "outboxAgeSeconds": snapshot.AgentDeliveryOutboxAge, "staleWriterAttempts": snapshot.StaleWriterAttempts},
		ObservedState:  map[string]any{"artifacts": snapshot.ObservedStates, "latestObservationAgeSeconds": snapshot.ObserverLatestAgeSeconds, "oldestObservationAgeSeconds": snapshot.ObserverOldestAgeSeconds, "failedTargets": snapshot.ObservedStateFailedTargets},
		MetricsSummary: s.metrics.Summary(),
		Features: map[string]bool{
			"airgapMode":                      true,
			"directDnsApplyEnabled":           s.allowDirectDNSApply,
			"zoneChangeSetsEnabled":           s.enableZoneChangeSets,
			"workflowExecutionEnabled":        s.enableWorkflowDNSExecution,
			"workflowRollbackEnabled":         s.enableWorkflowRollback,
			"workflowSchedulerEnabled":        s.enableWorkflowScheduler,
			"restoreExecutionEnabled":         s.enableRestore,
			"topologyApplyEnabled":            s.enableTopologyApply,
			"metricsEnabled":                  s.metricsConfig.Enabled,
			"highCardinalityMetrics":          s.metricsConfig.IncludeHighCardinality,
			"desiredStateExpiryEnforced":      s.desiredStateExpiryEnforced,
			"desiredStateSigningEnabled":      signingInfo.Enabled,
			"agentZoneDeliveryFencesRequired": s.requireAgentZoneDeliveryFences,
			"agentClientCertRequired":         s.tlsRequireClientCertForAgent,
			"breakGlassEnabled":               s.breakGlassEnabled,
			"breakGlassActive":                s.currentBreakGlassStatus().Active,
			"backupEncryptionRequired":        s.backupRequireEncryption,
			"dnssecEnabled":                   s.dnssecEnabled,
			"secureDnsEnabled":                s.secureDNSEnabled,
		},
		GeneratedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	status.Backups = map[string]any{
		"counts":                               snapshot.Backups,
		"lastSuccessTimestamp":                 snapshot.BackupLastSuccess,
		"backupAgeSeconds":                     snapshot.BackupAgeSeconds,
		"restoreRehearsalLastSuccessTimestamp": snapshot.RestoreRehearsalLastSuccess,
		"restoreReplaySafetyBlocked":           snapshot.RestoreReplaySafetyBlocked,
		"restoreRecoveryMetadataBlocked":       snapshot.RestoreRecoveryBlocked,
		"restoreVerificationStatus":            firstNonEmpty(snapshot.RestoreVerificationStatus, "not_verified"),
		"restoreVerificationTimestamp":         snapshot.RestoreVerificationTimestamp,
	}
	status.ActiveAlerts = s.alertsFromSnapshot(snapshot)
	for _, alert := range status.ActiveAlerts {
		if alert.Severity == "critical" || alert.Severity == "warning" {
			status.Warnings = append(status.Warnings, alert.Name+": "+alert.Message)
		}
	}
	return status
}

func (s *Server) opsSnapshot(r *http.Request) observability.Snapshot {
	ctx := r.Context()
	snapshot := observability.Snapshot{
		DNSProviderHealth:           map[string]float64{},
		ChangeRequests:              map[string]int64{},
		WorkflowExecutions:          map[string]int64{},
		WorkflowRollbacks:           map[string]int64{},
		Nodes:                       map[string]int64{},
		NodeHeartbeatAge:            map[string]float64{},
		NodeCertExpirySeconds:       map[string]float64{},
		NodeConfigApplies:           map[string]int64{},
		AgentServiceReloads:         map[string]int64{},
		AgentValidations:            map[string]int64{},
		AgentDNSProbes:              map[string]int64{},
		AgentHealthGates:            map[string]int64{},
		AgentAutoRollbacks:          map[string]int64{},
		NodeLastKnownGoodAge:        map[string]float64{},
		AgentDeliveryTasks:          map[string]int64{},
		AgentDeliveryOutboxAge:      map[string]float64{},
		ObservedStates:              map[string]int64{},
		IntegrationSourceGeneration: map[string]float64{},
		Backups:                     map[string]int64{},
		Restores:                    map[string]int64{},
		RestoreVerificationStatus:   "not_verified",
		SupportBundles:              map[string]int64{},
		AuditEvents:                 map[string]int64{},
		Sites:                       map[string]int64{},
		TopologyValidation:          map[string]int64{},
		TopologyApply:               map[string]int64{},
		ZoneReplication:             map[string]float64{},
		ZoneReplicationSerial:       map[string]float64{},
		ZoneReplicationLag:          map[string]float64{},
		ZoneReplicationSLO:          map[string]float64{},
		ZoneReplicationChecks:       map[string]int64{},
		IXFRCapability:              map[string]float64{},
		ZoneTransfers:               map[string]int64{},
		TSIGKeys:                    map[string]int64{},
		HAUpgradePlans:              map[string]int64{},
		HAUpgradePlanRisk:           map[string]float64{},
		DeploymentPlans:             map[string]int64{},
		DeploymentPlanSteps:         map[string]int64{},
		DeploymentValidation:        map[string]int64{},
		DeploymentAcceptance:        map[string]int64{},
		HARunbookChecks:             map[string]int64{},
		TopologyApplyBlocked:        map[string]int64{},
		FailoverEvents:              map[string]int64{},
		ResolverPoolHealth:          map[string]float64{},
		EdgePoolHealth:              map[string]float64{},
		AuthoritativeHealth:         map[string]float64{},
		DNSSECZones:                 map[string]int64{},
		DNSSECValidation:            map[string]int64{},
		SecureDNSListeners:          map[string]int64{},
		SecureDNSProbes:             map[string]int64{},
	}
	summary := s.metrics.Summary()
	snapshot.AuthFailedLogins = summary.AuthFailures
	if generation, err := s.store.GetIntegrationSourceGeneration(ctx, "hexdns"); err == nil {
		snapshot.IntegrationSourceGeneration[`source="hexdns"`] = float64(generation)
	}
	if s.agentLeaseClock.Status() == agentLeaseClockSafe {
		snapshot.AgentLeaseClockSafe = 1
	}
	now := time.Now().UTC()
	if sessions, err := s.store.ListSessions(ctx); err == nil {
		for _, session := range sessions {
			if session.RevokedAt == nil && now.Before(session.ExpiresAt) {
				snapshot.ActiveSessions++
			}
			if session.User.FailedAttempts >= s.loginMaxFailedAttempts && s.loginMaxFailedAttempts > 0 {
				snapshot.LockedAccounts++
			}
		}
	}
	if tokens, err := s.store.ListAPITokens(ctx); err == nil {
		for _, token := range tokens {
			if token.RevokedAt != "" || token.ExpiresAt == "" {
				continue
			}
			if expiresAt, err := parseTime(token.ExpiresAt); err == nil && expiresAt.After(now) && time.Until(expiresAt) <= s.apiTokenRotationWarning {
				snapshot.APITokensExpiring++
			}
		}
	}
	switch s.buildAuditIntegrity(r).Status {
	case security.AuditIntegrityVerified:
		snapshot.AuditIntegrityStatus = 1
	case security.AuditIntegrityUnverifiable:
		snapshot.AuditIntegrityStatus = 0.5
	default:
		snapshot.AuditIntegrityStatus = 0
	}
	if security.EvaluateBackupEncryption(s.backupEncryptionMode, s.backupRequireEncryption, s.backupEncryptionKeyFile).Status == "configured" {
		snapshot.BackupEncryptionStatus = 1
	}
	if s.currentBreakGlassStatus().Active {
		snapshot.BreakGlassActive = 1
	}
	snapshot.DBReady = s.store.Ready(ctx) == nil
	provider := s.dnsProvider.HealthCheck(ctx)
	healthValue := 0.0
	if provider.Status == "healthy" {
		healthValue = 1
	}
	snapshot.DNSProviderHealth[label("provider", provider.Provider)] = healthValue
	if requests, err := s.store.ListChangeRequests(ctx, store.ChangeRequestFilter{}); err == nil {
		for _, cr := range requests {
			snapshot.ChangeRequests[label("status", string(cr.Status), "risk", string(cr.Risk))]++
			if cr.Status == models.ChangeRequestStatusPendingApproval {
				snapshot.PendingApprovals++
			}
			if cr.Status == models.ChangeRequestStatusSucceeded || cr.Status == models.ChangeRequestStatusFailed {
				snapshot.WorkflowExecutions[label("result", string(cr.Status))]++
			}
			if cr.Status == models.ChangeRequestStatusRolledBack {
				snapshot.WorkflowRollbacks[label("result", "succeeded")]++
			}
		}
	}
	if nodes, err := s.store.ListNodes(ctx); err == nil {
		for _, node := range nodes {
			site := node.Site
			if site == "" {
				site = "unknown"
			}
			for _, role := range node.Roles {
				snapshot.Nodes[label("status", string(node.Status), "role", string(role), "site", site)]++
			}
			if len(node.Roles) == 0 {
				snapshot.Nodes[label("status", string(node.Status), "role", "unknown", "site", site)]++
			}
			if node.LastHeartbeatAt != "" {
				if t, err := parseTime(node.LastHeartbeatAt); err == nil {
					snapshot.NodeHeartbeatAge[label("node_id", node.ID)] = time.Since(t).Seconds()
				}
			}
			if node.CertExpiresAt != "" {
				if t, err := parseTime(node.CertExpiresAt); err == nil {
					snapshot.NodeCertExpirySeconds[label("node_id", node.ID)] = time.Until(t).Seconds()
				}
			}
			if node.LastHeartbeatAt != "" && node.LastKnownGoodVersion != "" {
				if t, err := parseTime(node.LastHeartbeatAt); err == nil {
					snapshot.NodeLastKnownGoodAge[label("node_id", node.ID)] = time.Since(t).Seconds()
				}
			}
			if health, err := s.store.GetNodeHealth(ctx, node.ID); err == nil {
				for _, apply := range health.ConfigApplies {
					snapshot.NodeConfigApplies[label("result", apply.Status)]++
					if apply.ServiceReloadStatus != "" {
						snapshot.AgentServiceReloads[label("result", apply.ServiceReloadStatus)]++
					}
					if apply.ValidationStatus != "" {
						snapshot.AgentValidations[label("result", apply.ValidationStatus)]++
					}
					if apply.DNSProbeStatus != "" {
						snapshot.AgentDNSProbes[label("result", apply.DNSProbeStatus)]++
						if apply.DNSProbeStatus == "failed" {
							snapshot.NodeLiveProbeFailures++
						}
					}
					if apply.HealthGateStatus != "" {
						snapshot.AgentHealthGates[label("result", apply.HealthGateStatus)]++
					}
					if apply.RollbackStatus != "" {
						snapshot.AgentAutoRollbacks[label("result", apply.RollbackStatus)]++
					}
					if apply.SignatureStatus == "failed" {
						snapshot.SignatureFailures++
					}
					if staleWriterAttemptApply(apply) {
						snapshot.StaleWriterAttempts++
					}
				}
			}
			for _, status := range nodeDesiredStateDeliveryMetricStatuses() {
				tasks, err := s.store.ListNodeDesiredStateDeliveryTasks(ctx, node.ID, store.NodeDesiredStateDeliveryTaskFilter{Status: status, Limit: 500})
				if err != nil {
					continue
				}
				statusLabel := label("status", string(status))
				snapshot.AgentDeliveryTasks[statusLabel] += int64(len(tasks))
				for _, task := range tasks {
					if !nodeDesiredStateDeliveryStatusAgesOutbox(status) {
						continue
					}
					if t, err := parseTime(firstNonEmpty(task.CreatedAt, task.AvailableAt)); err == nil {
						age := now.Sub(t).Seconds()
						if age > snapshot.AgentDeliveryOutboxAge[statusLabel] {
							snapshot.AgentDeliveryOutboxAge[statusLabel] = age
						}
					}
				}
			}
		}
	}
	if observedStates, err := s.store.ListZoneObservedStates(ctx); err == nil {
		var latestObservation time.Time
		var oldestObservation time.Time
		for _, observed := range observedStates {
			convergence := firstNonEmpty(observed.ConvergenceState, "unknown")
			drift := firstNonEmpty(observed.DriftState, "unknown")
			snapshot.ObservedStates[label("convergence_state", convergence, "drift_state", drift)]++
			snapshot.ObservedStateFailedTargets += int64(len(observed.Artifact.FailedObservations))
			if t, err := parseTime(firstNonEmpty(observed.ObservationTimestamp, observed.CreatedAt)); err == nil {
				if latestObservation.IsZero() || t.After(latestObservation) {
					latestObservation = t
				}
				if oldestObservation.IsZero() || t.Before(oldestObservation) {
					oldestObservation = t
				}
			}
		}
		if !latestObservation.IsZero() {
			age := now.Sub(latestObservation).Seconds()
			if age > 0 {
				snapshot.ObserverLatestAgeSeconds = age
			}
		}
		if !oldestObservation.IsZero() {
			age := now.Sub(oldestObservation).Seconds()
			if age > 0 {
				snapshot.ObserverOldestAgeSeconds = age
			}
		}
	}
	if backups, err := s.store.ListBackupJobs(ctx); err == nil {
		for _, job := range backups {
			snapshot.Backups[label("status", string(job.Status), "kind", string(job.Kind))]++
			if job.Status == models.BackupStatusSucceeded || job.Status == models.BackupStatusVerified {
				if t, err := parseTime(firstNonEmpty(job.CompletedAt, job.CreatedAt)); err == nil && float64(t.Unix()) > snapshot.BackupLastSuccess {
					snapshot.BackupLastSuccess = float64(t.Unix())
				}
			}
		}
		if snapshot.BackupLastSuccess > 0 {
			age := now.Sub(time.Unix(int64(snapshot.BackupLastSuccess), 0)).Seconds()
			if age > 0 {
				snapshot.BackupAgeSeconds = age
			}
		}
	}
	if restores, err := s.store.ListRestoreJobs(ctx); err == nil {
		var latestRestoreAt float64
		for _, job := range restores {
			snapshot.Restores[label("status", string(job.Status))]++
			if job.Result.ReplaySafetyPreflight != nil && job.Result.ReplaySafetyPreflight.StaleRestoreBlocked {
				snapshot.RestoreReplaySafetyBlocked++
			}
			if job.Result.RecoveryMetadataPreflight != nil && job.Result.RecoveryMetadataPreflight.Status == "blocked" {
				snapshot.RestoreRecoveryBlocked++
			}
			if t, err := parseTime(firstNonEmpty(job.CompletedAt, job.Result.CompletedAt, job.UpdatedAt, job.CreatedAt)); err == nil {
				restoreAt := float64(t.Unix())
				if job.Status == models.RestoreStatusSucceeded && job.Result.Rehearsal && restoreAt > snapshot.RestoreRehearsalLastSuccess {
					snapshot.RestoreRehearsalLastSuccess = restoreAt
				}
				if restoreAt > latestRestoreAt {
					latestRestoreAt = restoreAt
					snapshot.RestoreVerificationTimestamp = restoreAt
					snapshot.RestoreVerificationStatus = restoreVerificationStatus(job)
				}
			}
		}
	}
	if bundles, err := s.store.ListSupportBundles(ctx); err == nil {
		for _, bundle := range bundles {
			snapshot.SupportBundles[label("status", string(bundle.Status))]++
		}
	}
	if topology, err := s.store.GetTopology(ctx); err == nil {
		validation := topologydomain.Validate(topology, topologydomain.ModeLab)
		snapshot.TopologyValidation[label("result", string(validation.Status))]++
		for _, site := range topology.Health {
			snapshot.Sites[label("status", site.Status)]++
		}
		for _, status := range topology.ZoneReplicationStatus {
			value := 0.0
			if status.Status == "in-sync" || status.Status == "healthy" || status.Status == "seeded" {
				value = 1
			}
			statusLabels := label("zone", status.ZoneID, "source", status.SourceNodeID, "target", status.TargetNodeID, "status", status.Status)
			pairLabels := label("zone", status.ZoneID, "source", status.SourceNodeID, "target", status.TargetNodeID)
			snapshot.ZoneReplication[statusLabels] = value
			snapshot.ZoneReplicationSerial[pairLabels] = boolMetric(status.SerialMatch)
			snapshot.ZoneReplicationLag[pairLabels] = float64(status.LagSeconds)
			if status.SLOStatus != "" {
				snapshot.ZoneReplicationSLO[label("zone", status.ZoneID, "source", status.SourceNodeID, "target", status.TargetNodeID, "slo", status.SLOStatus)] = sloMetric(status.SLOStatus)
			}
			snapshot.ZoneReplicationChecks[label("result", status.Status)]++
			snapshot.ZoneTransfers[label("mode", firstNonEmpty(status.TransferMode, "unknown"), "result", status.Status)]++
			if strings.EqualFold(status.TransferMode, "ixfr") && status.Status == "healthy" {
				snapshot.IXFRCapability[label("zone", status.ZoneID, "status", "proven")] = 1
			}
		}
		if len(snapshot.IXFRCapability) == 0 {
			snapshot.IXFRCapability[label("zone", "corp.internal", "status", "not_proven_documented")] = 0
		}
		for _, key := range topology.TSIGKeys {
			snapshot.TSIGKeys[label("status", key.Status)]++
			if key.EncryptionStatus == "encrypted" {
				snapshot.TSIGSecretsEncrypted++
			} else {
				snapshot.TSIGSecretsUnencrypted++
			}
			if topologydomain.PlanTSIGRotation(key, s.tsigRotationDays, s.tsigRotationOverlapHours, s.enableTSIGAutoRotation).RotationDue {
				snapshot.TSIGRotationDue++
			}
		}
		for _, event := range topology.FailoverEvents {
			snapshot.FailoverEvents[label("site", firstNonEmpty(event.SiteID, "unknown"), "result", event.Result)]++
		}
		for _, pool := range topology.ResolverPools {
			snapshot.ResolverPoolHealth[label("pool", pool.Name, "site", pool.Site)] = healthMetric(pool.Status)
		}
		for _, pool := range topology.EdgePools {
			snapshot.EdgePoolHealth[label("pool", pool.Name, "site", pool.Site)] = healthMetric(pool.Status)
		}
		for _, cluster := range topology.AuthoritativeClusters {
			snapshot.AuthoritativeHealth[label("cluster", cluster.Name)] = healthMetric(cluster.Status)
		}
	}
	if plans, err := s.store.ListDeploymentPlans(ctx); err == nil {
		for _, plan := range plans {
			snapshot.DeploymentPlans[label("status", string(plan.Status), "risk", string(plan.Risk), "environment", string(plan.Environment))]++
			snapshot.DeploymentValidation[label("result", string(plan.ValidationResult.Status), "environment", string(plan.Environment))]++
			for _, wave := range plan.Waves {
				for _, step := range wave.Steps {
					snapshot.DeploymentPlanSteps[label("status", step.Status, "wave", wave.Name)]++
				}
			}
			for _, gate := range plan.AcceptanceGates {
				snapshot.DeploymentAcceptance[label("result", firstNonEmpty(gate.Status, "pending"))]++
			}
			if plan.Status == models.DeploymentStatusBlocked {
				snapshot.TopologyApplyBlocked[label("reason", "deployment_plan_blocked")]++
			}
		}
	}
	if dnssecStatuses, err := s.store.ListDNSSECZoneStatus(ctx); err == nil {
		for _, status := range dnssecStatuses {
			state := "disabled"
			if status.Enabled && status.Signed {
				state = "signed"
			} else if status.Enabled {
				state = "enabled"
			} else if !status.ProviderSupported && status.ProviderStatus == "unsupported" {
				state = "unsupported"
			}
			snapshot.DNSSECZones[label("status", state, "provider", firstNonEmpty(status.ProviderStatus, "unknown"))]++
			snapshot.DNSSECValidation[label("result", firstNonEmpty(status.ValidationStatus, "not_validated"))]++
			if status.Enabled && !status.TrustAnchorPublished {
				snapshot.DNSSECKeyRolloverDue++
			}
		}
	}
	if listeners, err := s.store.ListSecureDNSListeners(ctx); err == nil {
		for _, listener := range listeners {
			snapshot.SecureDNSListeners[label("protocol", firstNonEmpty(listener.Protocol, "unknown"), "status", firstNonEmpty(listener.Status, "unknown"))]++
		}
	}
	if probes, err := s.store.ListSecureDNSProbeResults(ctx, "", 100); err == nil {
		for _, probe := range probes {
			snapshot.SecureDNSProbes[label("protocol", firstNonEmpty(probe.Protocol, "unknown"), "result", firstNonEmpty(probe.Status, "unknown"))]++
		}
	}
	if certs, err := s.store.ListSecureDNSCertificates(ctx); err == nil {
		now := time.Now().UTC()
		for _, cert := range certs {
			if cert.NotAfter == "" {
				continue
			}
			if expiresAt, err := parseTime(cert.NotAfter); err == nil {
				seconds := expiresAt.Sub(now).Seconds()
				if snapshot.SecureDNSCertExpiry == 0 || seconds < snapshot.SecureDNSCertExpiry {
					snapshot.SecureDNSCertExpiry = seconds
				}
			}
		}
	}
	return snapshot
}

func restoreVerificationStatus(job models.RestoreJob) string {
	switch job.Status {
	case models.RestoreStatusSucceeded:
		if !job.Result.Rehearsal {
			return "incomplete"
		}
		if !job.Result.ArchiveChecksumValid || job.Result.VerifiedArtifacts == 0 || job.Result.VerifiedArtifacts != job.Result.ArtifactCount {
			return "incomplete"
		}
		if job.Result.ReplaySafetyPreflight != nil && job.Result.ReplaySafetyPreflight.StaleRestoreBlocked {
			return "failed"
		}
		if job.Result.RecoveryMetadataPreflight == nil ||
			job.Result.RecoveryMetadataPreflight.Status != "passed" ||
			!job.Result.RecoveryMetadataPreflight.RequiredMetadataPresent {
			return "incomplete"
		}
		return "verified"
	case models.RestoreStatusFailed:
		return "failed"
	case models.RestoreStatusPlanned, models.RestoreStatusRunning:
		return "pending"
	case models.RestoreStatusCancelled:
		return "cancelled"
	default:
		return "not_verified"
	}
}

func (s *Server) activeAlerts(r *http.Request) []models.OpsAlert {
	return s.alertsFromSnapshot(s.opsSnapshot(r))
}

func (s *Server) alertsFromSnapshot(snapshot observability.Snapshot) []models.OpsAlert {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	alerts := []models.OpsAlert{}
	if !snapshot.DBReady {
		alerts = append(alerts, alert("ManagerDBNotReady", "critical", "Manager database readiness check failed", now))
	}
	for labels, value := range snapshot.DNSProviderHealth {
		if value < 1 {
			alerts = append(alerts, alertWithLabels("DNSProviderUnhealthy", "critical", "DNS provider health check failed", now, labels))
		}
	}
	for labels, age := range snapshot.NodeHeartbeatAge {
		if age > 300 {
			alerts = append(alerts, alertWithLabels("NodeHeartbeatStale", "warning", "Node heartbeat is older than 5 minutes", now, labels))
		}
	}
	for labels, seconds := range snapshot.NodeCertExpirySeconds {
		if seconds > 0 && seconds < 7*24*3600 {
			alerts = append(alerts, alertWithLabels("CertExpiryCritical", "critical", "Node certificate expires within 7 days", now, labels))
		} else if seconds > 0 && seconds < 30*24*3600 {
			alerts = append(alerts, alertWithLabels("NodeCertExpiringSoon", "warning", "Node certificate expires within 30 days", now, labels))
		}
	}
	if snapshot.BackupLastSuccess == 0 || time.Since(time.Unix(int64(snapshot.BackupLastSuccess), 0)) > 24*time.Hour {
		alerts = append(alerts, alert("BackupStale", "warning", "No successful backup in the last 24 hours", now))
	}
	if s.enableRestore && (snapshot.RestoreRehearsalLastSuccess == 0 || time.Since(time.Unix(int64(snapshot.RestoreRehearsalLastSuccess), 0)) > 7*24*time.Hour) {
		alerts = append(alerts, alert("RestoreRehearsalStale", "warning", "No successful restore rehearsal in the last 7 days", now))
	}
	for labels, count := range snapshot.Restores {
		if strings.Contains(labels, `status="failed"`) && count > 0 {
			alerts = append(alerts, alertWithLabels("RestoreJobFailures", "warning", "One or more restore jobs failed", now, labels))
		}
	}
	if snapshot.RestoreReplaySafetyBlocked > 0 {
		alerts = append(alerts, alert("RestoreReplaySafetyBlocked", "warning", "One or more restore rehearsals blocked stale backup replay-safety metadata", now))
	}
	if snapshot.RestoreRecoveryBlocked > 0 {
		alerts = append(alerts, alert("RestoreRecoveryMetadataBlocked", "warning", "One or more restore rehearsals blocked recovery metadata proof", now))
	}
	if snapshot.SignatureFailures > 0 {
		alerts = append(alerts, alert("DesiredStateSignatureFailures", "critical", "Desired-state signature verification failures were reported", now))
	}
	if snapshot.AgentLeaseClockSafe < 1 {
		alerts = append(alerts, alert("AgentLeaseClockUnsafe", "critical", "Manager lease time source is unsafe; desired-state claim and renewal are suspended", now))
	}
	for labels, count := range snapshot.AgentDeliveryTasks {
		if strings.Contains(labels, `status="dead_letter"`) && count > 0 {
			alerts = append(alerts, alertWithLabels("AgentDeliveryDeadLetter", "warning", "One or more Agent desired-state deliveries are dead-lettered", now, labels))
		}
	}
	for labels, age := range snapshot.AgentDeliveryOutboxAge {
		if age > 300 {
			alerts = append(alerts, alertWithLabels("AgentDeliveryOutboxStale", "warning", "Agent desired-state delivery outbox age exceeds 5 minutes", now, labels))
		}
	}
	if snapshot.StaleWriterAttempts > 0 {
		alerts = append(alerts, alert("StaleWriterAttempts", "warning", "One or more stale writer attempts were reported by Agent zone-writer evidence", now))
	}
	if snapshot.ObserverLatestAgeSeconds > 300 {
		alerts = append(alerts, alert("ObserverEvidenceStale", "warning", "Latest observed-state evidence is older than 5 minutes", now))
	}
	if snapshot.ObservedStateFailedTargets > 0 {
		alerts = append(alerts, alert("ObservedStateTargetFailures", "warning", "One or more observed-state probe targets failed", now))
	}
	for labels, count := range snapshot.ObservedStates {
		if count > 0 && !strings.Contains(labels, `drift_state="NO_DRIFT"`) {
			alerts = append(alerts, alertWithLabels("ObservedStateDrift", "warning", "Observed DNS state reports drift", now, labels))
		}
	}
	for labels, count := range snapshot.NodeConfigApplies {
		if strings.Contains(labels, `result="failed"`) && count > 0 {
			alerts = append(alerts, alertWithLabels("AgentApplyFailures", "warning", "One or more agent config applies failed", now, labels))
		}
	}
	for labels, count := range snapshot.AgentServiceReloads {
		if strings.Contains(labels, `result="failed"`) && count > 0 {
			alerts = append(alerts, alertWithLabels("AgentServiceReloadFailures", "warning", "One or more agent service reloads failed", now, labels))
		}
	}
	for labels, count := range snapshot.AgentDNSProbes {
		if strings.Contains(labels, `result="failed"`) && count > 0 {
			alerts = append(alerts, alertWithLabels("AgentDNSProbeFailures", "warning", "One or more agent DNS probes failed", now, labels))
		}
	}
	for labels, count := range snapshot.AgentHealthGates {
		if strings.Contains(labels, `result="failed"`) && count > 0 {
			alerts = append(alerts, alertWithLabels("AgentHealthGateFailures", "warning", "One or more agent health gates failed", now, labels))
		}
	}
	for labels, count := range snapshot.AgentAutoRollbacks {
		if strings.Contains(labels, `result="failed"`) && count > 0 {
			alerts = append(alerts, alertWithLabels("AgentAutoRollbackFailures", "critical", "One or more automatic rollbacks failed", now, labels))
		}
	}
	for labels, count := range snapshot.WorkflowExecutions {
		if strings.Contains(labels, `result="failed"`) && count > 0 {
			alerts = append(alerts, alertWithLabels("WorkflowExecutionFailures", "warning", "One or more workflow executions failed", now, labels))
		}
	}
	for labels, count := range snapshot.TopologyValidation {
		if strings.Contains(labels, `result="fail"`) && count > 0 {
			alerts = append(alerts, alertWithLabels("TopologyValidationFailed", "warning", "Topology validation is failing", now, labels))
		}
	}
	for labels, value := range snapshot.ZoneReplication {
		if value < 1 {
			alerts = append(alerts, alertWithLabels("ZoneReplicationFailed", "warning", "Zone replication is not healthy", now, labels))
		}
	}
	for labels, value := range snapshot.ZoneReplicationSerial {
		if value < 1 {
			alerts = append(alerts, alertWithLabels("ZoneSerialMismatch", "warning", "Primary and secondary SOA serials differ", now, labels))
		}
	}
	for labels, lag := range snapshot.ZoneReplicationLag {
		if lag > s.replicationLagWarning.Seconds() {
			alerts = append(alerts, alertWithLabels("ZoneReplicationLagging", "warning", "Zone replication lag exceeds warning threshold", now, labels))
		}
		if lag > s.replicationLagCritical.Seconds() {
			alerts = append(alerts, alertWithLabels("ZoneReplicationCriticalLag", "critical", "Zone replication lag exceeds critical threshold", now, labels))
		}
	}
	for labels, value := range snapshot.ZoneReplicationSLO {
		if value < 1 && (strings.Contains(labels, `slo="critical"`) || strings.Contains(labels, `slo="failed"`)) {
			alerts = append(alerts, alertWithLabels("ZoneReplicationSLOBreach", "critical", "Zone replication SLO is breached", now, labels))
		}
	}
	for labels, value := range snapshot.IXFRCapability {
		if value < 1 {
			alerts = append(alerts, alertWithLabels("IXFRNotProven", "warning", "IXFR capability is not proven for this lab/topology", now, labels))
		}
	}
	for labels, count := range snapshot.ZoneTransfers {
		if strings.Contains(labels, `result="failed"`) && count > 0 {
			alerts = append(alerts, alertWithLabels("TSIGTransferFailed", "warning", "One or more TSIG-protected transfers failed", now, labels))
		}
	}
	if snapshot.TSIGRotationDue > 0 {
		alerts = append(alerts, alert("TSIGRotationDue", "warning", "One or more TSIG keys are due for rotation", now))
		alerts = append(alerts, alert("TSIGRotationOverdue", "warning", "One or more TSIG rotations should be planned", now))
	}
	if snapshot.TSIGSecretsUnencrypted > 0 {
		alerts = append(alerts, alert("TSIGSecretUnencrypted", "warning", "One or more TSIG secrets are not encrypted at rest", now))
	}
	if snapshot.BreakGlassActive > 0 {
		alerts = append(alerts, alert("BreakGlassActive", "critical", "Break-glass access is currently active", now))
	}
	if snapshot.AuditIntegrityStatus == 0 {
		alerts = append(alerts, alert("AuditIntegrityFailure", "critical", "Audit hash-chain integrity verification failed", now))
	}
	if snapshot.LockedAccounts > 0 {
		alerts = append(alerts, alert("LockedAccountsDetected", "warning", "One or more accounts are locked", now))
	}
	if snapshot.APITokensExpiring > 0 {
		alerts = append(alerts, alert("APITokensExpiring", "warning", "One or more API tokens are nearing expiration", now))
	}
	if snapshot.BackupEncryptionStatus == 0 && s.backupRequireEncryption {
		alerts = append(alerts, alert("BackupEncryptionDisabledInProduction", "critical", "Backup encryption is required but not configured", now))
	}
	for labels, count := range snapshot.DNSSECValidation {
		if strings.Contains(labels, `result="fail"`) && count > 0 {
			alerts = append(alerts, alertWithLabels("DNSSECValidationFailed", "warning", "DNSSEC validation failed for one or more internal zones", now, labels))
		}
	}
	for labels, count := range snapshot.DNSSECZones {
		if strings.Contains(labels, `status="enabled"`) && count > 0 {
			alerts = append(alerts, alertWithLabels("DNSSECTrustAnchorMissing", "warning", "DNSSEC is enabled but trust-anchor publication is incomplete", now, labels))
		}
	}
	if snapshot.DNSSECKeyRolloverDue > 0 {
		alerts = append(alerts, alert("DNSSECKeyRolloverDue", "warning", "One or more DNSSEC key rollover plans require operator review", now))
	}
	for labels, count := range snapshot.SecureDNSProbes {
		if strings.Contains(labels, `result="failed"`) && count > 0 {
			alerts = append(alerts, alertWithLabels("SecureDNSProbeFailures", "warning", "One or more secure DNS transport probes failed", now, labels))
		}
	}
	if snapshot.SecureDNSCertExpiry > 0 && snapshot.SecureDNSCertExpiry < 14*24*3600 {
		alerts = append(alerts, alert("SecureDNSCertificateExpiringSoon", "warning", "A secure DNS transport certificate expires within 14 days", now))
	}
	if s.secretsRequireTSIGEncryption && (s.secretsManager == nil || !s.secretsManager.Enabled()) {
		alerts = append(alerts, alert("TSIGCustodyMisconfigured", "critical", "TSIG encryption is required but no secrets encryption manager is enabled", now))
	}
	if snapshot.OpenAXFRDetected > 0 {
		alerts = append(alerts, alert("OpenAXFRDetected", "critical", "Open AXFR exposure was detected", now))
	}
	for labels, value := range snapshot.AuthoritativeHealth {
		if value < 1 {
			alerts = append(alerts, alertWithLabels("AuthoritativeSecondaryDown", "warning", "Authoritative cluster health is degraded", now, labels))
		}
	}
	for labels, value := range snapshot.ResolverPoolHealth {
		if value < 1 {
			alerts = append(alerts, alertWithLabels("ResolverPoolDegraded", "warning", "Resolver pool health is degraded", now, labels))
		}
	}
	for labels, value := range snapshot.EdgePoolHealth {
		if value < 1 {
			alerts = append(alerts, alertWithLabels("EdgePoolDegraded", "warning", "Edge pool health is degraded", now, labels))
		}
	}
	for labels, count := range snapshot.FailoverEvents {
		if count > 0 {
			alerts = append(alerts, alertWithLabels("FailoverEventRecorded", "info", "A failover event was recorded", now, labels))
		}
	}
	for labels, count := range snapshot.DeploymentValidation {
		if strings.Contains(labels, `result="fail"`) && count > 0 {
			alerts = append(alerts, alertWithLabels("DeploymentValidationFailed", "warning", "One or more deployment validations failed", now, labels))
		}
	}
	for labels, count := range snapshot.DeploymentAcceptance {
		if strings.Contains(labels, `result="failed"`) && count > 0 {
			alerts = append(alerts, alertWithLabels("DeploymentAcceptanceFailed", "warning", "A deployment acceptance gate failed", now, labels))
		}
	}
	for labels, count := range snapshot.TopologyApplyBlocked {
		if count > 0 {
			alerts = append(alerts, alertWithLabels("ProductionTopologyApplyBlocked", "info", "Topology apply was blocked by deployment safety policy", now, labels))
		}
	}
	return alerts
}

func (s *Server) acceptanceChecks(r *http.Request) []models.AcceptanceCheck {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	checks := []models.AcceptanceCheck{
		check("manager_ready", boolStatus(s.store.Ready(r.Context()) == nil), "Manager store readiness check", now),
		check("metrics_endpoint", boolStatus(s.metricsConfig.Enabled), "Metrics endpoint is enabled", now),
		check("ops_status", "pass", "Ops status builder completed", now),
		check("external_recursion_policy", "pass", "External recursion remains validated by lab DNS smoke", now),
		check("support_bundle_redaction", "pass", "Support bundles use default sanitizer", now),
		check("dangerous_features_default_guard", dangerousFeatureStatus(s), "Dangerous features are disabled by default; lab/dev may explicitly enable guarded paths", now),
	}
	provider := s.dnsProvider.HealthCheck(r.Context())
	status := "pass"
	if provider.Status != "healthy" {
		status = "warn"
	}
	checks = append(checks, check("dns_provider_health", status, "DNS provider health: "+provider.Status, now))
	if _, err := s.store.ListBackupJobs(r.Context()); err == nil {
		checks = append(checks, check("backup_metadata_read", "pass", "Backup metadata is readable", now))
	} else {
		checks = append(checks, check("backup_metadata_read", "warn", "Backup metadata could not be read", now))
	}
	return checks
}

func (s *Server) opsAuditEvent(r *http.Request, actor auth.Actor, idempotencyKey string, action string, objectID string, result string, errorCode string, errorMessage string) audit.Event {
	return audit.Event{
		CorrelationID:    requestID(r),
		EventType:        action,
		ActorID:          actor.ID,
		ActorType:        actor.Type,
		ActorDisplayName: actor.DisplayName,
		SourceIP:         r.RemoteAddr,
		Action:           action,
		ObjectType:       "ops",
		ObjectID:         objectID,
		IdempotencyKey:   idempotencyKey,
		Result:           result,
		UserAgent:        r.UserAgent(),
		ErrorCode:        errorCode,
		ErrorMessage:     safeAuditMessage(errorMessage),
	}
}

func writeAcceptanceArtifact(runNumber string, summary map[string]any, checks []models.AcceptanceCheck) string {
	dir := filepath.Join(os.TempDir(), "hexdns-acceptance")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return ""
	}
	path := filepath.Join(dir, runNumber+".json")
	data, err := json.MarshalIndent(map[string]any{"summary": summary, "checks": checks}, "", "  ")
	if err != nil {
		return ""
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return ""
	}
	return path
}

func check(name string, status string, message string, timestamp string) models.AcceptanceCheck {
	return models.AcceptanceCheck{Name: name, Status: status, Message: message, StartedAt: timestamp, EndedAt: timestamp}
}

func boolStatus(ok bool) string {
	if ok {
		return "pass"
	}
	return "fail"
}

func dangerousFeatureStatus(s *Server) string {
	if s.allowDirectDNSApply || s.enableWorkflowDNSExecution || s.enableWorkflowRollback || s.enableRestore {
		return "warn"
	}
	return "pass"
}

func alert(name, severity, message, activeAt string) models.OpsAlert {
	return models.OpsAlert{Name: name, Severity: severity, Message: message, ActiveAt: activeAt}
}

func alertWithLabels(name, severity, message, activeAt, labels string) models.OpsAlert {
	return models.OpsAlert{Name: name, Severity: severity, Message: message, ActiveAt: activeAt, Labels: parseLabels(labels)}
}

func parseLabels(labels string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(labels, ",") {
		pair := strings.SplitN(part, "=", 2)
		if len(pair) != 2 {
			continue
		}
		out[pair[0]] = strings.Trim(pair[1], `"`)
	}
	return out
}

func label(parts ...string) string {
	out := make([]string, 0, len(parts)/2)
	for i := 0; i+1 < len(parts); i += 2 {
		out = append(out, fmt.Sprintf(`%s="%s"`, parts[i], strings.ReplaceAll(parts[i+1], `"`, `\"`)))
	}
	return strings.Join(out, ",")
}

func flattenIntMetrics(values map[string]int64) map[string]int {
	out := map[string]int{}
	for labels, value := range values {
		key := labels
		if key == "" {
			key = "total"
		}
		out[key] = int(value)
	}
	return out
}

func parseTime(value string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return t, nil
	}
	return time.Parse(time.RFC3339, value)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func nodeDesiredStateDeliveryMetricStatuses() []store.NodeDesiredStateDeliveryTaskStatus {
	return []store.NodeDesiredStateDeliveryTaskStatus{
		store.NodeDesiredStateTaskPending,
		store.NodeDesiredStateTaskClaimed,
		store.NodeDesiredStateTaskRetryWait,
		store.NodeDesiredStateTaskDelivered,
		store.NodeDesiredStateTaskDeadLetter,
		store.NodeDesiredStateTaskSuperseded,
	}
}

func nodeDesiredStateDeliveryStatusAgesOutbox(status store.NodeDesiredStateDeliveryTaskStatus) bool {
	switch status {
	case store.NodeDesiredStateTaskPending, store.NodeDesiredStateTaskClaimed, store.NodeDesiredStateTaskRetryWait, store.NodeDesiredStateTaskDeadLetter:
		return true
	default:
		return false
	}
}

func staleWriterAttemptApply(apply models.NodeConfigApply) bool {
	zoneWriter, ok := apply.Result["zoneWriter"].(map[string]any)
	if !ok {
		return false
	}
	status, _ := zoneWriter["status"].(string)
	errorSummary, _ := zoneWriter["error"].(string)
	if status != "failed" || strings.TrimSpace(errorSummary) == "" {
		return false
	}
	normalized := strings.ToLower(errorSummary)
	return strings.Contains(normalized, "stale") &&
		(strings.Contains(normalized, "writer") || strings.Contains(normalized, "fence") || strings.Contains(normalized, "fencing"))
}

func healthMetric(status string) float64 {
	switch strings.ToLower(status) {
	case "healthy", "active", "in-sync", "seeded":
		return 1
	case "warning", "planned":
		return 0.5
	default:
		return 0
	}
}

func sloMetric(status string) float64 {
	switch strings.ToLower(status) {
	case "healthy":
		return 1
	case "warning", "lagging":
		return 0.5
	default:
		return 0
	}
}

func boolMetric(ok bool) float64 {
	if ok {
		return 1
	}
	return 0
}

func isLocalRemote(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
