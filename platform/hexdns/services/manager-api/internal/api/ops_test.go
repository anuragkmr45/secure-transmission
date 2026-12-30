package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/observability"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/signing"
	"hexdns.local/manager-api/internal/store"
)

func TestMetricsEndpointRendersPrometheus(t *testing.T) {
	srv, token := newAuthenticatedTestServer(t, false)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	authorize(req, token)
	srv.Handler().ServeHTTP(httptest.NewRecorder(), req)

	metricsReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, metricsReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected metrics status: %d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, metric := range []string{"hexdns_http_requests_total", "hexdns_db_ready", "hexdns_dns_provider_health", "hexdns_agent_lease_clock_safe"} {
		if !strings.Contains(body, metric) {
			t.Fatalf("metrics body missing %s:\n%s", metric, body)
		}
	}
	if strings.Contains(body, "lab-api-key") || strings.Contains(body, "BEGIN PRIVATE KEY") {
		t.Fatalf("metrics leaked secret marker:\n%s", body)
	}
}

func TestMetricsEndpointRejectsRemoteClientsWhenLocalOnly(t *testing.T) {
	srv := newTestServerWithSlice7Config(store.NewSeedStore(), nil, ServerConfig{
		Metrics: observability.Config{Enabled: true, Path: "/metrics", BindLocalOnly: true},
	})
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.RemoteAddr = "203.0.113.10:4321"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected remote metrics request to be forbidden, got %d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "METRICS_LOCAL_ONLY") {
		t.Fatalf("metrics local-only denial missing error code: %s", rec.Body.String())
	}
}

func TestRestoreRehearsalMetricsExposeLastSuccess(t *testing.T) {
	srv, token, _ := newBackupTestServerWithStoreConfig(t, ServerConfig{EnableRestore: true, RestoreRequireConfirmation: true})
	job := createBackupJobForTest(t, srv, token, "ops-restore-rehearsal-backup")
	restore := httptest.NewRequest(http.MethodPost, "/api/v1/restores", bytes.NewBufferString(`{"backupId":"`+job.ID+`","confirmation":"RESTORE"}`))
	restore.Header.Set("Idempotency-Key", "ops-restore-rehearsal")
	authorize(restore, token)
	restoreRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(restoreRec, restore)
	if restoreRec.Code != http.StatusAccepted {
		t.Fatalf("restore rehearsal setup failed: %d body=%s", restoreRec.Code, restoreRec.Body.String())
	}

	metricsReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	metricsRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(metricsRec, metricsReq)
	if metricsRec.Code != http.StatusOK {
		t.Fatalf("unexpected metrics status: %d body=%s", metricsRec.Code, metricsRec.Body.String())
	}
	body := metricsRec.Body.String()
	if !strings.Contains(body, "hexdns_restore_rehearsal_last_success_timestamp") {
		t.Fatalf("metrics body missing restore rehearsal freshness:\n%s", body)
	}
	if !strings.Contains(body, "hexdns_backup_age_seconds") {
		t.Fatalf("metrics body missing backup age:\n%s", body)
	}
	if !strings.Contains(body, `hexdns_restore_verification_status{status="verified"}`) ||
		!strings.Contains(body, "hexdns_restore_verification_timestamp") {
		t.Fatalf("metrics body missing restore verification status:\n%s", body)
	}
	if strings.Contains(body, "hexdns_restore_rehearsal_last_success_timestamp 0") {
		t.Fatalf("restore rehearsal freshness was not advanced:\n%s", body)
	}

	statusReq := httptest.NewRequest(http.MethodGet, "/api/v1/ops/status", nil)
	authorize(statusReq, token)
	statusRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(statusRec, statusReq)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("unexpected ops status: %d body=%s", statusRec.Code, statusRec.Body.String())
	}
	var statusEnvelope struct {
		Data models.OpsStatus `json:"data"`
	}
	if err := json.Unmarshal(statusRec.Body.Bytes(), &statusEnvelope); err != nil {
		t.Fatalf("decode ops status: %v", err)
	}
	value, _ := statusEnvelope.Data.Backups["restoreRehearsalLastSuccessTimestamp"].(float64)
	if value == 0 {
		t.Fatalf("ops status did not expose restore rehearsal freshness: %#v", statusEnvelope.Data.Backups)
	}
	if _, ok := statusEnvelope.Data.Backups["backupAgeSeconds"].(float64); !ok {
		t.Fatalf("ops status did not expose backup age: %#v", statusEnvelope.Data.Backups)
	}
	if statusEnvelope.Data.Backups["restoreVerificationStatus"] != "verified" {
		t.Fatalf("ops status did not expose verified restore rehearsal state: %#v", statusEnvelope.Data.Backups)
	}
	if value, _ := statusEnvelope.Data.Backups["restoreVerificationTimestamp"].(float64); value == 0 {
		t.Fatalf("ops status did not expose restore verification timestamp: %#v", statusEnvelope.Data.Backups)
	}
}

func TestRestoreReplaySafetyBlockIsObservable(t *testing.T) {
	srv, token := newRestoreReplaySafetyOpsTestServer(t)
	restoreJob := createStaleRestoreReplayBlockForOpsTest(t, srv, token)
	if restoreJob.Status != models.RestoreStatusFailed {
		t.Fatalf("stale replay setup should create a failed restore job, got %#v", restoreJob)
	}

	metricsReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	metricsRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(metricsRec, metricsReq)
	if metricsRec.Code != http.StatusOK {
		t.Fatalf("unexpected metrics status: %d body=%s", metricsRec.Code, metricsRec.Body.String())
	}
	body := metricsRec.Body.String()
	if !strings.Contains(body, "hexdns_restore_replay_safety_blocked_total 1") {
		t.Fatalf("metrics body missing stale restore replay-safety block:\n%s", body)
	}
	if !strings.Contains(body, `hexdns_restore_verification_status{status="failed"}`) {
		t.Fatalf("metrics body missing failed restore verification status:\n%s", body)
	}

	statusReq := httptest.NewRequest(http.MethodGet, "/api/v1/ops/status", nil)
	authorize(statusReq, token)
	statusRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(statusRec, statusReq)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("unexpected ops status: %d body=%s", statusRec.Code, statusRec.Body.String())
	}
	var statusEnvelope struct {
		Data models.OpsStatus `json:"data"`
	}
	if err := json.Unmarshal(statusRec.Body.Bytes(), &statusEnvelope); err != nil {
		t.Fatalf("decode ops status: %v", err)
	}
	if value, _ := statusEnvelope.Data.Backups["restoreReplaySafetyBlocked"].(float64); value != 1 {
		t.Fatalf("ops status did not expose stale replay block count: %#v", statusEnvelope.Data.Backups)
	}
	if statusEnvelope.Data.Backups["restoreVerificationStatus"] != "failed" {
		t.Fatalf("ops status did not expose failed restore verification state: %#v", statusEnvelope.Data.Backups)
	}
	if !hasOpsAlert(statusEnvelope.Data.ActiveAlerts, "RestoreReplaySafetyBlocked") {
		t.Fatalf("ops status missing replay-safety alert: %#v", statusEnvelope.Data.ActiveAlerts)
	}
}

func TestRestoreRecoveryMetadataBlockIsObservable(t *testing.T) {
	srv, token, st := newBackupTestServerWithStoreConfig(t, ServerConfig{EnableRestore: true, RestoreRequireConfirmation: true})
	now := time.Now().UTC()
	_, err := st.CreateRestoreJob(context.Background(), store.RestoreJobCreate{
		RestoreNumber: "RST-OPS-RECOVERY-METADATA-BLOCKED",
		Status:        models.RestoreStatusFailed,
		DryRun:        true,
		RequestedBy:   "ops-restore-recovery-metadata",
		Result: models.RestoreResult{
			Status:               "failed",
			Message:              "restore rehearsal blocked recovery metadata; database replacement remains blocked",
			Warnings:             []string{"restore recovery metadata preflight: metadata/post-restore-reconciliation-policy.json must list requiredPostRestoreControls"},
			Rehearsal:            true,
			ArchiveChecksumValid: true,
			ArtifactCount:        8,
			VerifiedArtifacts:    8,
			RecoveryMetadataPreflight: &models.RestoreRecoveryMetadataPreflight{
				Status:                                 "blocked",
				AuditArtifactPresent:                   true,
				TSIGKeysArtifactPresent:                true,
				DNSSECStatusArtifactPresent:            true,
				DNSSECKeysArtifactPresent:              true,
				DNSSECTrustAnchorsArtifactPresent:      true,
				SigningKeyMetadataArtifactPresent:      true,
				AgentJournalPolicyArtifactPresent:      true,
				PostRestoreReconciliationPolicyPresent: true,
				VerifiedRecoveryMetadataArtifactCount:  7,
				RequiredRecoveryMetadataArtifactCount:  8,
				Warnings:                               []string{"metadata/post-restore-reconciliation-policy.json must list requiredPostRestoreControls"},
			},
		},
		StartedAt:   now.Add(-time.Second).Format(time.RFC3339Nano),
		CompletedAt: now.Format(time.RFC3339Nano),
	}, audit.Event{Action: "restore.rehearsed", Result: "failure"})
	if err != nil {
		t.Fatalf("CreateRestoreJob recovery metadata block: %v", err)
	}

	metricsReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	metricsRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(metricsRec, metricsReq)
	if metricsRec.Code != http.StatusOK {
		t.Fatalf("unexpected metrics status: %d body=%s", metricsRec.Code, metricsRec.Body.String())
	}
	body := metricsRec.Body.String()
	if !strings.Contains(body, "hexdns_restore_recovery_metadata_blocked_total 1") {
		t.Fatalf("metrics body missing recovery metadata block:\n%s", body)
	}

	statusReq := httptest.NewRequest(http.MethodGet, "/api/v1/ops/status", nil)
	authorize(statusReq, token)
	statusRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(statusRec, statusReq)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("unexpected ops status: %d body=%s", statusRec.Code, statusRec.Body.String())
	}
	var statusEnvelope struct {
		Data models.OpsStatus `json:"data"`
	}
	if err := json.Unmarshal(statusRec.Body.Bytes(), &statusEnvelope); err != nil {
		t.Fatalf("decode ops status: %v", err)
	}
	if value, _ := statusEnvelope.Data.Backups["restoreRecoveryMetadataBlocked"].(float64); value != 1 {
		t.Fatalf("ops status did not expose recovery metadata block count: %#v", statusEnvelope.Data.Backups)
	}
	if statusEnvelope.Data.Backups["restoreVerificationStatus"] != "failed" {
		t.Fatalf("ops status did not expose failed restore verification state: %#v", statusEnvelope.Data.Backups)
	}
	if !hasOpsAlert(statusEnvelope.Data.ActiveAlerts, "RestoreRecoveryMetadataBlocked") {
		t.Fatalf("ops status missing recovery metadata alert: %#v", statusEnvelope.Data.ActiveAlerts)
	}
}

func TestAgentDeliveryOutboxAndStaleWriterAttemptsAreObservable(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	pendingNode, _ := enrollTestNode(t, srv, adminToken, "ops-delivery-pending")
	deadLetterNode, _ := enrollTestNode(t, srv, adminToken, "ops-delivery-dead-letter")
	staleWriterNode, _ := enrollTestNode(t, srv, adminToken, "ops-delivery-stale-writer")

	setDesiredStateForApplyDelivery(t, srv, adminToken, pendingNode.ID, "ops-pending-v1", "ops-pending-delivery-v1")
	setDesiredStateForApplyDelivery(t, srv, adminToken, deadLetterNode.ID, "ops-dead-letter-v1", "ops-dead-letter-delivery-v1")
	deadLetterAPIDelivery(t, st, deadLetterNode.ID)
	desired := setZoneRecordSetDesiredStateForApplyDelivery(t, st, staleWriterNode.ID, "ops-stale-writer-v1", "ops-stale-writer-delivery-v1")
	claim, err := st.ClaimNodeDesiredStateDelivery(context.Background(), staleWriterNode.ID, time.Now().UTC().Add(time.Minute), time.Second, audit.Event{
		ActorID: "ops-stale-writer-agent", ActorType: "node", Action: "node.desired_state.claimed", ObjectType: "node", Result: "success",
	})
	if err != nil {
		t.Fatalf("claim stale writer delivery: %v", err)
	}
	if _, err := st.RecordNodeConfigApply(context.Background(), staleWriterNode.ID, store.NodeConfigApplyResult{
		DeliveryID: desired.Nonce, DeliveryClaimToken: claim.ClaimToken,
		ConfigVersion: "ops-stale-writer-v1", Status: "failed",
		Result: map[string]any{"zoneWriter": map[string]any{
			"status": "failed", "partial": true, "error": "stale writer fence rejected before serving state change",
			"results": []any{map[string]any{
				"zoneId": "zone-1", "zoneName": "example.com.", "applied": true,
				"desiredStateHash":  desired.ZoneRecordSets[0].DesiredZoneHash,
				"observedStateHash": desired.ZoneRecordSets[0].DesiredZoneHash,
				"observedSoaSerial": 17,
			}},
		}},
	}, audit.Event{ActorID: "ops-stale-writer-agent", ActorType: "node", Action: "node.config_apply_result", ObjectType: "node", Result: "success"}); err != nil {
		t.Fatalf("record stale writer apply evidence: %v", err)
	}

	metricsReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	metricsRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(metricsRec, metricsReq)
	if metricsRec.Code != http.StatusOK {
		t.Fatalf("unexpected metrics status: %d body=%s", metricsRec.Code, metricsRec.Body.String())
	}
	body := metricsRec.Body.String()
	for _, metric := range []string{
		`hexdns_agent_delivery_tasks_total{status="pending"} 1`,
		`hexdns_agent_delivery_tasks_total{status="dead_letter"} 2`,
		`hexdns_agent_delivery_outbox_age_seconds{status="pending"}`,
		"hexdns_stale_writer_attempts_total 1",
	} {
		if !strings.Contains(body, metric) {
			t.Fatalf("metrics body missing %s:\n%s", metric, body)
		}
	}

	statusReq := httptest.NewRequest(http.MethodGet, "/api/v1/ops/status", nil)
	authorize(statusReq, adminToken)
	statusRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(statusRec, statusReq)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("unexpected ops status: %d body=%s", statusRec.Code, statusRec.Body.String())
	}
	var statusEnvelope struct {
		Data models.OpsStatus `json:"data"`
	}
	if err := json.Unmarshal(statusRec.Body.Bytes(), &statusEnvelope); err != nil {
		t.Fatalf("decode ops status: %v", err)
	}
	tasks, _ := statusEnvelope.Data.AgentDelivery["tasks"].(map[string]any)
	if tasks[`status="pending"`] != float64(1) || tasks[`status="dead_letter"`] != float64(2) {
		t.Fatalf("ops status did not expose delivery counts: %#v", statusEnvelope.Data.AgentDelivery)
	}
	if statusEnvelope.Data.AgentDelivery["staleWriterAttempts"] != float64(1) {
		t.Fatalf("ops status did not expose stale writer attempts: %#v", statusEnvelope.Data.AgentDelivery)
	}
	if !hasOpsAlert(statusEnvelope.Data.ActiveAlerts, "AgentDeliveryDeadLetter") ||
		!hasOpsAlert(statusEnvelope.Data.ActiveAlerts, "StaleWriterAttempts") {
		t.Fatalf("ops status missing delivery/stale-writer alerts: %#v", statusEnvelope.Data.ActiveAlerts)
	}
}

func TestObservedStateFreshnessAndDriftAreObservable(t *testing.T) {
	st := store.NewSeedStore()
	adminToken := addAuthenticatedUser(t, st, "ops-observed-state-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithStore(st, false)
	artifact := testZoneObservedStateArtifact("z1")
	artifact.ObservationTimestamp = time.Now().UTC().Add(-10 * time.Minute).Format(time.RFC3339Nano)
	artifact.ConvergenceState = "RRSET_DIVERGED"
	artifact.DriftState = "DRIFT"
	for i := range artifact.Observations {
		artifact.Observations[i].ObservationTimestamp = artifact.ObservationTimestamp
		artifact.Observations[i].ConvergenceState = artifact.ConvergenceState
		artifact.Observations[i].DriftState = artifact.DriftState
	}
	artifact.FailedObservations = []models.ZoneObservedStateFailure{{
		ObservationSource:    "site-b-authoritative-vip",
		Role:                 "authoritative-vip",
		Server:               "127.0.0.1",
		Port:                 5305,
		Protocol:             "udp",
		ZoneID:               "z1",
		Zone:                 artifact.Zone,
		FQDN:                 artifact.FQDN,
		RecordType:           artifact.RecordType,
		Message:              "timeout",
		ObservationTimestamp: artifact.ObservationTimestamp,
	}}
	if _, err := st.RecordZoneObservedState(context.Background(), "z1", artifact, audit.Event{
		EventType: "test", ActorID: "ops-observed-state-admin", ActorType: "user", Action: "zone.observed_state.record", ObjectType: "zone", ObjectID: "z1", Result: "success",
	}); err != nil {
		t.Fatalf("record observed state: %v", err)
	}

	metricsReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	metricsRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(metricsRec, metricsReq)
	if metricsRec.Code != http.StatusOK {
		t.Fatalf("unexpected metrics status: %d body=%s", metricsRec.Code, metricsRec.Body.String())
	}
	body := metricsRec.Body.String()
	for _, metric := range []string{
		`hexdns_observed_state_artifacts_total{convergence_state="RRSET_DIVERGED",drift_state="DRIFT"} 1`,
		"hexdns_observer_latest_observation_age_seconds",
		"hexdns_observer_oldest_observation_age_seconds",
		"hexdns_observed_state_failed_targets_total 1",
	} {
		if !strings.Contains(body, metric) {
			t.Fatalf("metrics body missing %s:\n%s", metric, body)
		}
	}

	statusReq := httptest.NewRequest(http.MethodGet, "/api/v1/ops/status", nil)
	authorize(statusReq, adminToken)
	statusRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(statusRec, statusReq)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("unexpected ops status: %d body=%s", statusRec.Code, statusRec.Body.String())
	}
	var statusEnvelope struct {
		Data models.OpsStatus `json:"data"`
	}
	if err := json.Unmarshal(statusRec.Body.Bytes(), &statusEnvelope); err != nil {
		t.Fatalf("decode ops status: %v", err)
	}
	artifacts, _ := statusEnvelope.Data.ObservedState["artifacts"].(map[string]any)
	if artifacts[`convergence_state="RRSET_DIVERGED",drift_state="DRIFT"`] != float64(1) {
		t.Fatalf("ops status did not expose observed-state drift count: %#v", statusEnvelope.Data.ObservedState)
	}
	if age, _ := statusEnvelope.Data.ObservedState["latestObservationAgeSeconds"].(float64); age <= 0 {
		t.Fatalf("ops status did not expose observer age: %#v", statusEnvelope.Data.ObservedState)
	}
	if statusEnvelope.Data.ObservedState["failedTargets"] != float64(1) {
		t.Fatalf("ops status did not expose failed observed-state targets: %#v", statusEnvelope.Data.ObservedState)
	}
	if !hasOpsAlert(statusEnvelope.Data.ActiveAlerts, "ObserverEvidenceStale") ||
		!hasOpsAlert(statusEnvelope.Data.ActiveAlerts, "ObservedStateTargetFailures") ||
		!hasOpsAlert(statusEnvelope.Data.ActiveAlerts, "ObservedStateDrift") {
		t.Fatalf("ops status missing observed-state alerts: %#v", statusEnvelope.Data.ActiveAlerts)
	}
}

func TestRestoreRehearsalStaleAlertRequiresEnabledRestore(t *testing.T) {
	snapshot := observability.Snapshot{
		DBReady:              true,
		BackupLastSuccess:    float64(time.Now().UTC().Unix()),
		AgentLeaseClockSafe:  1,
		AuditIntegrityStatus: 1,
	}
	disabled, _, _ := newBackupTestServerWithStoreConfig(t, ServerConfig{})
	if hasOpsAlert(disabled.alertsFromSnapshot(snapshot), "RestoreRehearsalStale") {
		t.Fatal("disabled restore raised restore rehearsal freshness alert")
	}

	enabled, _, _ := newBackupTestServerWithStoreConfig(t, ServerConfig{EnableRestore: true})
	if !hasOpsAlert(enabled.alertsFromSnapshot(snapshot), "RestoreRehearsalStale") {
		t.Fatal("enabled restore without a successful rehearsal did not raise freshness alert")
	}

	snapshot.RestoreRehearsalLastSuccess = float64(time.Now().UTC().Add(-time.Hour).Unix())
	if hasOpsAlert(enabled.alertsFromSnapshot(snapshot), "RestoreRehearsalStale") {
		t.Fatal("recent restore rehearsal still raised freshness alert")
	}
}

func newRestoreReplaySafetyOpsTestServer(t *testing.T) (*Server, string) {
	t.Helper()
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	st := store.NewSeedStore()
	adminToken := addAuthenticatedUser(t, st, "ops-restore-stale-admin", []string{rbac.RolePlatformAdmin})
	makeAPISeedZoneManagedForDeliveryFence(t, st, "z2")
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
		Version:                        "test",
		BackupDir:                      t.TempDir(),
		SupportBundleDir:               t.TempDir(),
		BackupRetentionDays:            30,
		EnableRestore:                  true,
		RestoreRequireConfirmation:     true,
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		DesiredStateMaxAge:             5 * time.Minute,
		EnableAgentZoneRecordSets:      true,
		RequireAgentZoneDeliveryFences: true,
	})
	return srv, adminToken
}

func createStaleRestoreReplayBlockForOpsTest(t *testing.T, srv *Server, adminToken string) models.RestoreJob {
	t.Helper()
	initialDesired := setZoneDeliveryFenceDesiredState(t, srv, adminToken, "node-dc1-auth1", "ops-restore-stale-v1", "ops-restore-stale-v1", `{
		"configVersion":"ops-restore-stale-v1",
		"roles":["auth-primary"],
		"internalZones":["prod.corp.internal."],
		"zoneIds":["z2"],
		"strictAirgap":true
	}`)
	if len(initialDesired.ZoneDeliveryFences) != 1 || initialDesired.Generation <= 0 {
		t.Fatalf("ops restore-stale setup did not create fenced desired state: %#v", initialDesired)
	}
	job := createBackupJobForTest(t, srv, adminToken, "ops-restore-stale-backup")

	managed, err := srv.store.GetZoneDesiredState(context.Background(), "z2")
	if err != nil {
		t.Fatalf("read managed desired state before stale advance: %v", err)
	}
	if _, err := srv.store.ApplyZoneChangeSet(context.Background(), "z2", store.ZoneChangeSetApply{
		SchemaVersion:           models.ZoneChangeSetSchemaVersion,
		CanonicalizerVersion:    dns.CanonicalizerVersion,
		ExpectedZoneGeneration:  managed.ZoneGeneration,
		ExpectedDesiredZoneHash: managed.DesiredZoneHash,
		Operations: []models.ZoneChangeSetOperation{{
			Action: models.ZoneChangeSetReplace,
			Name:   "_ops-restore-stale",
			Type:   models.RecordTypeTXT,
			TTL:    60,
			Values: []string{"advanced-after-backup"},
		}},
		IdempotencyKey: "ops-restore-stale-advance-zone",
		RequestHash:    strings.Repeat("c", 64),
	}, audit.Event{ActorID: "ops-restore-stale-admin", ActorType: "user", Action: "zone.change_set.apply", Result: "success"}); err != nil {
		t.Fatalf("advance zone desired state after backup: %v", err)
	}

	restore := httptest.NewRequest(http.MethodPost, "/api/v1/restores", bytes.NewBufferString(`{"backupId":"`+job.ID+`","confirmation":"RESTORE"}`))
	restore.Header.Set("Idempotency-Key", "ops-restore-stale-replay")
	authorize(restore, adminToken)
	restoreRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(restoreRec, restore)
	if restoreRec.Code != http.StatusAccepted {
		t.Fatalf("unexpected stale restore rehearsal status: %d body=%s", restoreRec.Code, restoreRec.Body.String())
	}
	var restoreEnvelope struct {
		Data models.RestoreJob `json:"data"`
	}
	if err := json.Unmarshal(restoreRec.Body.Bytes(), &restoreEnvelope); err != nil {
		t.Fatalf("decode stale restore rehearsal: %v", err)
	}
	if restoreEnvelope.Data.Result.ReplaySafetyPreflight == nil || !restoreEnvelope.Data.Result.ReplaySafetyPreflight.StaleRestoreBlocked {
		t.Fatalf("stale restore did not record replay-safety block: %#v", restoreEnvelope.Data)
	}
	return restoreEnvelope.Data
}

func TestRestoreJobFailureAlertFollowsRestoreStatus(t *testing.T) {
	srv, _, _ := newBackupTestServerWithStoreConfig(t, ServerConfig{EnableRestore: true})
	snapshot := observability.Snapshot{
		DBReady:                     true,
		BackupLastSuccess:           float64(time.Now().UTC().Unix()),
		RestoreRehearsalLastSuccess: float64(time.Now().UTC().Unix()),
		Restores:                    map[string]int64{label("status", string(models.RestoreStatusFailed)): 1},
		AgentLeaseClockSafe:         1,
		AuditIntegrityStatus:        1,
	}
	if !hasOpsAlert(srv.alertsFromSnapshot(snapshot), "RestoreJobFailures") {
		t.Fatal("failed restore job did not raise operations alert")
	}

	snapshot.Restores = map[string]int64{label("status", string(models.RestoreStatusSucceeded)): 1}
	if hasOpsAlert(srv.alertsFromSnapshot(snapshot), "RestoreJobFailures") {
		t.Fatal("succeeded restore job raised failure alert")
	}
}

func TestOpsStatusRequiresPermission(t *testing.T) {
	srv, token := newAuthenticatedTestServerWithRoles(t, false, []string{rbac.RoleAppOwner})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/ops/status", nil)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected forbidden, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func hasOpsAlert(alerts []models.OpsAlert, name string) bool {
	for _, alert := range alerts {
		if alert.Name == name {
			return true
		}
	}
	return false
}

func TestOpsStatusAndDiagnosticsRedact(t *testing.T) {
	srv, token := newAuthenticatedTestServerWithRoles(t, false, []string{rbac.RoleAuditor})
	statusReq := httptest.NewRequest(http.MethodGet, "/api/v1/ops/status", nil)
	authorize(statusReq, token)
	statusRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(statusRec, statusReq)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("unexpected status code: %d body=%s", statusRec.Code, statusRec.Body.String())
	}
	var statusEnvelope struct {
		Data models.OpsStatus `json:"data"`
	}
	if err := json.Unmarshal(statusRec.Body.Bytes(), &statusEnvelope); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if statusEnvelope.Data.Manager["status"] == "" {
		t.Fatalf("missing manager status: %#v", statusEnvelope.Data)
	}

	diagReq := httptest.NewRequest(http.MethodGet, "/api/v1/ops/diagnostics", nil)
	authorize(diagReq, token)
	diagRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(diagRec, diagReq)
	if diagRec.Code != http.StatusOK {
		t.Fatalf("unexpected diagnostics code: %d body=%s", diagRec.Code, diagRec.Body.String())
	}
	if strings.Contains(diagRec.Body.String(), "lab-api-key") || strings.Contains(diagRec.Body.String(), "BEGIN PRIVATE KEY") {
		t.Fatalf("diagnostics leaked secret marker: %s", diagRec.Body.String())
	}
}

func TestOpsAndComplianceExposeDesiredStateSigningKeyLifecycle(t *testing.T) {
	privateFile, publicFile := createAPISigningKeyPair(t)
	_, oldPublicFile := createAPISigningKeyPair(t)
	activePublic, err := os.ReadFile(publicFile)
	if err != nil {
		t.Fatalf("read active signing public key: %v", err)
	}
	oldPublic, err := os.ReadFile(oldPublicFile)
	if err != nil {
		t.Fatalf("read old signing public key: %v", err)
	}
	if err := os.WriteFile(publicFile, append(append([]byte(nil), oldPublic...), activePublic...), 0o644); err != nil {
		t.Fatalf("write signing public key overlap bundle: %v", err)
	}
	signer, err := signing.New(signing.Config{
		Enabled:        true,
		PrivateKeyFile: privateFile,
		PublicKeyFile:  publicFile,
	})
	if err != nil {
		t.Fatalf("create overlap signer: %v", err)
	}

	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "signing-auditor", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, nil, ServerConfig{DesiredStateSigner: signer})

	statusReq := httptest.NewRequest(http.MethodGet, "/api/v1/ops/status", nil)
	authorize(statusReq, token)
	statusRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(statusRec, statusReq)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("ops status code=%d body=%s", statusRec.Code, statusRec.Body.String())
	}
	var statusEnvelope struct {
		Data models.OpsStatus `json:"data"`
	}
	if err := json.Unmarshal(statusRec.Body.Bytes(), &statusEnvelope); err != nil {
		t.Fatalf("decode ops status: %v", err)
	}
	if enabled := statusEnvelope.Data.Features["desiredStateSigningEnabled"]; !enabled {
		t.Fatalf("ops features did not mark desired-state signing enabled: %#v", statusEnvelope.Data.Features)
	}
	assertSigningLifecycleMap(t, statusEnvelope.Data.Manager["desiredStateSigning"])

	diagReq := httptest.NewRequest(http.MethodGet, "/api/v1/ops/diagnostics", nil)
	authorize(diagReq, token)
	diagRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(diagRec, diagReq)
	if diagRec.Code != http.StatusOK {
		t.Fatalf("ops diagnostics code=%d body=%s", diagRec.Code, diagRec.Body.String())
	}
	var diagnosticsEnvelope struct {
		Data models.OpsDiagnostics `json:"data"`
	}
	if err := json.Unmarshal(diagRec.Body.Bytes(), &diagnosticsEnvelope); err != nil {
		t.Fatalf("decode diagnostics: %v", err)
	}
	if diagnosticsEnvelope.Data.ConfigSummary["desiredStateSigningEnabled"] != true ||
		diagnosticsEnvelope.Data.ConfigSummary["desiredStateSigningStatus"] != "overlap_staged" ||
		diagnosticsEnvelope.Data.ConfigSummary["desiredStateSigningPublicKeys"] != float64(2) ||
		diagnosticsEnvelope.Data.ConfigSummary["desiredStateSigningOverlapKeys"] != float64(1) {
		t.Fatalf("diagnostics signing config summary = %#v", diagnosticsEnvelope.Data.ConfigSummary)
	}
	if strings.Contains(diagRec.Body.String(), "BEGIN PRIVATE KEY") || strings.Contains(diagRec.Body.String(), string(activePublic)) {
		t.Fatalf("diagnostics leaked signing key material: %s", diagRec.Body.String())
	}

	complianceReq := httptest.NewRequest(http.MethodGet, "/api/v1/security/compliance/summary", nil)
	authorize(complianceReq, token)
	complianceRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(complianceRec, complianceReq)
	if complianceRec.Code != http.StatusOK {
		t.Fatalf("compliance summary code=%d body=%s", complianceRec.Code, complianceRec.Body.String())
	}
	var complianceEnvelope struct {
		Data struct {
			DesiredStateSigning map[string]any `json:"desiredStateSigning"`
		} `json:"data"`
	}
	if err := json.Unmarshal(complianceRec.Body.Bytes(), &complianceEnvelope); err != nil {
		t.Fatalf("decode compliance summary: %v", err)
	}
	assertSigningLifecycleMap(t, complianceEnvelope.Data.DesiredStateSigning)
}

func TestAcceptanceRunPersists(t *testing.T) {
	srv, token := newAuthenticatedTestServerWithRoles(t, false, []string{rbac.RolePlatformAdmin})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ops/acceptance/run", strings.NewReader(`{}`))
	req.Header.Set("Idempotency-Key", "test-acceptance-run")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated && rec.Code != http.StatusAccepted {
		t.Fatalf("unexpected acceptance status: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.OpsAcceptanceRun `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode acceptance run: %v", err)
	}
	if envelope.Data.ID == "" || len(envelope.Data.Checks) == 0 {
		t.Fatalf("acceptance run missing id/checks: %#v", envelope.Data)
	}

	get := httptest.NewRequest(http.MethodGet, "/api/v1/ops/acceptance/runs/"+envelope.Data.ID, nil)
	authorize(get, token)
	getRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRec, get)
	if getRec.Code != http.StatusOK {
		t.Fatalf("unexpected get status: %d body=%s", getRec.Code, getRec.Body.String())
	}
}

func TestAcceptanceRunRejectsUnsupportedQueryBeforePersistence(t *testing.T) {
	for _, variant := range []struct {
		name               string
		includeIdempotency bool
	}{
		{name: "with idempotency key", includeIdempotency: true},
		{name: "without idempotency key", includeIdempotency: false},
	} {
		t.Run(variant.name, func(t *testing.T) {
			srv, token, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
			before, err := st.ListAcceptanceRuns(context.Background())
			if err != nil {
				t.Fatalf("ListAcceptanceRuns before query mutation: %v", err)
			}
			auditsBefore := len(st.AuditEvents())
			req := httptest.NewRequest(http.MethodPost, "/api/v1/ops/acceptance/run?mode=query-acceptance-secret", strings.NewReader(`{}`))
			if variant.includeIdempotency {
				req.Header.Set("Idempotency-Key", "ops-acceptance-query-"+strings.ReplaceAll(variant.name, " ", "-"))
			}
			authorize(req, token)
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
				t.Fatalf("query acceptance run %s status/code=%d/%s body=%s, want invalid query parameter", variant.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			for _, forbidden := range []string{"IDEMPOTENCY_KEY_REQUIRED", "query-acceptance-secret", "ACC"} {
				if strings.Contains(rec.Body.String(), forbidden) {
					t.Fatalf("query acceptance run %s response exposed forbidden marker %q: %s", variant.name, forbidden, rec.Body.String())
				}
			}
			after, err := st.ListAcceptanceRuns(context.Background())
			if err != nil {
				t.Fatalf("ListAcceptanceRuns after query mutation: %v", err)
			}
			if len(after) != len(before) {
				t.Fatalf("query acceptance run %s changed run count from %d to %d: %#v", variant.name, len(before), len(after), after)
			}
			if got := len(st.AuditEvents()); got != auditsBefore {
				t.Fatalf("query acceptance run %s changed audit count: got %d want %d events=%#v", variant.name, got, auditsBefore, st.AuditEvents()[auditsBefore:])
			}
		})
	}
}

func createAPISigningKeyPair(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	privateFile := filepath.Join(dir, "desired-state.key")
	publicFile := filepath.Join(dir, "desired-state.pub")
	if _, err := signing.New(signing.Config{
		Enabled:        true,
		PrivateKeyFile: privateFile,
		PublicKeyFile:  publicFile,
		DevAutoCreate:  true,
	}); err != nil {
		t.Fatalf("create signing key pair: %v", err)
	}
	return privateFile, publicFile
}

func assertSigningLifecycleMap(t *testing.T, raw any) {
	t.Helper()
	info, ok := raw.(map[string]any)
	if !ok {
		t.Fatalf("desired-state signing info = %#v, want object", raw)
	}
	if info["enabled"] != true ||
		info["status"] != "overlap_staged" ||
		info["trustedPublicKeyCount"] != float64(2) ||
		info["overlapKeyCount"] != float64(1) {
		t.Fatalf("desired-state signing info = %#v", info)
	}
	activeKeyID, ok := info["activeKeyId"].(string)
	if !ok || !strings.HasPrefix(activeKeyID, "ed25519-") {
		t.Fatalf("desired-state signing active key id = %#v", info["activeKeyId"])
	}
}

func TestAcceptanceRunRejectsMachinePrincipalBeforeRunPersistence(t *testing.T) {
	srv, _, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	_ = addAuthenticatedUser(t, st, "ops-acceptance-machine-owner", []string{rbac.RolePlatformAdmin})
	owner, err := st.GetUserByUsername(context.Background(), "ops-acceptance-machine-owner")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	rawToken, tokenHash, tokenPrefix, err := auth.NewAPIToken()
	if err != nil {
		t.Fatalf("NewAPIToken: %v", err)
	}
	machine, err := st.CreateAPIToken(context.Background(), store.APITokenCreate{
		TokenHash:   tokenHash,
		TokenPrefix: tokenPrefix,
		DisplayName: "machine ops acceptance principal",
		OwnerUserID: owner.ID,
		Scopes:      []string{string(rbac.PermissionOpsWrite)},
	}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"})
	if err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}
	runsBefore, err := st.ListAcceptanceRuns(context.Background())
	if err != nil {
		t.Fatalf("ListAcceptanceRuns before machine denial: %v", err)
	}
	auditsBefore := len(st.AuditEvents())
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ops/acceptance/run", strings.NewReader(`{}`))
	req.Header.Set("Idempotency-Key", "ops-acceptance-machine-denial")
	authorize(req, rawToken)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden || responseErrorCode(t, rec) != "FORBIDDEN" {
		t.Fatalf("machine acceptance status/code=%d/%s body=%s, want generic forbidden", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Pragma") != "no-cache" {
		t.Fatalf("denial cache headers = Cache-Control %q Pragma %q, want no-store and no-cache",
			rec.Header().Get("Cache-Control"), rec.Header().Get("Pragma"))
	}
	for _, forbidden := range []string{rawToken, tokenHash, "machine ops", "ACC"} {
		if strings.Contains(rec.Body.String(), forbidden) {
			t.Fatalf("machine acceptance denial exposed forbidden marker %q: %s", forbidden, rec.Body.String())
		}
	}
	runsAfter, err := st.ListAcceptanceRuns(context.Background())
	if err != nil {
		t.Fatalf("ListAcceptanceRuns after machine denial: %v", err)
	}
	if len(runsAfter) != len(runsBefore) {
		t.Fatalf("machine acceptance changed run count from %d to %d: %#v", len(runsBefore), len(runsAfter), runsAfter)
	}
	newEvents := st.AuditEvents()[auditsBefore:]
	if len(newEvents) != 1 || newEvents[0].Action != "authz.human_principal_required" ||
		newEvents[0].Result != "denied" || newEvents[0].ActorType != auth.ActorTypeAPIToken ||
		newEvents[0].ActorID != machine.ID {
		t.Fatalf("denial audit = %#v, want one machine-principal denial", newEvents)
	}
}

func TestOpsReadEndpointsRejectRequestBodies(t *testing.T) {
	srv, token := newAuthenticatedTestServerWithRoles(t, false, []string{rbac.RolePlatformAdmin})
	create := httptest.NewRequest(http.MethodPost, "/api/v1/ops/acceptance/run", strings.NewReader(`{}`))
	create.Header.Set("Idempotency-Key", "test-ops-read-body-acceptance")
	authorize(create, token)
	createRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createRec, create)
	if createRec.Code != http.StatusCreated && createRec.Code != http.StatusAccepted {
		t.Fatalf("unexpected acceptance status: %d body=%s", createRec.Code, createRec.Body.String())
	}
	var envelope struct {
		Data models.OpsAcceptanceRun `json:"data"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode acceptance run: %v", err)
	}
	if envelope.Data.ID == "" || envelope.Data.RunNumber == "" {
		t.Fatalf("acceptance run missing identifiers: %#v", envelope.Data)
	}

	cases := []struct {
		name      string
		path      string
		forbidden []string
	}{
		{
			name:      "ops status",
			path:      "/api/v1/ops/status",
			forbidden: []string{"manager-api", "generatedAt", "features"},
		},
		{
			name:      "ops diagnostics",
			path:      "/api/v1/ops/diagnostics",
			forbidden: []string{"configSummary", "redaction", "manager-api"},
		},
		{
			name:      "ops metrics summary",
			path:      "/api/v1/ops/metrics-summary",
			forbidden: []string{"httpRequests", "requestsTotal"},
		},
		{
			name:      "ops active alerts",
			path:      "/api/v1/ops/alerts/active",
			forbidden: []string{"AgentLeaseClockUnsafe", "agent lease clock"},
		},
		{
			name:      "acceptance list",
			path:      "/api/v1/ops/acceptance/runs",
			forbidden: []string{envelope.Data.ID, envelope.Data.RunNumber},
		},
		{
			name:      "acceptance detail",
			path:      "/api/v1/ops/acceptance/runs/" + envelope.Data.ID,
			forbidden: []string{envelope.Data.ID, envelope.Data.RunNumber},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, strings.NewReader(`{"unexpected":true}`))
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "REQUEST_BODY_NOT_ALLOWED" {
				t.Fatalf("expected request body rejection, got %d body=%s", rec.Code, rec.Body.String())
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("response leaked ops state marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
}
