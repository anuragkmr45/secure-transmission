package observability

import (
	"strings"
	"testing"
)

func TestRedactCoversSecrets(t *testing.T) {
	redacted := Redact(map[string]any{
		"password":      "secret",
		"authorization": "Bearer abc",
		"nested": map[string]any{
			"api_key": "lab-api-key",
			"safe":    "visible",
		},
	}).(map[string]any)
	if redacted["password"] != "[REDACTED]" || redacted["authorization"] != "[REDACTED]" {
		t.Fatalf("top-level secrets not redacted: %#v", redacted)
	}
	nested := redacted["nested"].(map[string]any)
	if nested["api_key"] != "[REDACTED]" || nested["safe"] != "visible" {
		t.Fatalf("nested redaction failed: %#v", nested)
	}
	if RedactString("-----BEGIN PRIVATE KEY-----") != "[REDACTED]" {
		t.Fatal("private-key-like string was not redacted")
	}
}

func TestRedactStructs(t *testing.T) {
	type auditLike struct {
		Action       string `json:"action"`
		ErrorMessage string `json:"errorMessage"`
		TokenHash    string `json:"tokenHash"`
	}
	redacted := Redact(auditLike{
		Action:       "authn.missing",
		ErrorMessage: "missing bearer token",
		TokenHash:    "sha256:abc",
	}).(map[string]any)
	if redacted["action"] != "authn.missing" {
		t.Fatalf("safe struct field was not preserved: %#v", redacted)
	}
	if redacted["errorMessage"] != "[REDACTED]" || redacted["tokenHash"] != "[REDACTED]" {
		t.Fatalf("struct secrets not redacted: %#v", redacted)
	}
}

func TestRenderPrometheusContainsExpectedMetricsAndNoSecrets(t *testing.T) {
	rec := NewRecorder()
	rec.ObserveHTTP("GET", "/api/v1/zones", 200, 0)
	rec.IncAuthLogin("failure")
	rec.IncRBACDenied("ops:read")
	output := rec.RenderPrometheus(Snapshot{
		DBReady:                      true,
		AgentLeaseClockSafe:          1,
		AgentDeliveryTasks:           map[string]int64{`status="pending"`: 1},
		AgentDeliveryOutboxAge:       map[string]float64{`status="pending"`: 42},
		StaleWriterAttempts:          1,
		ObservedStates:               map[string]int64{`convergence_state="RRSET_CONVERGED",drift_state="NO_DRIFT"`: 1},
		ObserverLatestAgeSeconds:     60,
		ObserverOldestAgeSeconds:     120,
		ObservedStateFailedTargets:   1,
		BackupAgeSeconds:             42,
		RestoreRehearsalLastSuccess:  1234,
		RestoreReplaySafetyBlocked:   1,
		RestoreRecoveryBlocked:       1,
		RestoreVerificationStatus:    "verified",
		RestoreVerificationTimestamp: 1234,
		DNSProviderHealth:            map[string]float64{`provider="mock"`: 1},
	}, false)
	for _, name := range []string{
		"hexdns_http_requests_total",
		"hexdns_auth_login_total",
		"hexdns_rbac_denied_total",
		"hexdns_db_ready",
		"hexdns_dns_provider_health",
		"hexdns_agent_lease_clock_safe",
		`hexdns_agent_delivery_tasks_total{status="pending"}`,
		`hexdns_agent_delivery_outbox_age_seconds{status="pending"}`,
		"hexdns_stale_writer_attempts_total",
		`hexdns_observed_state_artifacts_total{convergence_state="RRSET_CONVERGED",drift_state="NO_DRIFT"}`,
		"hexdns_observer_latest_observation_age_seconds",
		"hexdns_observer_oldest_observation_age_seconds",
		"hexdns_observed_state_failed_targets_total",
		"hexdns_backup_age_seconds",
		"hexdns_restore_rehearsal_last_success_timestamp",
		"hexdns_restore_replay_safety_blocked_total",
		"hexdns_restore_recovery_metadata_blocked_total",
		`hexdns_restore_verification_status{status="verified"}`,
		"hexdns_restore_verification_timestamp",
	} {
		if !strings.Contains(output, name) {
			t.Fatalf("metrics output missing %s:\n%s", name, output)
		}
	}
	for _, marker := range []string{"Bearer ", "BEGIN PRIVATE KEY", "lab-api-key"} {
		if strings.Contains(output, marker) {
			t.Fatalf("metrics output leaked marker %q:\n%s", marker, output)
		}
	}
}
