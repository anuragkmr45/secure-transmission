package observability

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"hexdns.local/manager-api/internal/models"
)

type Config struct {
	Enabled                bool
	Path                   string
	RequireAuth            bool
	BindLocalOnly          bool
	IncludeHighCardinality bool
}

type Recorder struct {
	mu sync.RWMutex

	httpRequests map[string]int64
	httpDuration map[string]float64
	inflight     int64

	authLogin  map[string]int64
	apiToken   map[string]int64
	rbacDenied map[string]int64
	dnsOps     map[string]int64
}

func NewRecorder() *Recorder {
	return &Recorder{
		httpRequests: map[string]int64{},
		httpDuration: map[string]float64{},
		authLogin:    map[string]int64{},
		apiToken:     map[string]int64{},
		rbacDenied:   map[string]int64{},
		dnsOps:       map[string]int64{},
	}
}

func (r *Recorder) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		start := time.Now()
		r.addInflight(1)
		rw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			r.addInflight(-1)
			r.ObserveHTTP(req.Method, normalizePath(req), rw.status, time.Since(start))
		}()
		next.ServeHTTP(rw, req)
	})
}

func (r *Recorder) ObserveHTTP(method, path string, status int, duration time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := labelsKey("method", method, "path", path, "status", strconv.Itoa(status))
	r.httpRequests[key]++
	r.httpDuration[labelsKey("method", method, "path", path)] += duration.Seconds()
}

func (r *Recorder) IncAuthLogin(result string) {
	r.inc(r.authLogin, labelsKey("result", result))
}

func (r *Recorder) IncAPIToken(result string) {
	r.inc(r.apiToken, labelsKey("result", result))
}

func (r *Recorder) IncRBACDenied(permission string) {
	r.inc(r.rbacDenied, labelsKey("permission", permission))
}

func (r *Recorder) IncDNSOperation(operation, result string) {
	r.inc(r.dnsOps, labelsKey("operation", operation, "result", result))
}

func (r *Recorder) Summary() models.OpsMetricsSummary {
	r.mu.RLock()
	defer r.mu.RUnlock()
	summary := models.OpsMetricsSummary{Labels: map[string]int64{}}
	for k, v := range r.httpRequests {
		summary.HTTPRequests += v
		summary.Labels["http:"+k] = v
	}
	for k, v := range r.authLogin {
		if strings.Contains(k, `result="failure"`) {
			summary.AuthFailures += v
		}
		summary.Labels["auth:"+k] = v
	}
	for k, v := range r.rbacDenied {
		summary.RBACDenials += v
		summary.Labels["rbac:"+k] = v
	}
	for k, v := range r.dnsOps {
		summary.DNSOperations += v
		summary.Labels["dns:"+k] = v
	}
	return summary
}

type Snapshot struct {
	DBReady                      bool
	DNSProviderHealth            map[string]float64
	ChangeRequests               map[string]int64
	WorkflowExecutions           map[string]int64
	WorkflowRollbacks            map[string]int64
	PendingApprovals             int64
	Nodes                        map[string]int64
	NodeHeartbeatAge             map[string]float64
	NodeCertExpirySeconds        map[string]float64
	NodeConfigApplies            map[string]int64
	AgentServiceReloads          map[string]int64
	AgentValidations             map[string]int64
	AgentDNSProbes               map[string]int64
	AgentHealthGates             map[string]int64
	AgentAutoRollbacks           map[string]int64
	NodeLastKnownGoodAge         map[string]float64
	NodeLiveProbeFailures        int64
	SignatureFailures            int64
	AgentLeaseClockSafe          float64
	AgentDeliveryTasks           map[string]int64
	AgentDeliveryOutboxAge       map[string]float64
	StaleWriterAttempts          int64
	ObservedStates               map[string]int64
	IntegrationSourceGeneration  map[string]float64
	ObserverLatestAgeSeconds     float64
	ObserverOldestAgeSeconds     float64
	ObservedStateFailedTargets   int64
	Backups                      map[string]int64
	BackupLastSuccess            float64
	BackupAgeSeconds             float64
	RestoreRehearsalLastSuccess  float64
	RestoreReplaySafetyBlocked   int64
	RestoreRecoveryBlocked       int64
	RestoreVerificationStatus    string
	RestoreVerificationTimestamp float64
	Restores                     map[string]int64
	SupportBundles               map[string]int64
	AuditEvents                  map[string]int64
	AuditWriteFailures           int64
	Sites                        map[string]int64
	TopologyValidation           map[string]int64
	TopologyApply                map[string]int64
	ZoneReplication              map[string]float64
	ZoneReplicationSerial        map[string]float64
	ZoneReplicationLag           map[string]float64
	ZoneReplicationSLO           map[string]float64
	ZoneReplicationChecks        map[string]int64
	IXFRCapability               map[string]float64
	ZoneTransfers                map[string]int64
	TSIGKeys                     map[string]int64
	TSIGSecretsEncrypted         int64
	TSIGSecretsUnencrypted       int64
	TSIGRotationDue              int64
	OpenAXFRDetected             int64
	HAUpgradePlans               map[string]int64
	HAUpgradePlanRisk            map[string]float64
	DeploymentPlans              map[string]int64
	DeploymentPlanSteps          map[string]int64
	DeploymentValidation         map[string]int64
	DeploymentAcceptance         map[string]int64
	HARunbookChecks              map[string]int64
	TopologyApplyBlocked         map[string]int64
	FailoverEvents               map[string]int64
	ResolverPoolHealth           map[string]float64
	EdgePoolHealth               map[string]float64
	AuthoritativeHealth          map[string]float64
	AuthFailedLogins             int64
	LockedAccounts               int64
	ActiveSessions               int64
	APITokensExpiring            int64
	AuditIntegrityStatus         float64
	SecretScanFindings           int64
	BackupEncryptionStatus       float64
	BreakGlassActive             float64
	DNSSECZones                  map[string]int64
	DNSSECValidation             map[string]int64
	DNSSECKeyRolloverDue         int64
	SecureDNSListeners           map[string]int64
	SecureDNSProbes              map[string]int64
	SecureDNSCertExpiry          float64
}

func (r *Recorder) RenderPrometheus(snapshot Snapshot, includeHighCardinality bool) string {
	var b bytes.Buffer
	r.mu.RLock()
	defer r.mu.RUnlock()
	writeMetricMap(&b, "hexdns_http_requests_total", "counter", r.httpRequests)
	writeFloatMap(&b, "hexdns_http_request_duration_seconds_sum", "counter", r.httpDuration)
	fmt.Fprintf(&b, "# TYPE hexdns_http_inflight_requests gauge\n")
	fmt.Fprintf(&b, "hexdns_http_inflight_requests %d\n", r.inflight)
	writeMetricMap(&b, "hexdns_auth_login_total", "counter", r.authLogin)
	writeMetricMap(&b, "hexdns_auth_api_token_total", "counter", r.apiToken)
	writeMetricMap(&b, "hexdns_rbac_denied_total", "counter", r.rbacDenied)
	writeMetricMap(&b, "hexdns_dns_provider_operations_total", "counter", r.dnsOps)

	writeGauge(&b, "hexdns_db_ready", boolFloat(snapshot.DBReady), "")
	writeFloatMap(&b, "hexdns_dns_provider_health", "gauge", snapshot.DNSProviderHealth)
	writeIntMap(&b, "hexdns_change_requests_total", "gauge", snapshot.ChangeRequests)
	writeIntMap(&b, "hexdns_change_request_execution_total", "counter", snapshot.WorkflowExecutions)
	writeIntMap(&b, "hexdns_change_request_rollback_total", "counter", snapshot.WorkflowRollbacks)
	writeGauge(&b, "hexdns_change_request_pending_approvals", float64(snapshot.PendingApprovals), "")
	writeIntMap(&b, "hexdns_nodes_total", "gauge", snapshot.Nodes)
	if includeHighCardinality {
		writeFloatMap(&b, "hexdns_node_heartbeat_age_seconds", "gauge", snapshot.NodeHeartbeatAge)
		writeFloatMap(&b, "hexdns_node_cert_expiry_seconds", "gauge", snapshot.NodeCertExpirySeconds)
	}
	writeIntMap(&b, "hexdns_node_config_apply_total", "counter", snapshot.NodeConfigApplies)
	writeIntMap(&b, "hexdns_agent_service_reload_total", "counter", snapshot.AgentServiceReloads)
	writeIntMap(&b, "hexdns_agent_service_validation_total", "counter", snapshot.AgentValidations)
	writeIntMap(&b, "hexdns_agent_dns_probe_total", "counter", snapshot.AgentDNSProbes)
	writeIntMap(&b, "hexdns_agent_health_gate_total", "counter", snapshot.AgentHealthGates)
	writeIntMap(&b, "hexdns_agent_auto_rollback_total", "counter", snapshot.AgentAutoRollbacks)
	writeFloatMap(&b, "hexdns_node_last_known_good_age_seconds", "gauge", snapshot.NodeLastKnownGoodAge)
	writeGauge(&b, "hexdns_node_live_probe_failures_total", float64(snapshot.NodeLiveProbeFailures), "")
	writeGauge(&b, "hexdns_desired_state_signature_failures_total", float64(snapshot.SignatureFailures), "")
	writeGauge(&b, "hexdns_agent_lease_clock_safe", snapshot.AgentLeaseClockSafe, "")
	writeIntMap(&b, "hexdns_agent_delivery_tasks_total", "gauge", snapshot.AgentDeliveryTasks)
	writeFloatMap(&b, "hexdns_agent_delivery_outbox_age_seconds", "gauge", snapshot.AgentDeliveryOutboxAge)
	writeGauge(&b, "hexdns_stale_writer_attempts_total", float64(snapshot.StaleWriterAttempts), "")
	writeIntMap(&b, "hexdns_observed_state_artifacts_total", "gauge", snapshot.ObservedStates)
	writeFloatMap(&b, "hexdns_integration_source_generation", "gauge", snapshot.IntegrationSourceGeneration)
	writeGauge(&b, "hexdns_observer_latest_observation_age_seconds", snapshot.ObserverLatestAgeSeconds, "")
	writeGauge(&b, "hexdns_observer_oldest_observation_age_seconds", snapshot.ObserverOldestAgeSeconds, "")
	writeGauge(&b, "hexdns_observed_state_failed_targets_total", float64(snapshot.ObservedStateFailedTargets), "")
	writeIntMap(&b, "hexdns_backups_total", "gauge", snapshot.Backups)
	writeGauge(&b, "hexdns_backup_last_success_timestamp", snapshot.BackupLastSuccess, "")
	writeGauge(&b, "hexdns_backup_age_seconds", snapshot.BackupAgeSeconds, "")
	writeIntMap(&b, "hexdns_restore_jobs_total", "gauge", snapshot.Restores)
	writeGauge(&b, "hexdns_restore_rehearsal_last_success_timestamp", snapshot.RestoreRehearsalLastSuccess, "")
	writeGauge(&b, "hexdns_restore_replay_safety_blocked_total", float64(snapshot.RestoreReplaySafetyBlocked), "")
	writeGauge(&b, "hexdns_restore_recovery_metadata_blocked_total", float64(snapshot.RestoreRecoveryBlocked), "")
	writeGauge(&b, "hexdns_restore_verification_status", 1, labelsKey("status", restoreVerificationStatus(snapshot.RestoreVerificationStatus)))
	writeGauge(&b, "hexdns_restore_verification_timestamp", snapshot.RestoreVerificationTimestamp, "")
	writeIntMap(&b, "hexdns_support_bundles_total", "gauge", snapshot.SupportBundles)
	writeIntMap(&b, "hexdns_audit_events_total", "counter", snapshot.AuditEvents)
	writeGauge(&b, "hexdns_audit_write_failures_total", float64(snapshot.AuditWriteFailures), "")
	writeGauge(&b, "hexdns_external_recursion_blocked", 1, "")
	writeIntMap(&b, "hexdns_sites_total", "gauge", snapshot.Sites)
	writeIntMap(&b, "hexdns_topology_validation_total", "counter", snapshot.TopologyValidation)
	writeIntMap(&b, "hexdns_topology_apply_total", "counter", snapshot.TopologyApply)
	writeFloatMap(&b, "hexdns_zone_replication_status", "gauge", snapshot.ZoneReplication)
	writeFloatMap(&b, "hexdns_zone_replication_serial_match", "gauge", snapshot.ZoneReplicationSerial)
	writeFloatMap(&b, "hexdns_zone_replication_lag_seconds", "gauge", snapshot.ZoneReplicationLag)
	writeFloatMap(&b, "hexdns_zone_replication_slo_status", "gauge", snapshot.ZoneReplicationSLO)
	writeIntMap(&b, "hexdns_zone_replication_checks_total", "counter", snapshot.ZoneReplicationChecks)
	writeFloatMap(&b, "hexdns_ixfr_capability_status", "gauge", snapshot.IXFRCapability)
	writeIntMap(&b, "hexdns_zone_transfer_total", "counter", snapshot.ZoneTransfers)
	writeIntMap(&b, "hexdns_tsig_keys_total", "gauge", snapshot.TSIGKeys)
	writeGauge(&b, "hexdns_tsig_secrets_encrypted_total", float64(snapshot.TSIGSecretsEncrypted), "")
	writeGauge(&b, "hexdns_tsig_secrets_unencrypted_total", float64(snapshot.TSIGSecretsUnencrypted), "")
	writeGauge(&b, "hexdns_tsig_rotation_due_total", float64(snapshot.TSIGRotationDue), "")
	writeGauge(&b, "hexdns_open_axfr_detected_total", float64(snapshot.OpenAXFRDetected), "")
	writeIntMap(&b, "hexdns_ha_upgrade_plans_total", "gauge", snapshot.HAUpgradePlans)
	writeFloatMap(&b, "hexdns_ha_upgrade_plan_risk", "gauge", snapshot.HAUpgradePlanRisk)
	writeIntMap(&b, "hexdns_deployment_plans_total", "gauge", snapshot.DeploymentPlans)
	writeIntMap(&b, "hexdns_deployment_plan_steps_total", "gauge", snapshot.DeploymentPlanSteps)
	writeIntMap(&b, "hexdns_deployment_validation_total", "gauge", snapshot.DeploymentValidation)
	writeIntMap(&b, "hexdns_deployment_acceptance_total", "gauge", snapshot.DeploymentAcceptance)
	writeIntMap(&b, "hexdns_ha_runbook_checks_total", "gauge", snapshot.HARunbookChecks)
	writeIntMap(&b, "hexdns_topology_apply_blocked_total", "counter", snapshot.TopologyApplyBlocked)
	writeIntMap(&b, "hexdns_failover_events_total", "counter", snapshot.FailoverEvents)
	writeFloatMap(&b, "hexdns_resolver_pool_health", "gauge", snapshot.ResolverPoolHealth)
	writeFloatMap(&b, "hexdns_edge_pool_health", "gauge", snapshot.EdgePoolHealth)
	writeFloatMap(&b, "hexdns_authoritative_cluster_health", "gauge", snapshot.AuthoritativeHealth)
	writeGauge(&b, "hexdns_auth_failed_logins_total", float64(snapshot.AuthFailedLogins), "")
	writeGauge(&b, "hexdns_auth_locked_accounts_total", float64(snapshot.LockedAccounts), "")
	writeGauge(&b, "hexdns_sessions_active_total", float64(snapshot.ActiveSessions), "")
	writeGauge(&b, "hexdns_api_tokens_expiring_total", float64(snapshot.APITokensExpiring), "")
	writeGauge(&b, "hexdns_audit_integrity_status", snapshot.AuditIntegrityStatus, "")
	writeGauge(&b, "hexdns_secret_scan_findings_total", float64(snapshot.SecretScanFindings), "")
	writeGauge(&b, "hexdns_backup_encryption_status", snapshot.BackupEncryptionStatus, "")
	writeGauge(&b, "hexdns_break_glass_active", snapshot.BreakGlassActive, "")
	writeIntMap(&b, "hexdns_dnssec_zones_total", "gauge", snapshot.DNSSECZones)
	writeIntMap(&b, "hexdns_dnssec_validation_total", "counter", snapshot.DNSSECValidation)
	writeGauge(&b, "hexdns_dnssec_key_rollover_due_total", float64(snapshot.DNSSECKeyRolloverDue), "")
	writeIntMap(&b, "hexdns_secure_dns_listeners_total", "gauge", snapshot.SecureDNSListeners)
	writeIntMap(&b, "hexdns_secure_dns_probe_total", "counter", snapshot.SecureDNSProbes)
	writeGauge(&b, "hexdns_secure_dns_cert_expiry_seconds", snapshot.SecureDNSCertExpiry, "")
	return b.String()
}

func Redact(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			if SensitiveKey(key) {
				out[key] = "[REDACTED]"
				continue
			}
			out[key] = Redact(item)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = Redact(item)
		}
		return out
	case string:
		return RedactString(v)
	default:
		rv := reflect.ValueOf(value)
		if rv.IsValid() {
			switch rv.Kind() {
			case reflect.Pointer:
				if rv.IsNil() {
					return nil
				}
				return Redact(rv.Elem().Interface())
			case reflect.Struct:
				data, err := json.Marshal(value)
				if err == nil {
					var decoded any
					if json.Unmarshal(data, &decoded) == nil {
						return Redact(decoded)
					}
				}
			}
		}
		return v
	}
}

func RedactString(value string) string {
	if LooksSensitive(value) {
		return "[REDACTED]"
	}
	return value
}

func SensitiveKey(key string) bool {
	key = strings.ToLower(key)
	markers := []string{"password", "token", "api_key", "apikey", "secret", "credential", "private_key", "private", "signing_key", "ca_key", "db_password", "authorization", "bearer", "enrollment_token", "node_credential", "tsig"}
	for _, marker := range markers {
		if strings.Contains(key, marker) {
			return true
		}
	}
	return false
}

func LooksSensitive(value string) bool {
	lower := strings.ToLower(value)
	markers := []string{"bearer ", "authorization:", "begin private key", "begin rsa private key", "hexdns_tok_", "hexdns_node_", "hexdns_enroll_", "lab-api-key", "hexdns-lab-only", "pdns-lab-only", "password=", "api_key", "private_key", "tsig-secret"}
	for _, marker := range markers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func MarshalRedacted(value any) map[string]any {
	data, err := json.Marshal(value)
	if err != nil {
		return map[string]any{"error": "redaction marshal failed"}
	}
	var decoded any
	if err := json.Unmarshal(data, &decoded); err != nil {
		return map[string]any{"error": "redaction decode failed"}
	}
	redacted, ok := Redact(decoded).(map[string]any)
	if !ok {
		return map[string]any{"value": Redact(decoded)}
	}
	return redacted
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (r *Recorder) addInflight(delta int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.inflight += delta
}

func (r *Recorder) inc(values map[string]int64, key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	values[key]++
}

func normalizePath(r *http.Request) string {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	for i, part := range parts {
		if looksLikeID(part) {
			parts[i] = "{id}"
		}
	}
	return "/" + strings.Join(parts, "/")
}

func looksLikeID(value string) bool {
	if len(value) >= 16 {
		return true
	}
	if strings.Count(value, "-") >= 2 {
		return true
	}
	for _, r := range value {
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_') {
			return false
		}
	}
	return false
}

func labelsKey(parts ...string) string {
	out := make([]string, 0, len(parts)/2)
	for i := 0; i+1 < len(parts); i += 2 {
		out = append(out, fmt.Sprintf(`%s="%s"`, parts[i], escape(parts[i+1])))
	}
	return strings.Join(out, ",")
}

func writeMetricMap(b *bytes.Buffer, name, typ string, values map[string]int64) {
	fmt.Fprintf(b, "# TYPE %s %s\n", name, typ)
	keys := sortedKeys(values)
	for _, key := range keys {
		fmt.Fprintf(b, "%s{%s} %d\n", name, key, values[key])
	}
}

func writeIntMap(b *bytes.Buffer, name, typ string, values map[string]int64) {
	fmt.Fprintf(b, "# TYPE %s %s\n", name, typ)
	keys := sortedKeys(values)
	for _, key := range keys {
		if key == "" {
			fmt.Fprintf(b, "%s %d\n", name, values[key])
			continue
		}
		fmt.Fprintf(b, "%s{%s} %d\n", name, key, values[key])
	}
}

func writeFloatMap(b *bytes.Buffer, name, typ string, values map[string]float64) {
	fmt.Fprintf(b, "# TYPE %s %s\n", name, typ)
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if key == "" {
			fmt.Fprintf(b, "%s %.6f\n", name, values[key])
			continue
		}
		fmt.Fprintf(b, "%s{%s} %.6f\n", name, key, values[key])
	}
}

func writeGauge(b *bytes.Buffer, name string, value float64, labels string) {
	fmt.Fprintf(b, "# TYPE %s gauge\n", name)
	if labels == "" {
		fmt.Fprintf(b, "%s %.6f\n", name, value)
		return
	}
	fmt.Fprintf(b, "%s{%s} %.6f\n", name, labels, value)
}

func sortedKeys(values map[string]int64) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func escape(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `"`, `\"`)
	value = strings.ReplaceAll(value, "\n", `\n`)
	return value
}

func boolFloat(value bool) float64 {
	if value {
		return 1
	}
	return 0
}

func restoreVerificationStatus(status string) string {
	status = strings.TrimSpace(status)
	if status == "" {
		return "not_verified"
	}
	return status
}
