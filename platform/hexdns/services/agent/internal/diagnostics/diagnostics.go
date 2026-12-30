package diagnostics

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode"

	"hexdns.local/agent/internal/config"
	"hexdns.local/agent/internal/state"
)

func Metrics(cfg config.Config, st state.State) string {
	var b bytes.Buffer
	writeGauge(&b, "hexdns_agent_allow_apply", boolFloat(cfg.AllowApply), "")
	writeGauge(&b, "hexdns_agent_service_reload_enabled", boolFloat(cfg.AllowServiceReload), "")
	writeGauge(&b, "hexdns_agent_health_gate_enabled", boolFloat(cfg.HealthGateEnabled), "")
	writeGauge(&b, "hexdns_agent_require_dns_probe_success", boolFloat(cfg.RequireDNSProbeSuccess), "")
	writeGauge(&b, "hexdns_agent_auto_rollback_enabled", boolFloat(cfg.AutoRollbackOnHealthFailure), "")
	writeGauge(&b, "hexdns_agent_manager_reachable", 1, "")
	if st.ActiveConfigVersion != "" {
		writeGauge(&b, "hexdns_agent_active_config_version_info", 1, fmt.Sprintf(`version="%s"`, escape(st.ActiveConfigVersion)))
	}
	if st.LastKnownGoodVersion != "" {
		writeGauge(&b, "hexdns_agent_last_known_good_config_version_info", 1, fmt.Sprintf(`version="%s"`, escape(st.LastKnownGoodVersion)))
	}
	writeGauge(&b, "hexdns_agent_desired_state_fetch_total", 0, `result="failure"`)
	writeGauge(&b, "hexdns_agent_render_total", 0, `result="failure"`)
	writeGauge(&b, "hexdns_agent_apply_total", 0, `result="failure"`)
	writeGauge(&b, "hexdns_agent_rollback_total", 0, `result="failure"`)
	writeGauge(&b, "hexdns_agent_service_reload_total", 0, `service="all",result="failure"`)
	writeGauge(&b, "hexdns_agent_service_validation_total", 0, `service="all",result="failure"`)
	writeGauge(&b, "hexdns_agent_dns_probe_total", 0, `probe="all",result="failure"`)
	writeGauge(&b, "hexdns_agent_health_gate_total", 0, `result="failure"`)
	writeGauge(&b, "hexdns_agent_auto_rollback_total", 0, `result="failure"`)
	writeGauge(&b, "hexdns_agent_signature_verification_failures_total", 0, "")
	writeGauge(&b, "hexdns_agent_desired_state_highest_seen_generation", float64(st.HighestSeenGeneration), "")
	writeGauge(&b, "hexdns_agent_delivery_inbox_entries", float64(len(st.DeliveryInbox)), "")
	writeGauge(&b, "hexdns_agent_delivery_inbox_pruned_entries", float64(st.DeliveryInboxPrunedEntries), "")
	statusCounts := map[string]int{
		state.InboxStatusReceived:  0,
		state.InboxStatusApplying:  0,
		state.InboxStatusCompleted: 0,
		state.InboxStatusRejected:  0,
	}
	unacknowledged := 0
	for _, entry := range st.DeliveryInbox {
		statusCounts[entry.Status]++
		if entry.ResultJSON != "" && entry.AcknowledgedAt == "" {
			unacknowledged++
		}
	}
	for _, status := range []string{state.InboxStatusReceived, state.InboxStatusApplying, state.InboxStatusCompleted, state.InboxStatusRejected} {
		writeGauge(&b, "hexdns_agent_delivery_inbox_status_entries", float64(statusCounts[status]), fmt.Sprintf(`status="%s"`, status))
	}
	writeGauge(&b, "hexdns_agent_delivery_inbox_unacknowledged_results", float64(unacknowledged), "")
	if st.CertExpiresAt != "" {
		if expiresAt, err := parseTime(st.CertExpiresAt); err == nil {
			writeGauge(&b, "hexdns_agent_cert_expiry_seconds", time.Until(expiresAt).Seconds(), "")
		}
	}
	return b.String()
}

func Snapshot(cfg config.Config, st state.State, agentVersion string) map[string]any {
	return map[string]any{
		"agentVersion":               agentVersion,
		"nodeId":                     st.NodeID,
		"hostname":                   cfg.Hostname,
		"site":                       cfg.Site,
		"roles":                      cfg.Roles,
		"managerUrl":                 cfg.ManagerURL,
		"runtimeProfile":             cfg.RuntimeProfile,
		"expectedEnvironment":        cfg.ExpectedEnvironment,
		"authMode":                   cfg.AuthMode,
		"allowInsecureHTTP":          cfg.AllowInsecureHTTP,
		"requireMTLS":                cfg.RequireMTLS,
		"activeConfigVersion":        st.ActiveConfigVersion,
		"lastKnownGoodVersion":       st.LastKnownGoodVersion,
		"credentialPrefix":           st.CredentialPrefix,
		"certificateFingerprint":     st.CertFingerprint,
		"certificateExpiresAt":       st.CertExpiresAt,
		"applyEnabled":               cfg.AllowApply,
		"serviceReloadEnabled":       cfg.AllowServiceReload,
		"serviceRestartEnabled":      cfg.AllowServiceRestart,
		"healthGateEnabled":          cfg.HealthGateEnabled,
		"autoRollbackEnabled":        cfg.AutoRollbackOnHealthFailure,
		"allowRollbackEnabled":       cfg.AllowRollback,
		"serviceController":          cfg.ServiceController,
		"configValidation":           cfg.EnableConfigValidation,
		"dnsProbesEnabled":           cfg.EnableDNSProbes,
		"dnsProbesFile":              cfg.DNSProbesFile,
		"requireDNSProbeSuccess":     cfg.RequireDNSProbeSuccess,
		"healthGateFailOnProbeError": cfg.HealthGateFailOnProbeError,
		"highestSeenGeneration":      st.HighestSeenGeneration,
		"deliveryInboxEntries":       len(st.DeliveryInbox),
		"deliveryInboxPending":       deliveryInboxPending(st),
		"deliveryInboxPruned":        st.DeliveryInboxPrunedEntries,
		"deliveryInboxPrunedAt":      st.DeliveryInboxLastPrunedAt,
		"deliveryInboxPruneHash":     st.DeliveryInboxPrunedDigest,
		"redaction":                  map[string]any{"enabled": true},
	}
}

func deliveryInboxPending(st state.State) int {
	pending := 0
	for _, entry := range st.DeliveryInbox {
		if entry.Status == state.InboxStatusReceived || entry.Status == state.InboxStatusApplying || (entry.ResultJSON != "" && entry.AcknowledgedAt == "") {
			pending++
		}
	}
	return pending
}

func RedactedConfig(cfg config.Config) map[string]any {
	data, _ := json.Marshal(cfg)
	var decoded map[string]any
	_ = json.Unmarshal(data, &decoded)
	return RedactMap(decoded)
}

func RedactMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for key, value := range in {
		if sensitiveKey(key) {
			out[key] = "[REDACTED]"
			continue
		}
		switch v := value.(type) {
		case string:
			if looksSensitive(v) {
				out[key] = "[REDACTED]"
			} else {
				out[key] = v
			}
		case map[string]any:
			out[key] = RedactMap(v)
		default:
			out[key] = value
		}
	}
	return out
}

func sensitiveKey(key string) bool {
	key = strings.ToLower(key)
	for _, marker := range []string{"password", "token", "secret", "credential", "private", "key", "authorization", "bearer", "enrollment"} {
		if strings.Contains(key, marker) {
			return true
		}
	}
	return false
}

func looksSensitive(value string) bool {
	value = strings.ToLower(value)
	for _, marker := range []string{"bearer ", "begin private key", "hexdns_node_", "hexdns_enroll_", "hexdns_tok_", "lab-api-key", "password="} {
		if strings.Contains(value, marker) {
			return true
		}
	}
	return false
}

func writeGauge(b *bytes.Buffer, name string, value float64, labels string) {
	fmt.Fprintf(b, "# TYPE %s gauge\n", name)
	if labels == "" {
		fmt.Fprintf(b, "%s %.6f\n", name, value)
		return
	}
	fmt.Fprintf(b, "%s{%s} %.6f\n", name, labels, value)
}

func boolFloat(value bool) float64 {
	if value {
		return 1
	}
	return 0
}

func escape(value string) string {
	var b strings.Builder
	for _, r := range value {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		default:
			if unicode.IsControl(r) {
				b.WriteByte(' ')
				continue
			}
			b.WriteRune(r)
		}
	}
	return b.String()
}

func parseTime(value string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return t, nil
	}
	return time.Parse(time.RFC3339, value)
}
