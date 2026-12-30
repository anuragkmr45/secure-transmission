package diagnostics

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"hexdns.local/agent/internal/config"
	"hexdns.local/agent/internal/state"
)

func deliveryPayloadHashForTest(label string) string {
	sum := sha256.Sum256([]byte(label))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestRedactedConfigHidesSecrets(t *testing.T) {
	cfg := config.Default()
	cfg.EnrollmentToken = "hexdns_enroll_secret"
	cfg.NodeCredential = "hexdns_node_secret"
	cfg.ClientKeyPath = "/tmp/private.key"
	redacted := RedactedConfig(cfg)
	data, _ := json.Marshal(redacted)
	body := string(data)
	for _, marker := range []string{"hexdns_enroll_secret", "hexdns_node_secret", "private.key"} {
		if strings.Contains(body, marker) {
			t.Fatalf("redacted config leaked %q: %s", marker, body)
		}
	}
	if !strings.Contains(body, "[REDACTED]") {
		t.Fatalf("redacted config did not include redaction marker: %s", body)
	}
}

func TestMetricsIncludesExpectedNames(t *testing.T) {
	cfg := config.Default()
	st := state.State{
		ActiveConfigVersion:        "v1",
		LastKnownGoodVersion:       "v1",
		HighestSeenGeneration:      2,
		DeliveryInboxPrunedEntries: 3,
		DeliveryInboxPrunedDigest:  "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		DeliveryInboxLastPrunedAt:  "2026-07-16T00:00:00Z",
		CertExpiresAt:              time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano),
		DeliveryInbox: []state.DeliveryInboxEntry{{
			DeliveryID:    "delivery-v2",
			Generation:    2,
			ConfigVersion: "v2",
			PayloadHash:   deliveryPayloadHashForTest("content-v2"),
			Status:        state.InboxStatusReceived,
			ReceivedAt:    "2026-07-16T00:00:00Z",
			UpdatedAt:     "2026-07-16T00:00:00Z",
		}},
	}
	output := Metrics(cfg, st)
	for _, metric := range []string{"hexdns_agent_allow_apply", "hexdns_agent_require_dns_probe_success 1", "hexdns_agent_active_config_version_info", "hexdns_agent_cert_expiry_seconds", "hexdns_agent_desired_state_highest_seen_generation 2", "hexdns_agent_delivery_inbox_entries", "hexdns_agent_delivery_inbox_pruned_entries 3", `hexdns_agent_delivery_inbox_status_entries{status="received"} 1`} {
		if !strings.Contains(output, metric) {
			t.Fatalf("metrics missing %s:\n%s", metric, output)
		}
	}
	if strings.Contains(output, "hexdns_node") || strings.Contains(output, "BEGIN PRIVATE KEY") {
		t.Fatalf("metrics leaked secret marker:\n%s", output)
	}
}

func TestMetricsEscapesConfigVersionLabels(t *testing.T) {
	cfg := config.Default()
	st := state.State{
		ActiveConfigVersion:  "v1\"\nnext\\segment\rreturn\tfield",
		LastKnownGoodVersion: "lkg\"\nnext\\segment\rreturn\tfield",
	}
	output := Metrics(cfg, st)
	for _, line := range strings.Split(strings.TrimSpace(output), "\n") {
		if !strings.Contains(line, "_config_version_info{") {
			continue
		}
		if strings.ContainsAny(line, "\r\t") {
			t.Fatalf("metrics label line contains raw control characters: %q", line)
		}
		if !strings.Contains(line, `\"`) || !strings.Contains(line, `\n`) || !strings.Contains(line, `\\`) {
			t.Fatalf("metrics label line did not escape special characters: %q", line)
		}
	}
	if strings.Contains(output, "\"\nnext") || strings.Contains(output, "\\segment\r") || strings.Contains(output, "return\tfield") {
		t.Fatalf("metrics output retained raw control-bearing label value:\n%s", output)
	}
}

func TestSnapshotIncludesSuppliedAgentVersion(t *testing.T) {
	const version = "9.8.7-test.1"
	cfg := config.Default()
	cfg.RequireMTLS = true
	st := state.State{
		DeliveryInboxPrunedEntries: 2,
		DeliveryInboxPrunedDigest:  "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		DeliveryInboxLastPrunedAt:  "2026-07-16T00:00:00Z",
	}
	snapshot := Snapshot(cfg, st, version)
	if got := snapshot["agentVersion"]; got != version {
		t.Fatalf("agentVersion=%v, want %q", got, version)
	}
	if snapshot["deliveryInboxPruned"] != int64(2) || snapshot["deliveryInboxPruneHash"] != st.DeliveryInboxPrunedDigest || snapshot["deliveryInboxPrunedAt"] != st.DeliveryInboxLastPrunedAt {
		t.Fatalf("snapshot prune summary is incomplete: %#v", snapshot)
	}
	if snapshot["requireMTLS"] != true {
		t.Fatalf("snapshot omitted required mTLS posture: %#v", snapshot)
	}
}
