package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	agentapply "hexdns.local/agent/internal/apply"
	"hexdns.local/agent/internal/config"
	"hexdns.local/agent/internal/dnsprobe"
	"hexdns.local/agent/internal/enrollment"
	"hexdns.local/agent/internal/mtls"
	"hexdns.local/agent/internal/preflight"
	"hexdns.local/agent/internal/renderer"
	"hexdns.local/agent/internal/service"
	agentsigning "hexdns.local/agent/internal/signing"
	"hexdns.local/agent/internal/state"
	agentwriter "hexdns.local/agent/internal/writer"
)

func deliveryPayloadHashForTest(label string) string {
	sum := sha256.Sum256([]byte(label))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestManagerPreflightCheckSanitizesDetail(t *testing.T) {
	check := preflight.Check{
		Name:   "manager_reachable",
		Status: preflight.StatusWarn,
		Detail: "  line one\nline two\rline three\x00line\tfour\f" + strings.Repeat("x", maxManagerPreflightDetailBytes+100),
	}
	got := managerPreflightCheck(check)
	if got.Name != check.Name || got.Status != "warn" || got.Severity != "warn" {
		t.Fatalf("preflight identity/status mapping = %#v", got)
	}
	if got.Detail == "" || len(got.Detail) > maxManagerPreflightDetailBytes {
		t.Fatalf("sanitized detail length = %d, want 1..%d", len(got.Detail), maxManagerPreflightDetailBytes)
	}
	if strings.TrimSpace(got.Detail) != got.Detail || strings.ContainsFunc(got.Detail, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		t.Fatalf("sanitized detail = %q, want trimmed text without control characters", got.Detail)
	}
}

func TestVersionCommandUsesInjectedBuildIdentity(t *testing.T) {
	const version = "9.8.7-test.1"
	binary := buildVersionedAgent(t, version, true)
	output, err := exec.Command(binary, "version").CombinedOutput()
	if err != nil {
		t.Fatalf("version command failed: %v\n%s", err, output)
	}
	var payload map[string]any
	if err := json.Unmarshal(output, &payload); err != nil {
		t.Fatalf("decode version output: %v\n%s", err, output)
	}
	if got := payload["version"]; got != version {
		t.Fatalf("version output=%v, want %q", got, version)
	}
}

func TestVersionCommandRejectsMalformedInjectedIdentity(t *testing.T) {
	for _, version := range []string{"", "v9.8.7-test.1", "9.8", "9.8.7-01", "9.8.7+local"} {
		binary := buildVersionedAgent(t, version, true)
		if output, err := exec.Command(binary, "version").CombinedOutput(); err == nil {
			t.Errorf("malformed injected identity %q unexpectedly succeeded: %s", version, output)
		}
	}
}

func TestDirectBuildReportsDevelopmentIdentity(t *testing.T) {
	binary := buildVersionedAgent(t, "", false)
	output, err := exec.Command(binary, "version").CombinedOutput()
	if err != nil {
		t.Fatalf("development version command failed: %v\n%s", err, output)
	}
	var payload map[string]any
	if err := json.Unmarshal(output, &payload); err != nil {
		t.Fatalf("decode version output: %v\n%s", err, output)
	}
	if got := payload["version"]; got != "development" {
		t.Fatalf("direct-build version output=%v, want development", got)
	}
}

func TestEnrollmentAndHeartbeatUseInjectedBuildIdentity(t *testing.T) {
	const version = "9.8.7-test.1"
	previous := buildVersion
	buildVersion = version
	t.Cleanup(func() { buildVersion = previous })

	cfg := config.Default()
	request := newEnrollmentRequest(cfg, "token", "csr")
	if request.AgentVersion != version {
		t.Fatalf("enrollment agentVersion=%q, want %q", request.AgentVersion, version)
	}
	heartbeat := newHeartbeat(cfg, state.State{}, nil, nil, nil, "verified", "passed", "succeeded", "")
	if heartbeat.AgentVersion != version {
		t.Fatalf("heartbeat agentVersion=%q, want %q", heartbeat.AgentVersion, version)
	}
	assertHeartbeatMetadata(t, heartbeat.Metadata, map[string]any{
		"serviceController":                      "noop",
		"applyEnabled":                           false,
		"serviceReloadEnabled":                   false,
		"serviceRestartEnabled":                  false,
		"healthGateEnabled":                      true,
		"autoRollbackEnabled":                    false,
		"allowRollbackEnabled":                   true,
		"dnsProbesEnabled":                       true,
		"validationEnabled":                      true,
		"requireDNSProbeSuccess":                 true,
		"healthGateFailOnProbeError":             true,
		"runtimeProfile":                         "lab",
		"expectedEnvironment":                    "lab",
		"authMode":                               "bearer",
		"requireMTLS":                            false,
		"allowInsecureHTTP":                      false,
		"verifyDesiredStateSignature":            false,
		"desiredStateExpiryEnforced":             false,
		"requireZoneDeliveryFences":              false,
		"zoneWriterEnabled":                      false,
		"nodeCredentialRotationEnabled":          true,
		"certificateRenewalEnabled":              false,
		"certificateKeyRotationEnabled":          false,
		"nodeCredentialFileConfigured":           false,
		"desiredStateSigningPublicKeyConfigured": false,
	})

	cfg.RuntimeProfile = "production"
	cfg.ExpectedEnvironment = "production"
	cfg.AuthMode = "mtls"
	cfg.RequireMTLS = true
	cfg.VerifyDesiredStateSignature = true
	cfg.DesiredStateExpiryEnforced = true
	cfg.RequireZoneDeliveryFences = true
	cfg.AllowApply = true
	cfg.ZoneWriterEnabled = true
	cfg.AllowServiceReload = true
	cfg.ServiceController = "systemd"
	cfg.AutoRollbackOnHealthFailure = true
	cfg.CertificateRenewalEnabled = true
	cfg.CertificateKeyRotationEnabled = true
	cfg.NodeCredentialFile = "/run/hexdns-agent/node.credential"
	cfg.DesiredStateSigningPublicKeyFile = "/run/hexdns-agent/desired-state.pub"
	heartbeat = newHeartbeat(cfg, state.State{}, nil, nil, nil, "verified", "passed", "succeeded", "")
	assertHeartbeatMetadata(t, heartbeat.Metadata, map[string]any{
		"runtimeProfile":                         "production",
		"expectedEnvironment":                    "production",
		"authMode":                               "mtls",
		"requireMTLS":                            true,
		"applyEnabled":                           true,
		"serviceReloadEnabled":                   true,
		"serviceRestartEnabled":                  false,
		"healthGateEnabled":                      true,
		"autoRollbackEnabled":                    true,
		"allowRollbackEnabled":                   true,
		"verifyDesiredStateSignature":            true,
		"desiredStateExpiryEnforced":             true,
		"requireZoneDeliveryFences":              true,
		"zoneWriterEnabled":                      true,
		"requireDNSProbeSuccess":                 true,
		"healthGateFailOnProbeError":             true,
		"certificateRenewalEnabled":              true,
		"certificateKeyRotationEnabled":          true,
		"nodeCredentialFileConfigured":           true,
		"desiredStateSigningPublicKeyConfigured": true,
	})
}

func assertHeartbeatMetadata(t *testing.T, got map[string]any, want map[string]any) {
	t.Helper()
	for key, wantValue := range want {
		if got[key] != wantValue {
			t.Fatalf("heartbeat metadata[%q]=%#v, want %#v", key, got[key], wantValue)
		}
	}
}

func TestReconciliationErrorClassDoesNotExposeManagerErrorText(t *testing.T) {
	secretError := &managerUnavailableError{cause: context.DeadlineExceeded}
	if got := reconciliationErrorClass(secretError); got != "manager_unavailable" {
		t.Fatalf("manager error class = %q, want manager_unavailable", got)
	}
	if got := reconciliationErrorClass(context.DeadlineExceeded); got != "canceled_or_timed_out" {
		t.Fatalf("deadline error class = %q, want canceled_or_timed_out", got)
	}
}

func TestVerifyDesiredStateRequiresExpiryAndFreshIssueTimeWhenEnforced(t *testing.T) {
	cfg := config.Default()
	cfg.DesiredStateExpiryEnforced = true
	cfg.DesiredStateMaxAgeSeconds = 60

	if _, err := verifyDesiredState(cfg, enrollment.DesiredState{
		ConfigVersion: "missing-expiry",
		Generation:    1,
		IssuedAt:      time.Now().UTC().Format(time.RFC3339Nano),
		Nonce:         "nonce-missing-expiry",
	}); err == nil {
		t.Fatal("expiry enforcement accepted desired state without expiresAt")
	}
	if _, err := verifyDesiredState(cfg, enrollment.DesiredState{
		ConfigVersion: "missing-issued-at",
		Generation:    1,
		ExpiresAt:     time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano),
		Nonce:         "nonce-missing-issued-at",
	}); err == nil {
		t.Fatal("freshness enforcement accepted desired state without issuedAt")
	}
	if _, err := verifyDesiredState(cfg, enrollment.DesiredState{
		ConfigVersion: "stale-issued-at",
		Generation:    1,
		IssuedAt:      time.Now().UTC().Add(-2 * time.Hour).Format(time.RFC3339Nano),
		ExpiresAt:     time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano),
		Nonce:         "nonce-stale",
	}); err == nil {
		t.Fatal("freshness enforcement accepted desired state older than max age")
	}
	if _, err := verifyDesiredState(cfg, enrollment.DesiredState{
		ConfigVersion: "missing-nonce",
		Generation:    1,
		IssuedAt:      time.Now().UTC().Format(time.RFC3339Nano),
		ExpiresAt:     time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano),
	}); err == nil {
		t.Fatal("expiry enforcement accepted desired state without a nonce")
	}
	for _, nonce := range []string{
		" leading-space",
		"trailing-space ",
		"internal\ncontrol",
		"invalid/slash",
		strings.Repeat("n", maxDesiredStateNonceBytes+1),
	} {
		if _, err := verifyDesiredState(cfg, enrollment.DesiredState{
			ConfigVersion: "invalid-nonce",
			Generation:    1,
			IssuedAt:      time.Now().UTC().Format(time.RFC3339Nano),
			ExpiresAt:     time.Now().UTC().Add(30 * time.Second).Format(time.RFC3339Nano),
			Nonce:         nonce,
		}); err == nil {
			t.Fatalf("expiry enforcement accepted invalid nonce %q", nonce)
		}
	}
	if _, err := verifyDesiredState(cfg, enrollment.DesiredState{
		ConfigVersion: "overlong-validity",
		Generation:    1,
		IssuedAt:      time.Now().UTC().Format(time.RFC3339Nano),
		ExpiresAt:     time.Now().UTC().Add(2 * time.Hour).Format(time.RFC3339Nano),
		Nonce:         "nonce-overlong-validity",
	}); err == nil {
		t.Fatal("expiry enforcement accepted a validity interval above the configured maximum age")
	}
	if _, err := verifyDesiredState(cfg, enrollment.DesiredState{
		ConfigVersion: "missing-generation",
		IssuedAt:      time.Now().UTC().Format(time.RFC3339Nano),
		ExpiresAt:     time.Now().UTC().Add(30 * time.Second).Format(time.RFC3339Nano),
		Nonce:         "nonce-missing-generation",
	}); err == nil {
		t.Fatal("expiry enforcement accepted desired state without a positive generation")
	}
	for _, test := range []struct {
		name      string
		issuedAt  string
		expiresAt string
	}{
		{
			name:      "offset timestamps",
			issuedAt:  "2026-07-21T05:30:00+05:30",
			expiresAt: "2026-07-21T05:31:00+05:30",
		},
		{
			name:      "padded fractional timestamps",
			issuedAt:  "2026-07-21T00:00:00.000Z",
			expiresAt: "2026-07-21T00:01:00.000Z",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := verifyDesiredState(cfg, enrollment.DesiredState{
				ConfigVersion: "non-canonical-time",
				Generation:    1,
				IssuedAt:      test.issuedAt,
				ExpiresAt:     test.expiresAt,
				Nonce:         "nonce-non-canonical-time",
			}); err == nil {
				t.Fatalf("expiry enforcement accepted %s", test.name)
			}
		})
	}
}

func validWriterDesiredState(t *testing.T) enrollment.DesiredState {
	t.Helper()
	writerRecordSets := []agentwriter.RecordSet{
		{Name: "www", Type: "A", TTL: 300, Values: []string{"10.20.30.40"}},
		{Name: "@", Type: "SOA", TTL: 300, Values: []string{"ns1.example.com. hostmaster.example.com. 17 3600 600 86400 300"}},
	}
	recordSets := make([]enrollment.DesiredStateRecordSet, 0, len(writerRecordSets))
	for _, recordSet := range writerRecordSets {
		recordSetHash, err := agentwriter.CanonicalRecordSetHash("example.com.", recordSet)
		if err != nil {
			t.Fatalf("hash writer record set: %v", err)
		}
		recordSets = append(recordSets, enrollment.DesiredStateRecordSet{
			Name: recordSet.Name, Type: recordSet.Type, TTL: recordSet.TTL,
			Values: append([]string(nil), recordSet.Values...), RecordSetHash: recordSetHash,
		})
	}
	hash, err := agentwriter.CanonicalRecordSetsHash("example.com.", writerRecordSets)
	if err != nil {
		t.Fatalf("hash writer desired state: %v", err)
	}
	return enrollment.DesiredState{
		Nonce: "delivery-1",
		ZoneRecordSets: []enrollment.DesiredStateZone{{
			ZoneID: "zone-1", ZoneName: "example.com.", ZoneGeneration: 7,
			DesiredZoneHash: hash,
			RecordSets:      recordSets,
		}},
		ZoneDeliveryFences: []enrollment.ZoneDeliveryFence{{
			ZoneID: "zone-1", ZoneName: "example.com.", ZoneGeneration: 7,
			DesiredZoneHash: hash, ZoneEpoch: 1, RecoveryEpoch: 1, FencingToken: 2,
			NotBefore: "2026-07-21T00:00:00Z", ExpiresAt: "2026-07-21T00:05:00Z",
		}},
	}
}

func acmeDNS01WriterDesiredState(t *testing.T, nonce string, generation int64, txtValues []string) enrollment.DesiredState {
	t.Helper()
	writerRecordSets := []agentwriter.RecordSet{
		{Name: "_acme-challenge.app", Type: "TXT", TTL: 60, Values: append([]string(nil), txtValues...)},
		{Name: "@", Type: "SOA", TTL: 300, Values: []string{"ns1.prod.corp.internal. hostmaster.prod.corp.internal. 17 3600 600 86400 300"}},
	}
	recordSets := make([]enrollment.DesiredStateRecordSet, 0, len(writerRecordSets))
	for _, recordSet := range writerRecordSets {
		recordSetHash, err := agentwriter.CanonicalRecordSetHash("prod.corp.internal.", recordSet)
		if err != nil {
			t.Fatalf("hash ACME DNS-01 writer record set: %v", err)
		}
		recordSets = append(recordSets, enrollment.DesiredStateRecordSet{
			Name: recordSet.Name, Type: recordSet.Type, TTL: recordSet.TTL,
			Values: append([]string(nil), recordSet.Values...), RecordSetHash: recordSetHash,
		})
	}
	hash, err := agentwriter.CanonicalRecordSetsHash("prod.corp.internal.", writerRecordSets)
	if err != nil {
		t.Fatalf("hash ACME DNS-01 writer desired state: %v", err)
	}
	return enrollment.DesiredState{
		Nonce: nonce,
		ZoneRecordSets: []enrollment.DesiredStateZone{{
			ZoneID: "z2", ZoneName: "prod.corp.internal.", ZoneGeneration: generation,
			DesiredZoneHash: hash,
			RecordSets:      recordSets,
		}},
		ZoneDeliveryFences: []enrollment.ZoneDeliveryFence{{
			ZoneID: "z2", ZoneName: "prod.corp.internal.", ZoneGeneration: generation,
			DesiredZoneHash: hash, ZoneEpoch: 1, RecoveryEpoch: 1, FencingToken: generation,
			NotBefore: "2026-07-24T00:00:00Z", ExpiresAt: "2026-07-24T00:05:00Z",
		}},
	}
}

func writerRequestRecordSet(t *testing.T, request agentwriter.Request, name string, recordType string) agentwriter.RecordSet {
	t.Helper()
	for _, recordSet := range request.RecordSets {
		if recordSet.Name == name && recordSet.Type == recordType {
			return recordSet
		}
	}
	t.Fatalf("writer request record set %s|%s not found in %#v", name, recordType, request.RecordSets)
	return agentwriter.RecordSet{}
}

func hasString(values []string, needle string) bool {
	for _, value := range values {
		if value == needle {
			return true
		}
	}
	return false
}

func TestVerifyDesiredStateRejectsZoneRecordSetsUntilWriterGatewayWired(t *testing.T) {
	cfg := config.Default()
	desired := validWriterDesiredState(t)
	desired.NodeID = "node-primary"
	desired.ConfigVersion = "zone-record-sets-v1"
	desired.Generation = 1
	desired.Nonce = "zone-record-sets-delivery-v1"
	status, err := verifyDesiredState(cfg, desired)
	if status != "failed" || err == nil {
		t.Fatalf("zone record-set payload status/error = %q/%v, want failed with an explicit gateway error", status, err)
	}
	if !strings.Contains(err.Error(), "writer gateway") {
		t.Fatalf("zone record-set rejection error = %v, want writer gateway context", err)
	}
}

func TestVerifyDesiredStateRejectsZoneRecordSetsByPolicyBeforePayloadParsing(t *testing.T) {
	desired := validWriterDesiredState(t)
	desired.NodeID = "node-primary"
	desired.ConfigVersion = "zone-record-sets-policy-first"
	desired.Generation = 1
	desired.Nonce = " malformed-delivery "
	desired.ZoneDeliveryFences[0].ZoneID = " zone-1 "

	rendererOnly := config.Default()
	status, err := verifyDesiredState(rendererOnly, desired)
	if status != "failed" || err == nil || !strings.Contains(err.Error(), "writer gateway") {
		t.Fatalf("renderer-only status/error = %q/%v, want writer gateway policy rejection", status, err)
	}
	if strings.Contains(err.Error(), "delivery nonce") || strings.Contains(err.Error(), "zone delivery fences are invalid") {
		t.Fatalf("renderer-only rejection parsed malformed writer payload before policy: %v", err)
	}

	gatewayWithoutFencePolicy := config.Default()
	gatewayWithoutFencePolicy.ZoneWriterEnabled = true
	status, err = verifyDesiredState(gatewayWithoutFencePolicy, desired)
	if status != "failed" || err == nil || !strings.Contains(err.Error(), "zone delivery fence policy") {
		t.Fatalf("gateway-without-fence status/error = %q/%v, want fence policy rejection", status, err)
	}
	if strings.Contains(err.Error(), "delivery nonce") || strings.Contains(err.Error(), "zone delivery fences are invalid") {
		t.Fatalf("fence-policy rejection parsed malformed writer payload before policy: %v", err)
	}
}

func TestVerifyDesiredStateZoneRecordSetsRequireFencePolicy(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	desired := validWriterDesiredState(t)
	desired.NodeID = "node-primary"
	desired.ConfigVersion = "zone-record-sets-fence-policy"
	desired.Generation = 1
	desired.Roles = []string{"auth-primary"}
	desired.InternalZones = []string{"example.com."}
	desired.IssuedAt = now.Format(time.RFC3339Nano)
	desired.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	desired.ZoneDeliveryFences[0].NotBefore = desired.IssuedAt
	desired.ZoneDeliveryFences[0].ExpiresAt = desired.ExpiresAt
	signAgentDesiredState(t, &desired)

	cfg := config.Default()
	cfg.NodeID = desired.NodeID
	cfg.Roles = []string{"auth-primary"}
	cfg.ZoneWriterEnabled = true
	cfg.VerifyDesiredStateSignature = true
	cfg.DesiredStateExpiryEnforced = true
	cfg.DesiredStateMaxAgeSeconds = 120
	if _, err := verifyDesiredState(cfg, desired); err == nil || !strings.Contains(err.Error(), "zone delivery fence policy") {
		t.Fatalf("zone record-set payload error = %v, want Agent zone delivery fence policy rejection", err)
	}
}

func TestVerifyDesiredStateZoneRecordSetDigestsRequireSignedTopLevelBindings(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	desired := validWriterDesiredState(t)
	desired.NodeID = "node-primary"
	desired.ConfigVersion = "zone-record-sets-digest-policy"
	desired.Generation = 1
	desired.Roles = []string{"auth-primary"}
	desired.InternalZones = []string{"example.com."}
	desired.IssuedAt = now.Format(time.RFC3339Nano)
	desired.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	desired.ZoneDeliveryFences[0].NotBefore = desired.IssuedAt
	desired.ZoneDeliveryFences[0].ExpiresAt = desired.ExpiresAt
	signAgentDesiredState(t, &desired)

	cfg := config.Default()
	cfg.NodeID = desired.NodeID
	cfg.Roles = []string{"auth-primary"}
	cfg.ZoneWriterEnabled = true
	cfg.RequireZoneDeliveryFences = true
	cfg.VerifyDesiredStateSignature = true
	cfg.DesiredStateExpiryEnforced = true
	cfg.DesiredStateMaxAgeSeconds = 120
	if status, err := verifyDesiredState(cfg, desired); err != nil || status != "verified" {
		t.Fatalf("valid digest-bound desired state status/error = %q/%v", status, err)
	}

	missingZoneDigests := desired
	missingZoneDigests.ZoneDigests = nil
	if _, err := verifyDesiredState(cfg, missingZoneDigests); err == nil || !strings.Contains(err.Error(), "zone digests are missing") {
		t.Fatalf("missing zone digests error = %v, want missing digest rejection", err)
	}
	mismatchedZoneDigests := desired
	mismatchedZoneDigests.ZoneDigests = append([]enrollment.DesiredStateZoneDigest(nil), desired.ZoneDigests...)
	mismatchedZoneDigests.ZoneDigests[0].DesiredZoneHash = strings.Repeat("b", 64)
	signAgentDesiredState(t, &mismatchedZoneDigests)
	if _, err := verifyDesiredState(cfg, mismatchedZoneDigests); err == nil || !strings.Contains(err.Error(), "zone digests do not match") {
		t.Fatalf("mismatched zone digests error = %v, want digest mismatch rejection", err)
	}
	missingRecordSetDigests := desired
	missingRecordSetDigests.RecordSetDigests = nil
	if _, err := verifyDesiredState(cfg, missingRecordSetDigests); err == nil || !strings.Contains(err.Error(), "record-set digests are missing") {
		t.Fatalf("missing record-set digests error = %v, want missing digest rejection", err)
	}
	mismatchedRecordSetDigests := desired
	mismatchedRecordSetDigests.RecordSetDigests = append([]enrollment.DesiredStateRecordSetDigest(nil), desired.RecordSetDigests...)
	mismatchedRecordSetDigests.RecordSetDigests[0].RecordSetHash = strings.Repeat("b", 64)
	signAgentDesiredState(t, &mismatchedRecordSetDigests)
	if _, err := verifyDesiredState(cfg, mismatchedRecordSetDigests); err == nil || !strings.Contains(err.Error(), "record-set digests do not match") {
		t.Fatalf("mismatched record-set digests error = %v, want digest mismatch rejection", err)
	}

	extraZoneDigest := desired
	extraZoneDigest.ZoneRecordSets = nil
	extraZoneDigest.ZoneDigests = desired.ZoneDigests
	extraZoneDigest.RecordSetDigests = nil
	signAgentDesiredState(t, &extraZoneDigest)
	if _, err := verifyDesiredState(cfg, extraZoneDigest); err == nil || !strings.Contains(err.Error(), "zone digests require zone record sets") {
		t.Fatalf("extra zone digest error = %v, want extra digest rejection", err)
	}
	extraRecordSetDigest := desired
	extraRecordSetDigest.ZoneRecordSets = nil
	extraRecordSetDigest.ZoneDigests = nil
	extraRecordSetDigest.RecordSetDigests = desired.RecordSetDigests
	signAgentDesiredState(t, &extraRecordSetDigest)
	if _, err := verifyDesiredState(cfg, extraRecordSetDigest); err == nil || !strings.Contains(err.Error(), "record-set digests require zone record sets") {
		t.Fatalf("extra record-set digest error = %v, want extra digest rejection", err)
	}
}

func TestDesiredStateWriterRequestsBindEveryRRsetToItsFence(t *testing.T) {
	desired := validWriterDesiredState(t)
	requests, err := desiredStateWriterRequests(desired)
	if err != nil {
		t.Fatalf("desiredStateWriterRequests returned error: %v", err)
	}
	if len(requests) != 1 || requests[0].Protocol != agentwriter.ProtocolVersion || requests[0].ZoneID != "zone-1" {
		t.Fatalf("writer requests = %#v", requests)
	}
	if requests[0].CanonicalizerVersion != agentwriter.CanonicalizerVersion {
		t.Fatalf("writer canonicalizerVersion = %q, want %q", requests[0].CanonicalizerVersion, agentwriter.CanonicalizerVersion)
	}
	if requests[0].IdempotencyKey != writerIdempotencyKey(desired.Nonce, "zone-1") {
		t.Fatalf("writer idempotency key = %q", requests[0].IdempotencyKey)
	}
	var sawAddress bool
	for _, recordSet := range requests[0].RecordSets {
		if recordSet.Name == "www.example.com." && recordSet.Type == "A" && len(recordSet.Values) == 1 && recordSet.Values[0] == "10.20.30.40" {
			sawAddress = true
		}
	}
	if !sawAddress {
		t.Fatalf("writer request RRsets = %#v", requests[0].RecordSets)
	}

	desired.ZoneDeliveryFences[0].ZoneGeneration++
	if _, err := desiredStateWriterRequests(desired); err == nil {
		t.Fatal("writer request accepted mismatched fence-bound metadata")
	}

	tampered := validWriterDesiredState(t)
	tampered.ZoneRecordSets[0].RecordSets[0].Values = []string{"10.20.30.99"}
	if _, err := desiredStateWriterRequests(tampered); err == nil {
		t.Fatal("writer request accepted RRsets that no longer match the fence hash")
	}

	staleRecordSetHash := validWriterDesiredState(t)
	staleRecordSetHash.ZoneRecordSets[0].RecordSets[0].RecordSetHash = strings.Repeat("b", 64)
	if _, err := desiredStateWriterRequests(staleRecordSetHash); err == nil {
		t.Fatal("writer request accepted stale recordSetHash metadata")
	}

	missingRecordSetHash := validWriterDesiredState(t)
	missingRecordSetHash.ZoneRecordSets[0].RecordSets[0].RecordSetHash = ""
	if _, err := desiredStateWriterRequests(missingRecordSetHash); err == nil || !strings.Contains(err.Error(), "record-set hash") {
		t.Fatalf("writer request missing recordSetHash error = %v, want hash custody rejection", err)
	}

	paddedRecordSetHash := validWriterDesiredState(t)
	paddedRecordSetHash.ZoneRecordSets[0].RecordSets[0].RecordSetHash = " " + paddedRecordSetHash.ZoneRecordSets[0].RecordSets[0].RecordSetHash
	if _, err := desiredStateWriterRequests(paddedRecordSetHash); err == nil || !strings.Contains(err.Error(), "record-set hash") {
		t.Fatalf("writer request padded recordSetHash error = %v, want hash custody rejection", err)
	}
}

func TestDesiredStateWriterRequestsRejectDuplicateCanonicalRRsetValues(t *testing.T) {
	desired := validWriterDesiredState(t)
	desired.ZoneRecordSets[0].RecordSets[0].Type = "AAAA"
	desired.ZoneRecordSets[0].RecordSets[0].Values = []string{"2001:0db8::1", "2001:db8::1"}
	desired.ZoneRecordSets[0].RecordSets[0].RecordSetHash = strings.Repeat("a", 64)
	hash, err := agentwriter.CanonicalRecordSetsHash("example.com.", []agentwriter.RecordSet{
		{Name: "www.example.com.", Type: "AAAA", TTL: 300, Values: []string{"2001:db8::1"}},
		{Name: "example.com.", Type: "SOA", TTL: 300, Values: []string{"ns1.example.com. hostmaster.example.com. 17 3600 600 86400 300"}},
	})
	if err != nil {
		t.Fatalf("hash canonical deduplicated projection: %v", err)
	}
	desired.ZoneRecordSets[0].DesiredZoneHash = hash
	desired.ZoneDeliveryFences[0].DesiredZoneHash = hash
	if _, err := desiredStateWriterRequests(desired); err == nil {
		t.Fatal("writer request accepted duplicate canonical RRset values")
	}
}

func TestDesiredStateWriterRequestsRejectNonCanonicalWriterIdentity(t *testing.T) {
	t.Run("delivery nonce", func(t *testing.T) {
		for _, nonce := range []string{" delivery-v1", "delivery-v1 ", "delivery\nv1", strings.Repeat("n", agentwriter.MaxDeliveryIDBytes+1)} {
			desired := validWriterDesiredState(t)
			desired.Nonce = nonce
			if _, err := desiredStateWriterRequests(desired); err == nil || !strings.Contains(err.Error(), "valid delivery nonce") {
				t.Fatalf("delivery nonce %q error = %v, want valid delivery nonce rejection", nonce, err)
			}
		}
	})

	t.Run("fence zone id", func(t *testing.T) {
		for _, zoneID := range []string{" zone-1", "zone-1 ", "zone\n1", "zone/1", strings.Repeat("z", agentwriter.MaxZoneIDBytes+1)} {
			desired := validWriterDesiredState(t)
			desired.ZoneDeliveryFences[0].ZoneID = zoneID
			desired.ZoneRecordSets[0].ZoneID = zoneID
			if _, err := desiredStateWriterRequests(desired); err == nil {
				t.Fatalf("fence zone id %q was accepted, want invalid zone id rejection", zoneID)
			}
		}
	})

	t.Run("record set zone id", func(t *testing.T) {
		for _, zoneID := range []string{" zone-1", "zone-1 ", "zone\n1", "zone/1", strings.Repeat("z", agentwriter.MaxZoneIDBytes+1)} {
			desired := validWriterDesiredState(t)
			desired.ZoneRecordSets[0].ZoneID = zoneID
			if _, err := desiredStateWriterRequests(desired); err == nil || !strings.Contains(err.Error(), "duplicate or invalid zone id") {
				t.Fatalf("record-set zone id %q error = %v, want invalid zone id rejection", zoneID, err)
			}
		}
	})

	t.Run("fence", func(t *testing.T) {
		desired := validWriterDesiredState(t)
		desired.ZoneDeliveryFences[0].ZoneName = "EXAMPLE.COM."
		if _, err := desiredStateWriterRequests(desired); err == nil || !strings.Contains(err.Error(), "zone delivery fences are invalid") {
			t.Fatalf("noncanonical fence identity error = %v, want shared fence validation rejection", err)
		}
	})

	t.Run("record sets", func(t *testing.T) {
		desired := validWriterDesiredState(t)
		desired.ZoneRecordSets[0].ZoneName = "EXAMPLE.COM."
		if _, err := desiredStateWriterRequests(desired); err == nil || !strings.Contains(err.Error(), "does not match its delivery fence") {
			t.Fatalf("noncanonical record-set zone identity error = %v, want exact fence binding rejection", err)
		}
	})
}

func TestDesiredStateWriterRequestsDeriveBoundedIdempotencyKey(t *testing.T) {
	desired := validWriterDesiredState(t)
	desired.Nonce = strings.Repeat("n", agentwriter.MaxDeliveryIDBytes)
	requests, err := desiredStateWriterRequests(desired)
	if err != nil {
		t.Fatalf("desiredStateWriterRequests rejected max delivery nonce: %v", err)
	}
	if len(requests) != 1 {
		t.Fatalf("writer requests = %#v", requests)
	}
	request := requests[0]
	if len(request.IdempotencyKey) > agentwriter.MaxIdempotencyKeyBytes {
		t.Fatalf("writer idempotency key length = %d", len(request.IdempotencyKey))
	}
	if err := request.Validate(); err != nil {
		t.Fatalf("derived writer request is invalid: %v", err)
	}
	if request.IdempotencyKey != writerIdempotencyKey(desired.Nonce, request.ZoneID) {
		t.Fatalf("derived writer idempotency key = %q", request.IdempotencyKey)
	}
	if request.IdempotencyKey == writerIdempotencyKey(desired.Nonce, "zone-2") {
		t.Fatal("writer idempotency key is not zone-scoped")
	}
	if request.IdempotencyKey == writerIdempotencyKey(" "+desired.Nonce, request.ZoneID) ||
		request.IdempotencyKey == writerIdempotencyKey(desired.Nonce, request.ZoneID+" ") {
		t.Fatal("writer idempotency key aliases malformed delivery or zone identities")
	}
}

func TestDesiredStateWriterRequestsRejectDuplicateCanonicalZoneNames(t *testing.T) {
	t.Run("fences", func(t *testing.T) {
		desired := validWriterDesiredState(t)
		duplicateZone := desired.ZoneRecordSets[0]
		duplicateZone.ZoneID = "zone-2"
		desired.ZoneRecordSets = append(desired.ZoneRecordSets, duplicateZone)
		duplicateFence := desired.ZoneDeliveryFences[0]
		duplicateFence.ZoneID = "zone-2"
		duplicateFence.ZoneName = "example.com."
		desired.ZoneDeliveryFences = append(desired.ZoneDeliveryFences, duplicateFence)
		if _, err := desiredStateWriterRequests(desired); err == nil || !strings.Contains(err.Error(), "zone names must be unique") {
			t.Fatalf("duplicate fence zone names error = %v, want shared duplicate-zone-name rejection", err)
		}
	})

	t.Run("record sets", func(t *testing.T) {
		desired := validWriterDesiredState(t)
		duplicateZone := desired.ZoneRecordSets[0]
		duplicateZone.ZoneID = "zone-2"
		duplicateZone.ZoneName = "EXAMPLE.COM."
		desired.ZoneRecordSets = append(desired.ZoneRecordSets, duplicateZone)
		otherFence := desired.ZoneDeliveryFences[0]
		otherFence.ZoneID = "zone-2"
		otherFence.ZoneName = "other.example."
		desired.ZoneDeliveryFences = append(desired.ZoneDeliveryFences, otherFence)
		if _, err := desiredStateWriterRequests(desired); err == nil || !strings.Contains(err.Error(), "zone record-set payload contains a duplicate or empty zone name") {
			t.Fatalf("duplicate record-set zone names error = %v, want explicit duplicate-zone-name rejection", err)
		}
	})
}

type recordingWriterGateway struct {
	requests   []agentwriter.Request
	reads      []string
	err        error
	readErr    error
	rejectZone string
	readback   *agentwriter.Readback
	result     *agentwriter.Result
	afterRead  func()
}

func (g *recordingWriterGateway) Replace(_ context.Context, request agentwriter.Request) (agentwriter.Result, error) {
	g.requests = append(g.requests, request)
	if g.err != nil {
		return agentwriter.Result{}, g.err
	}
	if g.rejectZone != "" && request.ZoneName == g.rejectZone {
		return agentwriter.Result{}, agentwriter.ErrGatewayRejected
	}
	if g.result != nil {
		return *g.result, nil
	}
	hash, err := agentwriter.CanonicalRecordSetsHash(request.ZoneName, request.RecordSets)
	if err != nil {
		return agentwriter.Result{}, err
	}
	return agentwriter.Result{Applied: true, DesiredStateHash: hash, ObservedStateHash: hash, ObservedSOASerial: 17}, nil
}

func (g *recordingWriterGateway) Read(_ context.Context, zoneName string) (agentwriter.Readback, error) {
	g.reads = append(g.reads, zoneName)
	defer func() {
		if g.afterRead != nil {
			g.afterRead()
		}
	}()
	if g.readErr != nil {
		return agentwriter.Readback{}, g.readErr
	}
	if g.readback != nil {
		return *g.readback, nil
	}
	for _, request := range g.requests {
		if request.ZoneName == zoneName {
			return agentwriter.Readback{ZoneName: zoneName, RecordSets: append([]agentwriter.RecordSet(nil), request.RecordSets...), SOASerial: 17}, nil
		}
	}
	return agentwriter.Readback{ZoneName: zoneName}, nil
}

func appendSecondValidWriterZone(t *testing.T, desired *enrollment.DesiredState) {
	t.Helper()
	secondRecordSets := []agentwriter.RecordSet{
		{Name: "api.other.example.", Type: "A", TTL: 300, Values: []string{"10.20.30.50"}},
		{Name: "other.example.", Type: "SOA", TTL: 300, Values: []string{"ns1.other.example. hostmaster.other.example. 23 3600 600 86400 300"}},
	}
	secondRecordSetEvidence := make([]enrollment.DesiredStateRecordSet, 0, len(secondRecordSets))
	for _, recordSet := range secondRecordSets {
		recordSetHash, err := agentwriter.CanonicalRecordSetHash("other.example.", recordSet)
		if err != nil {
			t.Fatalf("hash second record set: %v", err)
		}
		secondRecordSetEvidence = append(secondRecordSetEvidence, enrollment.DesiredStateRecordSet{
			Name: recordSet.Name, Type: recordSet.Type, TTL: recordSet.TTL,
			Values: append([]string(nil), recordSet.Values...), RecordSetHash: recordSetHash,
		})
	}
	secondHash, err := agentwriter.CanonicalRecordSetsHash("other.example.", secondRecordSets)
	if err != nil {
		t.Fatalf("hash second writer desired state: %v", err)
	}
	desired.ZoneRecordSets = append(desired.ZoneRecordSets, enrollment.DesiredStateZone{
		ZoneID: "zone-2", ZoneName: "other.example.", ZoneGeneration: 8,
		DesiredZoneHash: secondHash, RecordSets: secondRecordSetEvidence,
	})
	desired.ZoneDeliveryFences = append(desired.ZoneDeliveryFences, enrollment.ZoneDeliveryFence{
		ZoneID: "zone-2", ZoneName: "other.example.", ZoneGeneration: 8,
		DesiredZoneHash: secondHash, ZoneEpoch: 1, RecoveryEpoch: 1, FencingToken: 3,
		NotBefore: "2026-07-21T00:00:00Z", ExpiresAt: "2026-07-21T00:05:00Z",
	})
}

func TestApplyDesiredStateWriterUsesGatewayAndReturnsRedactedResults(t *testing.T) {
	desired := validWriterDesiredState(t)
	gateway := &recordingWriterGateway{}
	report, err := applyDesiredStateWriterWithGateway(context.Background(), desired, gateway)
	if err != nil {
		t.Fatalf("applyDesiredStateWriterWithGateway returned error: %v", err)
	}
	if report.Status != "succeeded" || len(report.Results) != 1 || len(gateway.requests) != 1 || len(gateway.reads) != 1 {
		t.Fatalf("writer report/requests/reads = %#v/%#v/%#v", report, gateway.requests, gateway.reads)
	}
	if gateway.requests[0].FencingToken != 2 || gateway.requests[0].ZoneGeneration != 7 {
		t.Fatalf("writer request lost fence metadata: %#v", gateway.requests[0])
	}
	if report.Results[0].ZoneID != "zone-1" || report.Results[0].ZoneName != "example.com." {
		t.Fatalf("writer result lost zone identity: %#v", report.Results[0])
	}
}

func TestApplyDesiredStateWriterPublishesAndCleansACMEDNS01TXTThroughGateway(t *testing.T) {
	const challengeValue = "AcCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	const siblingValue = "manual-proof-sibling"

	present := acmeDNS01WriterDesiredState(t, "delivery-acme-dns01-present", 41, []string{challengeValue, siblingValue})
	presentGateway := &recordingWriterGateway{}
	presentReport, err := applyDesiredStateWriterWithGateway(context.Background(), present, presentGateway)
	if err != nil || presentReport.Status != "succeeded" || len(presentGateway.requests) != 1 || len(presentGateway.reads) != 1 {
		t.Fatalf("ACME present writer report/requests/reads = %#v/%#v/%#v err=%v", presentReport, presentGateway.requests, presentGateway.reads, err)
	}
	presentTXT := writerRequestRecordSet(t, presentGateway.requests[0], "_acme-challenge.app.prod.corp.internal.", "TXT")
	if presentTXT.TTL != 60 || len(presentTXT.Values) != 2 ||
		!hasString(presentTXT.Values, challengeValue) ||
		!hasString(presentTXT.Values, siblingValue) {
		t.Fatalf("ACME present writer TXT RRset = %#v, want challenge plus sibling", presentTXT)
	}

	cleanup := acmeDNS01WriterDesiredState(t, "delivery-acme-dns01-cleanup", 42, []string{siblingValue})
	cleanupGateway := &recordingWriterGateway{}
	cleanupReport, err := applyDesiredStateWriterWithGateway(context.Background(), cleanup, cleanupGateway)
	if err != nil || cleanupReport.Status != "succeeded" || len(cleanupGateway.requests) != 1 || len(cleanupGateway.reads) != 1 {
		t.Fatalf("ACME cleanup writer report/requests/reads = %#v/%#v/%#v err=%v", cleanupReport, cleanupGateway.requests, cleanupGateway.reads, err)
	}
	cleanupTXT := writerRequestRecordSet(t, cleanupGateway.requests[0], "_acme-challenge.app.prod.corp.internal.", "TXT")
	if cleanupTXT.TTL != 60 || len(cleanupTXT.Values) != 1 ||
		cleanupTXT.Values[0] != siblingValue ||
		hasString(cleanupTXT.Values, challengeValue) {
		t.Fatalf("ACME cleanup writer TXT RRset = %#v, want exact challenge removed and sibling retained", cleanupTXT)
	}
	reportText := fmt.Sprintf("%#v %#v", presentReport, cleanupReport)
	if strings.Contains(reportText, challengeValue) || strings.Contains(reportText, siblingValue) {
		t.Fatalf("ACME writer apply report leaked TXT values: %s", reportText)
	}
}

func TestApplyDesiredStateWriterFailsClosedWhenGatewayRejects(t *testing.T) {
	desired := validWriterDesiredState(t)
	gateway := &recordingWriterGateway{err: agentwriter.ErrGatewayRejected}
	report, err := applyDesiredStateWriterWithGateway(context.Background(), desired, gateway)
	if err == nil || report.Status != "failed" {
		t.Fatalf("rejected writer result = %#v/%v", report, err)
	}
	if report.Error != agentwriter.ErrGatewayRejected.Error() {
		t.Fatalf("writer failure evidence = %q, want classified gateway rejection", report.Error)
	}
}

func TestApplyDesiredStateWriterMarksPartialFailureEvidence(t *testing.T) {
	desired := validWriterDesiredState(t)
	appendSecondValidWriterZone(t, &desired)
	gateway := &recordingWriterGateway{rejectZone: "other.example."}
	report, err := applyDesiredStateWriterWithGateway(context.Background(), desired, gateway)
	if err == nil || report.Status != "failed" || !report.Partial || len(report.Results) != 1 {
		t.Fatalf("partial writer result = %#v/%v, want failed partial with one retained result", report, err)
	}
	if report.Results[0].ZoneID != "zone-1" || report.Results[0].ZoneName != "example.com." {
		t.Fatalf("partial writer retained wrong result: %#v", report.Results)
	}
	if len(gateway.requests) != 2 || len(gateway.reads) != 1 {
		t.Fatalf("partial writer requests/reads = %#v/%#v, want two replace attempts and one successful read", gateway.requests, gateway.reads)
	}
}

func TestApplyDesiredStateWriterStopsBeforeNextZoneAfterLeaseCancellation(t *testing.T) {
	desired := validWriterDesiredState(t)
	appendSecondValidWriterZone(t, &desired)
	ctx, cancel := context.WithCancel(context.Background())
	gateway := &recordingWriterGateway{afterRead: cancel}

	report, err := applyDesiredStateWriterWithGateway(ctx, desired, gateway)
	if !errors.Is(err, context.Canceled) || report.Status != "failed" || !report.Partial || len(report.Results) != 1 {
		t.Fatalf("canceled writer result = %#v/%v, want partial context cancellation", report, err)
	}
	if len(gateway.requests) != 1 || gateway.requests[0].ZoneName != "example.com." {
		t.Fatalf("writer requests after cancellation = %#v, want no second-zone mutation", gateway.requests)
	}
	if len(gateway.reads) != 1 || gateway.reads[0] != "example.com." {
		t.Fatalf("writer reads after cancellation = %#v, want first-zone readback only", gateway.reads)
	}
}

func TestWriterApplyErrorSummaryIsSingleLineAndBounded(t *testing.T) {
	err := errors.New("  line one\nline two\rline three\x00" + strings.Repeat("x", maxWriterApplyErrorBytes+100))
	summary := writerApplyErrorSummary(err)
	if summary == "" || len(summary) > maxWriterApplyErrorBytes {
		t.Fatalf("writer error summary length = %d, want 1..%d", len(summary), maxWriterApplyErrorBytes)
	}
	if strings.TrimSpace(summary) != summary || strings.ContainsAny(summary, "\x00\r\n") {
		t.Fatalf("writer error summary = %q, want trimmed single-line text", summary)
	}
}

func TestApplyDesiredStateWriterFailsClosedOnUnboundGatewayResult(t *testing.T) {
	desired := validWriterDesiredState(t)
	gateway := &recordingWriterGateway{result: &agentwriter.Result{
		Applied: true, DesiredStateHash: strings.Repeat("b", 64), ObservedStateHash: strings.Repeat("b", 64),
	}}
	report, err := applyDesiredStateWriterWithGateway(context.Background(), desired, gateway)
	if err == nil || report.Status != "failed" || len(report.Results) != 0 {
		t.Fatalf("unbound writer result = %#v/%v, want failed without retained success", report, err)
	}
	if !strings.Contains(err.Error(), "not bound") {
		t.Fatalf("unbound writer error = %v, want binding context", err)
	}
}

func TestApplyDesiredStateWriterFailsClosedOnObservationMismatch(t *testing.T) {
	desired := validWriterDesiredState(t)
	gateway := &recordingWriterGateway{readback: &agentwriter.Readback{
		ZoneName: "example.com.",
		RecordSets: []agentwriter.RecordSet{{
			Name: "www.example.com.", Type: "A", TTL: 300, Values: []string{"10.20.30.99"},
		}, {
			Name: "example.com.", Type: "SOA", TTL: 300, Values: []string{"ns1.example.com. hostmaster.example.com. 17 3600 600 86400 300"},
		}},
		SOASerial: 17,
	}}
	report, err := applyDesiredStateWriterWithGateway(context.Background(), desired, gateway)
	if err == nil || report.Status != "failed" || len(report.Results) != 0 {
		t.Fatalf("mismatched writer observation = %#v/%v, want failed without retained success", report, err)
	}
	if len(gateway.requests) != 1 || len(gateway.reads) != 1 {
		t.Fatalf("gateway requests/reads = %#v/%#v, want one replace and one read", gateway.requests, gateway.reads)
	}
	if !strings.Contains(err.Error(), "observe zone") {
		t.Fatalf("mismatched writer observation error = %v, want observation context", err)
	}
}

func TestApplyDesiredStateWriterFailsClosedOnUnboundResultSOASerial(t *testing.T) {
	desired := validWriterDesiredState(t)
	hash, err := agentwriter.CanonicalRecordSetsHash("example.com.", []agentwriter.RecordSet{
		{Name: "www.example.com.", Type: "A", TTL: 300, Values: []string{"10.20.30.40"}},
		{Name: "example.com.", Type: "SOA", TTL: 300, Values: []string{"ns1.example.com. hostmaster.example.com. 17 3600 600 86400 300"}},
	})
	if err != nil {
		t.Fatalf("hash writer desired state: %v", err)
	}
	gateway := &recordingWriterGateway{result: &agentwriter.Result{
		Applied: true, DesiredStateHash: hash, ObservedStateHash: hash, ObservedSOASerial: 18,
	}, readback: &agentwriter.Readback{
		ZoneName: "example.com.",
		RecordSets: []agentwriter.RecordSet{{
			Name: "www.example.com.", Type: "A", TTL: 300, Values: []string{"10.20.30.40"},
		}, {
			Name: "example.com.", Type: "SOA", TTL: 300, Values: []string{"ns1.example.com. hostmaster.example.com. 17 3600 600 86400 300"},
		}},
		SOASerial: 17,
	}}
	report, err := applyDesiredStateWriterWithGateway(context.Background(), desired, gateway)
	if err == nil || report.Status != "failed" || len(report.Results) != 0 {
		t.Fatalf("unbound writer result SOA serial = %#v/%v, want failed without retained success", report, err)
	}
	if len(gateway.requests) != 1 || len(gateway.reads) != 0 {
		t.Fatalf("gateway requests/reads = %#v/%#v, want one replace and no compensating read", gateway.requests, gateway.reads)
	}
	if !strings.Contains(err.Error(), "SOA serial is not bound") {
		t.Fatalf("unbound writer result SOA serial error = %v, want serial binding context", err)
	}
}

func TestApplyDesiredStateWriterFailsClosedOnMissingObservationSOA(t *testing.T) {
	desired := validWriterDesiredState(t)
	gateway := &recordingWriterGateway{readback: &agentwriter.Readback{
		ZoneName: "example.com.",
		RecordSets: []agentwriter.RecordSet{{
			Name: "www.example.com.", Type: "A", TTL: 300, Values: []string{"10.20.30.40"},
		}},
	}}
	report, err := applyDesiredStateWriterWithGateway(context.Background(), desired, gateway)
	if err == nil || report.Status != "failed" || len(report.Results) != 0 {
		t.Fatalf("missing-serial writer observation = %#v/%v, want failed without retained success", report, err)
	}
	if len(gateway.requests) != 1 || len(gateway.reads) != 1 {
		t.Fatalf("gateway requests/reads = %#v/%#v, want one replace and one read", gateway.requests, gateway.reads)
	}
	if !strings.Contains(err.Error(), "observe zone") {
		t.Fatalf("missing-SOA writer observation error = %v, want observation context", err)
	}
}

func TestApplyDesiredStateWriterFailsClosedOnMissingReplaceSOASerial(t *testing.T) {
	desired := validWriterDesiredState(t)
	gateway := &recordingWriterGateway{result: &agentwriter.Result{}}
	requests, err := desiredStateWriterRequests(desired)
	if err != nil || len(requests) != 1 {
		t.Fatalf("writer requests = %#v/%v", requests, err)
	}
	hash, err := agentwriter.CanonicalRecordSetsHash(requests[0].ZoneName, requests[0].RecordSets)
	if err != nil {
		t.Fatalf("hash writer desired state: %v", err)
	}
	gateway.result = &agentwriter.Result{Applied: true, DesiredStateHash: hash, ObservedStateHash: hash}
	gateway.readback = &agentwriter.Readback{ZoneName: requests[0].ZoneName, RecordSets: append([]agentwriter.RecordSet(nil), requests[0].RecordSets...)}
	report, err := applyDesiredStateWriterWithGateway(context.Background(), desired, gateway)
	if err == nil || report.Status != "failed" || len(report.Results) != 0 {
		t.Fatalf("missing replace serial writer result = %#v/%v, want failed without retained success", report, err)
	}
	if len(gateway.requests) != 1 || len(gateway.reads) != 0 {
		t.Fatalf("gateway requests/reads = %#v/%#v, want one replace and no compensating read", gateway.requests, gateway.reads)
	}
	if !strings.Contains(err.Error(), "missing observed SOA serial") {
		t.Fatalf("missing replace serial error = %v, want SOA evidence context", err)
	}
}

func TestVerifyDesiredStateZoneDeliveryFencesRequireSignedExpiringPrimaryScope(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	desired := enrollment.DesiredState{
		NodeID:        "node-primary",
		ConfigVersion: "zone-fence-v1",
		Generation:    1,
		Roles:         []string{"auth-primary"},
		InternalZones: []string{"corp.internal."},
		IssuedAt:      now.Format(time.RFC3339Nano),
		ExpiresAt:     now.Add(time.Minute).Format(time.RFC3339Nano),
		Nonce:         "zone-fence-delivery-v1",
		ZoneDeliveryFences: []enrollment.ZoneDeliveryFence{{
			ZoneID: "zone-1", ZoneName: "corp.internal.", ZoneGeneration: 4,
			DesiredZoneHash: strings.Repeat("a", 64), ZoneEpoch: 1, RecoveryEpoch: 1, FencingToken: 7,
			NotBefore: now.Format(time.RFC3339Nano), ExpiresAt: now.Add(time.Minute).Format(time.RFC3339Nano),
		}},
	}
	signAgentDesiredState(t, &desired)
	cfg := config.Default()
	cfg.NodeID = desired.NodeID
	cfg.Roles = []string{"auth-primary"}
	cfg.VerifyDesiredStateSignature = true
	cfg.DesiredStateExpiryEnforced = true
	cfg.DesiredStateMaxAgeSeconds = 120
	if status, err := verifyDesiredState(cfg, desired); err != nil || status != "verified" {
		t.Fatalf("valid fenced desired state status/error = %q/%v", status, err)
	}
	missingPayloadHash := desired
	missingPayloadHash.PayloadHash = ""
	if _, err := verifyDesiredState(cfg, missingPayloadHash); err == nil {
		t.Fatal("signed desired state without a top-level payloadHash was accepted")
	}
	mismatchedPayloadHash := desired
	mismatchedPayloadHash.PayloadHash = strings.Repeat("b", 64)
	if _, err := verifyDesiredState(cfg, mismatchedPayloadHash); err == nil {
		t.Fatal("signed desired state with a payloadHash different from signature metadata was accepted")
	}
	mismatchedSignatureTime := desired
	signature := *desired.Signature
	signature.SignedAt = now.Add(30 * time.Second).Format(time.RFC3339Nano)
	mismatchedSignatureTime.Signature = &signature
	if _, err := verifyDesiredState(cfg, mismatchedSignatureTime); err == nil {
		t.Fatal("desired-state signature metadata with a different signedAt was accepted")
	}
	missingSchemaVersion := desired
	missingSchemaVersion.SchemaVersion = ""
	if _, err := verifyDesiredState(cfg, missingSchemaVersion); err == nil {
		t.Fatal("signed desired state without a top-level schemaVersion was accepted")
	}
	unsupportedSchemaVersion := desired
	unsupportedSchemaVersion.SchemaVersion = "hexdns-node-desired-state-v0"
	if _, err := verifyDesiredState(cfg, unsupportedSchemaVersion); err == nil {
		t.Fatal("signed desired state with an unsupported schemaVersion was accepted")
	}
	missingContractVersion := desired
	missingContractVersion.ContractVersion = ""
	if _, err := verifyDesiredState(cfg, missingContractVersion); err == nil {
		t.Fatal("signed desired state without a top-level contractVersion was accepted")
	}
	unsupportedContractVersion := desired
	unsupportedContractVersion.ContractVersion = "hexdns-agent-desired-state-v0"
	if _, err := verifyDesiredState(cfg, unsupportedContractVersion); err == nil {
		t.Fatal("signed desired state with an unsupported contractVersion was accepted")
	}
	missingEnvironment := desired
	missingEnvironment.Environment = ""
	if _, err := verifyDesiredState(cfg, missingEnvironment); err == nil {
		t.Fatal("signed desired state without a top-level environment was accepted")
	}
	mismatchedEnvironment := desired
	mismatchedEnvironment.Environment = enrollment.DesiredStateEnvironmentProduction
	if _, err := verifyDesiredState(cfg, mismatchedEnvironment); err == nil {
		t.Fatal("signed desired state for a different environment was accepted")
	}
	paddedConfiguredEnvironment := cfg
	paddedConfiguredEnvironment.ExpectedEnvironment = " " + cfg.ExpectedEnvironment
	if _, err := verifyDesiredState(paddedConfiguredEnvironment, desired); err == nil || !strings.Contains(err.Error(), "configured environment") {
		t.Fatalf("signed desired state with padded configured environment error = %v, want configured environment rejection", err)
	}
	missingSite := desired
	missingSite.Site = ""
	if _, err := verifyDesiredState(cfg, missingSite); err == nil || !strings.Contains(err.Error(), "site is missing") {
		t.Fatalf("signed desired state without a top-level site error = %v, want missing site rejection", err)
	}
	mismatchedSite := desired
	mismatchedSite.Site = "DC2"
	if _, err := verifyDesiredState(cfg, mismatchedSite); err == nil || !strings.Contains(err.Error(), "site does not match") {
		t.Fatalf("signed desired state for a different site error = %v, want site mismatch rejection", err)
	}
	paddedConfiguredSite := cfg
	paddedConfiguredSite.Site = cfg.Site + " "
	if _, err := verifyDesiredState(paddedConfiguredSite, desired); err == nil || !strings.Contains(err.Error(), "configured site") {
		t.Fatalf("signed desired state with padded configured site error = %v, want configured site rejection", err)
	}
	missingNotBefore := desired
	missingNotBefore.NotBefore = ""
	if _, err := verifyDesiredState(cfg, missingNotBefore); err == nil || !strings.Contains(err.Error(), "not-before time is missing") {
		t.Fatalf("signed desired state without a top-level notBefore error = %v, want missing not-before rejection", err)
	}
	mismatchedNotBefore := desired
	mismatchedNotBefore.NotBefore = now.Add(time.Second).Format(time.RFC3339Nano)
	signAgentDesiredState(t, &mismatchedNotBefore)
	if _, err := verifyDesiredState(cfg, mismatchedNotBefore); err == nil || !strings.Contains(err.Error(), "validity does not match") {
		t.Fatalf("signed desired state with mismatched top-level notBefore error = %v, want validity mismatch rejection", err)
	}
	missingZoneEpochs := desired
	missingZoneEpochs.ZoneEpochs = nil
	if _, err := verifyDesiredState(cfg, missingZoneEpochs); err == nil || !strings.Contains(err.Error(), "zone epochs are missing") {
		t.Fatalf("signed desired state without top-level zoneEpochs error = %v, want missing zone epochs rejection", err)
	}
	mismatchedZoneEpochs := desired
	mismatchedZoneEpochs.ZoneEpochs = append([]enrollment.DesiredStateZoneEpoch(nil), desired.ZoneEpochs...)
	mismatchedZoneEpochs.ZoneEpochs[0].ZoneEpoch++
	signAgentDesiredState(t, &mismatchedZoneEpochs)
	if _, err := verifyDesiredState(cfg, mismatchedZoneEpochs); err == nil || !strings.Contains(err.Error(), "zone epochs do not match") {
		t.Fatalf("signed desired state with mismatched top-level zoneEpochs error = %v, want zone epochs mismatch rejection", err)
	}
	missingRecoveryEpochs := desired
	missingRecoveryEpochs.RecoveryEpochs = nil
	if _, err := verifyDesiredState(cfg, missingRecoveryEpochs); err == nil || !strings.Contains(err.Error(), "recovery epochs are missing") {
		t.Fatalf("signed desired state without top-level recoveryEpochs error = %v, want missing recovery epochs rejection", err)
	}
	mismatchedRecoveryEpochs := desired
	mismatchedRecoveryEpochs.RecoveryEpochs = append([]enrollment.DesiredStateRecoveryEpoch(nil), desired.RecoveryEpochs...)
	mismatchedRecoveryEpochs.RecoveryEpochs[0].RecoveryEpoch++
	signAgentDesiredState(t, &mismatchedRecoveryEpochs)
	if _, err := verifyDesiredState(cfg, mismatchedRecoveryEpochs); err == nil || !strings.Contains(err.Error(), "recovery epochs do not match") {
		t.Fatalf("signed desired state with mismatched top-level recoveryEpochs error = %v, want recovery epochs mismatch rejection", err)
	}
	missingFencingTokens := desired
	missingFencingTokens.FencingTokens = nil
	if _, err := verifyDesiredState(cfg, missingFencingTokens); err == nil || !strings.Contains(err.Error(), "fencing tokens are missing") {
		t.Fatalf("signed desired state without top-level fencingTokens error = %v, want missing fencing tokens rejection", err)
	}
	mismatchedFencingTokens := desired
	mismatchedFencingTokens.FencingTokens = append([]enrollment.DesiredStateFencingToken(nil), desired.FencingTokens...)
	mismatchedFencingTokens.FencingTokens[0].FencingToken++
	signAgentDesiredState(t, &mismatchedFencingTokens)
	if _, err := verifyDesiredState(cfg, mismatchedFencingTokens); err == nil || !strings.Contains(err.Error(), "fencing tokens do not match") {
		t.Fatalf("signed desired state with mismatched top-level fencingTokens error = %v, want fencing tokens mismatch rejection", err)
	}
	missingSigningKeyID := desired
	missingSigningKeyID.SigningKeyID = ""
	if _, err := verifyDesiredState(cfg, missingSigningKeyID); err == nil {
		t.Fatal("signed desired state without a top-level signingKeyId was accepted")
	}
	mismatchedSigningKeyID := desired
	mismatchedSigningKeyID.SigningKeyID = "ed25519-0000000000000000"
	if _, err := verifyDesiredState(cfg, mismatchedSigningKeyID); err == nil {
		t.Fatal("signed desired state with a signingKeyId different from signature metadata was accepted")
	}
	requireAllFences := cfg
	requireAllFences.RequireZoneDeliveryFences = true
	if status, err := verifyDesiredState(requireAllFences, desired); err != nil || status != "verified" {
		t.Fatalf("complete required fence coverage status/error = %q/%v", status, err)
	}
	missingRequiredFence := desired
	missingRequiredFence.ZoneDeliveryFences = nil
	missingRequiredFence.ZoneEpochs = nil
	missingRequiredFence.RecoveryEpochs = nil
	missingRequiredFence.FencingTokens = nil
	signAgentDesiredState(t, &missingRequiredFence)
	if _, err := verifyDesiredState(requireAllFences, missingRequiredFence); err == nil {
		t.Fatal("required zone-fence policy accepted a config-only auth-primary delivery")
	}
	extraZoneEpoch := missingRequiredFence
	extraZoneEpoch.ZoneEpochs = desired.ZoneEpochs
	signAgentDesiredState(t, &extraZoneEpoch)
	if _, err := verifyDesiredState(cfg, extraZoneEpoch); err == nil || !strings.Contains(err.Error(), "zone epochs require zone delivery fences") {
		t.Fatalf("signed desired state with top-level zoneEpochs but no fences error = %v, want extra zone epochs rejection", err)
	}
	extraRecoveryEpoch := missingRequiredFence
	extraRecoveryEpoch.RecoveryEpochs = desired.RecoveryEpochs
	signAgentDesiredState(t, &extraRecoveryEpoch)
	if _, err := verifyDesiredState(cfg, extraRecoveryEpoch); err == nil || !strings.Contains(err.Error(), "recovery epochs require zone delivery fences") {
		t.Fatalf("signed desired state with top-level recoveryEpochs but no fences error = %v, want extra recovery epochs rejection", err)
	}
	extraFencingToken := missingRequiredFence
	extraFencingToken.FencingTokens = desired.FencingTokens
	signAgentDesiredState(t, &extraFencingToken)
	if _, err := verifyDesiredState(cfg, extraFencingToken); err == nil || !strings.Contains(err.Error(), "fencing tokens require zone delivery fences") {
		t.Fatalf("signed desired state with top-level fencingTokens but no fences error = %v, want extra fencing tokens rejection", err)
	}
	partialRequiredFence := desired
	partialRequiredFence.InternalZones = []string{"corp.internal.", "other.internal."}
	signAgentDesiredState(t, &partialRequiredFence)
	if _, err := verifyDesiredState(requireAllFences, partialRequiredFence); err == nil {
		t.Fatal("required zone-fence policy accepted incomplete internal-zone coverage")
	}
	for _, zoneName := range []string{" corp.internal.", "Corp.Internal.", "bad_zone.internal.", "corp.internal"} {
		malformedZoneScope := desired
		malformedZoneScope.InternalZones = []string{zoneName}
		signAgentDesiredState(t, &malformedZoneScope)
		if _, err := verifyDesiredState(requireAllFences, malformedZoneScope); err == nil {
			t.Fatalf("required zone-fence policy accepted malformed internal zone scope %q", zoneName)
		}
		if _, err := verifyDesiredState(cfg, malformedZoneScope); err == nil {
			t.Fatalf("signed fenced desired state accepted malformed internal zone scope %q", zoneName)
		}
	}

	withoutSignaturePolicy := cfg
	withoutSignaturePolicy.VerifyDesiredStateSignature = false
	if _, err := verifyDesiredState(withoutSignaturePolicy, desired); err == nil {
		t.Fatal("zone delivery fence was accepted without enforced signature verification")
	}
	withoutExpiryPolicy := cfg
	withoutExpiryPolicy.DesiredStateExpiryEnforced = false
	if _, err := verifyDesiredState(withoutExpiryPolicy, desired); err == nil {
		t.Fatal("zone delivery fence was accepted without enforced expiry")
	}
	wrongLocalRole := cfg
	wrongLocalRole.Roles = []string{"resolver"}
	if _, err := verifyDesiredState(wrongLocalRole, desired); err == nil {
		t.Fatal("zone delivery fence was accepted by a non-primary local role")
	}
	wrongDesiredRole := desired
	wrongDesiredRole.Roles = []string{"resolver"}
	signAgentDesiredState(t, &wrongDesiredRole)
	if _, err := verifyDesiredState(cfg, wrongDesiredRole); err == nil {
		t.Fatal("zone delivery fence was accepted without auth-primary desired role")
	}

	tampered := desired
	tampered.ZoneDeliveryFences = append([]enrollment.ZoneDeliveryFence(nil), desired.ZoneDeliveryFences...)
	tampered.ZoneDeliveryFences[0].FencingToken++
	if _, err := verifyDesiredState(cfg, tampered); err == nil {
		t.Fatal("zone delivery fence token was not bound by the desired-state signature")
	}
	mismatchedWindow := desired
	mismatchedWindow.ZoneDeliveryFences = append([]enrollment.ZoneDeliveryFence(nil), desired.ZoneDeliveryFences...)
	mismatchedWindow.ZoneDeliveryFences[0].ExpiresAt = now.Add(30 * time.Second).Format(time.RFC3339Nano)
	signAgentDesiredState(t, &mismatchedWindow)
	if _, err := verifyDesiredState(cfg, mismatchedWindow); err == nil {
		t.Fatal("zone delivery fence with a window different from the envelope was accepted")
	}
	futureWindow := desired
	futureWindow.IssuedAt = time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano)
	futureWindow.NotBefore = futureWindow.IssuedAt
	futureWindow.ExpiresAt = time.Now().UTC().Add(2 * time.Minute).Format(time.RFC3339Nano)
	futureWindow.ZoneDeliveryFences = append([]enrollment.ZoneDeliveryFence(nil), desired.ZoneDeliveryFences...)
	futureWindow.ZoneDeliveryFences[0].NotBefore = futureWindow.IssuedAt
	futureWindow.ZoneDeliveryFences[0].ExpiresAt = futureWindow.ExpiresAt
	signAgentDesiredState(t, &futureWindow)
	if _, err := verifyDesiredState(cfg, futureWindow); err == nil {
		t.Fatal("zone delivery fence that is not yet valid was accepted")
	}
}

func TestVerifyDesiredStateScopeRequiresExactNodeIdentity(t *testing.T) {
	for _, desiredNodeID := range []string{"", "node-other"} {
		if err := verifyDesiredStateScope("node-1", enrollment.DesiredState{NodeID: desiredNodeID, ConfigVersion: "v1"}); err == nil {
			t.Fatalf("scope verification accepted desired node %q for node-1", desiredNodeID)
		}
	}
	for _, nodeID := range []string{
		" node-1",
		"node-1 ",
		"node/1",
		"node\n1",
		"node-" + string([]byte{0xff}),
		"node-\ufffd",
		strings.Repeat("n", maxDesiredStateNodeIDBytes+1),
	} {
		if err := verifyDesiredStateScope(nodeID, enrollment.DesiredState{NodeID: nodeID, ConfigVersion: "v1"}); err == nil {
			t.Fatalf("scope verification accepted malformed matching node identity %q", nodeID)
		}
		if err := verifyDesiredStateScope("node-1", enrollment.DesiredState{NodeID: nodeID, ConfigVersion: "v1"}); err == nil {
			t.Fatalf("scope verification accepted malformed desired node identity %q", nodeID)
		}
	}
	if err := verifyDesiredStateScope("node-1", enrollment.DesiredState{NodeID: "node-1", ConfigVersion: "v1"}); err != nil {
		t.Fatalf("scope verification rejected exact node identity: %v", err)
	}
}

func signAgentDesiredState(t *testing.T, desired *enrollment.DesiredState) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate desired-state signing key: %v", err)
	}
	keyID := testDesiredStateKeyID(publicKey)
	desired.PayloadHash = ""
	desired.Signature = nil
	desired.SchemaVersion = enrollment.DesiredStateSchemaVersion
	desired.ContractVersion = enrollment.DesiredStateContractVersion
	desired.Environment = enrollment.DesiredStateEnvironmentLab
	if desired.Site == "" {
		desired.Site = config.Default().Site
	}
	if desired.NotBefore == "" {
		desired.NotBefore = desired.IssuedAt
	}
	if len(desired.ZoneDeliveryFences) > 0 && len(desired.ZoneEpochs) == 0 {
		desired.ZoneEpochs = make([]enrollment.DesiredStateZoneEpoch, len(desired.ZoneDeliveryFences))
		for index, fence := range desired.ZoneDeliveryFences {
			desired.ZoneEpochs[index] = enrollment.DesiredStateZoneEpoch{
				ZoneID:         fence.ZoneID,
				ZoneName:       fence.ZoneName,
				ZoneGeneration: fence.ZoneGeneration,
				ZoneEpoch:      fence.ZoneEpoch,
			}
		}
	}
	if len(desired.ZoneDeliveryFences) > 0 && len(desired.RecoveryEpochs) == 0 {
		desired.RecoveryEpochs = make([]enrollment.DesiredStateRecoveryEpoch, len(desired.ZoneDeliveryFences))
		for index, fence := range desired.ZoneDeliveryFences {
			desired.RecoveryEpochs[index] = enrollment.DesiredStateRecoveryEpoch{
				ZoneID:         fence.ZoneID,
				ZoneName:       fence.ZoneName,
				ZoneGeneration: fence.ZoneGeneration,
				RecoveryEpoch:  fence.RecoveryEpoch,
			}
		}
	}
	if len(desired.ZoneDeliveryFences) > 0 && len(desired.FencingTokens) == 0 {
		desired.FencingTokens = make([]enrollment.DesiredStateFencingToken, len(desired.ZoneDeliveryFences))
		for index, fence := range desired.ZoneDeliveryFences {
			desired.FencingTokens[index] = enrollment.DesiredStateFencingToken{
				ZoneID:         fence.ZoneID,
				ZoneName:       fence.ZoneName,
				ZoneGeneration: fence.ZoneGeneration,
				FencingToken:   fence.FencingToken,
			}
		}
	}
	if len(desired.ZoneRecordSets) > 0 && len(desired.ZoneDigests) == 0 {
		desired.ZoneDigests = make([]enrollment.DesiredStateZoneDigest, len(desired.ZoneRecordSets))
		for index, zone := range desired.ZoneRecordSets {
			desired.ZoneDigests[index] = enrollment.DesiredStateZoneDigest{
				ZoneID:          zone.ZoneID,
				ZoneName:        zone.ZoneName,
				ZoneGeneration:  zone.ZoneGeneration,
				DesiredZoneHash: zone.DesiredZoneHash,
			}
		}
	}
	if len(desired.ZoneRecordSets) > 0 && len(desired.RecordSetDigests) == 0 {
		total := 0
		for _, zone := range desired.ZoneRecordSets {
			total += len(zone.RecordSets)
		}
		desired.RecordSetDigests = make([]enrollment.DesiredStateRecordSetDigest, 0, total)
		for _, zone := range desired.ZoneRecordSets {
			for _, recordSet := range zone.RecordSets {
				desired.RecordSetDigests = append(desired.RecordSetDigests, enrollment.DesiredStateRecordSetDigest{
					ZoneID:          zone.ZoneID,
					ZoneName:        zone.ZoneName,
					ZoneGeneration:  zone.ZoneGeneration,
					Name:            recordSet.Name,
					Type:            recordSet.Type,
					RecordSetHash:   recordSet.RecordSetHash,
					DesiredZoneHash: zone.DesiredZoneHash,
				})
			}
		}
	}
	desired.SigningKeyID = keyID
	canonical, err := agentsigning.CanonicalJSON(*desired)
	if err != nil {
		t.Fatalf("canonicalize desired state: %v", err)
	}
	digest := sha256.Sum256(canonical)
	desired.Signature = &enrollment.SignatureMetadata{
		Algorithm: "Ed25519", KeyID: keyID,
		Signature:   base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, canonical)),
		PayloadHash: hex.EncodeToString(digest[:]), PublicKey: base64.StdEncoding.EncodeToString(publicKey),
		SignedAt: desired.IssuedAt,
	}
	desired.PayloadHash = desired.Signature.PayloadHash
}

func testDesiredStateKeyID(publicKey ed25519.PublicKey) string {
	sum := sha256.Sum256(publicKey)
	return "ed25519-" + hex.EncodeToString(sum[:8])
}

func TestOperationalMTLSClientFailsClosedOnInvalidMaterial(t *testing.T) {
	cfg := config.Default()
	cfg.AuthMode = "mtls"
	cfg.StateDir = t.TempDir()
	cfg.CACertPath = filepath.Join(cfg.StateDir, "missing-ca.pem")
	cfg.ClientCertPath = filepath.Join(cfg.StateDir, "missing-cert.pem")
	cfg.ClientKeyPath = filepath.Join(cfg.StateDir, "missing-key.pem")
	if _, err := operationalClientForConfig(cfg); err == nil {
		t.Fatal("operational mTLS client silently accepted missing TLS material")
	}
}

func TestOperationalMTLSClientRejectsMismatchedNodeIdentity(t *testing.T) {
	cfg := config.Default()
	cfg.ManagerURL = "https://manager.internal:8443"
	cfg.AuthMode = "mtls"
	cfg.Hostname = "node-1"
	cfg.StateDir = t.TempDir()
	paths := mtls.DefaultCertPaths(cfg.StateDir)
	caCert, caKey, caPEM := newRenewalTestCA(t)
	csr, keyPEM, err := mtls.GenerateKeyAndCSR("node-1", []string{"node-1"}, nil)
	if err != nil {
		t.Fatalf("generate node key and CSR: %v", err)
	}
	nodeCert := issueRenewalTestCertificateForIdentity(t, caCert, caKey, csrPublicKey(t, csr), 2, "node-other", []string{"node-other"})
	if err := mtls.StoreCertificatesWithKey(paths, nodeCert, caPEM, keyPEM); err != nil {
		t.Fatalf("store mismatched mTLS material: %v", err)
	}

	if _, err := operationalClientForConfig(cfg); err == nil || !strings.Contains(err.Error(), "certificate identity") {
		t.Fatalf("operationalClientForConfig error = %v, want certificate identity rejection", err)
	}
}

func TestRequireHTTPSManagerURLRejectsPaddedURLs(t *testing.T) {
	for _, managerURL := range []string{
		" https://manager.internal:8443",
		"https://manager.internal:8443 ",
	} {
		t.Run(strings.ReplaceAll(managerURL, " ", "_"), func(t *testing.T) {
			if requireHTTPSManagerURL(managerURL) == nil {
				t.Fatal("requireHTTPSManagerURL accepted a space-padded Manager URL")
			}
			if isHTTPSManagerURL(managerURL) {
				t.Fatal("isHTTPSManagerURL treated a space-padded Manager URL as HTTPS")
			}
		})
	}
	if err := requireHTTPSManagerURL("https://manager.internal:8443"); err != nil {
		t.Fatalf("requireHTTPSManagerURL rejected a valid HTTPS Manager URL: %v", err)
	}
}

func TestRequireHTTPSManagerURLRejectsAmbiguousOrUnsafeURLs(t *testing.T) {
	for _, managerURL := range []string{
		"https://agent:secret@manager.internal:8443",
		"https://manager.internal:8443/hexdns",
		"https://manager.internal:8443?mode=mtls",
		"https://manager.internal:8443?",
		"https://manager.internal:8443/#fragment",
		"https://manager.internal:8443/\napi",
		"https://manager.internal:8443/\ufffd",
		"https://manager.internal:8443/" + string([]byte{0xff}),
		"https://0.0.0.0:8443",
		"https://[::]:8443",
		"https://[::ffff:0.0.0.0]:8443",
		"https://224.0.0.1:8443",
		"https://[ff02::1]:8443",
		"https://[::ffff:224.0.0.1]:8443",
	} {
		t.Run(managerURL, func(t *testing.T) {
			if requireHTTPSManagerURL(managerURL) == nil {
				t.Fatal("requireHTTPSManagerURL accepted an ambiguous or unsafe Manager URL")
			}
			if isHTTPSManagerURL(managerURL) {
				t.Fatal("isHTTPSManagerURL treated an ambiguous or unsafe Manager URL as HTTPS")
			}
		})
	}
}

func TestOperationalMTLSClientRejectsWhitespaceMutatedMaterialEnvPath(t *testing.T) {
	stateDir := t.TempDir()
	paths := mtls.DefaultCertPaths(stateDir)
	caCert, caKey, caPEM := newRenewalTestCA(t)
	csr, keyPEM, err := mtls.GenerateKeyAndCSR("node-1", []string{"node-1"}, nil)
	if err != nil {
		t.Fatalf("generate node key and CSR: %v", err)
	}
	nodeCert := issueRenewalTestCertificate(t, caCert, caKey, csrPublicKey(t, csr), 2)
	if err := mtls.StoreCertificatesWithKey(paths, nodeCert, caPEM, keyPEM); err != nil {
		t.Fatalf("store test mTLS material: %v", err)
	}
	t.Setenv("HEXDNS_AGENT_MANAGER_URL", "https://manager.internal:8443")
	t.Setenv("HEXDNS_AGENT_AUTH_MODE", "mtls")
	t.Setenv("HEXDNS_AGENT_REQUIRE_MTLS", "true")
	t.Setenv("HEXDNS_AGENT_CA_CERT_PATH", " "+paths.CAFile)
	t.Setenv("HEXDNS_AGENT_CLIENT_CERT_PATH", paths.CertFile)
	t.Setenv("HEXDNS_AGENT_CLIENT_KEY_PATH", paths.KeyFile)
	t.Setenv("HEXDNS_AGENT_VERIFY_DESIRED_STATE_SIGNATURE", "true")
	t.Setenv("HEXDNS_AGENT_DESIRED_STATE_EXPIRY_ENFORCED", "true")
	t.Setenv("HEXDNS_AGENT_DESIRED_STATE_SIGNING_PUBLIC_KEY_FILE", writeAgentTestDesiredStateSigningPublicKey(t))
	if _, err := config.Load(""); err == nil {
		t.Fatal("Load accepted a whitespace-mutated CA certificate environment path")
	}
}

func TestCommandClientsRejectWhitespaceOnlyTLSMaterialPath(t *testing.T) {
	tests := []struct {
		name string
		run  func(config.Config) error
	}{
		{
			name: "operational",
			run: func(cfg config.Config) error {
				_, err := operationalClientForConfig(cfg)
				return err
			},
		},
		{
			name: "enrollment",
			run: func(cfg config.Config) error {
				_, err := enrollmentClientForConfig(cfg)
				return err
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.ManagerURL = "http://manager.internal:8080"
			cfg.AuthMode = "bearer"
			cfg.CACertPath = " \t"
			err := test.run(cfg)
			if err == nil || !strings.Contains(err.Error(), "TLS material path must be exact") {
				t.Fatalf("%s client error = %v, want exact TLS material path rejection", test.name, err)
			}
		})
	}
}

func writeAgentTestDesiredStateSigningPublicKey(t *testing.T) string {
	t.Helper()
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate desired-state signing key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		t.Fatalf("marshal desired-state signing public key: %v", err)
	}
	path := filepath.Join(t.TempDir(), "manager-signing.pub")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o644); err != nil {
		t.Fatalf("write desired-state signing public key: %v", err)
	}
	return path
}

func TestOperationalClientRejectsNonMTLSWhenRequired(t *testing.T) {
	for _, mode := range []string{"bearer", "auto"} {
		t.Run(mode, func(t *testing.T) {
			cfg := config.Default()
			cfg.RequireMTLS = true
			cfg.AuthMode = mode
			if _, err := operationalClientForConfig(cfg); err == nil {
				t.Fatalf("operational client accepted %s while RequireMTLS is enabled", mode)
			}
		})
	}
}

func TestAgentClientsRejectNonExactAuthModeBeforeTLSMaterial(t *testing.T) {
	for _, mode := range []string{" mtls ", "MTLS", "Auto"} {
		t.Run(mode, func(t *testing.T) {
			cfg := config.Default()
			cfg.ManagerURL = "https://manager.internal:8443"
			cfg.AuthMode = mode
			cfg.RequireMTLS = mode != "Auto"
			cfg.StateDir = t.TempDir()

			if _, err := operationalClientForConfig(cfg); err == nil || !strings.Contains(err.Error(), "authMode must be bearer, auto, or mtls") {
				t.Fatalf("operationalClientForConfig(%q) error = %v, want exact auth-mode rejection", mode, err)
			}
			if _, err := enrollmentClientForConfig(cfg); err == nil || !strings.Contains(err.Error(), "authMode must be bearer, auto, or mtls") {
				t.Fatalf("enrollmentClientForConfig(%q) error = %v, want exact auth-mode rejection", mode, err)
			}
		})
	}
}

func TestPollOnceDoesNotReapplyCompletedConfigVersion(t *testing.T) {
	var desiredRequests atomic.Int32
	var applyResultRequests atomic.Int32
	manager := newTestManager(t, func() map[string]any {
		desiredRequests.Add(1)
		return map[string]any{
			"nodeId":        "node-1",
			"configVersion": "v2",
			"roles":         []string{"resolver"},
			"trustedCidrs":  []string{"127.0.0.0/8"},
		}
	}, &applyResultRequests)
	defer manager.Close()

	cfg := testPollConfig(t, manager.URL)
	if err := cmdPollOnceContext(context.Background(), cfg); err != nil {
		t.Fatalf("first reconciliation returned error: %v", err)
	}
	if err := cmdPollOnceContext(context.Background(), cfg); err != nil {
		t.Fatalf("second reconciliation returned error: %v", err)
	}
	if got := desiredRequests.Load(); got != 2 {
		t.Fatalf("desired-state requests = %d, want 2", got)
	}
	if got := applyResultRequests.Load(); got != 1 {
		t.Fatalf("apply-result requests = %d, want 1", got)
	}
	st, err := state.Load(cfg.StateDir)
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	if st.ActiveConfigVersion != "v2" || st.LastKnownGoodVersion != "v2" || st.LastAttemptStatus != state.AttemptStatusSucceeded {
		t.Fatalf("unexpected completed state: %#v", st)
	}
	if st.PendingConfigVersion != "" || st.PendingApplyPhase != "" {
		t.Fatalf("completed state retained a pending apply: %#v", st)
	}
}

func TestPollOnceRetriesUnacknowledgedApplyResultWithoutReapply(t *testing.T) {
	var desiredRequests atomic.Int32
	var applyResultRequests atomic.Int32
	manager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer node-secret" {
			t.Errorf("Authorization header = %q, want node bearer credential", got)
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agent/desired-state/claim":
			desiredRequests.Add(1)
			serverTime := time.Now().UTC()
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"taskId": "task-v2", "claimToken": "claim-v2", "serverTime": serverTime.Format(time.RFC3339Nano), "claimExpiresAt": serverTime.Add(5 * time.Minute).Format(time.RFC3339Nano), "attempt": 1,
				"desiredState": map[string]any{
					"nodeId": "node-1", "configVersion": "v2", "generation": 1, "nonce": "delivery-v2",
					"roles": []string{"resolver"}, "trustedCidrs": []string{"127.0.0.0/8"},
				},
			}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agent/config-apply-result":
			var payload map[string]any
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode apply result: %v", err)
			}
			if payload["deliveryId"] != "delivery-v2" {
				t.Errorf("deliveryId = %#v, want delivery-v2", payload["deliveryId"])
			}
			if payload["deliveryClaimToken"] != "claim-v2" {
				t.Errorf("deliveryClaimToken = %#v, want claim-v2", payload["deliveryClaimToken"])
			}
			if applyResultRequests.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "RESULT_ACK_LOST", "message": "retry"}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"status": "succeeded"}})
		case r.Method == http.MethodPost && (r.URL.Path == "/api/v1/agent/service-health" || r.URL.Path == "/api/v1/agent/heartbeat"):
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{}})
		default:
			t.Errorf("unexpected Manager request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer manager.Close()

	cfg := testPollConfig(t, manager.URL)
	if err := cmdPollOnceContext(context.Background(), cfg); err != nil {
		t.Fatalf("first reconciliation returned error: %v", err)
	}
	if err := cmdPollOnceContext(context.Background(), cfg); err != nil {
		t.Fatalf("result retry reconciliation returned error: %v", err)
	}
	if got := desiredRequests.Load(); got != 2 {
		t.Fatalf("desired-state requests = %d, want 2", got)
	}
	if got := applyResultRequests.Load(); got != 2 {
		t.Fatalf("apply-result requests = %d, want initial delivery plus one retry", got)
	}
	st, err := state.Load(cfg.StateDir)
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	if st.ActiveConfigVersion != "v2" || st.LastKnownGoodVersion != "v2" {
		t.Fatalf("result retry reapplied or lost active state: %#v", st)
	}
	if st.PendingApplyResultJSON != "" || len(st.DeliveryInbox) != 1 || st.DeliveryInbox[0].AcknowledgedAt == "" {
		t.Fatalf("acknowledged result retry state is incomplete: %#v", st)
	}
	retainedState, err := json.Marshal(st)
	if err != nil {
		t.Fatalf("marshal acknowledged state: %v", err)
	}
	if strings.Contains(string(retainedState), "claim-v2") || strings.Contains(st.DeliveryInbox[0].ResultJSON, "deliveryClaimToken") {
		t.Fatalf("acknowledged state retained delivery claim material: %s", retainedState)
	}
}

func TestDeliverPendingApplyResultRejectsAmbiguousRetainedJSONWithoutManagerReplay(t *testing.T) {
	cases := []struct {
		name    string
		pending string
	}{
		{
			name:    "duplicate delivery identity",
			pending: `{"deliveryId":"ambiguous-delivery","deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded","result":{"zoneWriter":{"status":"skipped"}}}`,
		},
		{
			name:    "case variant claim token",
			pending: `{"deliveryId":"delivery-v2","DeliveryClaimToken":"ambiguous-claim","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded","result":{"zoneWriter":{"status":"skipped"}}}`,
		},
		{
			name:    "nested duplicate evidence",
			pending: `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded","result":{"zoneWriter":{"status":"failed","Status":"skipped"}}}`,
		},
		{
			name:    "trailing JSON frame",
			pending: `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded","result":{"zoneWriter":{"status":"skipped"}}}{}`,
		},
		{
			name:    "unsupported top level case variant",
			pending: `{"DeliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded","result":{"zoneWriter":{"status":"skipped"}}}`,
		},
		{
			name:    "padded retained delivery identity",
			pending: `{"deliveryId":" delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded","result":{"zoneWriter":{"status":"skipped"}}}`,
		},
		{
			name:    "control retained claim token",
			pending: `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim\nv2","configVersion":"v2","status":"succeeded","result":{"zoneWriter":{"status":"skipped"}}}`,
		},
		{
			name:    "path retained config version",
			pending: `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"../v2","status":"succeeded","result":{"zoneWriter":{"status":"skipped"}}}`,
		},
		{
			name:    "unsupported retained status",
			pending: `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"verified","result":{"zoneWriter":{"status":"skipped"}}}`,
		},
		{
			name:    "padded retained status",
			pending: `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":" succeeded ","result":{"zoneWriter":{"status":"skipped"}}}`,
		},
		{
			name:    "retained dry run manager status",
			pending: `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"dry_run","result":{"dryRun":true,"zoneWriter":{"status":"skipped"}}}`,
		},
		{
			name:    "retained dry run flag with failed status",
			pending: `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"failed","result":{"dryRun":true,"zoneWriter":{"status":"skipped"}}}`,
		},
		{
			name:    "non boolean retained dry run flag",
			pending: `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded","result":{"dryRun":"true","zoneWriter":{"status":"skipped"}}}`,
		},
		{
			name:    "non boolean retained lease flag",
			pending: `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded","result":{"leased":"true","zoneWriter":{"status":"skipped"}}}`,
		},
		{
			name:    "object retained service reload result",
			pending: `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded","result":{"serviceReload":{"status":"skipped"},"zoneWriter":{"status":"skipped"}}}`,
		},
		{
			name:    "scalar retained service plan result",
			pending: `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded","result":{"servicePlan":"reload unbound","zoneWriter":{"status":"skipped"}}}`,
		},
		{
			name:    "unsupported retained result field",
			pending: `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded","result":{"manifestChecksum":"sha256:metadata","operatorNote":"unreviewed","zoneWriter":{"status":"skipped"}}}`,
		},
		{
			name:    "padded retained signature status",
			pending: `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded","signatureStatus":" verified ","result":{"zoneWriter":{"status":"skipped"}}}`,
		},
		{
			name:    "unsupported retained validation status",
			pending: `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded","validationStatus":"validated","result":{"zoneWriter":{"status":"skipped"}}}`,
		},
		{
			name:    "lowercase retained cert fingerprint",
			pending: `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded","certFingerprint":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","result":{"zoneWriter":{"status":"skipped"}}}`,
		},
		{
			name:    "non canonical retained started at",
			pending: `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded","startedAt":"2026-07-21T17:30:00+05:30","result":{"zoneWriter":{"status":"skipped"}}}`,
		},
		{
			name:    "retained finish precedes start",
			pending: `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded","startedAt":"2026-07-21T12:00:01Z","finishedAt":"2026-07-21T12:00:00Z","result":{"zoneWriter":{"status":"skipped"}}}`,
		},
		{
			name:    "decimal writer serial evidence",
			pending: `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded","result":{"zoneWriter":{"status":"succeeded","results":[{"zoneId":"zone-1","zoneName":"example.com.","applied":true,"desiredStateHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","observedStateHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","observedSoaSerial":17.0}]}}}`,
		},
		{
			name:    "unsupported writer report field",
			pending: `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded","result":{"zoneWriter":{"status":"skipped","managerStateHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}`,
		},
		{
			name:    "writer report without status",
			pending: `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded","result":{"zoneWriter":{"results":[{"zoneId":"zone-1","zoneName":"example.com.","applied":true,"desiredStateHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","observedStateHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","observedSoaSerial":17}]}}}`,
		},
		{
			name:    "writer hash mismatch",
			pending: `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded","result":{"zoneWriter":{"status":"succeeded","results":[{"zoneId":"zone-1","zoneName":"example.com.","applied":true,"desiredStateHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","observedStateHash":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","observedSoaSerial":17}]}}}`,
		},
		{
			name:    "non canonical writer zone name",
			pending: `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded","result":{"zoneWriter":{"status":"succeeded","results":[{"zoneId":"zone-1","zoneName":"Example.COM.","applied":true,"desiredStateHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","observedStateHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","observedSoaSerial":17}]}}}`,
		},
		{
			name:    "duplicate writer zone identity",
			pending: `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded","result":{"zoneWriter":{"status":"succeeded","results":[{"zoneId":"zone-1","zoneName":"example.com.","applied":true,"desiredStateHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","observedStateHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","observedSoaSerial":17},{"zoneId":"zone-1","zoneName":"other.example.com.","applied":true,"desiredStateHash":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","observedStateHash":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","observedSoaSerial":18}]}}}`,
		},
		{
			name:    "failed writer evidence without error summary",
			pending: `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"failed","result":{"zoneWriter":{"status":"failed"}}}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var managerRequests atomic.Int32
			manager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				managerRequests.Add(1)
				t.Errorf("unexpected Manager replay for ambiguous pending apply result: %s %s", r.Method, r.URL.Path)
				w.WriteHeader(http.StatusInternalServerError)
			}))
			defer manager.Close()

			stateDir := t.TempDir()
			st := state.State{
				NodeID:                 "node-1",
				NodeCredential:         "node-secret",
				PendingApplyResultJSON: tc.pending,
				DeliveryInbox: []state.DeliveryInboxEntry{{
					DeliveryID:    "delivery-v2",
					ConfigVersion: "v2",
					PayloadHash:   deliveryPayloadHashForTest("delivery-v2"),
					Status:        state.InboxStatusCompleted,
					ResultJSON:    tc.pending,
					ReceivedAt:    "2026-07-22T00:00:00Z",
					UpdatedAt:     "2026-07-22T00:00:01Z",
				}},
			}
			if err := state.Save(stateDir, st); err != nil {
				t.Fatalf("save pending state: %v", err)
			}

			err := deliverPendingApplyResult(context.Background(), enrollment.NewClient(manager.URL), stateDir, &st)
			if err == nil || !strings.Contains(err.Error(), "decode pending apply result") {
				t.Fatalf("deliverPendingApplyResult error = %v, want local decode rejection", err)
			}
			if got := managerRequests.Load(); got != 0 {
				t.Fatalf("Manager requests = %d, want no replay", got)
			}
			loaded, err := state.Load(stateDir)
			if err != nil {
				t.Fatalf("load retained state: %v", err)
			}
			if loaded.PendingApplyResultJSON != tc.pending || len(loaded.DeliveryInbox) != 1 || loaded.DeliveryInbox[0].AcknowledgedAt != "" {
				t.Fatalf("ambiguous pending result was acknowledged or cleared: %#v", loaded)
			}
		})
	}
}

func TestDeliverPendingApplyResultRejectsUnboundRetainedDeliveryWithoutManagerReplay(t *testing.T) {
	basePending := `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded","result":{"zoneWriter":{"status":"skipped"}}}`
	cases := []struct {
		name          string
		pending       string
		entryResult   string
		entryVersion  string
		acknowledged  string
		expectedError string
	}{
		{
			name:          "unknown retained delivery",
			pending:       `{"deliveryId":"delivery-other","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded","result":{"zoneWriter":{"status":"skipped"}}}`,
			entryResult:   basePending,
			entryVersion:  "v2",
			expectedError: "not retained",
		},
		{
			name:          "config version changed",
			pending:       `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v3","status":"succeeded","result":{"zoneWriter":{"status":"skipped"}}}`,
			entryResult:   `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v3","status":"succeeded","result":{"zoneWriter":{"status":"skipped"}}}`,
			entryVersion:  "v2",
			expectedError: "configVersion",
		},
		{
			name:          "retained result json changed",
			pending:       `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"failed","result":{"zoneWriter":{"status":"skipped"}}}`,
			entryResult:   basePending,
			entryVersion:  "v2",
			expectedError: "retained delivery result",
		},
		{
			name:          "already acknowledged",
			pending:       basePending,
			entryResult:   `{"deliveryId":"delivery-v2","configVersion":"v2","status":"succeeded","result":{"zoneWriter":{"status":"skipped"}}}`,
			entryVersion:  "v2",
			acknowledged:  "2026-07-22T00:00:02Z",
			expectedError: "already acknowledged",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var managerRequests atomic.Int32
			manager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				managerRequests.Add(1)
				t.Errorf("unexpected Manager replay for unbound pending apply result: %s %s", r.Method, r.URL.Path)
				w.WriteHeader(http.StatusInternalServerError)
			}))
			defer manager.Close()

			stateDir := t.TempDir()
			st := state.State{
				NodeID:                 "node-1",
				NodeCredential:         "node-secret",
				PendingApplyResultJSON: tc.pending,
				DeliveryInbox: []state.DeliveryInboxEntry{{
					DeliveryID:     "delivery-v2",
					ConfigVersion:  tc.entryVersion,
					PayloadHash:    deliveryPayloadHashForTest("delivery-v2"),
					Status:         state.InboxStatusCompleted,
					ResultJSON:     tc.entryResult,
					ReceivedAt:     "2026-07-22T00:00:00Z",
					UpdatedAt:      "2026-07-22T00:00:01Z",
					AcknowledgedAt: tc.acknowledged,
				}},
			}
			if err := state.Save(stateDir, st); err != nil {
				t.Fatalf("save pending state: %v", err)
			}

			err := deliverPendingApplyResult(context.Background(), enrollment.NewClient(manager.URL), stateDir, &st)
			if err == nil || !strings.Contains(err.Error(), tc.expectedError) {
				t.Fatalf("deliverPendingApplyResult error = %v, want local retained delivery rejection containing %q", err, tc.expectedError)
			}
			if got := managerRequests.Load(); got != 0 {
				t.Fatalf("Manager requests = %d, want no replay", got)
			}
			loaded, err := state.Load(stateDir)
			if err != nil {
				t.Fatalf("load retained state: %v", err)
			}
			if loaded.PendingApplyResultJSON != tc.pending || len(loaded.DeliveryInbox) != 1 || loaded.DeliveryInbox[0].AcknowledgedAt != tc.acknowledged {
				t.Fatalf("unbound pending result mutated retained state: %#v", loaded)
			}
		})
	}
}

func TestDeliverPendingApplyResultRejectsRetainedWriterEvidenceOutsideDeliveryFenceWithoutManagerReplay(t *testing.T) {
	const (
		hashA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		hashB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	)
	zoneOne := state.ZoneDeliveryFenceHighWater{
		ZoneID:          "zone-1",
		ZoneName:        "example.com.",
		ZoneGeneration:  7,
		DesiredZoneHash: hashA,
		ZoneEpoch:       2,
		RecoveryEpoch:   3,
		FencingToken:    11,
		DeliveryID:      "delivery-v2",
		UpdatedAt:       "2026-07-22T00:00:00Z",
	}
	zoneTwo := state.ZoneDeliveryFenceHighWater{
		ZoneID:          "zone-2",
		ZoneName:        "example.net.",
		ZoneGeneration:  9,
		DesiredZoneHash: hashB,
		ZoneEpoch:       2,
		RecoveryEpoch:   3,
		FencingToken:    12,
		DeliveryID:      "delivery-v2",
		UpdatedAt:       "2026-07-22T00:00:00Z",
	}
	cases := []struct {
		name          string
		pending       string
		highWater     map[string]state.ZoneDeliveryFenceHighWater
		expectedError string
	}{
		{
			name:          "successful fenced delivery without writer evidence",
			pending:       `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded"}`,
			highWater:     map[string]state.ZoneDeliveryFenceHighWater{"zone-1": zoneOne},
			expectedError: "must include zoneWriter evidence",
		},
		{
			name:          "successful fenced delivery with unrelated result evidence",
			pending:       `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded","result":{"serviceReload":"skipped"}}`,
			highWater:     map[string]state.ZoneDeliveryFenceHighWater{"zone-1": zoneOne},
			expectedError: "must include zoneWriter evidence",
		},
		{
			name:          "skipped writer report for fenced delivery",
			pending:       `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded","result":{"zoneWriter":{"status":"skipped"}}}`,
			highWater:     map[string]state.ZoneDeliveryFenceHighWater{"zone-1": zoneOne},
			expectedError: "has zone fences",
		},
		{
			name:          "writer hash contradicts retained desired zone hash",
			pending:       `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded","result":{"zoneWriter":{"status":"succeeded","results":[{"zoneId":"zone-1","zoneName":"example.com.","applied":true,"desiredStateHash":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","observedStateHash":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","observedSoaSerial":17}]}}}`,
			highWater:     map[string]state.ZoneDeliveryFenceHighWater{"zone-1": zoneOne},
			expectedError: "hashes do not match",
		},
		{
			name:          "writer zone name contradicts retained zone identity",
			pending:       `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded","result":{"zoneWriter":{"status":"succeeded","results":[{"zoneId":"zone-1","zoneName":"other.example.com.","applied":true,"desiredStateHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","observedStateHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","observedSoaSerial":17}]}}}`,
			highWater:     map[string]state.ZoneDeliveryFenceHighWater{"zone-1": zoneOne},
			expectedError: "does not match retained delivery zone",
		},
		{
			name:          "writer zone id absent from retained delivery fences",
			pending:       `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded","result":{"zoneWriter":{"status":"succeeded","results":[{"zoneId":"zone-9","zoneName":"example.org.","applied":true,"desiredStateHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","observedStateHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","observedSoaSerial":17}]}}}`,
			highWater:     map[string]state.ZoneDeliveryFenceHighWater{"zone-1": zoneOne},
			expectedError: "not bound to retained deliveryId",
		},
		{
			name:          "successful writer report omits retained fenced zone",
			pending:       `{"deliveryId":"delivery-v2","deliveryClaimToken":"claim-v2","configVersion":"v2","status":"succeeded","result":{"zoneWriter":{"status":"succeeded","results":[{"zoneId":"zone-1","zoneName":"example.com.","applied":true,"desiredStateHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","observedStateHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","observedSoaSerial":17}]}}}`,
			highWater:     map[string]state.ZoneDeliveryFenceHighWater{"zone-1": zoneOne, "zone-2": zoneTwo},
			expectedError: "reported 1 zones",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var managerRequests atomic.Int32
			manager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				managerRequests.Add(1)
				t.Errorf("unexpected Manager replay for unbound writer evidence: %s %s", r.Method, r.URL.Path)
				w.WriteHeader(http.StatusInternalServerError)
			}))
			defer manager.Close()

			stateDir := t.TempDir()
			st := state.State{
				NodeID:                     "node-1",
				NodeCredential:             "node-secret",
				PendingApplyResultJSON:     tc.pending,
				ZoneDeliveryFenceHighWater: tc.highWater,
				DeliveryInbox: []state.DeliveryInboxEntry{{
					DeliveryID:    "delivery-v2",
					ConfigVersion: "v2",
					PayloadHash:   deliveryPayloadHashForTest("delivery-v2"),
					Status:        state.InboxStatusCompleted,
					ResultJSON:    tc.pending,
					ReceivedAt:    "2026-07-22T00:00:00Z",
					UpdatedAt:     "2026-07-22T00:00:01Z",
				}},
			}
			if err := state.Save(stateDir, st); err != nil {
				t.Fatalf("save pending state: %v", err)
			}

			err := deliverPendingApplyResult(context.Background(), enrollment.NewClient(manager.URL), stateDir, &st)
			if err == nil || !strings.Contains(err.Error(), tc.expectedError) {
				t.Fatalf("deliverPendingApplyResult error = %v, want local retained fence rejection containing %q", err, tc.expectedError)
			}
			if got := managerRequests.Load(); got != 0 {
				t.Fatalf("Manager requests = %d, want no replay", got)
			}
			loaded, err := state.Load(stateDir)
			if err != nil {
				t.Fatalf("load retained state: %v", err)
			}
			if loaded.PendingApplyResultJSON != tc.pending || len(loaded.DeliveryInbox) != 1 || loaded.DeliveryInbox[0].AcknowledgedAt != "" {
				t.Fatalf("retained fence rejection mutated retained state: %#v", loaded)
			}
		})
	}
}

func TestPollOnceRecoversCompletedDiskApplyAfterRestartWithoutReapply(t *testing.T) {
	var applyResultRequests atomic.Int32
	manager := newTestManager(t, func() map[string]any {
		return map[string]any{
			"nodeId":        "node-1",
			"configVersion": "v2",
			"roles":         []string{"resolver"},
			"trustedCidrs":  []string{"127.0.0.0/8"},
		}
	}, &applyResultRequests)
	defer manager.Close()

	cfg := testPollConfig(t, manager.URL)
	if _, err := renderer.WriteStaged(cfg.StateDir, renderer.RenderInput{
		NodeID:        "node-1",
		ConfigVersion: "v2",
		Roles:         []string{"resolver"},
		TrustedCIDRs:  []string{"127.0.0.0/8"},
	}); err != nil {
		t.Fatalf("stage config: %v", err)
	}
	if result, err := agentapply.Promote(cfg.StateDir, "v2", true); err != nil || result.Status != "succeeded" {
		t.Fatalf("prepare completed disk apply = %#v, %v", result, err)
	}
	st, err := state.Load(cfg.StateDir)
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	st.PendingConfigVersion = "v2"
	st.PendingApplyPhase = state.ApplyPhaseApplying
	if err := state.Save(cfg.StateDir, st); err != nil {
		t.Fatalf("save interrupted state: %v", err)
	}

	if err := cmdPollOnceContext(context.Background(), cfg); err != nil {
		t.Fatalf("restart reconciliation returned error: %v", err)
	}
	if got := applyResultRequests.Load(); got != 1 {
		t.Fatalf("restart sent %d apply-result requests; want one recovered result without reapplying", got)
	}
	st, err = state.Load(cfg.StateDir)
	if err != nil {
		t.Fatalf("load recovered state: %v", err)
	}
	if st.ActiveConfigVersion != "v2" || st.LastKnownGoodVersion != "v2" || st.LastAttemptStatus != state.AttemptStatusRecovered {
		t.Fatalf("unexpected recovered state: %#v", st)
	}
	if st.PendingConfigVersion != "" || st.PendingApplyPhase != "" {
		t.Fatalf("recovered state retained a pending apply: %#v", st)
	}
}

func TestPollOnceRecoveryRequiresFreshDNSObservation(t *testing.T) {
	var applyResultRequests atomic.Int32
	manager := newTestManager(t, func() map[string]any {
		return map[string]any{
			"nodeId":        "node-1",
			"configVersion": "v2",
			"roles":         []string{"resolver"},
			"trustedCidrs":  []string{"127.0.0.0/8"},
		}
	}, &applyResultRequests)
	defer manager.Close()

	cfg := testPollConfig(t, manager.URL)
	cfg.RequireDNSProbeSuccess = true
	if _, err := renderer.WriteStaged(cfg.StateDir, renderer.RenderInput{
		NodeID:        "node-1",
		ConfigVersion: "v2",
		Roles:         []string{"resolver"},
		TrustedCIDRs:  []string{"127.0.0.0/8"},
	}); err != nil {
		t.Fatalf("stage config: %v", err)
	}
	if result, err := agentapply.Promote(cfg.StateDir, "v2", true); err != nil || result.Status != "succeeded" {
		t.Fatalf("prepare completed disk apply = %#v, %v", result, err)
	}
	st, err := state.Load(cfg.StateDir)
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	st.PendingConfigVersion = "v2"
	st.PendingApplyPhase = state.ApplyPhaseApplying
	if err := state.Save(cfg.StateDir, st); err != nil {
		t.Fatalf("save interrupted state: %v", err)
	}

	if err := cmdPollOnceContext(context.Background(), cfg); err == nil {
		t.Fatal("restart recovery accepted disk state without a fresh required DNS observation")
	}
	st, err = state.Load(cfg.StateDir)
	if err != nil {
		t.Fatalf("load failed recovery state: %v", err)
	}
	if st.ActiveConfigVersion == "v2" || st.LastKnownGoodVersion == "v2" || st.LastAttemptStatus != state.AttemptStatusFailed {
		t.Fatalf("unobserved restart recovery became successful state: %#v", st)
	}
	if st.PendingConfigVersion != "" || st.PendingApplyPhase != "" {
		t.Fatalf("failed restart observation retained pending apply: %#v", st)
	}
	if got := applyResultRequests.Load(); got != 1 {
		t.Fatalf("restart sent %d apply-result requests; want one failed result", got)
	}
}

func TestPollOnceDoesNotRepeatDryRunOrLeavePendingApply(t *testing.T) {
	var applyResultRequests atomic.Int32
	manager := newTestManager(t, func() map[string]any {
		return map[string]any{
			"nodeId":        "node-1",
			"configVersion": "v2",
			"roles":         []string{"resolver"},
		}
	}, &applyResultRequests)
	defer manager.Close()

	cfg := testPollConfig(t, manager.URL)
	cfg.AllowApply = false
	if err := cmdPollOnceContext(context.Background(), cfg); err != nil {
		t.Fatalf("first dry-run reconciliation returned error: %v", err)
	}
	if err := cmdPollOnceContext(context.Background(), cfg); err != nil {
		t.Fatalf("second dry-run reconciliation returned error: %v", err)
	}
	if got := applyResultRequests.Load(); got != 1 {
		t.Fatalf("dry run sent %d apply-result requests, want 1", got)
	}
	st, err := state.Load(cfg.StateDir)
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	if st.LastAttemptStatus != state.AttemptStatusDryRun || st.PendingConfigVersion != "" || st.PendingApplyPhase != "" {
		t.Fatalf("unexpected dry-run state: %#v", st)
	}
	if activeVersion, err := agentapply.ActiveConfigVersion(cfg.StateDir); err != nil || activeVersion != "" {
		t.Fatalf("dry run active version = %q, %v; want empty", activeVersion, err)
	}
}

func TestPollOnceCanSucceedWithHealthGateExplicitlyDisabled(t *testing.T) {
	var applyResultRequests atomic.Int32
	manager := newTestManager(t, func() map[string]any {
		return map[string]any{
			"nodeId":        "node-1",
			"configVersion": "v2",
			"roles":         []string{"resolver"},
		}
	}, &applyResultRequests)
	defer manager.Close()

	cfg := testPollConfig(t, manager.URL)
	cfg.HealthGateEnabled = false
	if err := cmdPollOnceContext(context.Background(), cfg); err != nil {
		t.Fatalf("reconciliation with disabled health gate returned error: %v", err)
	}
	st, err := state.Load(cfg.StateDir)
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	if st.ActiveConfigVersion != "v2" || st.LastKnownGoodVersion != "v2" || st.LastAttemptStatus != state.AttemptStatusSucceeded {
		t.Fatalf("unexpected state with disabled health gate: %#v", st)
	}
	if got := applyResultRequests.Load(); got != 1 {
		t.Fatalf("apply-result requests = %d, want 1", got)
	}
}

func TestRollbackAfterHealthFailureReloadsRestoredGeneration(t *testing.T) {
	dir := t.TempDir()
	if _, err := renderer.WriteStaged(dir, renderer.RenderInput{NodeID: "node-1", ConfigVersion: "v1", Roles: []string{"resolver"}}); err != nil {
		t.Fatalf("stage v1: %v", err)
	}
	if result, err := agentapply.Promote(dir, "v1", true); err != nil || result.Status != "succeeded" {
		t.Fatalf("promote v1 = %#v, %v", result, err)
	}
	if _, err := renderer.WriteStaged(dir, renderer.RenderInput{NodeID: "node-1", ConfigVersion: "v2", Roles: []string{"resolver"}}); err != nil {
		t.Fatalf("stage v2: %v", err)
	}
	if result, err := agentapply.Promote(dir, "v2", true); err != nil || result.Status != "succeeded" {
		t.Fatalf("promote v2 = %#v, %v", result, err)
	}

	cfg := config.Default()
	cfg.StateDir = dir
	cfg.AllowServiceReload = true
	controller := &rollbackTestController{}
	rollback, status, actions := rollbackAfterHealthFailure(context.Background(), cfg, controller, []string{service.ServiceUnbound})

	if rollback.Status != "succeeded" || rollback.ConfigVersion != "v1" {
		t.Fatalf("rollback result = %#v, want restored v1", rollback)
	}
	if status != "succeeded" {
		t.Fatalf("rollback recovery status = %q, want succeeded", status)
	}
	if controller.reloadCalls != 1 || controller.statusCalls != 1 {
		t.Fatalf("recovery service calls = reload %d/status %d, want one each", controller.reloadCalls, controller.statusCalls)
	}
	if len(actions) != 2 || actions[0].Action != service.ActionReload || actions[1].Action != service.ActionStatus {
		t.Fatalf("recovery actions = %#v, want reload and status", actions)
	}
	active, err := agentapply.ActiveConfigVersion(dir)
	if err != nil || active != "v1" {
		t.Fatalf("active config after recovery = %q, %v; want v1", active, err)
	}
}

func TestRollbackAfterHealthFailureReportsServiceRecoveryFailure(t *testing.T) {
	dir := t.TempDir()
	for _, version := range []string{"v1", "v2"} {
		if _, err := renderer.WriteStaged(dir, renderer.RenderInput{NodeID: "node-1", ConfigVersion: version, Roles: []string{"resolver"}}); err != nil {
			t.Fatalf("stage %s: %v", version, err)
		}
		if result, err := agentapply.Promote(dir, version, true); err != nil || result.Status != "succeeded" {
			t.Fatalf("promote %s = %#v, %v", version, result, err)
		}
	}

	cfg := config.Default()
	cfg.StateDir = dir
	cfg.AllowServiceReload = true
	controller := &rollbackTestController{reloadStatus: "failed"}
	rollback, status, actions := rollbackAfterHealthFailure(context.Background(), cfg, controller, []string{service.ServiceUnbound})

	if rollback.Status != "succeeded" || rollback.ConfigVersion != "v1" {
		t.Fatalf("filesystem rollback = %#v, want restored v1", rollback)
	}
	if status != "failed" {
		t.Fatalf("rollback recovery status = %q, want failed", status)
	}
	if len(actions) != 2 || actions[0].Status != "failed" {
		t.Fatalf("failed recovery actions = %#v, want failed reload evidence", actions)
	}
	active, err := agentapply.ActiveConfigVersion(dir)
	if err != nil || active != "v1" {
		t.Fatalf("active config after failed service recovery = %q, %v; want v1", active, err)
	}
}

type rollbackTestController struct {
	reloadCalls  int
	statusCalls  int
	reloadStatus string
}

func (c *rollbackTestController) Validate(context.Context, string) service.Result {
	return service.Result{Status: "succeeded"}
}

func (c *rollbackTestController) Reload(_ context.Context, serviceName string) service.Result {
	c.reloadCalls++
	status := c.reloadStatus
	if status == "" {
		status = "succeeded"
	}
	return service.Result{Service: serviceName, Action: service.ActionReload, Status: status, Message: "test reload"}
}

func (c *rollbackTestController) Restart(context.Context, string) service.Result {
	return service.Result{Status: "skipped"}
}

func (c *rollbackTestController) Status(_ context.Context, serviceName string) service.Result {
	c.statusCalls++
	return service.Result{Service: serviceName, Action: service.ActionStatus, Status: "succeeded", Message: "test status"}
}

func (c *rollbackTestController) Probe(context.Context, string) service.Result {
	return service.Result{Status: "skipped"}
}

func (c *rollbackTestController) Plan(roles []string) service.Plan {
	return service.Plan{Services: service.ServicesForRoles(roles)}
}

func (c *rollbackTestController) DryRunPlan(roles []string) service.Plan {
	return c.Plan(roles)
}

func TestDNSProbeStatusRequiresOneSuccessfulRequiredProbe(t *testing.T) {
	cfg := config.Default()
	cfg.RequireDNSProbeSuccess = true

	tests := []struct {
		name    string
		results []dnsprobe.Result
		want    string
	}{
		{name: "missing probes", want: "failed"},
		{name: "only optional probe", results: []dnsprobe.Result{{Name: "optional", Status: "passed"}}, want: "failed"},
		{name: "required probe failed", results: []dnsprobe.Result{{Name: "required", Required: true, Status: "failed"}}, want: "failed"},
		{name: "required probe passed", results: []dnsprobe.Result{{Name: "required", Required: true, Status: "passed"}}, want: "passed"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := dnsProbeStatus(cfg, test.results); got != test.want {
				t.Fatalf("dnsProbeStatus = %q, want %q", got, test.want)
			}
		})
	}
}

func TestRunHealthGateV2FailsWhenEnabledServiceActivationIsNotVerified(t *testing.T) {
	cfg := config.Default()
	cfg.AllowServiceReload = true
	cfg.RequireDNSProbeSuccess = false
	desired := enrollment.DesiredState{ConfigVersion: "v2"}
	applyResult := agentapply.Result{
		Status:   "succeeded",
		Manifest: renderer.Manifest{ConfigVersion: "v2"},
	}
	validation := agentapply.ValidationResult{Status: "passed"}

	if got := runHealthGateV2(cfg, desired, applyResult, validation, nil, []service.Result{
		{Service: service.ServiceUnbound, Action: service.ActionReload, Status: "skipped"},
		{Service: service.ServiceUnbound, Action: service.ActionStatus, Status: "skipped"},
	}, nil); got != "failed" {
		t.Fatalf("health gate with skipped service activation = %q, want failed", got)
	}

	if got := runHealthGateV2(cfg, desired, applyResult, validation, nil, []service.Result{
		{Service: service.ServiceUnbound, Action: service.ActionReload, Status: "succeeded"},
		{Service: service.ServiceUnbound, Action: service.ActionStatus, Status: "succeeded"},
	}, nil); got != "passed" {
		t.Fatalf("health gate with verified service activation = %q, want passed", got)
	}
}

func TestPollOnceDoesNotAcceptApplyWithoutRequiredDNSProbe(t *testing.T) {
	var applyResultRequests atomic.Int32
	manager := newTestManager(t, func() map[string]any {
		return map[string]any{
			"nodeId":        "node-1",
			"configVersion": "v2",
			"roles":         []string{"resolver"},
		}
	}, &applyResultRequests)
	defer manager.Close()

	cfg := testPollConfig(t, manager.URL)
	cfg.RequireDNSProbeSuccess = true
	if err := cmdPollOnceContext(context.Background(), cfg); err == nil {
		t.Fatal("reconciliation accepted a real apply without a required DNS probe")
	}
	st, err := state.Load(cfg.StateDir)
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	if st.LastKnownGoodVersion != "" || st.LastAttemptStatus != state.AttemptStatusFailed {
		t.Fatalf("unobserved apply became last-known-good: %#v", st)
	}
	if activeVersion, activeErr := agentapply.ActiveConfigVersion(cfg.StateDir); activeErr != nil || activeVersion != "" {
		t.Fatalf("invalid observation configuration mutated active files: version=%q err=%v", activeVersion, activeErr)
	}
	if got := applyResultRequests.Load(); got != 1 {
		t.Fatalf("apply-result requests = %d, want one failed terminal report", got)
	}
}

func TestPollOnceUsesDesiredStateActivationProbesWithoutLocalProbeFile(t *testing.T) {
	addr, stop := startActivationProbeUDPServer(t)
	defer stop()
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split activation probe address: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("parse activation probe port: %v", err)
	}

	var applyResultRequests atomic.Int32
	manager := newTestManager(t, func() map[string]any {
		return map[string]any{
			"nodeId":        "node-1",
			"configVersion": "v2",
			"roles":         []string{"resolver"},
			"activationProbes": []map[string]any{{
				"name": "desired-a", "server": host, "port": port, "protocol": "udp",
				"queryName": "api.corp.internal.", "queryType": "A", "expectedRcode": "NOERROR",
				"expectedAnswers": []string{"10.20.30.40"}, "timeoutMs": 1000, "required": true,
			}},
		}
	}, &applyResultRequests)
	defer manager.Close()

	cfg := testPollConfig(t, manager.URL)
	cfg.EnableDNSProbes = true
	cfg.RequireDNSProbeSuccess = true
	cfg.DNSProbesFile = ""
	if err := cmdPollOnceContext(context.Background(), cfg); err != nil {
		t.Fatalf("desired-state-bound activation observation failed: %v", err)
	}
	st, err := state.Load(cfg.StateDir)
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	if st.ActiveConfigVersion != "v2" || st.LastKnownGoodVersion != "v2" || st.LastAttemptStatus != state.AttemptStatusSucceeded {
		t.Fatalf("desired-state-bound observation did not authorize activation: %#v", st)
	}
	if got := applyResultRequests.Load(); got != 1 {
		t.Fatalf("apply-result requests = %d, want 1", got)
	}
}

func TestPollOnceRejectsMalformedLocalProbeFileBeforeDesiredStateActivation(t *testing.T) {
	addr, stop := startActivationProbeUDPServer(t)
	defer stop()
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split activation probe address: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("parse activation probe port: %v", err)
	}

	var applyResultRequests atomic.Int32
	manager := newTestManager(t, func() map[string]any {
		return map[string]any{
			"nodeId":        "node-1",
			"configVersion": "v2",
			"roles":         []string{"resolver"},
			"activationProbes": []map[string]any{{
				"name": "desired-a", "server": host, "port": port, "protocol": "udp",
				"queryName": "api.corp.internal.", "queryType": "A", "expectedRcode": "NOERROR",
				"expectedAnswers": []string{"10.20.30.40"}, "timeoutMs": 1000, "required": true,
			}},
		}
	}, &applyResultRequests)
	defer manager.Close()

	cfg := testPollConfig(t, manager.URL)
	cfg.EnableDNSProbes = true
	cfg.RequireDNSProbeSuccess = true
	cfg.DNSProbesFile = " \t"
	err = cmdPollOnceContext(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "dnsProbesFile must be an exact absolute path") {
		t.Fatalf("cmdPollOnceContext error = %v, want malformed local probe file rejection", err)
	}
	if activeVersion, activeErr := agentapply.ActiveConfigVersion(cfg.StateDir); activeErr != nil || activeVersion != "" {
		t.Fatalf("malformed local probe file mutated active files: version=%q err=%v", activeVersion, activeErr)
	}
	if got := applyResultRequests.Load(); got != 1 {
		t.Fatalf("apply-result requests = %d, want one failed terminal report", got)
	}
}

func TestPollOnceAutoRollsBackWhenZoneWriterFailsAfterPromotion(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	writerRecordSets := []agentwriter.RecordSet{
		{Name: "www.example.com.", Type: "A", TTL: 300, Values: []string{"10.20.30.40"}},
		{Name: "example.com.", Type: "SOA", TTL: 300, Values: []string{"ns1.example.com. hostmaster.example.com. 17 3600 600 86400 300"}},
	}
	recordSets := make([]enrollment.DesiredStateRecordSet, 0, len(writerRecordSets))
	for _, writerRecordSet := range writerRecordSets {
		recordSetHash, err := agentwriter.CanonicalRecordSetHash("example.com.", writerRecordSet)
		if err != nil {
			t.Fatalf("hash desired record set: %v", err)
		}
		recordSets = append(recordSets, enrollment.DesiredStateRecordSet{
			Name: writerRecordSet.Name, Type: writerRecordSet.Type, TTL: writerRecordSet.TTL,
			Values: append([]string(nil), writerRecordSet.Values...), RecordSetHash: recordSetHash,
		})
	}
	desiredZoneHash, err := agentwriter.CanonicalRecordSetsHash("example.com.", writerRecordSets)
	if err != nil {
		t.Fatalf("hash desired zone: %v", err)
	}
	desired := enrollment.DesiredState{
		NodeID:        "node-1",
		ConfigVersion: "v2",
		Generation:    2,
		Nonce:         "delivery-v2",
		Roles:         []string{"auth-primary"},
		InternalZones: []string{"example.com."},
		IssuedAt:      now.Format(time.RFC3339Nano),
		ExpiresAt:     now.Add(time.Minute).Format(time.RFC3339Nano),
		ZoneRecordSets: []enrollment.DesiredStateZone{{
			ZoneID: "zone-1", ZoneName: "example.com.", ZoneGeneration: 7,
			DesiredZoneHash: desiredZoneHash,
			RecordSets:      recordSets,
		}},
		ZoneDeliveryFences: []enrollment.ZoneDeliveryFence{{
			ZoneID: "zone-1", ZoneName: "example.com.", ZoneGeneration: 7,
			DesiredZoneHash: desiredZoneHash, ZoneEpoch: 1, RecoveryEpoch: 1, FencingToken: 2,
			NotBefore: now.Format(time.RFC3339Nano), ExpiresAt: now.Add(time.Minute).Format(time.RFC3339Nano),
		}},
	}
	signAgentDesiredState(t, &desired)
	var payload map[string]any
	encoded, err := json.Marshal(desired)
	if err != nil {
		t.Fatalf("marshal desired state: %v", err)
	}
	if err := json.Unmarshal(encoded, &payload); err != nil {
		t.Fatalf("convert desired state to manager payload: %v", err)
	}

	var applyResultRequests atomic.Int32
	manager := newTestManager(t, func() map[string]any { return payload }, &applyResultRequests)
	defer manager.Close()

	socketPath := filepath.Join(t.TempDir(), "writer.sock")
	listener, err := agentwriter.ListenUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen on writer socket: %v", err)
	}
	defer listener.Close()
	writerErr := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			writerErr <- acceptErr
			return
		}
		defer conn.Close()
		var request map[string]any
		if decodeErr := json.NewDecoder(conn).Decode(&request); decodeErr != nil {
			writerErr <- decodeErr
			return
		}
		writerErr <- json.NewEncoder(conn).Encode(map[string]any{"error": "rejected"})
	}()

	cfg := testPollConfig(t, manager.URL)
	cfg.Roles = []string{"auth-primary"}
	cfg.ZoneWriterEnabled = true
	cfg.ZoneWriterSocketPath = socketPath
	cfg.VerifyDesiredStateSignature = true
	cfg.DesiredStateExpiryEnforced = true
	cfg.RequireZoneDeliveryFences = true
	cfg.DesiredStateMaxAgeSeconds = 120
	cfg.AutoRollbackOnHealthFailure = true
	cfg.AllowRollback = true
	if _, err := renderer.WriteStaged(cfg.StateDir, renderer.RenderInput{NodeID: "node-1", ConfigVersion: "v1", Roles: cfg.Roles, InternalZones: []string{"example.com."}}); err != nil {
		t.Fatalf("stage v1: %v", err)
	}
	if result, err := agentapply.Promote(cfg.StateDir, "v1", true); err != nil || result.Status != "succeeded" {
		t.Fatalf("promote v1 = %#v, %v", result, err)
	}

	if err := cmdPollOnceContext(context.Background(), cfg); err == nil {
		t.Fatal("reconciliation accepted failed writer publication")
	}
	if err := <-writerErr; err != nil {
		t.Fatalf("writer socket error: %v", err)
	}
	active, err := agentapply.ActiveConfigVersion(cfg.StateDir)
	if err != nil || active != "v1" {
		t.Fatalf("active config after writer rollback = %q/%v, want v1", active, err)
	}
	st, err := state.Load(cfg.StateDir)
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	if st.LastAttemptStatus != state.AttemptStatusFailed || st.LastReconcileStatus != "failed" {
		t.Fatalf("writer failure state = %#v, want failed terminal attempt", st)
	}
	if got := applyResultRequests.Load(); got != 1 {
		t.Fatalf("apply-result requests = %d, want one failed terminal report", got)
	}
}

func startActivationProbeUDPServer(t *testing.T) (string, func()) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen activation probe UDP: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		n, peer, readErr := conn.ReadFrom(buf)
		if readErr != nil {
			return
		}
		query := buf[:n]
		response := make([]byte, 12, len(query)+16)
		copy(response[:2], query[:2])
		response[2], response[3] = 0x81, 0x80
		response[5], response[7] = 1, 1
		response = append(response, query[12:]...)
		response = append(response, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 10, 20, 30, 40)
		_, _ = conn.WriteTo(response, peer)
	}()
	return conn.LocalAddr().String(), func() {
		_ = conn.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
		}
	}
}

func TestManualApplyDoesNotMutateWithoutRequiredDNSProbe(t *testing.T) {
	cfg := config.Default()
	cfg.StateDir = t.TempDir()
	cfg.AllowApply = true
	cfg.Roles = []string{"resolver"}
	if _, err := renderer.WriteStaged(cfg.StateDir, renderer.RenderInput{
		NodeID:        "node-1",
		ConfigVersion: "v2",
		Roles:         cfg.Roles,
		TrustedCIDRs:  []string{"127.0.0.0/8"},
	}); err != nil {
		t.Fatalf("stage config: %v", err)
	}

	if err := cmdApply(cfg, "v2"); err == nil {
		t.Fatal("manual apply accepted missing required DNS probe configuration")
	}
	if activeVersion, err := agentapply.ActiveConfigVersion(cfg.StateDir); err != nil || activeVersion != "" {
		t.Fatalf("manual apply mutated active files: version=%q err=%v", activeVersion, err)
	}
}

func TestManualApplyRejectsMalformedDNSProbeFileBeforeMutation(t *testing.T) {
	cfg := config.Default()
	cfg.StateDir = t.TempDir()
	cfg.AllowApply = true
	cfg.Roles = []string{"resolver"}
	cfg.DNSProbesFile = " \t"
	if _, err := renderer.WriteStaged(cfg.StateDir, renderer.RenderInput{
		NodeID:        "node-1",
		ConfigVersion: "v2",
		Roles:         cfg.Roles,
		TrustedCIDRs:  []string{"127.0.0.0/8"},
	}); err != nil {
		t.Fatalf("stage config: %v", err)
	}

	err := cmdApply(cfg, "v2")
	if err == nil || !strings.Contains(err.Error(), "dnsProbesFile must be an exact absolute path") {
		t.Fatalf("cmdApply error = %v, want malformed DNS probe file rejection", err)
	}
	if activeVersion, activeErr := agentapply.ActiveConfigVersion(cfg.StateDir); activeErr != nil || activeVersion != "" {
		t.Fatalf("manual apply mutated active files: version=%q err=%v", activeVersion, activeErr)
	}
}

func TestManualApplyRejectsMalformedStateDirBeforeMutation(t *testing.T) {
	root := filepath.Join(t.TempDir(), "agent-state") + " "
	cfg := config.Default()
	cfg.StateDir = root
	cfg.AllowApply = true
	cfg.HealthGateEnabled = false
	cfg.RequireDNSProbeSuccess = false
	cfg.Roles = []string{"resolver"}
	if _, err := renderer.WriteStaged(root, renderer.RenderInput{
		NodeID:        "node-1",
		ConfigVersion: "v2",
		Roles:         cfg.Roles,
		TrustedCIDRs:  []string{"127.0.0.0/8"},
	}); err != nil {
		t.Fatalf("stage config in padded state dir: %v", err)
	}

	err := cmdApply(cfg, "v2")
	if err == nil || !strings.Contains(err.Error(), "stateDir must be an exact absolute path") {
		t.Fatalf("cmdApply error = %v, want malformed stateDir rejection", err)
	}
	if activeVersion, activeErr := agentapply.ActiveConfigVersion(root); activeErr != nil || activeVersion != "" {
		t.Fatalf("manual apply mutated padded state dir: version=%q err=%v", activeVersion, activeErr)
	}
}

func TestManualApplyRejectsDirectProductionPostureBeforeMutation(t *testing.T) {
	cfg := config.Default()
	cfg.StateDir = t.TempDir()
	cfg.RuntimeProfile = "production"
	cfg.ExpectedEnvironment = "production"
	cfg.AllowApply = true
	cfg.HealthGateEnabled = false
	cfg.RequireDNSProbeSuccess = false
	cfg.Roles = []string{"resolver"}
	if _, err := renderer.WriteStaged(cfg.StateDir, renderer.RenderInput{
		NodeID:        "node-1",
		ConfigVersion: "v2",
		Roles:         cfg.Roles,
		TrustedCIDRs:  []string{"127.0.0.0/8"},
	}); err != nil {
		t.Fatalf("stage config: %v", err)
	}

	err := cmdApply(cfg, "v2")
	if err == nil || !strings.Contains(err.Error(), "production runtime profile") {
		t.Fatalf("cmdApply error = %v, want production posture rejection", err)
	}
	if activeVersion, activeErr := agentapply.ActiveConfigVersion(cfg.StateDir); activeErr != nil || activeVersion != "" {
		t.Fatalf("manual apply mutated active files: version=%q err=%v", activeVersion, activeErr)
	}
}

func TestManualDryRunDoesNotRequireDNSProbeConfiguration(t *testing.T) {
	cfg := config.Default()
	cfg.StateDir = t.TempDir()
	cfg.Roles = []string{"resolver"}
	if _, err := renderer.WriteStaged(cfg.StateDir, renderer.RenderInput{
		NodeID:        "node-1",
		ConfigVersion: "v2",
		Roles:         cfg.Roles,
		TrustedCIDRs:  []string{"127.0.0.0/8"},
	}); err != nil {
		t.Fatalf("stage config: %v", err)
	}

	if err := cmdApply(cfg, "v2"); err != nil {
		t.Fatalf("manual dry run required live DNS probe configuration: %v", err)
	}
	if activeVersion, err := agentapply.ActiveConfigVersion(cfg.StateDir); err != nil || activeVersion != "" {
		t.Fatalf("manual dry run mutated active files: version=%q err=%v", activeVersion, err)
	}
}

func TestManualDryRunDoesNotRunServiceActions(t *testing.T) {
	cfg := config.Default()
	cfg.StateDir = t.TempDir()
	cfg.AllowApply = false
	cfg.AllowServiceReload = true
	cfg.ServiceController = "command"
	cfg.Roles = []string{"resolver"}
	actionLog := filepath.Join(t.TempDir(), "service-actions.log")
	reloadPath := filepath.Join(t.TempDir(), "reload-unbound.sh")
	statusPath := filepath.Join(t.TempDir(), "status-unbound.sh")
	if err := os.WriteFile(reloadPath, []byte("#!/bin/sh\nset -eu\nprintf 'reload\\n' >> \"$1\"\n"), 0o700); err != nil {
		t.Fatalf("write reload command: %v", err)
	}
	if err := os.WriteFile(statusPath, []byte("#!/bin/sh\nset -eu\nprintf 'status\\n' >> \"$1\"\nprintf 'active\\n'\n"), 0o700); err != nil {
		t.Fatalf("write status command: %v", err)
	}
	cfg.ReloadUnboundCmd = reloadPath + " " + actionLog
	cfg.StatusUnboundCmd = statusPath + " " + actionLog
	if _, err := renderer.WriteStaged(cfg.StateDir, renderer.RenderInput{
		NodeID:        "node-1",
		ConfigVersion: "v2",
		Roles:         cfg.Roles,
		TrustedCIDRs:  []string{"127.0.0.0/8"},
	}); err != nil {
		t.Fatalf("stage config: %v", err)
	}

	if err := cmdApply(cfg, "v2"); err != nil {
		t.Fatalf("manual dry run returned error: %v", err)
	}
	if _, err := os.Stat(actionLog); !os.IsNotExist(err) {
		t.Fatalf("manual dry run ran service actions: %v", err)
	}
	if activeVersion, err := agentapply.ActiveConfigVersion(cfg.StateDir); err != nil || activeVersion != "" {
		t.Fatalf("manual dry run mutated active files: version=%q err=%v", activeVersion, err)
	}
}

func TestManualRollbackRequiresRollbackPermission(t *testing.T) {
	cfg := config.Default()
	cfg.StateDir = t.TempDir()
	cfg.AllowRollback = false
	cfg.Roles = []string{"resolver"}
	for _, version := range []string{"v1", "v2"} {
		if _, err := renderer.WriteStaged(cfg.StateDir, renderer.RenderInput{
			NodeID:        "node-1",
			ConfigVersion: version,
			Roles:         cfg.Roles,
			TrustedCIDRs:  []string{"127.0.0.0/8"},
		}); err != nil {
			t.Fatalf("stage %s: %v", version, err)
		}
		if result, err := agentapply.Promote(cfg.StateDir, version, true); err != nil || result.Status != "succeeded" {
			t.Fatalf("promote %s = %#v, %v", version, result, err)
		}
	}

	if err := cmdRollback(cfg); err == nil {
		t.Fatal("manual rollback mutated state when allowRollback=false")
	}
	if activeVersion, err := agentapply.ActiveConfigVersion(cfg.StateDir); err != nil || activeVersion != "v2" {
		t.Fatalf("manual rollback changed active version: version=%q err=%v", activeVersion, err)
	}
	if lastKnownGood, err := agentapply.LastKnownGoodVersion(cfg.StateDir); err != nil || lastKnownGood != "v2" {
		t.Fatalf("manual rollback changed last-known-good: version=%q err=%v", lastKnownGood, err)
	}
}

func TestManualRollbackRejectsMalformedStateDirBeforeMutation(t *testing.T) {
	root := filepath.Join(t.TempDir(), "agent-state") + " "
	cfg := config.Default()
	cfg.StateDir = root
	cfg.AllowRollback = true
	cfg.Roles = []string{"resolver"}
	for _, version := range []string{"v1", "v2"} {
		if _, err := renderer.WriteStaged(root, renderer.RenderInput{
			NodeID:        "node-1",
			ConfigVersion: version,
			Roles:         cfg.Roles,
			TrustedCIDRs:  []string{"127.0.0.0/8"},
		}); err != nil {
			t.Fatalf("stage %s in padded state dir: %v", version, err)
		}
		if result, err := agentapply.Promote(root, version, true); err != nil || result.Status != "succeeded" {
			t.Fatalf("promote %s = %#v, %v", version, result, err)
		}
	}

	err := cmdRollback(cfg)
	if err == nil || !strings.Contains(err.Error(), "stateDir must be an exact absolute path") {
		t.Fatalf("cmdRollback error = %v, want malformed stateDir rejection", err)
	}
	if activeVersion, activeErr := agentapply.ActiveConfigVersion(root); activeErr != nil || activeVersion != "v2" {
		t.Fatalf("manual rollback mutated padded state dir: version=%q err=%v", activeVersion, activeErr)
	}
}

func TestManualRollbackRejectsDirectProductionPostureBeforeMutation(t *testing.T) {
	cfg := config.Default()
	cfg.StateDir = t.TempDir()
	cfg.RuntimeProfile = "production"
	cfg.ExpectedEnvironment = "production"
	cfg.AllowRollback = true
	cfg.Roles = []string{"resolver"}
	for _, version := range []string{"v1", "v2"} {
		if _, err := renderer.WriteStaged(cfg.StateDir, renderer.RenderInput{
			NodeID:        "node-1",
			ConfigVersion: version,
			Roles:         cfg.Roles,
			TrustedCIDRs:  []string{"127.0.0.0/8"},
		}); err != nil {
			t.Fatalf("stage %s: %v", version, err)
		}
		if result, err := agentapply.Promote(cfg.StateDir, version, true); err != nil || result.Status != "succeeded" {
			t.Fatalf("promote %s = %#v, %v", version, result, err)
		}
	}

	err := cmdRollback(cfg)
	if err == nil || !strings.Contains(err.Error(), "production runtime profile") {
		t.Fatalf("cmdRollback error = %v, want production posture rejection", err)
	}
	if activeVersion, activeErr := agentapply.ActiveConfigVersion(cfg.StateDir); activeErr != nil || activeVersion != "v2" {
		t.Fatalf("manual rollback mutated active files: version=%q err=%v", activeVersion, activeErr)
	}
}

func TestManualRollbackClearsPendingApplyState(t *testing.T) {
	cfg := config.Default()
	cfg.StateDir = t.TempDir()
	cfg.AllowRollback = true
	cfg.Roles = []string{"resolver"}
	for _, version := range []string{"v1", "v2"} {
		if _, err := renderer.WriteStaged(cfg.StateDir, renderer.RenderInput{
			NodeID:        "node-1",
			ConfigVersion: version,
			Roles:         cfg.Roles,
			TrustedCIDRs:  []string{"127.0.0.0/8"},
		}); err != nil {
			t.Fatalf("stage %s: %v", version, err)
		}
		if result, err := agentapply.Promote(cfg.StateDir, version, true); err != nil || result.Status != "succeeded" {
			t.Fatalf("promote %s = %#v, %v", version, result, err)
		}
	}
	if err := state.Save(cfg.StateDir, state.State{
		ActiveConfigVersion:        "v2",
		LastKnownGoodVersion:       "v2",
		PendingConfigVersion:       "v2",
		PendingApplyPhase:          state.ApplyPhaseApplying,
		LastAttemptedConfigVersion: "v2",
		LastAttemptStatus:          state.AttemptStatusFailed,
		HighestSeenGeneration:      2,
		DeliveryInbox: []state.DeliveryInboxEntry{{
			DeliveryID:    "delivery-v2",
			Generation:    2,
			ConfigVersion: "v2",
			PayloadHash:   deliveryPayloadHashForTest("delivery-v2"),
			Status:        state.InboxStatusReceived,
			ReceivedAt:    "2026-07-16T00:00:00Z",
			UpdatedAt:     "2026-07-16T00:00:00Z",
		}},
	}); err != nil {
		t.Fatalf("seed pending apply state: %v", err)
	}

	if err := cmdRollback(cfg); err != nil {
		t.Fatalf("manual rollback returned error: %v", err)
	}
	st, err := state.Load(cfg.StateDir)
	if err != nil {
		t.Fatalf("load state after rollback: %v", err)
	}
	if st.ActiveConfigVersion != "v1" || st.LastKnownGoodVersion != "v1" {
		t.Fatalf("manual rollback state active/lkg = %q/%q, want v1/v1", st.ActiveConfigVersion, st.LastKnownGoodVersion)
	}
	if st.PendingConfigVersion != "" || st.PendingApplyPhase != "" {
		t.Fatalf("manual rollback retained pending apply state: version=%q phase=%q", st.PendingConfigVersion, st.PendingApplyPhase)
	}
	entry, ok := state.FindDelivery(st, "delivery-v2")
	if !ok {
		t.Fatal("manual rollback removed retained delivery evidence")
	}
	if entry.Status != state.InboxStatusRejected || entry.ResultJSON == "" {
		t.Fatalf("manual rollback retained unresolved delivery: status=%q result=%q", entry.Status, entry.ResultJSON)
	}
	if st.LastAttemptStatus != state.AttemptStatusRecovered || st.LastReconcileStatus != state.ReconcileStatusRecoverComplete {
		t.Fatalf("manual rollback recovery markers = %q/%q, want recovered/recover_complete", st.LastAttemptStatus, st.LastReconcileStatus)
	}
}

func TestManualRollbackRejectsOpenDeliveryWhenAlreadyRestored(t *testing.T) {
	cfg := config.Default()
	cfg.StateDir = t.TempDir()
	cfg.AllowRollback = true
	cfg.Roles = []string{"resolver"}
	if _, err := renderer.WriteStaged(cfg.StateDir, renderer.RenderInput{
		NodeID:        "node-1",
		ConfigVersion: "v1",
		Roles:         cfg.Roles,
		TrustedCIDRs:  []string{"127.0.0.0/8"},
	}); err != nil {
		t.Fatalf("stage v1: %v", err)
	}
	if result, err := agentapply.Promote(cfg.StateDir, "v1", true); err != nil || result.Status != "succeeded" {
		t.Fatalf("promote v1 = %#v, %v", result, err)
	}
	if err := state.Save(cfg.StateDir, state.State{
		ActiveConfigVersion:        "v1",
		LastKnownGoodVersion:       "v1",
		LastAttemptedConfigVersion: "v2",
		LastAttemptStatus:          state.AttemptStatusRecovered,
		HighestSeenGeneration:      2,
		DeliveryInbox: []state.DeliveryInboxEntry{{
			DeliveryID:    "delivery-v2",
			Generation:    2,
			ConfigVersion: "v2",
			PayloadHash:   deliveryPayloadHashForTest("delivery-v2"),
			Status:        state.InboxStatusReceived,
			ReceivedAt:    "2026-07-16T00:00:00Z",
			UpdatedAt:     "2026-07-16T00:00:00Z",
		}},
	}); err != nil {
		t.Fatalf("seed already restored state: %v", err)
	}

	if err := cmdRollback(cfg); err != nil {
		t.Fatalf("idempotent manual rollback returned error: %v", err)
	}
	st, err := state.Load(cfg.StateDir)
	if err != nil {
		t.Fatalf("load state after idempotent rollback: %v", err)
	}
	entry, ok := state.FindDelivery(st, "delivery-v2")
	if !ok {
		t.Fatal("idempotent manual rollback removed retained delivery evidence")
	}
	if st.ActiveConfigVersion != "v1" || st.LastKnownGoodVersion != "v1" || entry.Status != state.InboxStatusRejected {
		t.Fatalf("idempotent manual rollback state active/lkg/delivery = %q/%q/%q, want v1/v1/rejected", st.ActiveConfigVersion, st.LastKnownGoodVersion, entry.Status)
	}
}

func TestManualRollbackReloadsRestoredGeneration(t *testing.T) {
	cfg := config.Default()
	cfg.StateDir = t.TempDir()
	cfg.AllowRollback = true
	cfg.AllowServiceReload = true
	cfg.ServiceController = "command"
	cfg.Roles = []string{"resolver"}
	actionLog := filepath.Join(t.TempDir(), "service-actions.log")
	reloadPath := filepath.Join(t.TempDir(), "reload-unbound.sh")
	statusPath := filepath.Join(t.TempDir(), "status-unbound.sh")
	if err := os.WriteFile(reloadPath, []byte("#!/bin/sh\nset -eu\nprintf 'reload\\n' >> \"$1\"\n"), 0o700); err != nil {
		t.Fatalf("write reload command: %v", err)
	}
	if err := os.WriteFile(statusPath, []byte("#!/bin/sh\nset -eu\nprintf 'status\\n' >> \"$1\"\nprintf 'active\\n'\n"), 0o700); err != nil {
		t.Fatalf("write status command: %v", err)
	}
	cfg.ReloadUnboundCmd = reloadPath + " " + actionLog
	cfg.StatusUnboundCmd = statusPath + " " + actionLog
	for _, version := range []string{"v1", "v2"} {
		if _, err := renderer.WriteStaged(cfg.StateDir, renderer.RenderInput{
			NodeID:        "node-1",
			ConfigVersion: version,
			Roles:         cfg.Roles,
			TrustedCIDRs:  []string{"127.0.0.0/8"},
		}); err != nil {
			t.Fatalf("stage %s: %v", version, err)
		}
		if result, err := agentapply.Promote(cfg.StateDir, version, true); err != nil || result.Status != "succeeded" {
			t.Fatalf("promote %s = %#v, %v", version, result, err)
		}
	}

	if err := cmdRollback(cfg); err != nil {
		t.Fatalf("manual rollback returned error: %v", err)
	}
	if activeVersion, err := agentapply.ActiveConfigVersion(cfg.StateDir); err != nil || activeVersion != "v1" {
		t.Fatalf("manual rollback active version=%q err=%v, want v1", activeVersion, err)
	}
	st, err := state.Load(cfg.StateDir)
	if err != nil {
		t.Fatalf("load manual rollback state: %v", err)
	}
	if st.LastAttemptedConfigVersion != "v2" || st.LastAttemptStatus != state.AttemptStatusRecovered {
		t.Fatalf("manual rollback attempt evidence = %q/%q, want v2/recovered", st.LastAttemptedConfigVersion, st.LastAttemptStatus)
	}
	data, err := os.ReadFile(actionLog)
	if err != nil {
		t.Fatalf("manual rollback did not run service actions: %v", err)
	}
	if got := string(data); got != "reload\nstatus\n" {
		t.Fatalf("manual rollback service actions = %q, want reload then status", got)
	}
}

func TestPollOncePersistsDeliveryReceiptBeforeValidationAndRetainsResult(t *testing.T) {
	var applyResultRequests atomic.Int32
	manager := newTestManager(t, func() map[string]any {
		return map[string]any{
			"nodeId":        "node-1",
			"configVersion": "v2",
			"generation":    2,
			"nonce":         "delivery-v2",
			"roles":         []string{"resolver"},
		}
	}, &applyResultRequests)
	defer manager.Close()

	cfg := testPollConfig(t, manager.URL)
	validatorPath := filepath.Join(t.TempDir(), "validate-inbox.sh")
	validator := "#!/bin/sh\nset -eu\ngrep -q '\"deliveryId\": \"delivery-v2\"' \"$1\"\ngrep -q '\"configVersion\": \"v2\"' \"$1\"\ngrep -q '\"status\": \"received\"' \"$1\"\n"
	if err := os.WriteFile(validatorPath, []byte(validator), 0o700); err != nil {
		t.Fatalf("write validator: %v", err)
	}
	cfg.ServiceController = "command"
	cfg.ValidateUnboundCmd = validatorPath + " " + state.Path(cfg.StateDir)

	if err := cmdPollOnceContext(context.Background(), cfg); err != nil {
		t.Fatalf("reconciliation returned error: %v", err)
	}
	st, err := state.Load(cfg.StateDir)
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	if len(st.DeliveryInbox) != 1 {
		t.Fatalf("delivery inbox entries = %d, want 1: %#v", len(st.DeliveryInbox), st)
	}
	receipt := st.DeliveryInbox[0]
	if receipt.DeliveryID != "delivery-v2" || receipt.Generation != 2 || receipt.ConfigVersion != "v2" || receipt.PayloadHash == "" {
		t.Fatalf("delivery receipt identity is incomplete: %#v", receipt)
	}
	if st.HighestSeenGeneration != 2 {
		t.Fatalf("desired-state generation high-water = %d, want 2", st.HighestSeenGeneration)
	}
	if receipt.Status != state.InboxStatusCompleted || receipt.ResultJSON == "" || receipt.AcknowledgedAt == "" {
		t.Fatalf("delivery receipt did not retain terminal acknowledged evidence: %#v", receipt)
	}
	if got := applyResultRequests.Load(); got != 1 {
		t.Fatalf("apply-result requests = %d, want 1", got)
	}
}

func TestRetainDesiredDeliveryPersistsAcknowledgedInboxCompaction(t *testing.T) {
	stateDir := t.TempDir()
	st := state.State{
		NodeID:                "node-1",
		HighestSeenGeneration: state.MaxDeliveryInboxEntries,
		DeliveryInbox:         make([]state.DeliveryInboxEntry, 0, state.MaxDeliveryInboxEntries),
	}
	for i := 0; i < state.MaxDeliveryInboxEntries; i++ {
		identity := fmt.Sprintf("delivery-%04d", i+1)
		st.DeliveryInbox = append(st.DeliveryInbox, state.DeliveryInboxEntry{
			DeliveryID:     identity,
			Generation:     int64(i + 1),
			ConfigVersion:  fmt.Sprintf("config-%04d", i+1),
			PayloadHash:    deliveryPayloadHashForTest(fmt.Sprintf("%04d", i+1)),
			Status:         state.InboxStatusCompleted,
			ResultJSON:     fmt.Sprintf(`{"deliveryId":%q,"status":"succeeded"}`, identity),
			ReceivedAt:     "2026-07-16T00:00:00Z",
			UpdatedAt:      "2026-07-16T00:00:01Z",
			AcknowledgedAt: "2026-07-16T00:00:01Z",
		})
	}
	if err := state.Save(stateDir, st); err != nil {
		t.Fatalf("save full inbox: %v", err)
	}
	desired := enrollment.DesiredState{
		NodeID:        "node-1",
		ConfigVersion: "config-1025",
		Generation:    state.MaxDeliveryInboxEntries + 1,
		Nonce:         "delivery-1025",
		Roles:         []string{"resolver"},
	}
	duplicate, err := retainDesiredDelivery(stateDir, &st, desired)
	if err != nil || duplicate {
		t.Fatalf("retain delivery after compaction = duplicate %t, error %v", duplicate, err)
	}
	retained, err := state.Load(stateDir)
	if err != nil {
		t.Fatalf("load compacted inbox: %v", err)
	}
	if len(retained.DeliveryInbox) != state.DeliveryInboxCompactionTarget+1 || retained.DeliveryInboxPrunedEntries != state.MaxDeliveryInboxEntries-state.DeliveryInboxCompactionTarget {
		t.Fatalf("persisted compaction summary is incorrect: %#v", retained)
	}
	latest := retained.DeliveryInbox[len(retained.DeliveryInbox)-1]
	if latest.DeliveryID != desired.Nonce || latest.Generation != desired.Generation || latest.Status != state.InboxStatusReceived {
		t.Fatalf("new delivery receipt was not persisted after compaction: %#v", latest)
	}
}

func TestPollOnceRejectsDeliveryIdentityContentChangeWithoutReapply(t *testing.T) {
	var desiredRequests atomic.Int32
	var applyResultRequests atomic.Int32
	manager := newTestManager(t, func() map[string]any {
		version := "v2"
		if desiredRequests.Add(1) > 1 {
			version = "v3"
		}
		return map[string]any{
			"nodeId":        "node-1",
			"configVersion": version,
			"nonce":         "delivery-reused",
			"roles":         []string{"resolver"},
		}
	}, &applyResultRequests)
	defer manager.Close()

	cfg := testPollConfig(t, manager.URL)
	if err := cmdPollOnceContext(context.Background(), cfg); err != nil {
		t.Fatalf("first reconciliation returned error: %v", err)
	}
	err := cmdPollOnceContext(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "delivery identity") {
		t.Fatalf("changed delivery identity error = %v", err)
	}
	st, loadErr := state.Load(cfg.StateDir)
	if loadErr != nil {
		t.Fatalf("load state: %v", loadErr)
	}
	if st.ActiveConfigVersion != "v2" || st.LastKnownGoodVersion != "v2" {
		t.Fatalf("changed delivery identity mutated active state: %#v", st)
	}
	if len(st.DeliveryInbox) != 1 || st.DeliveryInbox[0].ConfigVersion != "v2" {
		t.Fatalf("changed delivery identity replaced inbox evidence: %#v", st.DeliveryInbox)
	}
	if got := applyResultRequests.Load(); got != 1 {
		t.Fatalf("changed delivery identity sent %d apply results, want the original one only", got)
	}
}

func TestPollOnceRejectsOlderGenerationBeforeDiskMutation(t *testing.T) {
	var desiredRequests atomic.Int32
	var applyResultRequests atomic.Int32
	manager := newTestManager(t, func() map[string]any {
		if desiredRequests.Add(1) == 1 {
			return map[string]any{
				"nodeId":        "node-1",
				"configVersion": "v2",
				"generation":    2,
				"nonce":         "delivery-v2",
				"roles":         []string{"resolver"},
			}
		}
		return map[string]any{
			"nodeId":        "node-1",
			"configVersion": "v1-replayed",
			"generation":    1,
			"nonce":         "delivery-v1-replayed",
			"roles":         []string{"resolver"},
		}
	}, &applyResultRequests)
	defer manager.Close()

	cfg := testPollConfig(t, manager.URL)
	if err := cmdPollOnceContext(context.Background(), cfg); err != nil {
		t.Fatalf("first reconciliation returned error: %v", err)
	}
	err := cmdPollOnceContext(context.Background(), cfg)
	if !errors.Is(err, state.ErrDeliveryStaleGeneration) {
		t.Fatalf("older generation error = %v, want ErrDeliveryStaleGeneration", err)
	}
	st, loadErr := state.Load(cfg.StateDir)
	if loadErr != nil {
		t.Fatalf("load replay-rejected state: %v", loadErr)
	}
	if st.ActiveConfigVersion != "v2" || st.LastKnownGoodVersion != "v2" || st.HighestSeenGeneration != 2 {
		t.Fatalf("older generation changed active or high-water state: %#v", st)
	}
	if len(st.DeliveryInbox) != 1 || st.DeliveryInbox[0].DeliveryID != "delivery-v2" {
		t.Fatalf("older generation changed retained inbox: %#v", st.DeliveryInbox)
	}
	if got := applyResultRequests.Load(); got != 1 {
		t.Fatalf("older generation sent %d apply results, want original result only", got)
	}
}

func TestPollOnceDoesNotReapplyExactTerminalHistoricalGeneration(t *testing.T) {
	var desiredRequests atomic.Int32
	var applyResultRequests atomic.Int32
	manager := newTestManager(t, func() map[string]any {
		switch desiredRequests.Add(1) {
		case 1, 3:
			return map[string]any{
				"nodeId":        "node-1",
				"configVersion": "v2",
				"generation":    2,
				"nonce":         "delivery-v2",
				"roles":         []string{"resolver"},
			}
		default:
			return map[string]any{
				"nodeId":        "node-1",
				"configVersion": "v3",
				"generation":    3,
				"nonce":         "delivery-v3",
				"roles":         []string{"resolver"},
			}
		}
	}, &applyResultRequests)
	defer manager.Close()

	cfg := testPollConfig(t, manager.URL)
	for attempt := 1; attempt <= 3; attempt++ {
		if err := cmdPollOnceContext(context.Background(), cfg); err != nil {
			t.Fatalf("reconciliation %d returned error: %v", attempt, err)
		}
	}
	st, err := state.Load(cfg.StateDir)
	if err != nil {
		t.Fatalf("load terminal-replay state: %v", err)
	}
	if st.ActiveConfigVersion != "v3" || st.LastKnownGoodVersion != "v3" || st.HighestSeenGeneration != 3 {
		t.Fatalf("terminal historical replay changed active or high-water state: %#v", st)
	}
	if st.LastReconcileStatus != "delivery_already_terminal" {
		t.Fatalf("terminal historical replay status = %q, want delivery_already_terminal", st.LastReconcileStatus)
	}
	if got := applyResultRequests.Load(); got != 2 {
		t.Fatalf("terminal historical replay sent %d apply results, want only generations 2 and 3", got)
	}
}

func TestPollOnceResumesRetainedReceivedDeliveryAfterRestart(t *testing.T) {
	var applyResultRequests atomic.Int32
	desired := enrollment.DesiredState{
		NodeID:        "node-1",
		ConfigVersion: "v2",
		Generation:    1,
		Nonce:         "delivery-before-restart",
		Roles:         []string{"resolver"},
	}
	manager := newTestManager(t, func() map[string]any {
		return map[string]any{
			"nodeId":        desired.NodeID,
			"configVersion": desired.ConfigVersion,
			"generation":    desired.Generation,
			"nonce":         desired.Nonce,
			"roles":         desired.Roles,
		}
	}, &applyResultRequests)
	defer manager.Close()

	cfg := testPollConfig(t, manager.URL)
	st, err := state.Load(cfg.StateDir)
	if err != nil {
		t.Fatalf("load initial state: %v", err)
	}
	payloadHash, err := desiredStateContentHash(desired)
	if err != nil {
		t.Fatalf("hash desired state: %v", err)
	}
	if duplicate, receiveErr := state.ReceiveDelivery(&st, desired.Nonce, desired.Generation, desired.ConfigVersion, payloadHash, "2026-07-16T00:00:00Z"); receiveErr != nil || duplicate {
		t.Fatalf("retain pre-restart delivery = duplicate %t, error %v", duplicate, receiveErr)
	}
	if err := state.Save(cfg.StateDir, st); err != nil {
		t.Fatalf("save pre-restart state: %v", err)
	}

	if err := cmdPollOnceContext(context.Background(), cfg); err != nil {
		t.Fatalf("restart reconciliation returned error: %v", err)
	}
	st, err = state.Load(cfg.StateDir)
	if err != nil {
		t.Fatalf("load completed state: %v", err)
	}
	if len(st.DeliveryInbox) != 1 || st.DeliveryInbox[0].Status != state.InboxStatusCompleted || st.DeliveryInbox[0].AcknowledgedAt == "" {
		t.Fatalf("restart did not complete retained delivery: %#v", st.DeliveryInbox)
	}
	if st.ActiveConfigVersion != desired.ConfigVersion || st.LastKnownGoodVersion != desired.ConfigVersion {
		t.Fatalf("restart did not promote retained delivery: %#v", st)
	}
	if got := applyResultRequests.Load(); got != 1 {
		t.Fatalf("restart apply-result requests = %d, want 1", got)
	}
}

func TestPollOnceBlocksNewerDeliveryWhileEarlierReceiptIsUnresolved(t *testing.T) {
	var applyResultRequests atomic.Int32
	manager := newTestManager(t, func() map[string]any {
		return map[string]any{
			"nodeId":        "node-1",
			"configVersion": "v2",
			"nonce":         "delivery-newer",
			"roles":         []string{"resolver"},
		}
	}, &applyResultRequests)
	defer manager.Close()

	cfg := testPollConfig(t, manager.URL)
	st, err := state.Load(cfg.StateDir)
	if err != nil {
		t.Fatalf("load initial state: %v", err)
	}
	if duplicate, receiveErr := state.ReceiveDelivery(&st, "delivery-earlier", 0, "v1", deliveryPayloadHashForTest("earlier"), "2026-07-16T00:00:00Z"); receiveErr != nil || duplicate {
		t.Fatalf("retain earlier delivery = duplicate %t, error %v", duplicate, receiveErr)
	}
	if err := state.Save(cfg.StateDir, st); err != nil {
		t.Fatalf("save earlier delivery: %v", err)
	}

	err = cmdPollOnceContext(context.Background(), cfg)
	if !errors.Is(err, state.ErrDeliveryInProgress) {
		t.Fatalf("newer delivery error = %v, want ErrDeliveryInProgress", err)
	}
	st, loadErr := state.Load(cfg.StateDir)
	if loadErr != nil {
		t.Fatalf("load blocked state: %v", loadErr)
	}
	if len(st.DeliveryInbox) != 1 || st.DeliveryInbox[0].DeliveryID != "delivery-earlier" || st.LastReconcileStatus != "delivery_rejected" {
		t.Fatalf("newer delivery replaced unresolved evidence: %#v", st)
	}
	if activeVersion, activeErr := agentapply.ActiveConfigVersion(cfg.StateDir); activeErr != nil || activeVersion != "" {
		t.Fatalf("newer delivery mutated active version %q, error %v", activeVersion, activeErr)
	}
	if got := applyResultRequests.Load(); got != 0 {
		t.Fatalf("blocked newer delivery sent %d apply results, want 0", got)
	}
}

func TestPollOnceRenewsLeaseDuringLongValidation(t *testing.T) {
	var renewalRequests atomic.Int32
	var applyResultRequests atomic.Int32
	manager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer node-secret" {
			t.Errorf("Authorization header = %q, want node bearer credential", got)
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agent/desired-state/claim":
			serverTime := time.Now().UTC()
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"taskId": "slow-task", "claimToken": "slow-claim-token", "serverTime": serverTime.Format(time.RFC3339Nano), "claimExpiresAt": serverTime.Add(250 * time.Millisecond).Format(time.RFC3339Nano), "attempt": 1,
				"desiredState": map[string]any{
					"nodeId": "node-1", "configVersion": "slow-v1", "generation": 1, "nonce": "slow-delivery-v1",
					"roles": []string{"resolver"}, "trustedCidrs": []string{"127.0.0.0/8"},
				},
			}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agent/desired-state/claim/renew":
			var payload enrollment.DesiredStateClaimRenewalRequest
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode renewal request: %v", err)
			}
			if payload.TaskID != "slow-task" || payload.ClaimToken != "slow-claim-token" {
				t.Errorf("renewal request = %#v", payload)
			}
			renewalRequests.Add(1)
			serverTime := time.Now().UTC()
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"taskId": "slow-task", "serverTime": serverTime.Format(time.RFC3339Nano), "claimExpiresAt": serverTime.Add(250 * time.Millisecond).Format(time.RFC3339Nano),
			}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agent/config-apply-result":
			applyResultRequests.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"status": "succeeded"}})
		case r.Method == http.MethodPost && (r.URL.Path == "/api/v1/agent/service-health" || r.URL.Path == "/api/v1/agent/heartbeat"):
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{}})
		default:
			t.Errorf("unexpected Manager request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer manager.Close()

	cfg := testPollConfig(t, manager.URL)
	cfg.ServiceController = "command"
	cfg.ServiceActionTimeoutSeconds = 2
	cfg.ValidateUnboundCmd = "/bin/sleep 1"
	if err := cmdPollOnceContext(context.Background(), cfg); err != nil {
		t.Fatalf("long validation reconciliation: %v", err)
	}
	if got := renewalRequests.Load(); got < 2 {
		t.Fatalf("renewal requests = %d, want at least 2 during long validation", got)
	}
	if got := applyResultRequests.Load(); got != 1 {
		t.Fatalf("apply-result requests = %d, want 1", got)
	}
}

func newTestManager(t *testing.T, desired func() map[string]any, applyResultRequests *atomic.Int32) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer node-secret" {
			t.Errorf("Authorization header = %q, want node bearer credential", got)
		}
		var data any = map[string]any{}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agent/desired-state/claim":
			payload := desired()
			if _, ok := payload["nonce"]; !ok {
				payload["nonce"] = "test-delivery"
			}
			if _, ok := payload["generation"]; !ok {
				payload["generation"] = 1
			}
			serverTime := time.Now().UTC()
			data = map[string]any{
				"taskId": "test-task", "claimToken": "test-claim-token", "serverTime": serverTime.Format(time.RFC3339Nano), "claimExpiresAt": serverTime.Add(5 * time.Minute).Format(time.RFC3339Nano), "attempt": 1,
				"desiredState": payload,
			}
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agent/config-apply-result":
			applyResultRequests.Add(1)
		case r.Method == http.MethodPost && (r.URL.Path == "/api/v1/agent/service-health" || r.URL.Path == "/api/v1/agent/heartbeat"):
		default:
			t.Errorf("unexpected Manager request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{"data": data}); err != nil {
			t.Errorf("encode Manager response: %v", err)
		}
	}))
}

func testPollConfig(t *testing.T, managerURL string) config.Config {
	t.Helper()
	cfg := config.Default()
	cfg.ManagerURL = managerURL
	cfg.StateDir = t.TempDir()
	cfg.NodeID = "node-1"
	cfg.NodeCredential = "node-secret"
	cfg.AuthMode = "bearer"
	cfg.AllowApply = true
	cfg.EnableConfigValidation = true
	cfg.EnableDNSProbes = false
	cfg.RequireDNSProbeSuccess = false
	cfg.HealthGateEnabled = true
	cfg.ServiceController = "noop"
	if err := state.Save(cfg.StateDir, state.State{NodeID: "node-1", NodeCredential: "node-secret"}); err != nil {
		t.Fatalf("save initial state: %v", err)
	}
	return cfg
}

func TestRunAgentStopsPromptlyWhenContextIsCanceled(t *testing.T) {
	cfg := config.Default()
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.StateDir = t.TempDir()
	cfg.PollIntervalSeconds = 3600
	cfg.PollRetryMinSeconds = 3600
	cfg.PollRetryMaxSeconds = 3600
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	started := time.Now()
	if err := runAgent(ctx, cfg, nil); err != nil {
		t.Fatalf("runAgent returned error after cancellation: %v", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("runAgent cancellation took %s, want under 1s", elapsed)
	}
}

func TestRunAgentFailsBeforeServingWhenRequiredMTLSMaterialIsMissing(t *testing.T) {
	cfg := config.Default()
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.StateDir = t.TempDir()
	cfg.AuthMode = "mtls"
	cfg.RequireMTLS = true
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	err := runAgent(ctx, cfg, nil)
	if err == nil {
		t.Fatal("runAgent accepted required mTLS without usable node identity material")
	}
	if !strings.Contains(err.Error(), "operational Manager client") || !strings.Contains(err.Error(), "mTLS") {
		t.Fatalf("runAgent error = %v, want operational mTLS configuration failure", err)
	}
	if ctx.Err() != nil {
		t.Fatal("runAgent waited for context cancellation instead of failing startup")
	}
}

func TestCertPathsRejectMalformedStateDirBeforeDefaultMaterial(t *testing.T) {
	cfg := config.Default()
	cfg.StateDir = " \t"

	if _, err := certPathsForExactConfig(cfg); err == nil || !strings.Contains(err.Error(), "stateDir must be an exact absolute path") {
		t.Fatalf("certPathsForExactConfig error = %v, want malformed stateDir rejection", err)
	}
}

func TestRestorePreviousCertificateIdentityRestoresRotatedKey(t *testing.T) {
	paths := mtls.DefaultCertPaths(t.TempDir())
	caCert, caKey, caPEM := newRenewalTestCA(t)

	oldCSR, oldKeyPEM, err := mtls.GenerateKeyAndCSR("node-1", []string{"node-1"}, nil)
	if err != nil {
		t.Fatalf("generate old CSR: %v", err)
	}
	oldCert := issueRenewalTestCertificate(t, caCert, caKey, csrPublicKey(t, oldCSR), 2)
	if err := mtls.StoreCertificatesWithKey(paths, oldCert, caPEM, oldKeyPEM); err != nil {
		t.Fatalf("store old identity: %v", err)
	}
	certPath, err := mtls.CertificatePath(paths)
	if err != nil {
		t.Fatalf("resolve old identity path: %v", err)
	}
	oldInfo, err := mtls.Info(certPath)
	if err != nil {
		t.Fatalf("read old identity: %v", err)
	}

	newCSR, newKeyPEM, err := mtls.GenerateKeyAndCSR("node-1", []string{"node-1"}, nil)
	if err != nil {
		t.Fatalf("generate replacement CSR: %v", err)
	}
	newCert := issueRenewalTestCertificate(t, caCert, caKey, csrPublicKey(t, newCSR), 3)
	if err := mtls.StoreCertificatesWithKey(paths, newCert, caPEM, newKeyPEM); err != nil {
		t.Fatalf("store replacement identity: %v", err)
	}

	if err := restorePreviousCertificateIdentity(paths, oldCert, caPEM, oldKeyPEM, true); err != nil {
		t.Fatalf("restore previous rotated identity: %v", err)
	}
	certPath, err = mtls.CertificatePath(paths)
	if err != nil {
		t.Fatalf("resolve restored identity path: %v", err)
	}
	gotInfo, err := mtls.Info(certPath)
	if err != nil {
		t.Fatalf("read restored identity: %v", err)
	}
	if gotInfo.Fingerprint != oldInfo.Fingerprint {
		t.Fatalf("restored fingerprint=%q, want old fingerprint %q", gotInfo.Fingerprint, oldInfo.Fingerprint)
	}
	if _, err := mtls.ClientTLSConfigRequired(paths); err != nil {
		t.Fatalf("restored certificate/key pair is unusable: %v", err)
	}
}

func TestRenewAgentCertificateRejectsMismatchedNodeIdentityWithoutReplacement(t *testing.T) {
	cfg := config.Default()
	cfg.StateDir = t.TempDir()
	cfg.Hostname = "node-1"
	cfg.AuthMode = "bearer"
	paths := mtls.DefaultCertPaths(cfg.StateDir)
	caCert, caKey, caPEM := newRenewalTestCA(t)
	if err := state.Save(cfg.StateDir, state.State{NodeID: "node-1", NodeCredential: "node-secret"}); err != nil {
		t.Fatalf("save state: %v", err)
	}
	oldCSR, oldKeyPEM, err := mtls.GenerateKeyAndCSR("node-1", []string{"node-1"}, nil)
	if err != nil {
		t.Fatalf("generate old CSR: %v", err)
	}
	oldCert := issueRenewalTestCertificate(t, caCert, caKey, csrPublicKey(t, oldCSR), 2)
	if err := mtls.StoreCertificatesWithKey(paths, oldCert, caPEM, oldKeyPEM); err != nil {
		t.Fatalf("store old identity: %v", err)
	}
	certPath, err := mtls.CertificatePath(paths)
	if err != nil {
		t.Fatalf("resolve old identity path: %v", err)
	}
	oldInfo, err := mtls.Info(certPath)
	if err != nil {
		t.Fatalf("read old identity: %v", err)
	}
	manager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/certificates/renew" {
			t.Errorf("renewal request = %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer node-secret" {
			t.Errorf("authorization header = %q, want bearer node credential", got)
		}
		var request enrollment.CertificateRenewRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode renewal request: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		wrongCert := issueRenewalTestCertificateForIdentity(t, caCert, caKey, csrPublicKey(t, request.CSRPem), 3, "node-other", []string{"node-other"})
		wrongInfo, err := mtls.CertificateInfoFromPEM(wrongCert)
		if err != nil {
			t.Errorf("read wrong certificate metadata: %v", err)
			http.Error(w, "bad certificate", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": enrollment.CertificateRenewResult{
				NodeCertificate:        wrongCert,
				CACertificate:          caPEM,
				CertificateFingerprint: wrongInfo.Fingerprint,
				CertificateExpiresAt:   wrongInfo.NotAfter,
			},
		})
	}))
	defer manager.Close()
	cfg.ManagerURL = manager.URL

	if _, err := renewAgentCertificate(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "certificate identity") {
		t.Fatalf("renewAgentCertificate error = %v, want certificate identity rejection", err)
	}
	gotInfo, err := mtls.Info(certPath)
	if err != nil {
		t.Fatalf("read identity after rejected renewal: %v", err)
	}
	if gotInfo.Fingerprint != oldInfo.Fingerprint {
		t.Fatalf("active fingerprint changed to %q after rejected renewal, want %q", gotInfo.Fingerprint, oldInfo.Fingerprint)
	}
	if _, err := mtls.ClientTLSConfigRequired(paths); err != nil {
		t.Fatalf("retained certificate/key pair is unusable: %v", err)
	}
}

func newRenewalTestCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "HexDNS test CA"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("issue CA certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA certificate: %v", err)
	}
	return cert, key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func csrPublicKey(t *testing.T, csrPEM string) *ecdsa.PublicKey {
	t.Helper()
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil {
		t.Fatal("CSR did not contain a PEM block")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatalf("parse CSR: %v", err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatalf("check CSR signature: %v", err)
	}
	key, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("CSR public key type=%T, want ECDSA", csr.PublicKey)
	}
	return key
}

func issueRenewalTestCertificate(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, publicKey *ecdsa.PublicKey, serial int64) string {
	t.Helper()
	return issueRenewalTestCertificateForIdentity(t, ca, caKey, publicKey, serial, "node-1", []string{"node-1"})
}

func issueRenewalTestCertificateForIdentity(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, publicKey *ecdsa.PublicKey, serial int64, commonName string, dnsNames []string) string {
	t.Helper()
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: serialBigInt(serial),
		Subject:      pkix.Name{CommonName: commonName},
		DNSNames:     dnsNames,
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, publicKey, caKey)
	if err != nil {
		t.Fatalf("issue node certificate: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func serialBigInt(value int64) *big.Int {
	return big.NewInt(value)
}

func buildVersionedAgent(t *testing.T, version string, inject bool) string {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "hexdns-agent")
	args := []string{"build", "-trimpath", "-o", binary}
	if inject {
		args = append(args, "-ldflags", "-X main.buildVersion="+version)
	}
	args = append(args, ".")
	cmd := exec.Command("go", args...)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build Agent: %v\n%s", err, output)
	}
	return binary
}
