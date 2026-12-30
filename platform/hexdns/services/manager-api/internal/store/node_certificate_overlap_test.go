package store

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/models"
)

const (
	testCertFingerprintActive   = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	testCertFingerprintPrevious = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	testCertFingerprintExpired  = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
	testCertFingerprintDisabled = "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"
	testCertFingerprintValid    = "EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE"
	testCertFingerprintNext     = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
)

func TestSeedCertificateOverlapIsBoundedAndDisabledNodesFailClosed(t *testing.T) {
	now := time.Now().UTC()
	store := &SeedStore{
		nodes: []models.Node{
			{ID: "node-active", Hostname: "active", Status: models.NodeStatusHealthy},
			{ID: "node-disabled", Hostname: "disabled", Status: models.NodeStatusDisabled},
		},
		nodeCertificateOverlaps: []nodeCertificateOverlap{
			{NodeID: "node-active", Fingerprint: testCertFingerprintValid, ValidUntil: now.Add(time.Hour)},
			{NodeID: "node-active", Fingerprint: testCertFingerprintExpired, ValidUntil: now.Add(-time.Second)},
			{NodeID: "node-disabled", Fingerprint: testCertFingerprintDisabled, ValidUntil: now.Add(time.Hour)},
		},
	}

	if node, err := store.GetNodeByCertificateFingerprint(context.Background(), testCertFingerprintValid); err != nil || node.ID != "node-active" {
		t.Fatalf("valid overlap lookup node=%#v err=%v", node, err)
	}
	for _, fingerprint := range []string{testCertFingerprintExpired, testCertFingerprintDisabled} {
		if _, err := store.GetNodeByCertificateFingerprint(context.Background(), fingerprint); err != ErrNotFound {
			t.Fatalf("fingerprint %q error=%v, want ErrNotFound", fingerprint, err)
		}
	}
}

func TestSeedExpiredOrMalformedActiveCertificateFailsClosed(t *testing.T) {
	now := time.Now().UTC()
	store := &SeedStore{
		nodes: []models.Node{
			{ID: "node-expired", Hostname: "expired", Status: models.NodeStatusHealthy, CertFingerprint: testCertFingerprintExpired, CertExpiresAt: now.Add(-time.Minute).Format(time.RFC3339Nano)},
			{ID: "node-malformed", Hostname: "malformed", Status: models.NodeStatusHealthy, CertFingerprint: testCertFingerprintDisabled, CertExpiresAt: "not-a-timestamp"},
			{ID: "node-offset", Hostname: "offset", Status: models.NodeStatusHealthy, CertFingerprint: testCertFingerprintPrevious, CertExpiresAt: now.Add(time.Minute).In(time.FixedZone("offset", 5*60*60+30*60)).Format(time.RFC3339Nano)},
			{ID: "node-padded", Hostname: "padded", Status: models.NodeStatusHealthy, CertFingerprint: testCertFingerprintActive, CertExpiresAt: now.Add(time.Minute).Truncate(time.Second).Format("2006-01-02T15:04:05.000Z")},
			{ID: "node-valid", Hostname: "valid", Status: models.NodeStatusHealthy, CertFingerprint: testCertFingerprintValid, CertExpiresAt: now.Add(time.Minute).Format(time.RFC3339Nano)},
		},
	}
	for _, fingerprint := range []string{testCertFingerprintExpired, testCertFingerprintDisabled, testCertFingerprintPrevious, testCertFingerprintActive} {
		if _, err := store.GetNodeByCertificateFingerprint(context.Background(), fingerprint); err != ErrNotFound {
			t.Fatalf("fingerprint %q error=%v, want ErrNotFound", fingerprint, err)
		}
	}
	if node, err := store.GetNodeByCertificateFingerprint(context.Background(), testCertFingerprintValid); err != nil || node.ID != "node-valid" {
		t.Fatalf("valid certificate lookup node=%#v err=%v", node, err)
	}
}

func TestSeedCertificateLookupRejectsMalformedFingerprintAliases(t *testing.T) {
	now := time.Now().UTC()
	store := &SeedStore{
		nodes: []models.Node{
			{ID: "node-active", Hostname: "active", Status: models.NodeStatusHealthy, CertFingerprint: testCertFingerprintActive, CertExpiresAt: now.Add(time.Hour).Format(time.RFC3339Nano)},
			{ID: "node-overlap", Hostname: "overlap", Status: models.NodeStatusHealthy},
		},
		nodeCertificateOverlaps: []nodeCertificateOverlap{
			{NodeID: "node-overlap", Fingerprint: testCertFingerprintPrevious, ValidUntil: now.Add(time.Hour)},
		},
	}

	for _, tc := range []struct {
		name        string
		fingerprint string
	}{
		{name: "active padded", fingerprint: testCertFingerprintActive + " "},
		{name: "active lowercase", fingerprint: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{name: "overlap padded", fingerprint: testCertFingerprintPrevious + " "},
		{name: "overlap lowercase", fingerprint: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
		{name: "replacement rune", fingerprint: testCertFingerprintPrevious[:63] + "\ufffd"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := store.GetNodeByCertificateFingerprint(context.Background(), tc.fingerprint); err != ErrNotFound {
				t.Fatalf("malformed fingerprint lookup error=%v, want ErrNotFound", err)
			}
		})
	}
}

func TestSeedCertificateLookupRequiresCanonicalStoredFingerprint(t *testing.T) {
	now := time.Now().UTC()
	store := &SeedStore{
		nodes: []models.Node{
			{ID: "node-active", Hostname: "active", Status: models.NodeStatusHealthy, CertFingerprint: strings.ToLower(testCertFingerprintActive), CertExpiresAt: now.Add(time.Hour).Format(time.RFC3339Nano)},
			{ID: "node-overlap", Hostname: "overlap", Status: models.NodeStatusHealthy},
		},
		nodeCertificateOverlaps: []nodeCertificateOverlap{
			{NodeID: "node-overlap", Fingerprint: strings.ToLower(testCertFingerprintPrevious), ValidUntil: now.Add(time.Hour)},
		},
	}

	for _, fingerprint := range []string{testCertFingerprintActive, testCertFingerprintPrevious} {
		if _, err := store.GetNodeByCertificateFingerprint(context.Background(), fingerprint); err != ErrNotFound {
			t.Fatalf("canonical lookup against non-canonical stored fingerprint error=%v, want ErrNotFound", err)
		}
	}
}

func TestSeedCertificateUpdateRejectsMalformedFingerprintAliases(t *testing.T) {
	now := time.Now().UTC()
	expiresAt := now.Add(time.Hour)
	overlapUntil := now.Add(15 * time.Minute)
	for _, tc := range []struct {
		name        string
		fingerprint string
	}{
		{name: "padded", fingerprint: testCertFingerprintNext + " "},
		{name: "lowercase", fingerprint: strings.ToLower(testCertFingerprintNext)},
		{name: "replacement rune", fingerprint: testCertFingerprintNext[:63] + "\ufffd"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &SeedStore{
				nodes: []models.Node{{ID: "node-active", Hostname: "active", Status: models.NodeStatusHealthy, CertFingerprint: testCertFingerprintActive, CertExpiresAt: expiresAt.Format(time.RFC3339Nano)}},
			}
			if _, err := store.UpdateNodeCertificate(context.Background(), "node-active", NodeCertificateUpdate{
				Fingerprint:  tc.fingerprint,
				Subject:      "CN=active",
				ExpiresAt:    &expiresAt,
				OverlapUntil: &overlapUntil,
			}, audit.Event{Action: "node.certificate.renewed"}); err != ErrConflict {
				t.Fatalf("malformed certificate update error=%v, want ErrConflict", err)
			}
			node, err := store.GetNode(context.Background(), "node-active")
			if err != nil {
				t.Fatalf("read node: %v", err)
			}
			if node.CertFingerprint != testCertFingerprintActive {
				t.Fatalf("malformed certificate update changed active fingerprint to %q", node.CertFingerprint)
			}
			if len(store.nodeCertificateOverlaps) != 0 {
				t.Fatalf("malformed certificate update retained overlap: %#v", store.nodeCertificateOverlaps)
			}
			if events := store.AuditEvents(); len(events) != 0 {
				t.Fatalf("malformed certificate update recorded audit events: %#v", events)
			}
		})
	}
}

func TestSeedCertificateOverlapCleanupRunsDuringRenewal(t *testing.T) {
	now := time.Now().UTC()
	revokedAt := now.Add(-time.Minute)
	store := &SeedStore{
		nodes: []models.Node{{ID: "node-active", Hostname: "active", Status: models.NodeStatusHealthy, CertFingerprint: testCertFingerprintActive}},
		nodeCertificateOverlaps: []nodeCertificateOverlap{
			{NodeID: "node-active", Fingerprint: testCertFingerprintExpired, ValidUntil: now.Add(-time.Second)},
			{NodeID: "node-active", Fingerprint: testCertFingerprintValid, ValidUntil: now.Add(time.Hour), RevokedAt: &revokedAt},
			{NodeID: "node-other", Fingerprint: testCertFingerprintDisabled, ValidUntil: now.Add(-time.Second)},
			{NodeID: "node-active", Fingerprint: testCertFingerprintPrevious, ValidUntil: now.Add(time.Hour)},
		},
	}

	expiresAt := now.Add(time.Hour)
	overlapUntil := now.Add(15 * time.Minute)
	if _, err := store.UpdateNodeCertificate(context.Background(), "node-active", NodeCertificateUpdate{
		Fingerprint:  testCertFingerprintNext,
		Subject:      "CN=active",
		ExpiresAt:    &expiresAt,
		OverlapUntil: &overlapUntil,
	}, audit.Event{}); err != nil {
		t.Fatalf("renew certificate: %v", err)
	}
	if len(store.nodeCertificateOverlaps) != 3 {
		t.Fatalf("overlap rows=%d, want other-node row, active prior overlap and newly retained current fingerprint", len(store.nodeCertificateOverlaps))
	}
	for _, overlap := range store.nodeCertificateOverlaps {
		if overlap.Fingerprint == testCertFingerprintExpired {
			t.Fatal("expired certificate overlap was retained")
		}
		if overlap.Fingerprint == testCertFingerprintValid {
			t.Fatal("revoked certificate overlap was retained")
		}
	}
}

func TestSeedCertificateOverlapCleanupPurgesOnlyExpiredRows(t *testing.T) {
	now := time.Now().UTC()
	store := &SeedStore{
		nodeCertificateOverlaps: []nodeCertificateOverlap{
			{NodeID: "node-expired", Fingerprint: "EXPIRED", ValidUntil: now.Add(-time.Second)},
			{NodeID: "node-active", Fingerprint: "ACTIVE", ValidUntil: now.Add(time.Hour)},
		},
	}

	purged, err := store.PurgeExpiredNodeCertificateOverlaps(context.Background())
	if err != nil {
		t.Fatalf("purge overlaps: %v", err)
	}
	if purged != 1 || len(store.nodeCertificateOverlaps) != 1 {
		t.Fatalf("purged=%d rows=%d, want one expired row removed", purged, len(store.nodeCertificateOverlaps))
	}
	if store.nodeCertificateOverlaps[0].Fingerprint != "ACTIVE" {
		t.Fatalf("active overlap was not retained: %#v", store.nodeCertificateOverlaps)
	}
}

func TestSeedCertificateOverlapCanBeRevokedWithoutChangingActiveIdentity(t *testing.T) {
	now := time.Now().UTC()
	const currentFingerprint = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	const previousFingerprint = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	store := &SeedStore{
		nodes:                   []models.Node{{ID: "node-active", Hostname: "active", Status: models.NodeStatusHealthy, CertFingerprint: currentFingerprint}},
		nodeCertificateOverlaps: []nodeCertificateOverlap{{NodeID: "node-active", Fingerprint: previousFingerprint, ValidUntil: now.Add(time.Hour)}},
	}

	node, err := store.RevokeNodeCertificateOverlap(context.Background(), "node-active", previousFingerprint, audit.Event{Action: "node.certificate.overlap_revoked"})
	if err != nil {
		t.Fatalf("revoke overlap: %v", err)
	}
	if node.CertFingerprint != currentFingerprint {
		t.Fatalf("active fingerprint changed to %q", node.CertFingerprint)
	}
	if _, err := store.GetNodeByCertificateFingerprint(context.Background(), previousFingerprint); err != ErrNotFound {
		t.Fatalf("revoked overlap lookup error=%v, want ErrNotFound", err)
	}
	if store.nodeCertificateOverlaps[0].RevokedAt == nil {
		t.Fatal("revocation timestamp was not recorded")
	}
	audits := store.AuditEvents()
	if len(audits) != 1 {
		t.Fatalf("revocation audit count=%d want 1", len(audits))
	}
	auditBytes, err := json.Marshal(audits[0])
	if err != nil {
		t.Fatalf("marshal audit: %v", err)
	}
	auditJSON := string(auditBytes)
	if strings.Contains(auditJSON, previousFingerprint) {
		t.Fatalf("revocation audit exposed full fingerprint: %s", auditJSON)
	}
	if !strings.Contains(auditJSON, previousFingerprint[:12]) {
		t.Fatalf("revocation audit omitted bounded fingerprint prefix: %s", auditJSON)
	}
	if _, err := store.RevokeNodeCertificateOverlap(context.Background(), "node-active", currentFingerprint, audit.Event{}); err != ErrConflict {
		t.Fatalf("active fingerprint revoke error=%v, want ErrConflict", err)
	}
}

func TestSeedCertificateOverlapRevocationRejectsMalformedFingerprintAliases(t *testing.T) {
	now := time.Now().UTC()
	const currentFingerprint = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	const previousFingerprint = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	for _, tc := range []struct {
		name        string
		fingerprint string
	}{
		{name: "padded", fingerprint: previousFingerprint + " "},
		{name: "lowercase", fingerprint: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
		{name: "replacement rune", fingerprint: previousFingerprint[:63] + "\ufffd"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &SeedStore{
				nodes:                   []models.Node{{ID: "node-active", Hostname: "active", Status: models.NodeStatusHealthy, CertFingerprint: currentFingerprint}},
				nodeCertificateOverlaps: []nodeCertificateOverlap{{NodeID: "node-active", Fingerprint: previousFingerprint, ValidUntil: now.Add(time.Hour)}},
			}
			if _, err := store.RevokeNodeCertificateOverlap(context.Background(), "node-active", tc.fingerprint, audit.Event{Action: "node.certificate.overlap_revoked"}); err != ErrConflict {
				t.Fatalf("malformed fingerprint revoke error=%v, want ErrConflict", err)
			}
			if store.nodeCertificateOverlaps[0].RevokedAt != nil {
				t.Fatalf("malformed fingerprint revoked overlap: %#v", store.nodeCertificateOverlaps[0])
			}
			if events := store.AuditEvents(); len(events) != 0 {
				t.Fatalf("malformed fingerprint recorded audit events: %#v", events)
			}
		})
	}
}

func TestSeedHeartbeatTelemetryCannotChangeActiveCertificateIdentity(t *testing.T) {
	store := &SeedStore{
		nodes: []models.Node{{ID: "node-active", Hostname: "active", Status: models.NodeStatusHealthy, CertFingerprint: "CURRENT", CertExpiresAt: "2026-08-01T00:00:00Z"}},
	}
	if _, err := store.RecordNodeHeartbeat(context.Background(), "node-active", models.NodeHeartbeat{
		AgentVersion:    "telemetry",
		CertFingerprint: "ATTACKER",
		CertExpiresAt:   "2036-08-01T00:00:00Z",
	}, audit.Event{Action: "node.heartbeat"}); err != nil {
		t.Fatalf("record heartbeat: %v", err)
	}
	node, err := store.GetNode(context.Background(), "node-active")
	if err != nil {
		t.Fatalf("read node: %v", err)
	}
	if node.CertFingerprint != "CURRENT" || node.CertExpiresAt != "2026-08-01T00:00:00Z" {
		t.Fatalf("heartbeat rewrote active certificate metadata: fingerprint=%q expires=%q", node.CertFingerprint, node.CertExpiresAt)
	}
	if len(store.nodeHeartbeats) != 1 || store.nodeHeartbeats[0].CertFingerprint != "ATTACKER" {
		t.Fatalf("heartbeat telemetry was not retained separately: %#v", store.nodeHeartbeats)
	}
}
