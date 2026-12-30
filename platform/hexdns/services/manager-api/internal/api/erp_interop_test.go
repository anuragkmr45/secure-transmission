package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/pki"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/signing"
	"hexdns.local/manager-api/internal/store"
)

// The root interop suite receives the original HTTP bytes, never a re-encoded
// consumer fixture. Public commissioning inputs come from the signer and store.
func TestERPProviderInterop(t *testing.T) {
	const id = "77777777-7777-4777-8777-777777777777"
	const fqdn = "erp.prod.corp.internal."
	const vip = "10.80.0.20"
	now := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	pub := filepath.Join(dir, "snapshot.pub")
	signer, err := signing.New(signing.Config{Enabled: true, DevAutoCreate: true, PrivateKeyFile: filepath.Join(dir, "snapshot.key"), PublicKeyFile: pub})
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := os.ReadFile(pub)
	if err != nil {
		t.Fatal(err)
	}
	seed := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(seed, dns.NewMockProvider(nil), ServerConfig{EnableZoneChangeSets: true})
	srv.snapshotClock = func() time.Time { return now }
	srv.secureTransmissionSnapshotSigner = signer
	peer := &x509.Certificate{Raw: []byte("synthetic-erp-reader")}
	srv.secureTransmissionSnapshotClientCertificateSHA256 = map[string]struct{}{strings.ToLower(pki.FingerprintCertificate(peer)): {}}
	scopes := []string{"hexshield:zone:prod.corp.internal.", "hexshield:environment:prod", "hexshield:site:dc1", "hexshield:application:" + id, "hexshield:fqdn:" + fqdn, "hexshield:record-type:A"}
	writer := addScopedSecureTransmissionToken(t, seed, "erp-writer", append(scopes,
		string(rbac.PermissionHexShieldRead), string(rbac.PermissionHexShieldApplicationRecordsWrite),
		"hexshield:gateway:gateway-a", "hexshield:gateway-value:A:"+vip, "hexshield:max-ttl:60"))
	reader := addScopedSecureTransmissionToken(t, seed, "erp-reader", append(scopes, string(rbac.PermissionSecureTransmissionSnapshotRead)))
	payload := hexShieldApplicationRecordTestPayload(fqdn, "A", []string{vip}, []string{vip}, false, 60)
	payload["applicationId"], payload["applicationGeneration"], payload["gatewayClusterId"] = id, "1", "gateway-a"
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/hexshield/application-records", bytes.NewReader(body))
	req.Header.Set("Idempotency-Key", "erp-interop-publish")
	authorize(req, writer)
	created := httptest.NewRecorder()
	srv.Handler().ServeHTTP(created, req)
	if created.Code != 202 {
		t.Fatalf("publish HTTP %d", created.Code)
	}
	generation := decodeHexShieldResponse(t, created).DesiredGeneration
	desired, err := seed.GetZoneDesiredState(context.Background(), "z2")
	if err != nil {
		t.Fatal(err)
	}
	serial := hexShieldTestSOASerial(t, desired)

	responses := map[string]any{}
	anchors := map[string]string{}
	capture := func(name string) {
		// Commission against a trusted local read, not the response received by the VPN.
		projection, err := seed.GetSecureTransmissionProjection(context.Background(), "hexdns")
		if err != nil || len(projection.Records) != 1 {
			t.Fatal("missing commissioning record")
		}
		row := projection.Records[0]
		record, err := secureTransmissionSnapshotRecord(row.Zone, row.ChangeSet, row.ObservedState)
		if err != nil {
			t.Fatal(err)
		}
		canonical, err := signing.CanonicalJSON(map[string]any{"records": []any{record}, "resolverViews": secureTransmissionResolverViews(row.Zone, row.ChangeSet, row.ObservedState)})
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(canonical)
		anchors[name] = hex.EncodeToString(digest[:])
		req := newSecureTransmissionSnapshotRequest("/api/v1/integrations/secure-transmission/snapshot?after_generation=0&schema_version=1", "0")
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{peer}}
		authorize(req, reader)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		result := rec.Result()
		defer result.Body.Close()
		if result.StatusCode != 200 || result.Header.Get("Cache-Control") != "no-store" || result.Header.Get("Content-Type") != "application/json" || result.Header.Get("Content-Encoding") != "" {
			t.Fatalf("%s: invalid routed snapshot HTTP %d", name, result.StatusCode)
		}
		responses[name] = map[string]any{"status": result.StatusCode, "headers": result.Header, "body": rec.Body.Bytes()}
	}
	capture("pending")
	for idx, name := range []string{"expired", "serialMismatch", "contradictory", "drift", "active", "recovered"} {
		artifact := hexShieldObservedArtifact(t, "z2", "prod.corp.internal.", fqdn, "A", []string{vip}, 60, generation)
		hexShieldSetObservedArtifactSOAGeneration(t, &artifact, serial)
		artifact.ObservationTimestamp = now.Add(time.Duration(idx-6) * time.Second).Format(time.RFC3339)
		artifact.ConvergenceState = "RRSET_CONVERGED"
		artifact.DriftState = "NO_DRIFT"
		switch name {
		case "expired":
			artifact.ObservationTimestamp = now.Add(-121 * time.Second).Format(time.RFC3339)
		case "serialMismatch":
			artifact.SOASerial = "100"
		case "contradictory":
			artifact.Observations[0].CompleteObservedRRSet = []string{"10.80.0.21"}
		case "drift":
			artifact.DriftState = "DRIFT_DETECTED"
		}
		artifact.Observations[0].ObservationTimestamp = artifact.ObservationTimestamp
		_, err := seed.RecordZoneObservedState(context.Background(), "z2", artifact, audit.Event{EventType: "test", Action: "test.observed", ObjectType: "zone", ObjectID: "z2", Result: "success"})
		if err != nil {
			t.Fatal(err)
		}
		capture(name)
	}
	// Exercise actual removal, pending and verified negative projections.
	srv.snapshotClock = func() time.Time { return now.Add(-65 * time.Second) }
	payload["expectedValues"], payload["expectedTtl"] = payload["values"], payload["ttl"]
	delete(payload, "values")
	delete(payload, "ttl")
	body, err = json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	remove := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/hexshield/application-record-removals", bytes.NewReader(body))
	remove.Header.Set("Idempotency-Key", "erp-interop-retire")
	authorize(remove, writer)
	removed := httptest.NewRecorder()
	srv.Handler().ServeHTTP(removed, remove)
	if removed.Code != http.StatusAccepted {
		t.Fatalf("removal HTTP %d", removed.Code)
	}
	srv.snapshotClock = func() time.Time { return now }
	capture("removalPending")
	changes, err := seed.ListIntegrationApplicationRecordChangeSets(context.Background(), "hexdns")
	if err != nil || len(changes) != 2 {
		t.Fatal("missing removal change")
	}
	absence := removedApplicationRecordArtifact(changes[1], now.Add(-time.Second))
	if _, err = seed.RecordZoneObservedState(context.Background(), "z2", absence, audit.Event{EventType: "test", Action: "test.absence", ObjectType: "zone", ObjectID: "z2", Result: "success"}); err != nil {
		t.Fatal(err)
	}
	capture("removed")
	if os.Getenv("ST_ERP_INTEROP") == "1" {
		bundle, err := json.Marshal(map[string]any{"responses": responses, "keyId": signer.Info().ActiveKeyID, "publicKey": string(publicKey), "anchors": anchors})
		if err != nil {
			t.Fatal(err)
		}
		fmt.Println("ERP_PUBLIC_FIXTURE:" + base64.StdEncoding.EncodeToString(bundle))
	}
}
