package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/pki"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/signing"
	"hexdns.local/manager-api/internal/store"
)

func TestSecureTransmissionSnapshotUsesPurposeSignerAndPinnedClientCertificate(t *testing.T) {
	directory := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(directory, "snapshot.key"),
		PublicKeyFile: filepath.Join(directory, "snapshot.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create snapshot signer: %v", err)
	}
	server := &Server{secureTransmissionSnapshotSigner: signer}
	data := map[string]any{"records": []any{map[string]any{"applicationId": "checkout"}}, "resolverViews": []any{}}
	canonical, _ := signing.CanonicalJSON(data)
	digestBytes := sha256.Sum256(canonical)
	digest := hex.EncodeToString(digestBytes[:])
	recorder := httptest.NewRecorder()
	metadata, ok := server.secureTransmissionSnapshotSignature(recorder, httptest.NewRequest(http.MethodGet, "/", nil), data, digest, "2026-08-09T00:00:00.000Z", 1, 1, nil)
	if !ok || metadata["algorithm"] != "Ed25519" || metadata["signature"] == "" || metadata["publicKey"] == "" || metadata["signedAt"] != "2026-08-09T00:00:00.000Z" {
		t.Fatalf("snapshot signature metadata = %#v", metadata)
	}

	certificate := &x509.Certificate{Raw: []byte("secure-transmission-reader-certificate")}
	fingerprint := strings.ToLower(pki.FingerprintCertificate(certificate))
	server.secureTransmissionSnapshotClientCertificateSHA256 = map[string]struct{}{fingerprint: {}}
	missing := httptest.NewRequest(http.MethodGet, "/", nil)
	missingRecorder := httptest.NewRecorder()
	if server.secureTransmissionSnapshotClientCertificateAllowed(missingRecorder, missing) || missingRecorder.Code != http.StatusUnauthorized {
		t.Fatalf("missing pinned client certificate status=%d", missingRecorder.Code)
	}
	allowed := httptest.NewRequest(http.MethodGet, "/", nil)
	allowed.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate}}
	if !server.secureTransmissionSnapshotClientCertificateAllowed(httptest.NewRecorder(), allowed) {
		t.Fatal("pinned Secure Transmission client certificate was rejected")
	}
}

func TestSecureTransmissionSnapshotUsesRawSignedCompleteProjection(t *testing.T) {
	seed := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(seed, dns.NewMockProvider(nil), ServerConfig{EnableZoneChangeSets: true})
	token := addScopedHexShieldToken(t, seed, []string{
		string(rbac.PermissionHexShieldRead),
		string(rbac.PermissionHexShieldApplicationRecordsWrite),
		string(rbac.PermissionSecureTransmissionSnapshotRead),
		"hexshield:zone:prod.corp.internal.",
		"hexshield:environment:prod",
		"hexshield:site:dc1",
		"hexshield:application:checkout",
		"hexshield:fqdn:hexshield-app.prod.corp.internal.",
		"hexshield:record-type:A",
		"hexshield:gateway:gw-prod-edge-1",
		"hexshield:gateway-value:A:10.20.4.11",
		"hexshield:max-ttl:300",
	})
	create := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/hexshield/application-records", bytes.NewBufferString(
		hexShieldApplicationRecordTestBody("hexshield-app.prod.corp.internal.", "A", []string{"10.20.4.11"}, []string{"10.20.4.11"}, false, 300),
	))
	create.Header.Set("Idempotency-Key", "secure-transmission-snapshot-command")
	authorize(create, token)
	createRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createRec, create)
	if createRec.Code != http.StatusAccepted {
		t.Fatalf("HexShield command status=%d body=%s", createRec.Code, createRec.Body.String())
	}
	if got, err := seed.GetIntegrationSourceGeneration(context.Background(), "hexdns"); err != nil || got != 1 {
		t.Fatalf("source generation after command = %d err=%v, want 1", got, err)
	}

	snapshot := newSecureTransmissionSnapshotRequest("/api/v1/integrations/securetransmission/snapshot?after_generation=0&schema_version=1", "0")
	authorize(snapshot, token)
	snapshotRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(snapshotRec, snapshot)
	if snapshotRec.Code != http.StatusOK {
		t.Fatalf("snapshot status=%d body=%s", snapshotRec.Code, snapshotRec.Body.String())
	}
	if snapshotRec.Header().Get("Cache-Control") != "no-store" || snapshotRec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("snapshot safety headers = %#v", snapshotRec.Header())
	}
	if strings.Contains(snapshotRec.Body.String(), `"meta"`) || strings.Contains(snapshotRec.Body.String(), `"errors"`) {
		t.Fatalf("snapshot success must be the raw Secure Transmission envelope, got %s", snapshotRec.Body.String())
	}
	var envelope secureTransmissionSnapshotEnvelope
	if err := json.Unmarshal(snapshotRec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	if envelope.Source != "hexdns" || envelope.SchemaVersion != 1 || envelope.SourceGeneration != 1 || envelope.PayloadDigestSHA256 == "" {
		t.Fatalf("unexpected snapshot envelope: %#v", envelope)
	}
	canonical, err := signing.CanonicalJSON(envelope.Data)
	if err != nil {
		t.Fatalf("canonicalize snapshot data: %v", err)
	}
	sum := sha256.Sum256(canonical)
	if got := hex.EncodeToString(sum[:]); got != envelope.PayloadDigestSHA256 {
		t.Fatalf("payload digest = %s, want %s", envelope.PayloadDigestSHA256, got)
	}
	records, ok := envelope.Data["records"].([]any)
	if !ok || len(records) != 1 {
		t.Fatalf("snapshot records = %#v", envelope.Data["records"])
	}
	record, ok := records[0].(map[string]any)
	if !ok {
		t.Fatalf("snapshot record type = %#v", records[0])
	}
	if record["owner"] != "hexshield-app.prod.corp.internal." ||
		record["sourceApplicationId"] != "checkout" ||
		record["state"] != "desired_state_recorded" ||
		record["removed"] != false {
		t.Fatalf("unexpected snapshot record: %#v", record)
	}

	replay := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/hexshield/application-records", bytes.NewBufferString(
		hexShieldApplicationRecordTestBody("hexshield-app.prod.corp.internal.", "A", []string{"10.20.4.11"}, []string{"10.20.4.11"}, false, 300),
	))
	replay.Header.Set("Idempotency-Key", "secure-transmission-snapshot-command")
	authorize(replay, token)
	replayRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(replayRec, replay)
	if replayRec.Code != http.StatusOK {
		t.Fatalf("HexShield replay status=%d body=%s", replayRec.Code, replayRec.Body.String())
	}
	if got, err := seed.GetIntegrationSourceGeneration(context.Background(), "hexdns"); err != nil || got != 1 {
		t.Fatalf("source generation after replay = %d err=%v, want unchanged 1", got, err)
	}

	readAgain := newSecureTransmissionSnapshotRequest("/api/v1/integrations/secure-transmission/snapshot?after_generation=1&schema_version=1", "1")
	authorize(readAgain, token)
	readAgainRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(readAgainRec, readAgain)
	if readAgainRec.Code != http.StatusOK {
		t.Fatalf("snapshot read-again status=%d body=%s", readAgainRec.Code, readAgainRec.Body.String())
	}
	if got, err := seed.GetIntegrationSourceGeneration(context.Background(), "hexdns"); err != nil || got != 1 {
		t.Fatalf("source generation after read = %d err=%v, want unchanged 1", got, err)
	}

	pendingV2 := newSecureTransmissionSnapshotRequest("/api/v1/integrations/secure-transmission/snapshot?after_generation=1&schema_version=2", "1")
	authorize(pendingV2, token)
	pendingV2Rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(pendingV2Rec, pendingV2)
	if pendingV2Rec.Code != http.StatusConflict || !strings.Contains(pendingV2Rec.Body.String(), "SCHEMA_PENDING_APPROVAL") {
		t.Fatalf("unapproved v2 status=%d body=%s", pendingV2Rec.Code, pendingV2Rec.Body.String())
	}
	directory := t.TempDir()
	v2Signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(directory, "snapshot-v2.key"),
		PublicKeyFile: filepath.Join(directory, "snapshot-v2.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create v2 snapshot signer: %v", err)
	}
	srv.secureTransmissionSnapshotSigner = v2Signer
	srv.secureTransmissionSnapshotV2SecurityApproved = true
	v2Request := newSecureTransmissionSnapshotRequest("/api/v1/integrations/secure-transmission/snapshot?after_generation=1&schema_version=2", "1")
	authorize(v2Request, token)
	v2Recorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(v2Recorder, v2Request)
	if v2Recorder.Code != http.StatusOK {
		t.Fatalf("approved v2 status=%d body=%s", v2Recorder.Code, v2Recorder.Body.String())
	}
	var v2 secureTransmissionSnapshotEnvelope
	if err := json.Unmarshal(v2Recorder.Body.Bytes(), &v2); err != nil {
		t.Fatalf("decode v2 snapshot: %v", err)
	}
	if v2.SchemaVersion != 2 || v2.ProjectionScope == nil || len(v2.ProjectionScope.Zones) != 1 || len(v2.ProjectionScope.ApplicationIDs) != 1 {
		t.Fatalf("v2 projection scope = %#v", v2.ProjectionScope)
	}
	signatureInput, err := secureTransmissionSnapshotV2SignatureInput(v2.SourceGeneration, v2.ObservedAt, v2.PayloadDigestSHA256, v2.ProjectionScope, v2.Data)
	if err != nil {
		t.Fatalf("v2 signature input: %v", err)
	}
	publicKey, err := base64.StdEncoding.DecodeString(v2.Signature["publicKey"].(string))
	if err != nil {
		t.Fatalf("decode v2 public key: %v", err)
	}
	signatureBytes, err := base64.StdEncoding.DecodeString(v2.Signature["signature"].(string))
	if err != nil || !ed25519.Verify(ed25519.PublicKey(publicKey), signatureInput, signatureBytes) {
		t.Fatal("v2 full-envelope signature did not verify")
	}
}

func TestSecureTransmissionSnapshotAuthorizationAndObserverGeneration(t *testing.T) {
	seed := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(seed, dns.NewMockProvider(nil), ServerConfig{EnableZoneChangeSets: true})
	writerToken := addScopedSecureTransmissionToken(t, seed, "secure-transmission-writer", []string{
		string(rbac.PermissionHexShieldRead),
		string(rbac.PermissionHexShieldApplicationRecordsWrite),
		"hexshield:zone:prod.corp.internal.",
		"hexshield:environment:prod",
		"hexshield:site:dc1",
		"hexshield:application:checkout",
		"hexshield:fqdn:hexshield-observed.prod.corp.internal.",
		"hexshield:record-type:A",
		"hexshield:gateway:gw-prod-edge-1",
		"hexshield:gateway-value:A:10.20.4.11",
		"hexshield:max-ttl:300",
	})
	create := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/hexshield/application-records", bytes.NewBufferString(
		hexShieldApplicationRecordTestBody("hexshield-observed.prod.corp.internal.", "A", []string{"10.20.4.11"}, []string{"10.20.4.11"}, false, 300),
	))
	create.Header.Set("Idempotency-Key", "secure-transmission-observed-command")
	authorize(create, writerToken)
	createRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createRec, create)
	if createRec.Code != http.StatusAccepted {
		t.Fatalf("HexShield command status=%d body=%s", createRec.Code, createRec.Body.String())
	}
	response := decodeHexShieldResponse(t, createRec)
	artifact := hexShieldObservedArtifact(t, "z2", "prod.corp.internal.", "hexshield-observed.prod.corp.internal.", "A", []string{"10.20.4.11"}, 300, response.DesiredGeneration)
	desired, err := seed.GetZoneDesiredState(context.Background(), "z2")
	if err != nil {
		t.Fatal(err)
	}
	hexShieldSetObservedArtifactSOAGeneration(t, &artifact, hexShieldTestSOASerial(t, desired))
	if _, err := seed.RecordZoneObservedState(context.Background(), "z2", artifact, audit.Event{EventType: "test", Action: "test.observed", ObjectType: "zone", ObjectID: "z2", Result: "success"}); err != nil {
		t.Fatalf("RecordZoneObservedState: %v", err)
	}
	if got, err := seed.GetIntegrationSourceGeneration(context.Background(), "hexdns"); err != nil || got != 2 {
		t.Fatalf("source generation after observer = %d err=%v, want 2", got, err)
	}

	denied := newSecureTransmissionSnapshotRequest("/api/v1/integrations/securetransmission/snapshot?after_generation=0&schema_version=1", "0")
	authorize(denied, writerToken)
	deniedRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(deniedRec, denied)
	if deniedRec.Code != http.StatusForbidden {
		t.Fatalf("writer without snapshot permission status=%d body=%s", deniedRec.Code, deniedRec.Body.String())
	}
	var providerError map[string]any
	if err := json.Unmarshal(deniedRec.Body.Bytes(), &providerError); err != nil {
		t.Fatalf("decode provider error: %v", err)
	}
	if len(providerError) != 4 || providerError["code"] == "" || providerError["message"] == "" || providerError["requestId"] == "" || providerError["retryable"] != false {
		t.Fatalf("provider error is not the closed contract: %#v", providerError)
	}

	readerToken := addScopedSecureTransmissionToken(t, seed, "secure-transmission-reader", []string{
		string(rbac.PermissionSecureTransmissionSnapshotRead),
		"hexshield:zone:prod.corp.internal.",
		"hexshield:environment:prod",
		"hexshield:site:dc1",
		"hexshield:application:checkout",
		"hexshield:fqdn:hexshield-observed.prod.corp.internal.",
		"hexshield:record-type:A",
	})
	snapshot := newSecureTransmissionSnapshotRequest("/api/v1/integrations/securetransmission/snapshot?after_generation=1&schema_version=1", "1")
	authorize(snapshot, readerToken)
	snapshotRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(snapshotRec, snapshot)
	if snapshotRec.Code != http.StatusOK {
		t.Fatalf("snapshot status=%d body=%s", snapshotRec.Code, snapshotRec.Body.String())
	}
	var envelope secureTransmissionSnapshotEnvelope
	if err := json.Unmarshal(snapshotRec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	records := envelope.Data["records"].([]any)
	record := records[0].(map[string]any)
	if envelope.SourceGeneration != 2 || record["sourceGeneration"] != float64(2) || record["observationTimestamp"] != artifact.ObservationTimestamp ||
		record["state"] != "authoritatively_observed" || record["authoritativeVerificationStatus"] != "observed" {
		t.Fatalf("snapshot did not project observer transition: generation=%d record=%#v", envelope.SourceGeneration, record)
	}
}

func newSecureTransmissionSnapshotRequest(path string, afterGeneration string) *http.Request {
	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("X-Secure-Transmission-Source", "hexdns")
	request.Header.Set("X-Secure-Transmission-After-Generation", afterGeneration)
	return request
}

func addScopedSecureTransmissionToken(t *testing.T, st *store.SeedStore, username string, scopes []string) string {
	t.Helper()
	hash, algorithm, err := auth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("HashPassword returned error: %v", err)
	}
	user, err := st.CreateUser(context.Background(), store.UserCreate{
		Username:          username,
		DisplayName:       username,
		PasswordHash:      hash,
		PasswordAlgorithm: algorithm,
		Status:            "active",
		Roles:             []string{rbac.RolePlatformAdmin},
	}, audit.Event{EventType: "test", Action: "test.user", ObjectType: "user", Result: "success"})
	if err != nil {
		t.Fatalf("CreateUser returned error: %v", err)
	}
	rawToken, tokenHash, prefix, err := auth.NewAPIToken()
	if err != nil {
		t.Fatalf("NewAPIToken returned error: %v", err)
	}
	if _, err := st.CreateAPIToken(context.Background(), store.APITokenCreate{
		TokenHash:   tokenHash,
		TokenPrefix: prefix,
		DisplayName: username,
		OwnerUserID: user.ID,
		Scopes:      scopes,
		ExpiresAt:   ptrTime(time.Now().UTC().Add(time.Hour)),
	}, audit.Event{EventType: "test", Action: "test.token", ObjectType: "api_token", Result: "success"}); err != nil {
		t.Fatalf("CreateAPIToken returned error: %v", err)
	}
	return rawToken
}
