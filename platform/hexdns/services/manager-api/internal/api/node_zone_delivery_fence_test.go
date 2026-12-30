package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/signing"
	"hexdns.local/manager-api/internal/store"
)

func TestDesiredStateZoneDeliveryFencesAreManagedSignedExpiringAndMonotonic(t *testing.T) {
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	st := store.NewSeedStore()
	managed := makeAPISeedZoneManagedForDeliveryFence(t, st, "z2")
	adminToken := addAuthenticatedUser(t, st, "zone-fence-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
		DesiredStateSigner: signer, DesiredStateExpiryEnforced: true, DesiredStateMaxAge: 5 * time.Minute,
		EnableAgentZoneRecordSets: true, RequireAgentZoneDeliveryFences: true,
	})

	desired := setZoneDeliveryFenceDesiredState(t, srv, adminToken, "node-dc1-auth1", "zone-fence-v1", "zone-fence-request-v1", `{
		"configVersion":"zone-fence-v1",
		"roles":["auth-primary"],
		"internalZones":["prod.corp.internal."],
		"zoneIds":["z2"],
		"strictAirgap":true
	}`)
	if len(desired.ZoneDeliveryFences) != 1 || desired.Signature == nil {
		t.Fatalf("signed zone delivery fence is missing: %#v", desired)
	}
	if desired.Signature.SignedAt != desired.IssuedAt {
		t.Fatalf("signature signedAt = %q, want issuedAt %q", desired.Signature.SignedAt, desired.IssuedAt)
	}
	fence := desired.ZoneDeliveryFences[0]
	if len(desired.ZoneEpochs) != 1 || desired.ZoneEpochs[0].ZoneID != fence.ZoneID ||
		desired.ZoneEpochs[0].ZoneName != fence.ZoneName ||
		desired.ZoneEpochs[0].ZoneGeneration != fence.ZoneGeneration ||
		desired.ZoneEpochs[0].ZoneEpoch != fence.ZoneEpoch {
		t.Fatalf("top-level zone epochs do not bind the signed fence: epochs=%#v fence=%#v", desired.ZoneEpochs, fence)
	}
	if len(desired.RecoveryEpochs) != 1 || desired.RecoveryEpochs[0].ZoneID != fence.ZoneID ||
		desired.RecoveryEpochs[0].ZoneName != fence.ZoneName ||
		desired.RecoveryEpochs[0].ZoneGeneration != fence.ZoneGeneration ||
		desired.RecoveryEpochs[0].RecoveryEpoch != fence.RecoveryEpoch {
		t.Fatalf("top-level recovery epochs do not bind the signed fence: epochs=%#v fence=%#v", desired.RecoveryEpochs, fence)
	}
	if len(desired.FencingTokens) != 1 || desired.FencingTokens[0].ZoneID != fence.ZoneID ||
		desired.FencingTokens[0].ZoneName != fence.ZoneName ||
		desired.FencingTokens[0].ZoneGeneration != fence.ZoneGeneration ||
		desired.FencingTokens[0].FencingToken != fence.FencingToken {
		t.Fatalf("top-level fencing tokens do not bind the signed fence: tokens=%#v fence=%#v", desired.FencingTokens, fence)
	}
	if len(desired.ZoneRecordSets) != 1 || desired.ZoneRecordSets[0].ZoneID != managed.ZoneID ||
		desired.ZoneRecordSets[0].ZoneName != managed.ZoneName ||
		desired.ZoneRecordSets[0].ZoneGeneration != managed.ZoneGeneration ||
		desired.ZoneRecordSets[0].DesiredZoneHash != managed.DesiredZoneHash {
		t.Fatalf("zone record sets do not bind managed desired state: zoneRecordSets=%#v managed=%#v", desired.ZoneRecordSets, managed)
	}
	if len(desired.ZoneDigests) != 1 || desired.ZoneDigests[0].ZoneID != desired.ZoneRecordSets[0].ZoneID ||
		desired.ZoneDigests[0].ZoneName != desired.ZoneRecordSets[0].ZoneName ||
		desired.ZoneDigests[0].ZoneGeneration != desired.ZoneRecordSets[0].ZoneGeneration ||
		desired.ZoneDigests[0].DesiredZoneHash != desired.ZoneRecordSets[0].DesiredZoneHash {
		t.Fatalf("top-level zone digests do not bind zone record sets: digests=%#v zoneRecordSets=%#v", desired.ZoneDigests, desired.ZoneRecordSets)
	}
	if len(desired.RecordSetDigests) != len(desired.ZoneRecordSets[0].RecordSets) {
		t.Fatalf("record-set digest count = %d, want %d", len(desired.RecordSetDigests), len(desired.ZoneRecordSets[0].RecordSets))
	}
	for index, recordSet := range desired.ZoneRecordSets[0].RecordSets {
		digest := desired.RecordSetDigests[index]
		if digest.ZoneID != desired.ZoneRecordSets[0].ZoneID || digest.ZoneName != desired.ZoneRecordSets[0].ZoneName ||
			digest.ZoneGeneration != desired.ZoneRecordSets[0].ZoneGeneration || digest.Name != recordSet.Name ||
			digest.Type != recordSet.Type || digest.RecordSetHash != recordSet.RecordSetHash ||
			digest.DesiredZoneHash != desired.ZoneRecordSets[0].DesiredZoneHash {
			t.Fatalf("record-set digest does not bind record set: digest=%#v recordSet=%#v zone=%#v", digest, recordSet, desired.ZoneRecordSets[0])
		}
	}
	if fence.ZoneID != managed.ZoneID || fence.ZoneName != managed.ZoneName ||
		fence.ZoneGeneration != managed.ZoneGeneration || fence.DesiredZoneHash != managed.DesiredZoneHash ||
		fence.ZoneEpoch != 1 || fence.RecoveryEpoch != 1 || fence.FencingToken != 1 ||
		fence.NotBefore != desired.IssuedAt || fence.ExpiresAt != desired.ExpiresAt {
		t.Fatalf("zone delivery fence does not bind the managed desired state and envelope: %#v", fence)
	}
	verifyZoneDeliveryFenceSignature(t, desired)

	claim, err := st.ClaimNodeDesiredStateDelivery(context.Background(), "node-dc1-auth1", time.Now().UTC().Add(time.Second), time.Minute, audit.Event{})
	if err != nil || len(claim.DesiredState.ZoneDeliveryFences) != 1 || claim.DesiredState.ZoneDeliveryFences[0] != fence ||
		len(claim.DesiredState.ZoneEpochs) != 1 || claim.DesiredState.ZoneEpochs[0] != desired.ZoneEpochs[0] ||
		len(claim.DesiredState.RecoveryEpochs) != 1 || claim.DesiredState.RecoveryEpochs[0] != desired.RecoveryEpochs[0] ||
		len(claim.DesiredState.FencingTokens) != 1 || claim.DesiredState.FencingTokens[0] != desired.FencingTokens[0] ||
		len(claim.DesiredState.ZoneDigests) != 1 || claim.DesiredState.ZoneDigests[0] != desired.ZoneDigests[0] ||
		len(claim.DesiredState.RecordSetDigests) != len(desired.RecordSetDigests) || claim.DesiredState.RecordSetDigests[0] != desired.RecordSetDigests[0] {
		t.Fatalf("immutable delivery lost zone fence or digest binding: claim=%#v error=%v", claim, err)
	}

	second := setZoneDeliveryFenceDesiredState(t, srv, adminToken, "node-dc1-auth1", "zone-fence-v2", "zone-fence-request-v2", `{
		"configVersion":"zone-fence-v2",
		"roles":["auth-primary"],
		"internalZones":["prod.corp.internal."],
		"zoneIds":["z2"],
		"strictAirgap":true
	}`)
	if len(second.ZoneDeliveryFences) != 1 || second.ZoneDeliveryFences[0].FencingToken != 2 {
		t.Fatalf("second zone delivery fence did not advance exactly once: %#v", second.ZoneDeliveryFences)
	}
	verifyZoneDeliveryFenceSignature(t, second)

	invalidCases := []struct {
		name       string
		nodeID     string
		body       string
		wantStatus int
		wantCode   string
	}{
		{
			name: "unmanaged zone", nodeID: "node-dc1-auth1", wantStatus: http.StatusConflict, wantCode: "NODE_ZONE_DELIVERY_FENCE_STALE",
			body: `{"configVersion":"zone-fence-unmanaged","roles":["auth-primary"],"internalZones":["corp.internal."],"zoneIds":["z1"]}`,
		},
		{
			name: "node lacks primary role", nodeID: "node-dc1-resolver", wantStatus: http.StatusConflict, wantCode: "NODE_ZONE_DELIVERY_FENCE_NODE_ROLE",
			body: `{"configVersion":"zone-fence-resolver","roles":["auth-primary"],"internalZones":["prod.corp.internal."],"zoneIds":["z2"]}`,
		},
		{
			name: "desired state lacks primary role", nodeID: "node-dc1-auth1", wantStatus: http.StatusBadRequest, wantCode: "NODE_ZONE_DELIVERY_FENCE_ROLE_REQUIRED",
			body: `{"configVersion":"zone-fence-role-missing","roles":["resolver"],"internalZones":["prod.corp.internal."],"zoneIds":["z2"]}`,
		},
		{
			name: "zone absent from internal scope", nodeID: "node-dc1-auth1", wantStatus: http.StatusBadRequest, wantCode: "NODE_ZONE_DELIVERY_FENCE_SCOPE_INVALID",
			body: `{"configVersion":"zone-fence-scope-missing","roles":["auth-primary"],"internalZones":["other.internal."],"zoneIds":["z2"]}`,
		},
		{
			name: "duplicate zone identity", nodeID: "node-dc1-auth1", wantStatus: http.StatusBadRequest, wantCode: "NODE_ZONE_DELIVERY_FENCE_ZONES_INVALID",
			body: `{"configVersion":"zone-fence-duplicate","roles":["auth-primary"],"internalZones":["prod.corp.internal."],"zoneIds":["z2","z2"]}`,
		},
	}
	for index, test := range invalidCases {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+test.nodeID+"/desired-state", bytes.NewBufferString(test.body))
			req.Header.Set("Idempotency-Key", "zone-fence-negative-"+string(rune('a'+index)))
			authorize(req, adminToken)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != test.wantStatus || responseErrorCode(t, rec) != test.wantCode {
				t.Fatalf("status/code = %d/%s, want %d/%s body=%s", rec.Code, responseErrorCode(t, rec), test.wantStatus, test.wantCode, rec.Body.String())
			}
		})
	}
}

func TestRequiredZoneDeliveryFencesAreDerivedForAuthPrimaryDesiredState(t *testing.T) {
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	st := store.NewSeedStore()
	managed := makeAPISeedZoneManagedForDeliveryFence(t, st, "z2")
	adminToken := addAuthenticatedUser(t, st, "required-zone-fence-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
		DesiredStateSigner: signer, DesiredStateExpiryEnforced: true, DesiredStateMaxAge: 5 * time.Minute,
		RequireAgentZoneDeliveryFences: true,
	})

	desired := setZoneDeliveryFenceDesiredState(t, srv, adminToken, "node-dc1-auth1", "zone-fence-derived-v1", "zone-fence-derived-request-v1", `{
		"configVersion":"zone-fence-derived-v1",
		"roles":["auth-primary"],
		"internalZones":["prod.corp.internal."],
		"strictAirgap":true
	}`)
	if len(desired.ZoneDeliveryFences) != 1 || desired.ZoneDeliveryFences[0].ZoneID != managed.ZoneID {
		t.Fatalf("required zone fence was not derived from managed zone scope: %#v", desired.ZoneDeliveryFences)
	}
	if desired.Signature == nil {
		t.Fatal("derived zone fence desired state was not signed")
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/node-dc1-auth1/desired-state", bytes.NewBufferString(`{
		"configVersion":"zone-fence-config-only",
		"roles":["auth-primary"],
		"strictAirgap":true
	}`))
	req.Header.Set("Idempotency-Key", "zone-fence-config-only-request")
	authorize(req, adminToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != "NODE_ZONE_DELIVERY_FENCE_SCOPE_REQUIRED" {
		t.Fatalf("config-only required fence status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	retained, err := st.GetNodeDesiredState(req.Context(), "node-dc1-auth1")
	if err != nil {
		t.Fatalf("get retained desired state: %v", err)
	}
	if retained.ConfigVersion == "zone-fence-config-only" {
		t.Fatalf("rejected config-only desired state was persisted: %#v", retained)
	}
}

func TestDesiredStateZoneDeliveryFenceIssuanceFailsClosedWithoutSecurityPolicy(t *testing.T) {
	st := store.NewSeedStore()
	makeAPISeedZoneManagedForDeliveryFence(t, st, "z2")
	adminToken := addAuthenticatedUser(t, st, "zone-fence-policy-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/node-dc1-auth1/desired-state", bytes.NewBufferString(`{
		"configVersion":"zone-fence-policy-missing",
		"roles":["auth-primary"],
		"internalZones":["prod.corp.internal."],
		"zoneIds":["z2"]
	}`))
	req.Header.Set("Idempotency-Key", "zone-fence-policy-missing")
	authorize(req, adminToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != "NODE_ZONE_DELIVERY_FENCE_SECURITY_REQUIRED" {
		t.Fatalf("missing security policy status=%d body=%s", rec.Code, rec.Body.String())
	}
	retained, err := st.GetNodeDesiredState(req.Context(), "node-dc1-auth1")
	if err != nil || retained.Generation != 0 || len(retained.ZoneDeliveryFences) != 0 {
		t.Fatalf("rejected fence issuance changed desired state: desired=%#v error=%v", retained, err)
	}
}

func TestDesiredStateZoneDeliveryFenceFinalCommitRaceReturnsSpecificConflict(t *testing.T) {
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	seed := store.NewSeedStore()
	makeAPISeedZoneManagedForDeliveryFence(t, seed, "z2")
	adminToken := addAuthenticatedUser(t, seed, "zone-fence-race-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(zoneFenceStaleOnSetStore{Store: seed}, dns.NewMockProvider(nil), ServerConfig{
		DesiredStateSigner: signer, DesiredStateExpiryEnforced: true, DesiredStateMaxAge: 5 * time.Minute,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/node-dc1-auth1/desired-state", bytes.NewBufferString(`{
		"configVersion":"zone-fence-final-race",
		"roles":["auth-primary"],
		"internalZones":["prod.corp.internal."],
		"zoneIds":["z2"]
	}`))
	req.Header.Set("Idempotency-Key", "zone-fence-final-race")
	authorize(req, adminToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != "NODE_ZONE_DELIVERY_FENCE_STALE" {
		t.Fatalf("final commit race status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	retained, err := seed.GetNodeDesiredState(req.Context(), "node-dc1-auth1")
	if err != nil || retained.Generation != 0 || len(retained.ZoneDeliveryFences) != 0 {
		t.Fatalf("final commit race changed desired state: desired=%#v error=%v", retained, err)
	}
}

type zoneFenceStaleOnSetStore struct {
	store.Store
}

func (zoneFenceStaleOnSetStore) SetNodeDesiredState(context.Context, string, store.NodeDesiredStateSet, audit.Event) (models.NodeDesiredState, error) {
	return models.NodeDesiredState{}, errors.Join(store.ErrConflict, store.ErrZoneDeliveryFenceStale)
}

func makeAPISeedZoneManagedForDeliveryFence(t *testing.T, st *store.SeedStore, zoneID string) models.ZoneDesiredState {
	t.Helper()
	baseline, err := st.GetZoneDesiredState(context.Background(), zoneID)
	if err != nil {
		t.Fatalf("get zone desired state: %v", err)
	}
	result, err := st.ApplyZoneChangeSet(context.Background(), zoneID, store.ZoneChangeSetApply{
		SchemaVersion: models.ZoneChangeSetSchemaVersion, CanonicalizerVersion: dns.CanonicalizerVersion,
		ExpectedZoneGeneration: baseline.ZoneGeneration, ExpectedDesiredZoneHash: baseline.DesiredZoneHash,
		Operations: []models.ZoneChangeSetOperation{{
			Action: models.ZoneChangeSetReplace, Name: "_delivery-fence", Type: models.RecordTypeTXT,
			TTL: 60, Values: []string{"managed"},
		}},
		IdempotencyKey: "api-zone-delivery-fence", RequestHash: strings.Repeat("a", 64),
	}, audit.Event{})
	if err != nil {
		t.Fatalf("manage zone for delivery-fence test: %v", err)
	}
	return result.ZoneDesiredState
}

func setZoneDeliveryFenceDesiredState(t *testing.T, srv *Server, token string, nodeID string, version string, idempotencyKey string, body string) models.NodeDesiredState {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+nodeID+"/desired-state", bytes.NewBufferString(body))
	req.Header.Set("Idempotency-Key", idempotencyKey)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("set %s desired state status=%d body=%s", version, rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.NodeDesiredState `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode %s desired state: %v", version, err)
	}
	return envelope.Data
}

func verifyZoneDeliveryFenceSignature(t *testing.T, desired models.NodeDesiredState) {
	t.Helper()
	if desired.Signature == nil {
		t.Fatal("desired state has no signature")
	}
	if desired.SigningKeyID == "" || desired.SigningKeyID != desired.Signature.KeyID {
		t.Fatalf("desired state signingKeyId = %q, signature keyId = %q", desired.SigningKeyID, desired.Signature.KeyID)
	}
	if desired.SchemaVersion != models.NodeDesiredStateSchemaVersion {
		t.Fatalf("desired state schemaVersion = %q, want %q", desired.SchemaVersion, models.NodeDesiredStateSchemaVersion)
	}
	if desired.ContractVersion != models.NodeDesiredStateContractVersion {
		t.Fatalf("desired state contractVersion = %q, want %q", desired.ContractVersion, models.NodeDesiredStateContractVersion)
	}
	rawPublicKey, err := base64.StdEncoding.DecodeString(desired.Signature.PublicKey)
	if err != nil {
		t.Fatalf("decode signing public key: %v", err)
	}
	metadata := signing.Metadata{
		Algorithm: desired.Signature.Algorithm, KeyID: desired.Signature.KeyID,
		Signature: desired.Signature.Signature, PayloadHash: desired.Signature.PayloadHash,
		SignedAt: desired.Signature.SignedAt, PublicKey: desired.Signature.PublicKey,
	}
	draft := desired
	draft.Signature = nil
	draft.PayloadHash = ""
	draft.ID, draft.CreatedBy, draft.CreatedAt, draft.UpdatedAt = "", "", "", ""
	if err := signing.Verify(draft, metadata, ed25519.PublicKey(rawPublicKey)); err != nil {
		t.Fatalf("verify zone delivery fence signature: %v", err)
	}
	draft.ZoneDeliveryFences = append([]models.DesiredStateZoneDeliveryFence(nil), draft.ZoneDeliveryFences...)
	draft.ZoneDeliveryFences[0].FencingToken++
	if err := signing.Verify(draft, metadata, ed25519.PublicKey(rawPublicKey)); err == nil {
		t.Fatal("signature did not bind zone delivery fence")
	}
	draft = desired
	draft.Signature = nil
	draft.PayloadHash = ""
	draft.ID, draft.CreatedBy, draft.CreatedAt, draft.UpdatedAt = "", "", "", ""
	draft.ZoneEpochs = append([]models.DesiredStateZoneEpoch(nil), draft.ZoneEpochs...)
	draft.ZoneEpochs[0].ZoneEpoch++
	if err := signing.Verify(draft, metadata, ed25519.PublicKey(rawPublicKey)); err == nil {
		t.Fatal("signature did not bind top-level zone epoch")
	}
	draft = desired
	draft.Signature = nil
	draft.PayloadHash = ""
	draft.ID, draft.CreatedBy, draft.CreatedAt, draft.UpdatedAt = "", "", "", ""
	draft.RecoveryEpochs = append([]models.DesiredStateRecoveryEpoch(nil), draft.RecoveryEpochs...)
	draft.RecoveryEpochs[0].RecoveryEpoch++
	if err := signing.Verify(draft, metadata, ed25519.PublicKey(rawPublicKey)); err == nil {
		t.Fatal("signature did not bind top-level recovery epoch")
	}
	draft = desired
	draft.Signature = nil
	draft.PayloadHash = ""
	draft.ID, draft.CreatedBy, draft.CreatedAt, draft.UpdatedAt = "", "", "", ""
	draft.FencingTokens = append([]models.DesiredStateFencingToken(nil), draft.FencingTokens...)
	draft.FencingTokens[0].FencingToken++
	if err := signing.Verify(draft, metadata, ed25519.PublicKey(rawPublicKey)); err == nil {
		t.Fatal("signature did not bind top-level fencing token")
	}
	draft = desired
	draft.Signature = nil
	draft.PayloadHash = ""
	draft.ID, draft.CreatedBy, draft.CreatedAt, draft.UpdatedAt = "", "", "", ""
	draft.ZoneDigests = append([]models.DesiredStateZoneDigest(nil), draft.ZoneDigests...)
	draft.ZoneDigests[0].DesiredZoneHash = strings.Repeat("b", 64)
	if err := signing.Verify(draft, metadata, ed25519.PublicKey(rawPublicKey)); err == nil {
		t.Fatal("signature did not bind top-level zone digest")
	}
	draft = desired
	draft.Signature = nil
	draft.PayloadHash = ""
	draft.ID, draft.CreatedBy, draft.CreatedAt, draft.UpdatedAt = "", "", "", ""
	draft.RecordSetDigests = append([]models.DesiredStateRecordSetDigest(nil), draft.RecordSetDigests...)
	draft.RecordSetDigests[0].RecordSetHash = strings.Repeat("b", 64)
	if err := signing.Verify(draft, metadata, ed25519.PublicKey(rawPublicKey)); err == nil {
		t.Fatal("signature did not bind top-level record-set digest")
	}
	draft = desired
	draft.Signature = nil
	draft.PayloadHash = ""
	draft.ID, draft.CreatedBy, draft.CreatedAt, draft.UpdatedAt = "", "", "", ""
	draft.SchemaVersion = "hexdns-node-desired-state-v0"
	if err := signing.Verify(draft, metadata, ed25519.PublicKey(rawPublicKey)); err == nil {
		t.Fatal("signature did not bind desired-state schema version")
	}
	draft = desired
	draft.Signature = nil
	draft.PayloadHash = ""
	draft.ID, draft.CreatedBy, draft.CreatedAt, draft.UpdatedAt = "", "", "", ""
	draft.ContractVersion = "hexdns-agent-desired-state-v0"
	if err := signing.Verify(draft, metadata, ed25519.PublicKey(rawPublicKey)); err == nil {
		t.Fatal("signature did not bind desired-state contract version")
	}
	draft = desired
	draft.Signature = nil
	draft.PayloadHash = ""
	draft.ID, draft.CreatedBy, draft.CreatedAt, draft.UpdatedAt = "", "", "", ""
	draft.SigningKeyID = "ed25519-0000000000000000"
	if err := signing.Verify(draft, metadata, ed25519.PublicKey(rawPublicKey)); err == nil {
		t.Fatal("signature did not bind desired-state signing key id")
	}
}
