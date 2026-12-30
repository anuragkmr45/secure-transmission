package api

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/signing"
	"hexdns.local/manager-api/internal/store"
)

func TestDesiredStateActivationProbesAreValidatedPersistedAndSignatureBound(t *testing.T) {
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled:        true,
		PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile:  filepath.Join(dir, "desired-state.pub"),
		DevAutoCreate:  true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	st := store.NewSeedStore()
	adminToken := addAuthenticatedUser(t, st, "activation-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{DesiredStateSigner: signer})
	node, credential := enrollTestNode(t, srv, adminToken, "activation-node")

	body := `{"configVersion":"activation-v1","roles":["resolver"],"strictAirgap":true,"activationProbes":[{"name":"resolver-a","server":"127.0.0.1","port":5301,"protocol":"udp","queryName":"api.corp.internal.","queryType":"A","expectedRcode":"NOERROR","expectedAnswers":["10.20.30.40"],"timeoutMs":1000,"required":true}]}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/desired-state", bytes.NewBufferString(body))
	req.Header.Set("Idempotency-Key", "activation-probes-v1")
	authorize(req, adminToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("set activation desired state = %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.NodeDesiredState `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode desired state: %v", err)
	}
	desired := envelope.Data
	if len(desired.ActivationProbes) != 1 || desired.ActivationProbes[0].ExpectedAnswers[0] != "10.20.30.40" || desired.Signature == nil {
		t.Fatalf("activation probes were not retained in signed desired state: %#v", desired)
	}
	claim := claimDesiredStateForApplyDelivery(t, srv, credential)
	if len(claim.DesiredState.ActivationProbes) != 1 || claim.DesiredState.ActivationProbes[0].Name != "resolver-a" {
		t.Fatalf("immutable delivery lost activation probes: %#v", claim.DesiredState)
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
		t.Fatalf("verify desired-state activation probes: %v", err)
	}
	draft.ActivationProbes[0].ExpectedAnswers[0] = "10.20.30.41"
	if err := signing.Verify(draft, metadata, ed25519.PublicKey(rawPublicKey)); err == nil {
		t.Fatal("signature did not bind activation probe expected answers")
	}

	invalid := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/desired-state", bytes.NewBufferString(`{"configVersion":"activation-v2","activationProbes":[{"name":"resolver-host","server":"resolver.internal","port":53,"protocol":"udp","queryName":"api.corp.internal.","queryType":"A","expectedRcode":"NOERROR","expectedAnswers":["10.20.30.40"],"timeoutMs":1000,"required":true}]}`))
	invalid.Header.Set("Idempotency-Key", "activation-probes-invalid")
	authorize(invalid, adminToken)
	invalidRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(invalidRec, invalid)
	if invalidRec.Code != http.StatusBadRequest || responseErrorCode(t, invalidRec) != "ACTIVATION_PROBES_INVALID" {
		t.Fatalf("invalid activation probes = %d body=%s", invalidRec.Code, invalidRec.Body.String())
	}
	retained, err := st.GetNodeDesiredState(invalid.Context(), node.ID)
	if err != nil || retained.Generation != desired.Generation || retained.ConfigVersion != desired.ConfigVersion {
		t.Fatalf("invalid probes mutated desired-state projection: desired=%#v err=%v", retained, err)
	}
}

func TestDesiredStateActivationProbesRejectNonCanonicalDNSNames(t *testing.T) {
	st := store.NewSeedStore()
	adminToken := addAuthenticatedUser(t, st, "activation-canonical-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{})
	node, _ := enrollTestNode(t, srv, adminToken, "activation-canonical-node")

	tests := []struct {
		name string
		body string
	}{
		{
			name: "uppercase query name",
			body: `{"configVersion":"activation-canonical-query","activationProbes":[{"name":"resolver-a","server":"127.0.0.1","port":5301,"protocol":"udp","queryName":"API.corp.internal.","queryType":"A","expectedRcode":"NOERROR","expectedAnswers":["10.20.30.40"],"timeoutMs":1000,"required":true}]}`,
		},
		{
			name: "uppercase cname answer",
			body: `{"configVersion":"activation-canonical-answer","activationProbes":[{"name":"resolver-cname","server":"127.0.0.1","port":5301,"protocol":"udp","queryName":"alias.corp.internal.","queryType":"CNAME","expectedRcode":"NOERROR","expectedAnswers":["API.corp.internal."],"timeoutMs":1000,"required":true}]}`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/desired-state", bytes.NewBufferString(test.body))
			req.Header.Set("Idempotency-Key", "activation-probes-"+test.name)
			authorize(req, adminToken)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "ACTIVATION_PROBES_INVALID" {
				t.Fatalf("%s status/code=%d/%s body=%s", test.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
		})
	}
}

func TestDesiredStateOmittedActivationProbesNormalizeToSignedEmptyArray(t *testing.T) {
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled:        true,
		PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile:  filepath.Join(dir, "desired-state.pub"),
		DevAutoCreate:  true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	st := store.NewSeedStore()
	adminToken := addAuthenticatedUser(t, st, "activation-empty-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{DesiredStateSigner: signer})
	node, _ := enrollTestNode(t, srv, adminToken, "activation-empty-node")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/desired-state", bytes.NewBufferString(`{"configVersion":"activation-empty-v1","roles":["resolver"],"strictAirgap":true}`))
	req.Header.Set("Idempotency-Key", "activation-probes-empty-v1")
	authorize(req, adminToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("set desired state without activation probes = %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.NodeDesiredState `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode desired state: %v", err)
	}
	desired := envelope.Data
	stored, err := st.GetNodeDesiredState(req.Context(), node.ID)
	if err != nil {
		t.Fatalf("get persisted desired state: %v", err)
	}
	if stored.ActivationProbes == nil || len(stored.ActivationProbes) != 0 {
		t.Fatalf("omitted activation probes were not normalized to a stored empty array: %#v", stored.ActivationProbes)
	}
	if desired.Signature == nil {
		t.Fatal("normalized desired state was not signed")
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
		t.Fatalf("verify normalized desired state: %v", err)
	}
}
