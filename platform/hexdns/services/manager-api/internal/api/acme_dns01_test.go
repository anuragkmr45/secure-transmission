package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
	"unsafe"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/dnsprobe"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/secrets"
	"hexdns.local/manager-api/internal/signing"
	"hexdns.local/manager-api/internal/store"
	"hexdns.local/manager-api/internal/validation"
)

func TestPrepareACMEDNS01ProtectedValueForStorageRequiresEncryption(t *testing.T) {
	srv := newTestServerWithSlice7Config(store.NewSeedStore(), dns.NewMockProvider(nil), ServerConfig{})
	if _, err := srv.prepareACMEDNS01ProtectedValueForStorage("AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"); !errors.Is(err, secrets.ErrDisabled) {
		t.Fatalf("prepareACMEDNS01ProtectedValueForStorage without secrets manager error=%v, want ErrDisabled", err)
	}

	manager, err := secrets.New(secrets.Config{
		Mode:          secrets.ModeDevAuto,
		KeyFile:       t.TempDir() + "/acme-secrets.key",
		KeyID:         "acme-test-key",
		DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create secrets manager: %v", err)
	}
	srv = newTestServerWithSlice7Config(store.NewSeedStore(), dns.NewMockProvider(nil), ServerConfig{SecretsManager: manager})
	const rawValue = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	storage, err := srv.prepareACMEDNS01ProtectedValueForStorage(rawValue)
	if err != nil {
		t.Fatalf("prepareACMEDNS01ProtectedValueForStorage encrypted: %v", err)
	}
	if storage.valueFingerprint != "834060b78964fa541ad51560ea8f0c449202632db952aee3c4a2b8ec815cffb3" {
		t.Fatalf("value fingerprint = %q", storage.valueFingerprint)
	}
	if storage.protectedValueKeyID != "acme-test-key" {
		t.Fatalf("protected key ID = %q", storage.protectedValueKeyID)
	}
	if strings.Contains(storage.protectedValue, rawValue) {
		t.Fatalf("protected value leaked raw ACME DNS-01 challenge: %s", storage.protectedValue)
	}
	decrypted, err := manager.Decrypt(storage.protectedValue)
	if err != nil {
		t.Fatalf("decrypt protected value: %v", err)
	}
	if decrypted != rawValue {
		t.Fatalf("decrypted protected value = %q", decrypted)
	}
	if _, err := srv.prepareACMEDNS01ProtectedValueForStorage("not-a-valid-digest"); err == nil {
		t.Fatal("prepareACMEDNS01ProtectedValueForStorage accepted invalid ACME DNS-01 value")
	}
}

func TestACMEDNS01IdempotencyKeyValidationBoundsRequestID(t *testing.T) {
	valid := strings.Repeat("k", 512)
	if !validACMEDNS01IdempotencyKey(valid) {
		t.Fatal("validACMEDNS01IdempotencyKey rejected a 512-character key")
	}
	for _, candidate := range []string{
		"short",
		" has-space",
		"has-space ",
		"has\ncontrol",
		"comma,key",
		strings.Repeat("k", 513),
		string([]byte{0xff, 'i', 'n', 'v', 'a', 'l', 'i', 'd'}),
		"replacement\ufffdkey",
	} {
		if utf8.ValidString(candidate) && !strings.ContainsRune(candidate, utf8.RuneError) && strings.TrimSpace(candidate) == candidate && len(candidate) >= 8 && len(candidate) <= 512 && !strings.Contains(candidate, ",") && !strings.ContainsAny(candidate, "\r\n\t\x00") {
			t.Fatalf("test candidate %q does not exercise an invalid key shape", candidate)
		}
		if validACMEDNS01IdempotencyKey(candidate) {
			t.Fatalf("validACMEDNS01IdempotencyKey accepted %q", candidate)
		}
	}
}

func TestACMEDNS01IdempotencyKeyRejectsMalformedRequestIDFallback(t *testing.T) {
	for _, candidate := range []string{"short", " leading-space-key", strings.Repeat("k", 513), "line\nbreak-key", "comma,key"} {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", nil)
		if value, ok := acmeDNS01IdempotencyKey(recorder, request, candidate); ok || value != "" {
			t.Fatalf("fallback request_id %q returned value=%q ok=%t, want rejection", candidate, value, ok)
		}
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("fallback request_id %q status=%d body=%s, want 400", candidate, recorder.Code, recorder.Body.String())
		}
	}
}

func TestACMEDNS01IdempotencyKeyRejectsBlankHeaderInsteadOfFallback(t *testing.T) {
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", nil)
	request.Header["Idempotency-Key"] = []string{""}
	if value, ok := acmeDNS01IdempotencyKey(recorder, request, "valid-request-id"); ok || value != "" {
		t.Fatalf("blank header returned value=%q ok=%t, want rejection", value, ok)
	}
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("blank header status=%d body=%s, want 400", recorder.Code, recorder.Body.String())
	}
}

func TestACMEDNS01IdempotencyKeyRejectsCommaJoinedHeader(t *testing.T) {
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", nil)
	request.Header.Set("Idempotency-Key", "valid-key-one,valid-key-two")
	if value, ok := acmeDNS01IdempotencyKey(recorder, request, ""); ok || value != "" {
		t.Fatalf("comma-joined header returned value=%q ok=%t, want rejection", value, ok)
	}
	if recorder.Code != http.StatusBadRequest || responseErrorCode(t, recorder) != "IDEMPOTENCY_KEY_REQUIRED" {
		t.Fatalf("comma-joined header status/code=%d/%s body=%s", recorder.Code, responseErrorCode(t, recorder), recorder.Body.String())
	}
}

func TestACMEDNS01IdempotencyKeyRejectsDuplicateHeaders(t *testing.T) {
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", nil)
	request.Header["Idempotency-Key"] = []string{"valid-key-one", "valid-key-two"}
	if value, ok := acmeDNS01IdempotencyKey(recorder, request, "valid-request-id"); ok || value != "" {
		t.Fatalf("duplicate headers returned value=%q ok=%t, want rejection", value, ok)
	}
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("duplicate headers status=%d body=%s, want 400", recorder.Code, recorder.Body.String())
	}
}

func TestACMEDNS01IdempotencyKeyRejectsConflictingBodyFallback(t *testing.T) {
	for _, tc := range []struct {
		name      string
		headerKey string
		bodyKey   string
	}{
		{name: "different valid keys", headerKey: "dns01-key-header", bodyKey: "dns01-key-body"},
		{name: "invalid body key", headerKey: "dns01-key-header", bodyKey: "bad body key\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", nil)
			request.Header.Set("Idempotency-Key", tc.headerKey)
			if value, ok := acmeDNS01IdempotencyKey(recorder, request, tc.bodyKey); ok || value != "" {
				t.Fatalf("conflicting request_id returned value=%q ok=%t, want rejection", value, ok)
			}
			if recorder.Code != http.StatusBadRequest || responseErrorCode(t, recorder) != "IDEMPOTENCY_KEY_CONFLICT" {
				t.Fatalf("conflicting request_id status/code=%d/%s body=%s", recorder.Code, responseErrorCode(t, recorder), recorder.Body.String())
			}
		})
	}
}

func TestACMEDNS01IdempotencyKeyAcceptsMatchingHeaderAndBody(t *testing.T) {
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", nil)
	request.Header.Set("Idempotency-Key", "dns01-key-matching")
	if value, ok := acmeDNS01IdempotencyKey(recorder, request, "dns01-key-matching"); !ok || value != "dns01-key-matching" {
		t.Fatalf("matching idempotency sources returned value=%q ok=%t, want success", value, ok)
	}
}

func TestACMEDNS01CapabilitiesRejectsAmbiguousZoneQuery(t *testing.T) {
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{
		{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300},
		{Name: "services.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300},
	})}
	st := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/acme-dns01/capabilities?zone=corp.internal.&zone=services.internal.", nil)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("ambiguous ACME capabilities zone query status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "services.internal.") || strings.Contains(rec.Body.String(), "zoneMutation") {
		t.Fatalf("ambiguous capabilities response exposed zone-specific evidence: %s", rec.Body.String())
	}
	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("ambiguous capabilities query reached provider mutation: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
}

func TestACMEDNS01CapabilitiesRejectsUnsupportedQueryParameters(t *testing.T) {
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{
		{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300},
	})}
	st := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	for _, rawQuery := range []string{
		"zone_id=corp.internal.",
		"Zone=corp.internal.",
		"zone=corp.internal.&mode=verbose",
	} {
		t.Run(rawQuery, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/acme-dns01/capabilities?"+rawQuery, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
				t.Fatalf("unsupported capabilities query %q status/code=%d/%s body=%s", rawQuery, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "zoneMutation") {
				t.Fatalf("unsupported capabilities query exposed zone-specific evidence: %s", rec.Body.String())
			}
		})
	}
	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("unsupported capabilities query reached provider mutation: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
}

func TestACMEDNS01CapabilitiesRejectsUnsupportedQueryBeforeBodyInspection(t *testing.T) {
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{
		{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300},
		{Name: "services.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300},
	})}
	st := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/acme-dns01/capabilities?zone=services.internal.&mode=verbose", bytes.NewBufferString(`{"zone":"corp.internal."}`))
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("unsupported capabilities query with body status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "services.internal.") || strings.Contains(rec.Body.String(), "corp.internal.") || strings.Contains(rec.Body.String(), "zoneMutation") {
		t.Fatalf("unsupported capabilities query with body exposed smuggled ACME material: %s", rec.Body.String())
	}
	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("unsupported capabilities query with body reached provider mutation: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
}

func TestACMEDNS01PostRoutesRejectUnsupportedQueryBeforeBodyDecode(t *testing.T) {
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{
		{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300},
		{Name: "services.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300},
	})}
	st := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	for _, tc := range []struct {
		name string
		path string
	}{
		{name: "present", path: "/api/v1/integrations/acme-dns01/present?zone=services.internal."},
		{name: "cleanup", path: "/api/v1/integrations/acme-dns01/cleanup?challenge_fqdn=_acme-challenge.api.services.internal."},
		{name: "check", path: "/api/v1/integrations/acme-dns01/check?expected_value=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"},
		{name: "cleanup stale", path: "/api/v1/integrations/acme-dns01/cleanup-stale?older_than_seconds=300"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.path, bytes.NewBufferString(`{"zone":`))
			req.Header.Set("Idempotency-Key", "dns01-query-reject-"+strings.ReplaceAll(tc.name, " ", "-"))
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
				t.Fatalf("%s query status/code=%d/%s body=%s", tc.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "services.internal.") ||
				strings.Contains(rec.Body.String(), "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE") {
				t.Fatalf("%s query rejection leaked smuggled ACME fields: %s", tc.name, rec.Body.String())
			}
		})
	}
	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("unsupported ACME POST query reached provider mutation: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
}

func TestACMEDNS01ValueValidationRequiresDigestShape(t *testing.T) {
	valid := "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	if got, err := normalizeACMEDNS01Value(valid); err != nil || got != valid {
		t.Fatalf("normalizeACMEDNS01Value(valid) = %q/%v, want exact success", got, err)
	}
	for _, candidate := range []string{
		"short",
		valid + "=",
		" " + valid,
		strings.Replace(valid, "-", "+", 1),
		valid[:10] + "\ufffd" + valid[11:],
		string([]byte{0xff, 'b', 'a', 'd'}),
	} {
		if got, err := normalizeACMEDNS01Value(candidate); err == nil || got != "" {
			t.Fatalf("normalizeACMEDNS01Value(%q) = %q/%v, want rejection", candidate, got, err)
		}
	}
}

func TestACMEDNS01RecordNameRejectsMalformedChallengeLabels(t *testing.T) {
	for _, name := range []string{
		"_acme-challenge",
		"_acme-challenge.api",
		"_acme-challenge._tcp.api",
	} {
		if !acmeDNS01RecordName(name) {
			t.Fatalf("acmeDNS01RecordName(%q) = false, want true", name)
		}
	}
	for _, name := range []string{
		"api",
		"_acme-challenge.API",
		"_acme-challenge.api/evil",
		"_acme-challenge.-api",
		"_acme-challenge.api-",
		"_acme-challenge._",
		"_acme-challenge._-tcp",
		"_acme-challenge._tcp-",
		"_acme-challenge.",
		"_acme-challenge..api",
		"_acme-challenge. bad",
		"_acme-challenge.*.api",
		" _acme-challenge.api",
		"_acme-challenge.api ",
	} {
		if acmeDNS01RecordName(name) {
			t.Fatalf("acmeDNS01RecordName(%q) = true, want false", name)
		}
	}
}

func TestACMEDNS01RoutesRejectMalformedDigestValues(t *testing.T) {
	st := store.NewSeedStore()
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}})}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	cases := []struct {
		name string
		path string
		body string
	}{
		{
			name: "present short value",
			path: "/api/v1/integrations/acme-dns01/present",
			body: `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"short","ttl":60}`,
		},
		{
			name: "cleanup padded value",
			path: "/api/v1/integrations/acme-dns01/cleanup",
			body: `{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE="}`,
		},
		{
			name: "check non base64url value",
			path: "/api/v1/integrations/acme-dns01/check",
			body: `{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","expected_value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+_ABCDE","timeout_seconds":1}`,
		},
		{
			name: "present replacement rune value",
			path: "/api/v1/integrations/acme-dns01/present",
			body: `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"AbCdEfGhIj�lMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.path, bytes.NewBufferString(tc.body))
			req.Header.Set("Idempotency-Key", "dns01-invalid-value-"+strings.ReplaceAll(tc.name, " ", "-"))
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "ACME_DNS01_VALUE_INVALID" {
				t.Fatalf("malformed DNS-01 value status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
		})
	}
	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("malformed DNS-01 values reached provider: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
}

type acmeCountingProvider struct {
	dns.Provider
	mu          sync.Mutex
	upsertCalls int
	deleteCalls int
}

func (p *acmeCountingProvider) UpsertRecordSet(ctx context.Context, zoneName string, recordSet dns.RecordSet, opts dns.ApplyOptions) (dns.ApplyResult, error) {
	p.mu.Lock()
	p.upsertCalls++
	p.mu.Unlock()
	return p.Provider.UpsertRecordSet(ctx, zoneName, recordSet, opts)
}

func (p *acmeCountingProvider) DeleteRecordSet(ctx context.Context, zoneName string, name string, recordType models.RecordType, opts dns.ApplyOptions) (dns.ApplyResult, error) {
	p.mu.Lock()
	p.deleteCalls++
	p.mu.Unlock()
	return p.Provider.DeleteRecordSet(ctx, zoneName, name, recordType, opts)
}

func (p *acmeCountingProvider) mutationCalls() (int, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.upsertCalls, p.deleteCalls
}

type acmeWrongZoneReadbackProvider struct {
	dns.Provider
	upsertCalls int
}

func (p *acmeWrongZoneReadbackProvider) ReadZone(context.Context, string) (dns.Zone, error) {
	return dns.Zone{
		Name: "other.internal.",
		Kind: models.ZoneTypePrimary,
		Records: []dns.RecordSet{{
			Name:   "_acme-challenge.api",
			Type:   models.RecordTypeTXT,
			TTL:    60,
			Values: []string{"wrong-zone-provider-value"},
		}},
	}, nil
}

func (p *acmeWrongZoneReadbackProvider) UpsertRecordSet(ctx context.Context, zoneName string, recordSet dns.RecordSet, opts dns.ApplyOptions) (dns.ApplyResult, error) {
	p.upsertCalls++
	return p.Provider.UpsertRecordSet(ctx, zoneName, recordSet, opts)
}

func TestACMEDNS01ExactIdempotencyReplayDoesNotRedispatchProvider(t *testing.T) {
	base := dns.NewMockProvider([]dns.Zone{{
		Name:       "corp.internal.",
		Kind:       models.ZoneTypePrimary,
		DefaultTTL: 300,
	}})
	provider := &acmeCountingProvider{Provider: base}
	st := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	body := `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"BbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}`

	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(body))
		req.Header.Set("Idempotency-Key", "dns01-present-exact-replay")
		authorize(req, token)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		wantStatus := http.StatusCreated
		if i == 1 {
			wantStatus = http.StatusOK
		}
		if rec.Code != wantStatus {
			t.Fatalf("present attempt %d status=%d want=%d body=%s", i+1, rec.Code, wantStatus, rec.Body.String())
		}
	}

	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 1 || deleteCalls != 0 {
		t.Fatalf("exact idempotency replay redispatched provider: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}

	providerEvents := []audit.Event{}
	for _, event := range st.AuditEvents() {
		if event.Action == "zone.provider_mutation.succeeded" {
			providerEvents = append(providerEvents, event)
		}
	}
	if len(providerEvents) != 1 || providerEvents[0].EventType != "acme_dns01_provider_mutation" {
		t.Fatalf("ACME provider mutation was not classified as its narrow machine lane: %#v", providerEvents)
	}
	after, ok := providerEvents[0].AfterValue.(map[string]any)
	if !ok {
		t.Fatalf("ACME provider mutation audit payload type=%T, want map", providerEvents[0].AfterValue)
	}
	if lane, _ := after["lane"].(string); lane != store.ZoneProviderMutationLaneACMEDNS01 {
		t.Fatalf("ACME provider mutation ledger lane=%q, want %q", lane, store.ZoneProviderMutationLaneACMEDNS01)
	}
}

func TestACMEDNS01PresentRepairsActiveProviderDriftWithNewKey(t *testing.T) {
	const value = "CbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	base := dns.NewMockProvider([]dns.Zone{{
		Name:       "corp.internal.",
		Kind:       models.ZoneTypePrimary,
		DefaultTTL: 300,
	}})
	provider := &acmeCountingProvider{Provider: base}
	st := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	body := `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"` + value + `","ttl":60}`

	present := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(body))
	present.Header.Set("Idempotency-Key", "dns01-present-drift-create")
	authorize(present, token)
	presentRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(presentRec, present)
	if presentRec.Code != http.StatusCreated {
		t.Fatalf("initial present status=%d body=%s", presentRec.Code, presentRec.Body.String())
	}
	if _, err := base.DeleteRecordSet(context.Background(), "corp.internal.", "_acme-challenge.api", models.RecordTypeTXT, dns.ApplyOptions{IdempotencyKey: "test-provider-drift"}); err != nil {
		t.Fatalf("delete provider record to simulate drift: %v", err)
	}

	repair := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(body))
	repair.Header.Set("Idempotency-Key", "dns01-present-drift-repair")
	authorize(repair, token)
	repairRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(repairRec, repair)
	if repairRec.Code != http.StatusOK {
		t.Fatalf("repair present status=%d body=%s", repairRec.Code, repairRec.Body.String())
	}
	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 2 || deleteCalls != 0 {
		t.Fatalf("active present drift repair mutations = upsert %d delete %d, want 2/0", upsertCalls, deleteCalls)
	}
	if got := providerTXTValues(t, base, "corp.internal.", "_acme-challenge.api"); !reflect.DeepEqual(got, []string{value}) {
		t.Fatalf("repaired provider TXT values = %#v, want %#v", got, []string{value})
	}
}

func TestACMEDNS01PresentRepairsActiveProviderTTLDriftWithNewKey(t *testing.T) {
	const value = "GbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	base := dns.NewMockProvider([]dns.Zone{{
		Name:       "corp.internal.",
		Kind:       models.ZoneTypePrimary,
		DefaultTTL: 300,
	}})
	provider := &acmeCountingProvider{Provider: base}
	st := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	body := `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"` + value + `","ttl":60}`

	present := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(body))
	present.Header.Set("Idempotency-Key", "dns01-present-ttl-drift-create")
	authorize(present, token)
	presentRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(presentRec, present)
	if presentRec.Code != http.StatusCreated {
		t.Fatalf("initial present status=%d body=%s", presentRec.Code, presentRec.Body.String())
	}
	if _, err := base.UpsertRecordSet(context.Background(), "corp.internal.", dns.RecordSet{
		Name: "_acme-challenge.api", Type: models.RecordTypeTXT, TTL: 180, Values: []string{value},
	}, dns.ApplyOptions{IdempotencyKey: "test-provider-ttl-drift"}); err != nil {
		t.Fatalf("change provider TTL to simulate drift: %v", err)
	}

	repair := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(body))
	repair.Header.Set("Idempotency-Key", "dns01-present-ttl-drift-repair")
	authorize(repair, token)
	repairRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(repairRec, repair)
	if repairRec.Code != http.StatusOK {
		t.Fatalf("repair present status=%d body=%s", repairRec.Code, repairRec.Body.String())
	}
	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 2 || deleteCalls != 0 {
		t.Fatalf("active present TTL drift repair mutations = upsert %d delete %d, want 2/0", upsertCalls, deleteCalls)
	}
	if got := providerTXTValues(t, base, "corp.internal.", "_acme-challenge.api"); !reflect.DeepEqual(got, []string{value}) {
		t.Fatalf("repaired provider TXT values = %#v, want %#v", got, []string{value})
	}
	if got := providerTXTTTL(t, base, "corp.internal.", "_acme-challenge.api"); got != 60 {
		t.Fatalf("repaired provider TXT TTL = %d, want 60", got)
	}
}

func TestACMEDNS01ProviderMutationsFailClosedWhenAgentDeliveryFenceIsRequired(t *testing.T) {
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}})}
	seed := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(seed, provider, ServerConfig{RequireAgentZoneDeliveryFences: true})
	token := addScopedACMEDNS01Token(t, seed, "corp.internal.")

	cases := []struct {
		name string
		path string
		body string
	}{
		{
			name: "present",
			path: "/api/v1/integrations/acme-dns01/present",
			body: `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"CbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}`,
		},
		{
			name: "cleanup",
			path: "/api/v1/integrations/acme-dns01/cleanup",
			body: `{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"CbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"}`,
		},
		{
			name: "cleanup-stale",
			path: "/api/v1/integrations/acme-dns01/cleanup-stale",
			body: `{"zone":"corp.internal.","older_than_seconds":300}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.path, bytes.NewBufferString(tc.body))
			req.Header.Set("Idempotency-Key", "acme-agent-fence-"+tc.name)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"code":"ACME_DNS01_AGENT_REQUIRED"`) {
				t.Fatalf("fenced ACME %s should be denied, got %d body=%s", tc.name, rec.Code, rec.Body.String())
			}
		})
	}
	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("fenced ACME mutations reached provider: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
	if !hasAuditEventWithCode(seed.AuditEvents(), "acme_dns01.present.denied", "denied", "ACME_DNS01_AGENT_REQUIRED") ||
		!hasAuditEventWithCode(seed.AuditEvents(), "acme_dns01.cleanup.denied", "denied", "ACME_DNS01_AGENT_REQUIRED") ||
		!hasAuditEventWithCode(seed.AuditEvents(), "acme_dns01.cleanup_stale.denied", "denied", "ACME_DNS01_AGENT_REQUIRED") {
		t.Fatalf("missing fenced ACME denial audits: %#v", seed.AuditEvents())
	}
	records, err := seed.SearchRecords(context.Background(), store.RecordSearchFilter{ZoneID: "z1", Type: models.RecordTypeTXT})
	if err != nil {
		t.Fatalf("SearchRecords after fenced ACME actions: %v", err)
	}
	for _, record := range records {
		if record.Owner == acmeDNS01Owner {
			t.Fatalf("fenced ACME actions changed Manager records: %#v", records)
		}
	}
}

func TestACMEDNS01FencedMutationsDenyBeforeProofFieldValidation(t *testing.T) {
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}})}
	seed := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(seed, provider, ServerConfig{RequireAgentZoneDeliveryFences: true})
	token := addScopedACMEDNS01Token(t, seed, "corp.internal.")

	for _, tc := range []struct {
		name string
		path string
		body string
		code string
	}{
		{
			name: "present ttl",
			path: "/api/v1/integrations/acme-dns01/present",
			body: `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"CbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":301}`,
			code: "ACME_DNS01_TTL_INVALID",
		},
		{
			name: "present value",
			path: "/api/v1/integrations/acme-dns01/present",
			body: `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"short","ttl":60}`,
			code: "ACME_DNS01_VALUE_INVALID",
		},
		{
			name: "cleanup value",
			path: "/api/v1/integrations/acme-dns01/cleanup",
			body: `{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"short"}`,
			code: "ACME_DNS01_VALUE_INVALID",
		},
		{
			name: "cleanup stale threshold",
			path: "/api/v1/integrations/acme-dns01/cleanup-stale",
			body: `{"zone":"corp.internal.","older_than_seconds":299}`,
			code: "ACME_DNS01_STALE_THRESHOLD_INVALID",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.path, bytes.NewBufferString(tc.body))
			req.Header.Set("Idempotency-Key", "acme-agent-field-"+strings.ReplaceAll(tc.name, " ", "-"))
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != "ACME_DNS01_AGENT_REQUIRED" {
				t.Fatalf("fenced malformed ACME %s status/code=%d/%s body=%s", tc.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), tc.code) {
				t.Fatalf("fenced malformed ACME %s exposed proof-field validation before Agent lane denial: %s", tc.name, rec.Body.String())
			}
		})
	}
	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("fenced malformed ACME requests reached provider: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
	if !hasAuditEventWithCode(seed.AuditEvents(), "acme_dns01.present.denied", "denied", "ACME_DNS01_AGENT_REQUIRED") ||
		!hasAuditEventWithCode(seed.AuditEvents(), "acme_dns01.cleanup.denied", "denied", "ACME_DNS01_AGENT_REQUIRED") ||
		!hasAuditEventWithCode(seed.AuditEvents(), "acme_dns01.cleanup_stale.denied", "denied", "ACME_DNS01_AGENT_REQUIRED") {
		t.Fatalf("malformed ACME field requests did not create Agent-required denial audits: %#v", seed.AuditEvents())
	}
}

func TestACMEDNS01PresentRecordsDurableIntentWhenAgentPublicationPrerequisitesAreConfigured(t *testing.T) {
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}})}
	seed := store.NewSeedStore()
	makeAPISeedZoneManagedForDeliveryFence(t, seed, "z1")
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	manager, err := secrets.New(secrets.Config{
		Mode: secrets.ModeDevAuto, KeyFile: filepath.Join(dir, "secrets.key"),
		KeyID: "acme-dns01-test-key", DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create secrets manager: %v", err)
	}
	srv := newTestServerWithSlice7Config(seed, provider, ServerConfig{
		RequireAgentZoneDeliveryFences: true,
		EnableAgentZoneRecordSets:      true,
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		SecretsManager:                 manager,
	})
	token := addScopedACMEDNS01Token(t, seed, "corp.internal.")
	const rawValue = "CbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(
		`{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"`+rawValue+`","ttl":60}`))
	req.Header.Set("Idempotency-Key", "acme-agent-intent-present")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("fenced ACME intent present status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), rawValue) {
		t.Fatalf("intent response leaked raw ACME DNS-01 value: %s", rec.Body.String())
	}
	var envelope struct {
		Data acmeDNS01RecordResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode intent response: %v", err)
	}
	if envelope.Data.IntentID == "" || envelope.Data.IntentStatus != string(store.ACMEDNS01ChallengeIntentRequested) ||
		envelope.Data.ProviderStatus != "intent_recorded" || envelope.Data.PropagationState != "awaiting_agent_publication" ||
		envelope.Data.ValuePresent || !envelope.Data.Retryable {
		t.Fatalf("intent response = %#v, want requested durable intent without provider publication", envelope.Data)
	}
	intent, err := seed.GetACMEDNS01ChallengeIntent(context.Background(), envelope.Data.IntentID)
	if err != nil {
		t.Fatalf("GetACMEDNS01ChallengeIntent: %v", err)
	}
	if intent.Status != store.ACMEDNS01ChallengeIntentRequested ||
		intent.ChallengeFQDN != "_acme-challenge.api.corp.internal." ||
		intent.ValueFingerprint != "1c9d3181b8d20c0dba632456d26e81f0227954dc12462b14318a379ce16db7d1" ||
		intent.TTL != 60 {
		t.Fatalf("stored intent = %#v, want fingerprint-bound requested ACME intent", intent)
	}
	replayReq := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(
		`{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"`+rawValue+`","ttl":60}`))
	replayReq.Header.Set("Idempotency-Key", "acme-agent-intent-present")
	authorize(replayReq, token)
	replayRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(replayRec, replayReq)
	if replayRec.Code != http.StatusAccepted {
		t.Fatalf("fenced ACME intent present replay status=%d body=%s", replayRec.Code, replayRec.Body.String())
	}
	var replayEnvelope struct {
		Data acmeDNS01RecordResponse `json:"data"`
	}
	if err := json.Unmarshal(replayRec.Body.Bytes(), &replayEnvelope); err != nil {
		t.Fatalf("decode intent replay response: %v", err)
	}
	if replayEnvelope.Data.IntentID != intent.ID || replayEnvelope.Data.IntentStatus != string(store.ACMEDNS01ChallengeIntentRequested) {
		t.Fatalf("intent replay response = %#v, want original intent %s", replayEnvelope.Data, intent.ID)
	}
	if !replayEnvelope.Data.Retryable {
		t.Fatalf("intent replay response = %#v, want retryable pending Agent publication", replayEnvelope.Data)
	}
	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("durable intent present reached provider: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
	records, err := seed.SearchRecords(context.Background(), store.RecordSearchFilter{ZoneID: "z1", Type: models.RecordTypeTXT})
	if err != nil {
		t.Fatalf("SearchRecords after intent present: %v", err)
	}
	for _, record := range records {
		if record.Owner == acmeDNS01Owner {
			t.Fatalf("durable intent present created Manager DNS record before Agent delivery: %#v", records)
		}
	}
	if strings.Contains(fmt.Sprintf("%#v", seed.AuditEvents()), rawValue) {
		t.Fatalf("intent audit leaked raw ACME DNS-01 value: %#v", seed.AuditEvents())
	}
}

func TestACMEDNS01PresentEnqueuesAgentDesiredStateWhenManagedAuthPrimaryExists(t *testing.T) {
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}})}
	seed := store.NewSeedStore()
	makeAPISeedZoneManagedForDeliveryFence(t, seed, "z1")
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	manager, err := secrets.New(secrets.Config{
		Mode: secrets.ModeDevAuto, KeyFile: filepath.Join(dir, "secrets.key"),
		KeyID: "acme-dns01-test-key", DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create secrets manager: %v", err)
	}
	srv := newTestServerWithSlice7Config(seed, provider, ServerConfig{
		RequireAgentZoneDeliveryFences: true,
		EnableAgentZoneRecordSets:      true,
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		SecretsManager:                 manager,
	})
	ctx := context.Background()
	actor := auth.SystemActor()
	baseline, err := srv.prepareDesiredStateForStorageWithZoneDeliveryFences(ctx, "node-dc1-auth1", store.NodeDesiredStateSet{
		ConfigVersion: "baseline-agent-state",
		Roles:         []models.NodeRole{models.NodeRoleAuthPrimary},
		Site:          "DC1",
		InternalZones: []string{"corp.internal."},
		TrustedCIDRs:  []string{"10.0.0.0/8"},
		AuthServers:   []string{"127.0.0.1@5300"},
		ResolverPool:  []string{"127.0.0.1@5301"},
		ServicePorts:  map[string]int{"powerdns": 5300},
		StrictAirgap:  true,
		CreatedBy:     actor.ID,
	}, nil, desiredStatePrepareContext{Actor: actor, IdempotencyKey: "baseline-agent-state"})
	if err != nil {
		t.Fatalf("prepare baseline desired state: %v", err)
	}
	if _, err := seed.SetNodeDesiredState(ctx, "node-dc1-auth1", baseline, audit.Event{
		EventType: "manager_api.mutation", ActorID: actor.ID, ActorType: actor.Type,
		Action: "node.desired_state.set", ObjectType: "node", ObjectID: "node-dc1-auth1",
		IdempotencyKey: "baseline-agent-state", Result: "success",
	}); err != nil {
		t.Fatalf("set baseline desired state: %v", err)
	}

	token := addScopedACMEDNS01Token(t, seed, "corp.internal.")
	const rawValue = "CbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(
		`{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"`+rawValue+`","ttl":60}`))
	req.Header.Set("Idempotency-Key", "acme-agent-intent-present-enqueue")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("fenced ACME intent present status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), rawValue) {
		t.Fatalf("intent enqueue response leaked raw ACME DNS-01 value: %s", rec.Body.String())
	}
	var envelope struct {
		Data acmeDNS01RecordResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode intent response: %v", err)
	}
	if envelope.Data.IntentID == "" || envelope.Data.IntentStatus != string(store.ACMEDNS01ChallengeIntentDesired) ||
		envelope.Data.ProviderStatus != "intent_recorded" || envelope.Data.PropagationState != "awaiting_agent_publication" ||
		envelope.Data.ValuePresent {
		t.Fatalf("intent response = %#v, want desired durable intent queued for Agent publication", envelope.Data)
	}
	intent, err := seed.GetACMEDNS01ChallengeIntent(ctx, envelope.Data.IntentID)
	if err != nil {
		t.Fatalf("GetACMEDNS01ChallengeIntent: %v", err)
	}
	if intent.Status != store.ACMEDNS01ChallengeIntentDesired || intent.DesiredGeneration <= baseline.Generation || intent.DeliveryID == "" {
		t.Fatalf("stored intent = %#v, want desired generation and delivery id", intent)
	}
	desired, err := seed.GetNodeDesiredState(ctx, "node-dc1-auth1")
	if err != nil {
		t.Fatalf("GetNodeDesiredState: %v", err)
	}
	if desired.Generation != intent.DesiredGeneration || !strings.HasPrefix(desired.ConfigVersion, "acme-dns01-present-") {
		t.Fatalf("node desired state = %#v, want ACME DNS-01 generated desired state", desired)
	}
	if strings.Contains(fmt.Sprintf("%#v", seed.AuditEvents()), rawValue) {
		t.Fatalf("intent enqueue audit leaked raw ACME DNS-01 value: %#v", seed.AuditEvents())
	}
}

func TestACMEDNS01PresentRejectsSameKeyDifferentPayloadDurableIntentConflict(t *testing.T) {
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}})}
	seed := store.NewSeedStore()
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	manager, err := secrets.New(secrets.Config{
		Mode: secrets.ModeDevAuto, KeyFile: filepath.Join(dir, "secrets.key"),
		KeyID: "acme-dns01-conflict-key", DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create secrets manager: %v", err)
	}
	srv := newTestServerWithSlice7Config(seed, provider, ServerConfig{
		RequireAgentZoneDeliveryFences: true,
		EnableAgentZoneRecordSets:      true,
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		SecretsManager:                 manager,
	})
	token := addScopedACMEDNS01Token(t, seed, "corp.internal.")
	const originalValue = "CbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	const changedValue = "DbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	const idempotencyKey = "acme-agent-intent-present-conflict"
	body := func(value string) string {
		return `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"` + value + `","ttl":60}`
	}

	first := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(body(originalValue)))
	first.Header.Set("Idempotency-Key", idempotencyKey)
	authorize(first, token)
	firstRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(firstRec, first)
	if firstRec.Code != http.StatusAccepted {
		t.Fatalf("initial durable ACME intent status=%d body=%s", firstRec.Code, firstRec.Body.String())
	}

	changed := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(body(changedValue)))
	changed.Header.Set("Idempotency-Key", idempotencyKey)
	authorize(changed, token)
	changedRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(changedRec, changed)
	if changedRec.Code != http.StatusConflict || responseErrorCode(t, changedRec) != "ACME_DNS01_INTENT_CONFLICT" {
		t.Fatalf("same-key changed durable ACME intent status=%d code=%q body=%s", changedRec.Code, responseErrorCode(t, changedRec), changedRec.Body.String())
	}
	if strings.Contains(changedRec.Body.String(), originalValue) || strings.Contains(changedRec.Body.String(), changedValue) {
		t.Fatalf("durable ACME intent conflict leaked raw value: %s", changedRec.Body.String())
	}
	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("durable ACME intent conflict reached provider: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
}

func TestACMEDNS01PresentExpiresStaleDurableIntentBeforeSameValueCreate(t *testing.T) {
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}})}
	seed := store.NewSeedStore()
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	manager, err := secrets.New(secrets.Config{
		Mode: secrets.ModeDevAuto, KeyFile: filepath.Join(dir, "secrets.key"),
		KeyID: "acme-dns01-stale-key", DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create secrets manager: %v", err)
	}
	srv := newTestServerWithSlice7Config(seed, provider, ServerConfig{
		RequireAgentZoneDeliveryFences: true,
		EnableAgentZoneRecordSets:      true,
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		SecretsManager:                 manager,
	})
	token := addScopedACMEDNS01Token(t, seed, "corp.internal.")
	const rawValue = "ZbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	first := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(
		`{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"`+rawValue+`","ttl":60}`))
	first.Header.Set("Idempotency-Key", "acme-agent-intent-stale-first")
	authorize(first, token)
	firstRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(firstRec, first)
	if firstRec.Code != http.StatusAccepted {
		t.Fatalf("initial ACME intent present status=%d body=%s", firstRec.Code, firstRec.Body.String())
	}
	var firstEnvelope struct {
		Data acmeDNS01RecordResponse `json:"data"`
	}
	if err := json.Unmarshal(firstRec.Body.Bytes(), &firstEnvelope); err != nil {
		t.Fatalf("decode initial intent response: %v", err)
	}
	setSeedACMEDNS01IntentExpiresAt(t, seed, firstEnvelope.Data.IntentID, time.Now().UTC().Add(-time.Minute))

	second := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(
		`{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"`+rawValue+`","ttl":60}`))
	second.Header.Set("Idempotency-Key", "acme-agent-intent-stale-second")
	authorize(second, token)
	secondRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(secondRec, second)
	if secondRec.Code != http.StatusAccepted {
		t.Fatalf("replacement ACME intent present status=%d body=%s", secondRec.Code, secondRec.Body.String())
	}
	if strings.Contains(firstRec.Body.String(), rawValue) || strings.Contains(secondRec.Body.String(), rawValue) {
		t.Fatalf("intent response leaked raw ACME DNS-01 value")
	}
	var secondEnvelope struct {
		Data acmeDNS01RecordResponse `json:"data"`
	}
	if err := json.Unmarshal(secondRec.Body.Bytes(), &secondEnvelope); err != nil {
		t.Fatalf("decode replacement intent response: %v", err)
	}
	if secondEnvelope.Data.IntentID == "" || secondEnvelope.Data.IntentID == firstEnvelope.Data.IntentID ||
		secondEnvelope.Data.IntentStatus != string(store.ACMEDNS01ChallengeIntentRequested) {
		t.Fatalf("replacement intent response = %#v, want fresh requested intent", secondEnvelope.Data)
	}
	expired, err := seed.GetACMEDNS01ChallengeIntent(context.Background(), firstEnvelope.Data.IntentID)
	if err != nil || expired.Status != store.ACMEDNS01ChallengeIntentExpired || expired.FailureCode != "ACME_DNS01_INTENT_EXPIRED" {
		t.Fatalf("stale intent = %#v err=%v, want expired before replacement create", expired, err)
	}
	replacement, err := seed.GetACMEDNS01ChallengeIntent(context.Background(), secondEnvelope.Data.IntentID)
	if err != nil || replacement.Status != store.ACMEDNS01ChallengeIntentRequested ||
		replacement.ValueFingerprint != expired.ValueFingerprint {
		t.Fatalf("replacement intent = %#v err=%v, want same fingerprint requested intent", replacement, err)
	}
	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("durable stale replacement reached provider: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
	auditJSON := fmt.Sprintf("%#v", seed.AuditEvents())
	if strings.Contains(auditJSON, rawValue) {
		t.Fatalf("intent audit leaked raw ACME DNS-01 value: %#v", seed.AuditEvents())
	}
	if !strings.Contains(auditJSON, "acme_dns01.intent.expired") {
		t.Fatalf("expired intent audit missing: %s", auditJSON)
	}
}

func TestACMEDNS01PresentRejectsSameKeyExpiredIntentReplayAsPending(t *testing.T) {
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}})}
	seed := store.NewSeedStore()
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	manager, err := secrets.New(secrets.Config{
		Mode: secrets.ModeDevAuto, KeyFile: filepath.Join(dir, "secrets.key"),
		KeyID: "acme-dns01-expired-replay-key", DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create secrets manager: %v", err)
	}
	srv := newTestServerWithSlice7Config(seed, provider, ServerConfig{
		RequireAgentZoneDeliveryFences: true,
		EnableAgentZoneRecordSets:      true,
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		SecretsManager:                 manager,
	})
	token := addScopedACMEDNS01Token(t, seed, "corp.internal.")
	const rawValue = "YbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	const idempotencyKey = "acme-agent-intent-expired-replay"
	body := `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"` + rawValue + `","ttl":60}`

	first := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(body))
	first.Header.Set("Idempotency-Key", idempotencyKey)
	authorize(first, token)
	firstRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(firstRec, first)
	if firstRec.Code != http.StatusAccepted {
		t.Fatalf("initial ACME intent present status=%d body=%s", firstRec.Code, firstRec.Body.String())
	}
	var firstEnvelope struct {
		Data acmeDNS01RecordResponse `json:"data"`
	}
	if err := json.Unmarshal(firstRec.Body.Bytes(), &firstEnvelope); err != nil {
		t.Fatalf("decode initial intent response: %v", err)
	}
	setSeedACMEDNS01IntentExpiresAt(t, seed, firstEnvelope.Data.IntentID, time.Now().UTC().Add(-time.Minute))

	replay := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(body))
	replay.Header.Set("Idempotency-Key", idempotencyKey)
	authorize(replay, token)
	replayRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(replayRec, replay)
	if replayRec.Code != http.StatusConflict || responseErrorCode(t, replayRec) != "ACME_DNS01_INTENT_REPLAY_NOT_PENDING" {
		t.Fatalf("expired intent replay status/code=%d/%s body=%s", replayRec.Code, responseErrorCode(t, replayRec), replayRec.Body.String())
	}
	if strings.Contains(replayRec.Body.String(), rawValue) {
		t.Fatalf("expired intent replay leaked raw ACME DNS-01 value: %s", replayRec.Body.String())
	}
	expired, err := seed.GetACMEDNS01ChallengeIntent(context.Background(), firstEnvelope.Data.IntentID)
	if err != nil || expired.Status != store.ACMEDNS01ChallengeIntentExpired || expired.FailureCode != "ACME_DNS01_INTENT_EXPIRED" {
		t.Fatalf("retained intent after same-key replay = %#v err=%v, want expired", expired, err)
	}
	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("expired same-key replay reached provider: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
}

func TestACMEDNS01PresentRejectsSameKeyCorruptRequestTimeReplayAsPending(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(t *testing.T, seed *store.SeedStore, intentID string)
	}{
		{
			name: "malformed present request timestamp",
			mutate: func(t *testing.T, seed *store.SeedStore, intentID string) {
				setSeedACMEDNS01IntentPresentRequestedAtRaw(t, seed, intentID, "not-rfc3339")
			},
		},
		{
			name: "expiry deadline before present request",
			mutate: func(t *testing.T, seed *store.SeedStore, intentID string) {
				now := time.Now().UTC()
				setSeedACMEDNS01IntentExpiresAt(t, seed, intentID, now.Add(time.Minute))
				setSeedACMEDNS01IntentPresentRequestedAt(t, seed, intentID, now.Add(time.Hour))
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
				Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
			}})}
			seed := store.NewSeedStore()
			dir := t.TempDir()
			signer, err := signing.New(signing.Config{
				Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
				PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
			})
			if err != nil {
				t.Fatalf("create desired-state signer: %v", err)
			}
			manager, err := secrets.New(secrets.Config{
				Mode: secrets.ModeDevAuto, KeyFile: filepath.Join(dir, "secrets.key"),
				KeyID: "acme-dns01-corrupt-request-time-replay-key", DevAutoCreate: true,
			})
			if err != nil {
				t.Fatalf("create secrets manager: %v", err)
			}
			srv := newTestServerWithSlice7Config(seed, provider, ServerConfig{
				RequireAgentZoneDeliveryFences: true,
				EnableAgentZoneRecordSets:      true,
				DesiredStateSigner:             signer,
				DesiredStateExpiryEnforced:     true,
				SecretsManager:                 manager,
			})
			token := addScopedACMEDNS01Token(t, seed, "corp.internal.")
			const rawValue = "KbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
			idempotencyKey := "acme-agent-intent-corrupt-request-time-replay-" + strings.ReplaceAll(tc.name, " ", "-")
			body := `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"` + rawValue + `","ttl":60}`

			first := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(body))
			first.Header.Set("Idempotency-Key", idempotencyKey)
			authorize(first, token)
			firstRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(firstRec, first)
			if firstRec.Code != http.StatusAccepted {
				t.Fatalf("initial ACME intent present status=%d body=%s", firstRec.Code, firstRec.Body.String())
			}
			var firstEnvelope struct {
				Data acmeDNS01RecordResponse `json:"data"`
			}
			if err := json.Unmarshal(firstRec.Body.Bytes(), &firstEnvelope); err != nil {
				t.Fatalf("decode initial intent response: %v", err)
			}
			tc.mutate(t, seed, firstEnvelope.Data.IntentID)

			replay := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(body))
			replay.Header.Set("Idempotency-Key", idempotencyKey)
			authorize(replay, token)
			replayRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(replayRec, replay)
			if replayRec.Code != http.StatusConflict || responseErrorCode(t, replayRec) != "ACME_DNS01_INTENT_REPLAY_NOT_PENDING" {
				t.Fatalf("corrupt request-time replay status/code=%d/%s body=%s", replayRec.Code, responseErrorCode(t, replayRec), replayRec.Body.String())
			}
			if strings.Contains(replayRec.Body.String(), rawValue) {
				t.Fatalf("corrupt request-time replay leaked raw ACME DNS-01 value: %s", replayRec.Body.String())
			}
			upsertCalls, deleteCalls := provider.mutationCalls()
			if upsertCalls != 0 || deleteCalls != 0 {
				t.Fatalf("corrupt request-time replay reached provider: upsert=%d delete=%d", upsertCalls, deleteCalls)
			}
		})
	}
}

func TestACMEDNS01StatusRecordsExpiredPendingIntentBeforeProjection(t *testing.T) {
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}})}
	seed := store.NewSeedStore()
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	manager, err := secrets.New(secrets.Config{
		Mode: secrets.ModeDevAuto, KeyFile: filepath.Join(dir, "secrets.key"),
		KeyID: "acme-dns01-status-expiry-key", DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create secrets manager: %v", err)
	}
	srv := newTestServerWithSlice7Config(seed, provider, ServerConfig{
		RequireAgentZoneDeliveryFences: true,
		EnableAgentZoneRecordSets:      true,
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		SecretsManager:                 manager,
	})
	token := addScopedACMEDNS01Token(t, seed, "corp.internal.")
	const rawValue = "XbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	present := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(
		`{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"`+rawValue+`","ttl":60}`))
	present.Header.Set("Idempotency-Key", "acme-agent-status-expiry")
	authorize(present, token)
	presentRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(presentRec, present)
	if presentRec.Code != http.StatusAccepted {
		t.Fatalf("initial ACME intent present status=%d body=%s", presentRec.Code, presentRec.Body.String())
	}
	var presentEnvelope struct {
		Data acmeDNS01RecordResponse `json:"data"`
	}
	if err := json.Unmarshal(presentRec.Body.Bytes(), &presentEnvelope); err != nil {
		t.Fatalf("decode initial intent response: %v", err)
	}
	setSeedACMEDNS01IntentExpiresAt(t, seed, presentEnvelope.Data.IntentID, time.Now().UTC().Add(-time.Minute))

	statusReq := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/acme-dns01/status/"+presentEnvelope.Data.IntentID, nil)
	authorize(statusReq, token)
	statusRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(statusRec, statusReq)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("expired status poll HTTP status=%d body=%s", statusRec.Code, statusRec.Body.String())
	}
	if strings.Contains(statusRec.Body.String(), rawValue) {
		t.Fatalf("expired status response leaked raw ACME DNS-01 value")
	}
	var statusEnvelope struct {
		Data acmeDNS01StatusResponse `json:"data"`
	}
	if err := json.Unmarshal(statusRec.Body.Bytes(), &statusEnvelope); err != nil {
		t.Fatalf("decode expired status response: %v", err)
	}
	if statusEnvelope.Data.IntentStatus != string(store.ACMEDNS01ChallengeIntentExpired) ||
		statusEnvelope.Data.ProviderStatus != "expired" ||
		statusEnvelope.Data.AgentStatus != "expired" ||
		statusEnvelope.Data.PropagationState != "expired" ||
		statusEnvelope.Data.Retryable ||
		statusEnvelope.Data.FailureCode != "ACME_DNS01_INTENT_EXPIRED" ||
		statusEnvelope.Data.FailureReason == "" ||
		statusEnvelope.Data.AuthoritativeObserved ||
		statusEnvelope.Data.Evidence.IndependentAuthoritativeObserved {
		t.Fatalf("expired status response = %#v", statusEnvelope.Data)
	}
	expired, err := seed.GetACMEDNS01ChallengeIntent(context.Background(), presentEnvelope.Data.IntentID)
	if err != nil || expired.Status != store.ACMEDNS01ChallengeIntentExpired ||
		expired.FailureCode != "ACME_DNS01_INTENT_EXPIRED" || expired.FailureReason == "" {
		t.Fatalf("retained intent after status expiry = %#v err=%v, want expired proof", expired, err)
	}
	auditJSON := fmt.Sprintf("%#v", seed.AuditEvents())
	if strings.Contains(auditJSON, rawValue) {
		t.Fatalf("expired status audit leaked raw ACME DNS-01 value: %#v", seed.AuditEvents())
	}
	if !strings.Contains(auditJSON, "acme_dns01.intent.expired") {
		t.Fatalf("expired status audit missing: %s", auditJSON)
	}
	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("expired status poll reached provider: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
}

func TestACMEDNS01StatusDoesNotExpireDeadlineBeforeRequest(t *testing.T) {
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}})}
	seed := store.NewSeedStore()
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	manager, err := secrets.New(secrets.Config{
		Mode: secrets.ModeDevAuto, KeyFile: filepath.Join(dir, "secrets.key"),
		KeyID: "acme-dns01-status-deadline-key", DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create secrets manager: %v", err)
	}
	srv := newTestServerWithSlice7Config(seed, provider, ServerConfig{
		RequireAgentZoneDeliveryFences: true,
		EnableAgentZoneRecordSets:      true,
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		SecretsManager:                 manager,
	})
	token := addScopedACMEDNS01Token(t, seed, "corp.internal.")
	const rawValue = "UcCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	present := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(
		`{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"`+rawValue+`","ttl":60}`))
	present.Header.Set("Idempotency-Key", "acme-agent-status-deadline-before-request")
	authorize(present, token)
	presentRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(presentRec, present)
	if presentRec.Code != http.StatusAccepted {
		t.Fatalf("initial ACME intent present status=%d body=%s", presentRec.Code, presentRec.Body.String())
	}
	var presentEnvelope struct {
		Data acmeDNS01RecordResponse `json:"data"`
	}
	if err := json.Unmarshal(presentRec.Body.Bytes(), &presentEnvelope); err != nil {
		t.Fatalf("decode initial intent response: %v", err)
	}
	setSeedACMEDNS01IntentExpiresAt(t, seed, presentEnvelope.Data.IntentID, time.Now().UTC().Add(-time.Minute))
	setSeedACMEDNS01IntentPresentRequestedAt(t, seed, presentEnvelope.Data.IntentID, time.Now().UTC().Add(time.Hour))

	statusReq := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/acme-dns01/status/"+presentEnvelope.Data.IntentID, nil)
	authorize(statusReq, token)
	statusRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(statusRec, statusReq)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("deadline-before-request status poll HTTP status=%d body=%s", statusRec.Code, statusRec.Body.String())
	}
	if strings.Contains(statusRec.Body.String(), rawValue) {
		t.Fatalf("deadline-before-request status leaked raw ACME DNS-01 value: %s", statusRec.Body.String())
	}
	var statusEnvelope struct {
		Data acmeDNS01StatusResponse `json:"data"`
	}
	if err := json.Unmarshal(statusRec.Body.Bytes(), &statusEnvelope); err != nil {
		t.Fatalf("decode deadline-before-request status response: %v", err)
	}
	if statusEnvelope.Data.IntentStatus != string(store.ACMEDNS01ChallengeIntentAmbiguous) ||
		statusEnvelope.Data.ProviderStatus != "ambiguous" ||
		statusEnvelope.Data.AgentStatus != "ambiguous" ||
		statusEnvelope.Data.PropagationState != "ambiguous" ||
		statusEnvelope.Data.ExpiresAt != "" ||
		statusEnvelope.Data.FailureCode != "" ||
		statusEnvelope.Data.FailureReason != "" ||
		statusEnvelope.Data.Retryable ||
		statusEnvelope.Data.AuthoritativeObserved ||
		statusEnvelope.Data.Evidence.IndependentAuthoritativeObserved {
		t.Fatalf("deadline-before-request status response = %#v", statusEnvelope.Data)
	}
	retained, err := seed.GetACMEDNS01ChallengeIntent(context.Background(), presentEnvelope.Data.IntentID)
	if err != nil || retained.Status != store.ACMEDNS01ChallengeIntentRequested || retained.FailureCode != "" {
		t.Fatalf("retained intent after deadline-before-request status poll = %#v err=%v, want original requested intent", retained, err)
	}
	auditJSON := fmt.Sprintf("%#v", seed.AuditEvents())
	if strings.Contains(auditJSON, rawValue) {
		t.Fatalf("deadline-before-request audit leaked raw ACME DNS-01 value: %#v", seed.AuditEvents())
	}
	if strings.Contains(auditJSON, "acme_dns01.intent.expired") {
		t.Fatalf("deadline-before-request status poll wrote expiry audit: %s", auditJSON)
	}
	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("deadline-before-request status poll reached provider: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
}

func TestACMEDNS01StatusDoesNotExpireMalformedRetainedValueFingerprint(t *testing.T) {
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}})}
	seed := store.NewSeedStore()
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	manager, err := secrets.New(secrets.Config{
		Mode: secrets.ModeDevAuto, KeyFile: filepath.Join(dir, "secrets.key"),
		KeyID: "acme-dns01-status-fingerprint-key", DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create secrets manager: %v", err)
	}
	srv := newTestServerWithSlice7Config(seed, provider, ServerConfig{
		RequireAgentZoneDeliveryFences: true,
		EnableAgentZoneRecordSets:      true,
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		SecretsManager:                 manager,
	})
	token := addScopedACMEDNS01Token(t, seed, "corp.internal.")
	const rawValue = "VbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	present := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(
		`{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"`+rawValue+`","ttl":60}`))
	present.Header.Set("Idempotency-Key", "acme-agent-status-fingerprint")
	authorize(present, token)
	presentRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(presentRec, present)
	if presentRec.Code != http.StatusAccepted {
		t.Fatalf("initial ACME intent present status=%d body=%s", presentRec.Code, presentRec.Body.String())
	}
	var presentEnvelope struct {
		Data acmeDNS01RecordResponse `json:"data"`
	}
	if err := json.Unmarshal(presentRec.Body.Bytes(), &presentEnvelope); err != nil {
		t.Fatalf("decode initial intent response: %v", err)
	}
	setSeedACMEDNS01IntentValueFingerprint(t, seed, presentEnvelope.Data.IntentID, "not-a-sha256")
	setSeedACMEDNS01IntentExpiresAt(t, seed, presentEnvelope.Data.IntentID, time.Now().UTC().Add(-time.Minute))

	statusReq := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/acme-dns01/status/"+presentEnvelope.Data.IntentID, nil)
	authorize(statusReq, token)
	statusRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(statusRec, statusReq)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("malformed retained fingerprint status poll HTTP status=%d body=%s", statusRec.Code, statusRec.Body.String())
	}
	if strings.Contains(statusRec.Body.String(), rawValue) || strings.Contains(statusRec.Body.String(), "not-a-sha256") {
		t.Fatalf("malformed retained fingerprint status leaked retained value proof: %s", statusRec.Body.String())
	}
	var statusEnvelope struct {
		Data acmeDNS01StatusResponse `json:"data"`
	}
	if err := json.Unmarshal(statusRec.Body.Bytes(), &statusEnvelope); err != nil {
		t.Fatalf("decode malformed retained fingerprint status response: %v", err)
	}
	if statusEnvelope.Data.IntentStatus != string(store.ACMEDNS01ChallengeIntentAmbiguous) ||
		statusEnvelope.Data.ProviderStatus != "ambiguous" ||
		statusEnvelope.Data.AgentStatus != "ambiguous" ||
		statusEnvelope.Data.PropagationState != "ambiguous" ||
		statusEnvelope.Data.FailureCode != "" ||
		statusEnvelope.Data.FailureReason != "" ||
		statusEnvelope.Data.Retryable ||
		statusEnvelope.Data.AuditEvidenceReference != "" ||
		statusEnvelope.Data.AuthoritativeObserved ||
		statusEnvelope.Data.Evidence.IndependentAuthoritativeObserved {
		t.Fatalf("malformed retained fingerprint status response = %#v", statusEnvelope.Data)
	}
	retained, err := seed.GetACMEDNS01ChallengeIntent(context.Background(), presentEnvelope.Data.IntentID)
	if err != nil || retained.Status != store.ACMEDNS01ChallengeIntentRequested || retained.FailureCode != "" {
		t.Fatalf("retained intent after malformed status poll = %#v err=%v, want original requested intent", retained, err)
	}
	auditJSON := fmt.Sprintf("%#v", seed.AuditEvents())
	if strings.Contains(auditJSON, rawValue) || strings.Contains(auditJSON, "not-a-sha256") {
		t.Fatalf("malformed retained fingerprint audit leaked retained value proof: %#v", seed.AuditEvents())
	}
	if strings.Contains(auditJSON, "acme_dns01.intent.expired") {
		t.Fatalf("malformed retained fingerprint status poll wrote expiry audit: %s", auditJSON)
	}
	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("malformed retained fingerprint status poll reached provider: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
}

func TestACMEDNS01StatusDoesNotExpireMalformedRetainedOwner(t *testing.T) {
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}})}
	seed := store.NewSeedStore()
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	manager, err := secrets.New(secrets.Config{
		Mode: secrets.ModeDevAuto, KeyFile: filepath.Join(dir, "secrets.key"),
		KeyID: "acme-dns01-status-owner-key", DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create secrets manager: %v", err)
	}
	srv := newTestServerWithSlice7Config(seed, provider, ServerConfig{
		RequireAgentZoneDeliveryFences: true,
		EnableAgentZoneRecordSets:      true,
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		SecretsManager:                 manager,
	})
	token := addScopedACMEDNS01Token(t, seed, "corp.internal.")
	const rawValue = "WbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	present := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(
		`{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"`+rawValue+`","ttl":60}`))
	present.Header.Set("Idempotency-Key", "acme-agent-status-owner")
	authorize(present, token)
	presentRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(presentRec, present)
	if presentRec.Code != http.StatusAccepted {
		t.Fatalf("initial ACME intent present status=%d body=%s", presentRec.Code, presentRec.Body.String())
	}
	var presentEnvelope struct {
		Data acmeDNS01RecordResponse `json:"data"`
	}
	if err := json.Unmarshal(presentRec.Body.Bytes(), &presentEnvelope); err != nil {
		t.Fatalf("decode initial intent response: %v", err)
	}
	setSeedACMEDNS01IntentOwner(t, seed, presentEnvelope.Data.IntentID, "manual_operator")
	setSeedACMEDNS01IntentExpiresAt(t, seed, presentEnvelope.Data.IntentID, time.Now().UTC().Add(-time.Minute))

	statusReq := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/acme-dns01/status/"+presentEnvelope.Data.IntentID, nil)
	authorize(statusReq, token)
	statusRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(statusRec, statusReq)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("malformed retained owner status poll HTTP status=%d body=%s", statusRec.Code, statusRec.Body.String())
	}
	if strings.Contains(statusRec.Body.String(), rawValue) || strings.Contains(statusRec.Body.String(), "manual_operator") {
		t.Fatalf("malformed retained owner status leaked retained proof: %s", statusRec.Body.String())
	}
	var statusEnvelope struct {
		Data acmeDNS01StatusResponse `json:"data"`
	}
	if err := json.Unmarshal(statusRec.Body.Bytes(), &statusEnvelope); err != nil {
		t.Fatalf("decode malformed retained owner status response: %v", err)
	}
	if statusEnvelope.Data.IntentStatus != string(store.ACMEDNS01ChallengeIntentAmbiguous) ||
		statusEnvelope.Data.ProviderStatus != "ambiguous" ||
		statusEnvelope.Data.AgentStatus != "ambiguous" ||
		statusEnvelope.Data.PropagationState != "ambiguous" ||
		statusEnvelope.Data.FailureCode != "" ||
		statusEnvelope.Data.FailureReason != "" ||
		statusEnvelope.Data.Retryable ||
		statusEnvelope.Data.AuthoritativeObserved ||
		statusEnvelope.Data.Evidence.IndependentAuthoritativeObserved {
		t.Fatalf("malformed retained owner status response = %#v", statusEnvelope.Data)
	}
	retained, err := seed.GetACMEDNS01ChallengeIntent(context.Background(), presentEnvelope.Data.IntentID)
	if err != nil || retained.Status != store.ACMEDNS01ChallengeIntentRequested || retained.FailureCode != "" {
		t.Fatalf("retained intent after malformed owner status poll = %#v err=%v, want original requested intent", retained, err)
	}
	auditJSON := fmt.Sprintf("%#v", seed.AuditEvents())
	if strings.Contains(auditJSON, rawValue) || strings.Contains(auditJSON, "manual_operator") {
		t.Fatalf("malformed retained owner audit leaked retained proof: %#v", seed.AuditEvents())
	}
	if strings.Contains(auditJSON, "acme_dns01.intent.expired") {
		t.Fatalf("malformed retained owner status poll wrote expiry audit: %s", auditJSON)
	}
	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("malformed retained owner status poll reached provider: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
}

func TestACMEDNS01StatusDoesNotExpireMalformedRetainedRequesterIdentity(t *testing.T) {
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}})}
	seed := store.NewSeedStore()
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	manager, err := secrets.New(secrets.Config{
		Mode: secrets.ModeDevAuto, KeyFile: filepath.Join(dir, "secrets.key"),
		KeyID: "acme-dns01-status-requester-key", DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create secrets manager: %v", err)
	}
	srv := newTestServerWithSlice7Config(seed, provider, ServerConfig{
		RequireAgentZoneDeliveryFences: true,
		EnableAgentZoneRecordSets:      true,
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		SecretsManager:                 manager,
	})
	token := addScopedACMEDNS01Token(t, seed, "corp.internal.")
	const rawValue = "RbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	present := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(
		`{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"`+rawValue+`","ttl":60}`))
	present.Header.Set("Idempotency-Key", "acme-agent-status-requester")
	authorize(present, token)
	presentRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(presentRec, present)
	if presentRec.Code != http.StatusAccepted {
		t.Fatalf("initial ACME intent present status=%d body=%s", presentRec.Code, presentRec.Body.String())
	}
	var presentEnvelope struct {
		Data acmeDNS01RecordResponse `json:"data"`
	}
	if err := json.Unmarshal(presentRec.Body.Bytes(), &presentEnvelope); err != nil {
		t.Fatalf("decode initial intent response: %v", err)
	}
	setSeedACMEDNS01IntentRequesterIdentity(t, seed, presentEnvelope.Data.IntentID, "securecomm\nacme")
	setSeedACMEDNS01IntentExpiresAt(t, seed, presentEnvelope.Data.IntentID, time.Now().UTC().Add(-time.Minute))

	statusReq := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/acme-dns01/status/"+presentEnvelope.Data.IntentID, nil)
	authorize(statusReq, token)
	statusRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(statusRec, statusReq)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("malformed retained requester status poll HTTP status=%d body=%s", statusRec.Code, statusRec.Body.String())
	}
	if strings.Contains(statusRec.Body.String(), rawValue) || strings.Contains(statusRec.Body.String(), "securecomm\\nacme") {
		t.Fatalf("malformed retained requester status leaked retained proof: %s", statusRec.Body.String())
	}
	var statusEnvelope struct {
		Data acmeDNS01StatusResponse `json:"data"`
	}
	if err := json.Unmarshal(statusRec.Body.Bytes(), &statusEnvelope); err != nil {
		t.Fatalf("decode malformed retained requester status response: %v", err)
	}
	if statusEnvelope.Data.IntentStatus != string(store.ACMEDNS01ChallengeIntentAmbiguous) ||
		statusEnvelope.Data.ProviderStatus != "ambiguous" ||
		statusEnvelope.Data.AgentStatus != "ambiguous" ||
		statusEnvelope.Data.PropagationState != "ambiguous" ||
		statusEnvelope.Data.FailureCode != "" ||
		statusEnvelope.Data.FailureReason != "" ||
		statusEnvelope.Data.Retryable ||
		statusEnvelope.Data.AuthoritativeObserved ||
		statusEnvelope.Data.Evidence.IndependentAuthoritativeObserved {
		t.Fatalf("malformed retained requester status response = %#v", statusEnvelope.Data)
	}
	retained, err := seed.GetACMEDNS01ChallengeIntent(context.Background(), presentEnvelope.Data.IntentID)
	if err != nil || retained.Status != store.ACMEDNS01ChallengeIntentRequested || retained.FailureCode != "" {
		t.Fatalf("retained intent after malformed requester status poll = %#v err=%v, want original requested intent", retained, err)
	}
	auditJSON := fmt.Sprintf("%#v", seed.AuditEvents())
	if strings.Contains(auditJSON, rawValue) || strings.Contains(auditJSON, "securecomm\nacme") {
		t.Fatalf("malformed retained requester audit leaked retained proof: %#v", seed.AuditEvents())
	}
	if strings.Contains(auditJSON, "acme_dns01.intent.expired") {
		t.Fatalf("malformed retained requester status poll wrote expiry audit: %s", auditJSON)
	}
	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("malformed retained requester status poll reached provider: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
}

func TestACMEDNS01StatusDoesNotExpireMalformedRetainedIdempotencyKey(t *testing.T) {
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}})}
	seed := store.NewSeedStore()
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	manager, err := secrets.New(secrets.Config{
		Mode: secrets.ModeDevAuto, KeyFile: filepath.Join(dir, "secrets.key"),
		KeyID: "acme-dns01-status-idempotency-key", DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create secrets manager: %v", err)
	}
	srv := newTestServerWithSlice7Config(seed, provider, ServerConfig{
		RequireAgentZoneDeliveryFences: true,
		EnableAgentZoneRecordSets:      true,
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		SecretsManager:                 manager,
	})
	token := addScopedACMEDNS01Token(t, seed, "corp.internal.")
	const rawValue = "RbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	present := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(
		`{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"`+rawValue+`","ttl":60}`))
	present.Header.Set("Idempotency-Key", "acme-agent-status-key")
	authorize(present, token)
	presentRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(presentRec, present)
	if presentRec.Code != http.StatusAccepted {
		t.Fatalf("initial ACME intent present status=%d body=%s", presentRec.Code, presentRec.Body.String())
	}
	var presentEnvelope struct {
		Data acmeDNS01RecordResponse `json:"data"`
	}
	if err := json.Unmarshal(presentRec.Body.Bytes(), &presentEnvelope); err != nil {
		t.Fatalf("decode initial intent response: %v", err)
	}
	setSeedACMEDNS01IntentIdempotencyKey(t, seed, presentEnvelope.Data.IntentID, "acme-agent,status-key")
	setSeedACMEDNS01IntentExpiresAt(t, seed, presentEnvelope.Data.IntentID, time.Now().UTC().Add(-time.Minute))

	statusReq := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/acme-dns01/status/"+presentEnvelope.Data.IntentID, nil)
	authorize(statusReq, token)
	statusRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(statusRec, statusReq)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("malformed retained idempotency status poll HTTP status=%d body=%s", statusRec.Code, statusRec.Body.String())
	}
	if strings.Contains(statusRec.Body.String(), rawValue) || strings.Contains(statusRec.Body.String(), "acme-agent,status-key") {
		t.Fatalf("malformed retained idempotency status leaked retained proof: %s", statusRec.Body.String())
	}
	var statusEnvelope struct {
		Data acmeDNS01StatusResponse `json:"data"`
	}
	if err := json.Unmarshal(statusRec.Body.Bytes(), &statusEnvelope); err != nil {
		t.Fatalf("decode malformed retained idempotency status response: %v", err)
	}
	if statusEnvelope.Data.IntentStatus != string(store.ACMEDNS01ChallengeIntentAmbiguous) ||
		statusEnvelope.Data.ProviderStatus != "ambiguous" ||
		statusEnvelope.Data.AgentStatus != "ambiguous" ||
		statusEnvelope.Data.PropagationState != "ambiguous" ||
		statusEnvelope.Data.FailureCode != "" ||
		statusEnvelope.Data.FailureReason != "" ||
		statusEnvelope.Data.Retryable ||
		statusEnvelope.Data.AuthoritativeObserved ||
		statusEnvelope.Data.Evidence.IndependentAuthoritativeObserved {
		t.Fatalf("malformed retained idempotency status response = %#v", statusEnvelope.Data)
	}
	retained, err := seed.GetACMEDNS01ChallengeIntent(context.Background(), presentEnvelope.Data.IntentID)
	if err != nil || retained.Status != store.ACMEDNS01ChallengeIntentRequested || retained.FailureCode != "" {
		t.Fatalf("retained intent after malformed idempotency status poll = %#v err=%v, want original requested intent", retained, err)
	}
	auditJSON := fmt.Sprintf("%#v", seed.AuditEvents())
	if strings.Contains(auditJSON, rawValue) || strings.Contains(auditJSON, "acme-agent,status-key") {
		t.Fatalf("malformed retained idempotency audit leaked retained proof: %#v", seed.AuditEvents())
	}
	if strings.Contains(auditJSON, "acme_dns01.intent.expired") {
		t.Fatalf("malformed retained idempotency status poll wrote expiry audit: %s", auditJSON)
	}
	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("malformed retained idempotency status poll reached provider: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
}

func TestACMEDNS01StatusDoesNotExpireMalformedRetainedPresentRequestedAt(t *testing.T) {
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}})}
	seed := store.NewSeedStore()
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	manager, err := secrets.New(secrets.Config{
		Mode: secrets.ModeDevAuto, KeyFile: filepath.Join(dir, "secrets.key"),
		KeyID: "acme-dns01-status-present-request-key", DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create secrets manager: %v", err)
	}
	srv := newTestServerWithSlice7Config(seed, provider, ServerConfig{
		RequireAgentZoneDeliveryFences: true,
		EnableAgentZoneRecordSets:      true,
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		SecretsManager:                 manager,
	})
	token := addScopedACMEDNS01Token(t, seed, "corp.internal.")
	const rawValue = "SbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	present := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(
		`{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"`+rawValue+`","ttl":60}`))
	present.Header.Set("Idempotency-Key", "acme-agent-status-present-request")
	authorize(present, token)
	presentRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(presentRec, present)
	if presentRec.Code != http.StatusAccepted {
		t.Fatalf("initial ACME intent present status=%d body=%s", presentRec.Code, presentRec.Body.String())
	}
	var presentEnvelope struct {
		Data acmeDNS01RecordResponse `json:"data"`
	}
	if err := json.Unmarshal(presentRec.Body.Bytes(), &presentEnvelope); err != nil {
		t.Fatalf("decode initial intent response: %v", err)
	}
	setSeedACMEDNS01IntentPresentRequestedAtRaw(t, seed, presentEnvelope.Data.IntentID, "not-a-timestamp")
	setSeedACMEDNS01IntentExpiresAt(t, seed, presentEnvelope.Data.IntentID, time.Now().UTC().Add(-time.Minute))

	statusReq := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/acme-dns01/status/"+presentEnvelope.Data.IntentID, nil)
	authorize(statusReq, token)
	statusRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(statusRec, statusReq)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("malformed retained presentRequestedAt status poll HTTP status=%d body=%s", statusRec.Code, statusRec.Body.String())
	}
	if strings.Contains(statusRec.Body.String(), rawValue) || strings.Contains(statusRec.Body.String(), "not-a-timestamp") {
		t.Fatalf("malformed retained presentRequestedAt status leaked retained proof: %s", statusRec.Body.String())
	}
	var statusEnvelope struct {
		Data acmeDNS01StatusResponse `json:"data"`
	}
	if err := json.Unmarshal(statusRec.Body.Bytes(), &statusEnvelope); err != nil {
		t.Fatalf("decode malformed retained presentRequestedAt status response: %v", err)
	}
	if statusEnvelope.Data.IntentStatus != string(store.ACMEDNS01ChallengeIntentAmbiguous) ||
		statusEnvelope.Data.ProviderStatus != "ambiguous" ||
		statusEnvelope.Data.AgentStatus != "ambiguous" ||
		statusEnvelope.Data.PropagationState != "ambiguous" ||
		statusEnvelope.Data.FailureCode != "" ||
		statusEnvelope.Data.FailureReason != "" ||
		statusEnvelope.Data.Retryable ||
		statusEnvelope.Data.AuthoritativeObserved ||
		statusEnvelope.Data.Evidence.IndependentAuthoritativeObserved {
		t.Fatalf("malformed retained presentRequestedAt status response = %#v", statusEnvelope.Data)
	}
	retained, err := seed.GetACMEDNS01ChallengeIntent(context.Background(), presentEnvelope.Data.IntentID)
	if err != nil || retained.Status != store.ACMEDNS01ChallengeIntentRequested || retained.FailureCode != "" {
		t.Fatalf("retained intent after malformed presentRequestedAt status poll = %#v err=%v, want original requested intent", retained, err)
	}
	auditJSON := fmt.Sprintf("%#v", seed.AuditEvents())
	if strings.Contains(auditJSON, rawValue) || strings.Contains(auditJSON, "not-a-timestamp") {
		t.Fatalf("malformed retained presentRequestedAt audit leaked retained proof: %#v", seed.AuditEvents())
	}
	if strings.Contains(auditJSON, "acme_dns01.intent.expired") {
		t.Fatalf("malformed retained presentRequestedAt status poll wrote expiry audit: %s", auditJSON)
	}
	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("malformed retained presentRequestedAt status poll reached provider: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
}

func TestACMEDNS01StatusDoesNotExpireMalformedRetainedLifecycleTimestamp(t *testing.T) {
	for _, tc := range []struct {
		name      string
		fieldName string
		rawValue  string
	}{
		{name: "createdAt", fieldName: "CreatedAt", rawValue: "not-a-created-timestamp"},
		{name: "updatedAt", fieldName: "UpdatedAt", rawValue: "not-an-updated-timestamp"},
		{name: "createdAt after updatedAt", fieldName: "CreatedAt", rawValue: "2099-01-01T00:00:00Z"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
				Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
			}})}
			seed := store.NewSeedStore()
			dir := t.TempDir()
			signer, err := signing.New(signing.Config{
				Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
				PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
			})
			if err != nil {
				t.Fatalf("create desired-state signer: %v", err)
			}
			manager, err := secrets.New(secrets.Config{
				Mode: secrets.ModeDevAuto, KeyFile: filepath.Join(dir, "secrets.key"),
				KeyID: "acme-dns01-status-lifecycle-key", DevAutoCreate: true,
			})
			if err != nil {
				t.Fatalf("create secrets manager: %v", err)
			}
			srv := newTestServerWithSlice7Config(seed, provider, ServerConfig{
				RequireAgentZoneDeliveryFences: true,
				EnableAgentZoneRecordSets:      true,
				DesiredStateSigner:             signer,
				DesiredStateExpiryEnforced:     true,
				SecretsManager:                 manager,
			})
			token := addScopedACMEDNS01Token(t, seed, "corp.internal.")
			const rawValue = "TbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
			present := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(
				`{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"`+rawValue+`","ttl":60}`))
			present.Header.Set("Idempotency-Key", "acme-agent-status-lifecycle-"+tc.name)
			authorize(present, token)
			presentRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(presentRec, present)
			if presentRec.Code != http.StatusAccepted {
				t.Fatalf("initial ACME intent present status=%d body=%s", presentRec.Code, presentRec.Body.String())
			}
			var presentEnvelope struct {
				Data acmeDNS01RecordResponse `json:"data"`
			}
			if err := json.Unmarshal(presentRec.Body.Bytes(), &presentEnvelope); err != nil {
				t.Fatalf("decode initial intent response: %v", err)
			}
			setSeedACMEDNS01IntentLifecycleTimestampRaw(t, seed, presentEnvelope.Data.IntentID, tc.fieldName, tc.rawValue)
			setSeedACMEDNS01IntentExpiresAt(t, seed, presentEnvelope.Data.IntentID, time.Now().UTC().Add(-time.Minute))
			setSeedACMEDNS01IntentLifecycleTimestampRaw(t, seed, presentEnvelope.Data.IntentID, tc.fieldName, tc.rawValue)

			statusReq := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/acme-dns01/status/"+presentEnvelope.Data.IntentID, nil)
			authorize(statusReq, token)
			statusRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(statusRec, statusReq)
			if statusRec.Code != http.StatusOK {
				t.Fatalf("malformed retained %s status poll HTTP status=%d body=%s", tc.name, statusRec.Code, statusRec.Body.String())
			}
			if strings.Contains(statusRec.Body.String(), rawValue) || strings.Contains(statusRec.Body.String(), tc.rawValue) {
				t.Fatalf("malformed retained %s status leaked retained proof: %s", tc.name, statusRec.Body.String())
			}
			var statusEnvelope struct {
				Data acmeDNS01StatusResponse `json:"data"`
			}
			if err := json.Unmarshal(statusRec.Body.Bytes(), &statusEnvelope); err != nil {
				t.Fatalf("decode malformed retained %s status response: %v", tc.name, err)
			}
			if statusEnvelope.Data.IntentStatus != string(store.ACMEDNS01ChallengeIntentAmbiguous) ||
				statusEnvelope.Data.ProviderStatus != "ambiguous" ||
				statusEnvelope.Data.AgentStatus != "ambiguous" ||
				statusEnvelope.Data.PropagationState != "ambiguous" ||
				statusEnvelope.Data.FailureCode != "" ||
				statusEnvelope.Data.FailureReason != "" ||
				statusEnvelope.Data.Retryable ||
				statusEnvelope.Data.AuthoritativeObserved ||
				statusEnvelope.Data.Evidence.IndependentAuthoritativeObserved {
				t.Fatalf("malformed retained %s status response = %#v", tc.name, statusEnvelope.Data)
			}
			retained, err := seed.GetACMEDNS01ChallengeIntent(context.Background(), presentEnvelope.Data.IntentID)
			if err != nil || retained.Status != store.ACMEDNS01ChallengeIntentRequested || retained.FailureCode != "" {
				t.Fatalf("retained intent after malformed %s status poll = %#v err=%v, want original requested intent", tc.name, retained, err)
			}
			auditJSON := fmt.Sprintf("%#v", seed.AuditEvents())
			if strings.Contains(auditJSON, rawValue) || strings.Contains(auditJSON, tc.rawValue) {
				t.Fatalf("malformed retained %s audit leaked retained proof: %#v", tc.name, seed.AuditEvents())
			}
			if strings.Contains(auditJSON, "acme_dns01.intent.expired") {
				t.Fatalf("malformed retained %s status poll wrote expiry audit: %s", tc.name, auditJSON)
			}
			upsertCalls, deleteCalls := provider.mutationCalls()
			if upsertCalls != 0 || deleteCalls != 0 {
				t.Fatalf("malformed retained %s status poll reached provider: upsert=%d delete=%d", tc.name, upsertCalls, deleteCalls)
			}
		})
	}
}

func TestACMEDNS01PresentRejectsSameKeyRequestedReplayWithFutureProof(t *testing.T) {
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}})}
	seed := store.NewSeedStore()
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	manager, err := secrets.New(secrets.Config{
		Mode: secrets.ModeDevAuto, KeyFile: filepath.Join(dir, "secrets.key"),
		KeyID: "acme-dns01-requested-replay-key", DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create secrets manager: %v", err)
	}
	srv := newTestServerWithSlice7Config(seed, provider, ServerConfig{
		RequireAgentZoneDeliveryFences: true,
		EnableAgentZoneRecordSets:      true,
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		SecretsManager:                 manager,
	})
	token := addScopedACMEDNS01Token(t, seed, "corp.internal.")
	const rawValue = "WbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	const idempotencyKey = "acme-agent-intent-requested-future-proof-replay"
	body := `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"` + rawValue + `","ttl":60}`

	first := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(body))
	first.Header.Set("Idempotency-Key", idempotencyKey)
	authorize(first, token)
	firstRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(firstRec, first)
	if firstRec.Code != http.StatusAccepted {
		t.Fatalf("initial ACME intent present status=%d body=%s", firstRec.Code, firstRec.Body.String())
	}
	var firstEnvelope struct {
		Data acmeDNS01RecordResponse `json:"data"`
	}
	if err := json.Unmarshal(firstRec.Body.Bytes(), &firstEnvelope); err != nil {
		t.Fatalf("decode initial intent response: %v", err)
	}
	setSeedACMEDNS01IntentRequestedFutureProof(t, seed, firstEnvelope.Data.IntentID, "acme-agent-intent-requested-future-delivery", 41)

	replay := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(body))
	replay.Header.Set("Idempotency-Key", idempotencyKey)
	authorize(replay, token)
	replayRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(replayRec, replay)
	if replayRec.Code != http.StatusConflict || responseErrorCode(t, replayRec) != "ACME_DNS01_INTENT_REPLAY_NOT_PENDING" {
		t.Fatalf("requested future-proof replay status/code=%d/%s body=%s", replayRec.Code, responseErrorCode(t, replayRec), replayRec.Body.String())
	}
	if strings.Contains(replayRec.Body.String(), rawValue) || strings.Contains(replayRec.Body.String(), "acme-agent-intent-requested-future-delivery") {
		t.Fatalf("requested future-proof replay leaked raw value or delivery proof: %s", replayRec.Body.String())
	}
	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("requested future-proof replay reached provider: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
}

func TestACMEDNS01PresentReplaysRetainedPendingIntentStatuses(t *testing.T) {
	for _, tc := range []struct {
		name       string
		status     store.ACMEDNS01ChallengeIntentStatus
		deliveryID string
		generation int64
	}{
		{name: "desired", status: store.ACMEDNS01ChallengeIntentDesired, deliveryID: "acme-agent-intent-desired-replay-delivery", generation: 31},
		{name: "queued", status: store.ACMEDNS01ChallengeIntentQueued, deliveryID: "acme-agent-intent-queued-replay-delivery", generation: 32},
		{name: "delivered", status: store.ACMEDNS01ChallengeIntentDelivered, deliveryID: "acme-agent-intent-delivered-replay-delivery", generation: 33},
		{name: "agent acknowledged", status: store.ACMEDNS01ChallengeIntentAgentAcknowledged, deliveryID: "acme-agent-intent-ack-replay-delivery", generation: 34},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
				Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
			}})}
			seed := store.NewSeedStore()
			dir := t.TempDir()
			signer, err := signing.New(signing.Config{
				Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
				PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
			})
			if err != nil {
				t.Fatalf("create desired-state signer: %v", err)
			}
			manager, err := secrets.New(secrets.Config{
				Mode: secrets.ModeDevAuto, KeyFile: filepath.Join(dir, "secrets.key"),
				KeyID: "acme-dns01-pending-replay-key", DevAutoCreate: true,
			})
			if err != nil {
				t.Fatalf("create secrets manager: %v", err)
			}
			srv := newTestServerWithSlice7Config(seed, provider, ServerConfig{
				RequireAgentZoneDeliveryFences: true,
				EnableAgentZoneRecordSets:      true,
				DesiredStateSigner:             signer,
				DesiredStateExpiryEnforced:     true,
				SecretsManager:                 manager,
			})
			token := addScopedACMEDNS01Token(t, seed, "corp.internal.")
			const rawValue = "XbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
			const idempotencyKey = "acme-agent-intent-pending-replay"
			body := `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"` + rawValue + `","ttl":60}`

			first := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(body))
			first.Header.Set("Idempotency-Key", idempotencyKey)
			authorize(first, token)
			firstRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(firstRec, first)
			if firstRec.Code != http.StatusAccepted {
				t.Fatalf("initial ACME intent present status=%d body=%s", firstRec.Code, firstRec.Body.String())
			}
			var firstEnvelope struct {
				Data acmeDNS01RecordResponse `json:"data"`
			}
			if err := json.Unmarshal(firstRec.Body.Bytes(), &firstEnvelope); err != nil {
				t.Fatalf("decode initial intent response: %v", err)
			}
			setSeedACMEDNS01IntentPublicationState(t, seed, firstEnvelope.Data.IntentID, tc.status, tc.deliveryID, tc.generation)

			replay := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(body))
			replay.Header.Set("Idempotency-Key", idempotencyKey)
			authorize(replay, token)
			replayRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(replayRec, replay)
			if replayRec.Code != http.StatusAccepted {
				t.Fatalf("pending retained intent replay status=%d body=%s", replayRec.Code, replayRec.Body.String())
			}
			if strings.Contains(replayRec.Body.String(), rawValue) {
				t.Fatalf("pending retained intent replay leaked raw ACME DNS-01 value: %s", replayRec.Body.String())
			}
			var replayEnvelope struct {
				Data acmeDNS01RecordResponse `json:"data"`
			}
			if err := json.Unmarshal(replayRec.Body.Bytes(), &replayEnvelope); err != nil {
				t.Fatalf("decode pending retained intent replay response: %v", err)
			}
			if replayEnvelope.Data.IntentID != firstEnvelope.Data.IntentID ||
				replayEnvelope.Data.IntentStatus != string(tc.status) ||
				replayEnvelope.Data.ProviderStatus != "intent_recorded" ||
				replayEnvelope.Data.PropagationState != "awaiting_agent_publication" ||
				replayEnvelope.Data.ValuePresent {
				t.Fatalf("pending retained intent replay response = %#v, want %s durable intent pending Agent publication", replayEnvelope.Data, tc.status)
			}
			upsertCalls, deleteCalls := provider.mutationCalls()
			if upsertCalls != 0 || deleteCalls != 0 {
				t.Fatalf("pending retained same-key replay reached provider: upsert=%d delete=%d", upsertCalls, deleteCalls)
			}
		})
	}
}

func TestACMEDNS01PresentReplayPendingRejectsCorruptAgentAcknowledgementProof(t *testing.T) {
	now := time.Now().UTC()
	presentRequestedAt := now.Add(-5 * time.Minute).Format(time.RFC3339Nano)
	expiresAt := now.Add(5 * time.Minute).Format(time.RFC3339Nano)
	validAgentAcknowledgedAt := now.Add(-4 * time.Minute).Format(time.RFC3339Nano)
	agentAcknowledgedBeforeRequest := now.Add(-6 * time.Minute).Format(time.RFC3339Nano)

	base := store.ACMEDNS01ChallengeIntent{
		Status:             store.ACMEDNS01ChallengeIntentAgentAcknowledged,
		PresentRequestedAt: presentRequestedAt,
		ExpiresAt:          expiresAt,
		CreatedAt:          presentRequestedAt,
		UpdatedAt:          now.Format(time.RFC3339Nano),
		DesiredGeneration:  34,
		DeliveryID:         "acme-agent-intent-ack-replay-delivery",
	}
	valid := base
	valid.AgentAcknowledgedAt = validAgentAcknowledgedAt
	if !acmeDNS01PresentIntentReplayPending(valid) {
		t.Fatal("valid Agent-acknowledged retained intent was not accepted as pending replay")
	}

	for _, tc := range []struct {
		name                string
		agentAcknowledgedAt string
	}{
		{name: "malformed ack timestamp", agentAcknowledgedAt: "not-rfc3339"},
		{name: "ack before request", agentAcknowledgedAt: agentAcknowledgedBeforeRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			intent := base
			intent.AgentAcknowledgedAt = tc.agentAcknowledgedAt
			if acmeDNS01PresentIntentReplayPending(intent) {
				t.Fatalf("accepted corrupt Agent acknowledgement proof %q as pending replay", tc.agentAcknowledgedAt)
			}
		})
	}
}

func TestACMEDNS01CleanupRecordsDurableIntentWhenAgentPublicationPrerequisitesAreConfigured(t *testing.T) {
	const rawValue = "TbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}})}
	seed := store.NewSeedStore()
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	manager, err := secrets.New(secrets.Config{
		Mode: secrets.ModeDevAuto, KeyFile: filepath.Join(dir, "secrets.key"),
		KeyID: "acme-dns01-cleanup-key", DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create secrets manager: %v", err)
	}
	srv := newTestServerWithSlice7Config(seed, provider, ServerConfig{
		RequireAgentZoneDeliveryFences: true,
		EnableAgentZoneRecordSets:      true,
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		SecretsManager:                 manager,
	})
	token := addScopedACMEDNS01Token(t, seed, "corp.internal.")
	intent := seedACMEDNS01ObservationPendingIntent(t, seed, "_acme-challenge.api.corp.internal.", rawValue)
	if _, err := seed.MarkACMEDNS01ChallengeIntentsObserved(context.Background(), "z1", "_acme-challenge.api.corp.internal.", intent.ValueFingerprint, audit.Event{
		ActorID: "securecomm-acme", ActorType: "service", Action: "acme_dns01.intent.observed", Result: "success",
	}); err != nil {
		t.Fatalf("mark observed seed intent: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup", bytes.NewBufferString(
		`{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"`+rawValue+`"}`))
	req.Header.Set("Idempotency-Key", "acme-agent-intent-cleanup")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("fenced ACME cleanup intent status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), rawValue) {
		t.Fatalf("cleanup intent response leaked raw ACME DNS-01 value: %s", rec.Body.String())
	}
	var envelope struct {
		Data acmeDNS01RecordResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode cleanup intent response: %v", err)
	}
	if envelope.Data.IntentID != intent.ID ||
		envelope.Data.IntentStatus != string(store.ACMEDNS01ChallengeIntentCleanupRequested) ||
		envelope.Data.ProviderStatus != "cleanup_intent_recorded" ||
		envelope.Data.PropagationState != "awaiting_agent_cleanup" ||
		!envelope.Data.ValuePresent ||
		!envelope.Data.Retryable ||
		envelope.Data.Evidence.Source != "manager-durable-cleanup-intent" ||
		envelope.Data.Evidence.Mode != "fenced-agent-intent" ||
		envelope.Data.Evidence.ProviderReadbackObserved ||
		envelope.Data.Evidence.IndependentAuthoritativeObserved {
		t.Fatalf("cleanup intent response = %#v, want cleanup_requested durable intent", envelope.Data)
	}
	retained, err := seed.GetACMEDNS01ChallengeIntent(context.Background(), intent.ID)
	if err != nil {
		t.Fatalf("GetACMEDNS01ChallengeIntent: %v", err)
	}
	if retained.Status != store.ACMEDNS01ChallengeIntentCleanupRequested ||
		retained.CleanupRequestedAt == "" ||
		retained.ObservedAt == "" {
		t.Fatalf("stored cleanup intent = %#v, want cleanup_requested with observation proof retained", retained)
	}
	setSeedACMEDNS01IntentCleanupDesired(t, seed, intent.ID, "acme-cleanup-desired-replay-delivery", 29)
	duplicateCleanup := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup", bytes.NewBufferString(
		`{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"`+rawValue+`"}`))
	duplicateCleanup.Header.Set("Idempotency-Key", "acme-agent-intent-cleanup-desired-replay")
	authorize(duplicateCleanup, token)
	duplicateCleanupResponse := httptest.NewRecorder()
	srv.Handler().ServeHTTP(duplicateCleanupResponse, duplicateCleanup)
	if duplicateCleanupResponse.Code != http.StatusAccepted {
		t.Fatalf("duplicate cleanup after cleanup_desired status=%d body=%s", duplicateCleanupResponse.Code, duplicateCleanupResponse.Body.String())
	}
	var duplicateEnvelope struct {
		Data acmeDNS01RecordResponse `json:"data"`
	}
	if err := json.Unmarshal(duplicateCleanupResponse.Body.Bytes(), &duplicateEnvelope); err != nil {
		t.Fatalf("decode duplicate cleanup response: %v", err)
	}
	if duplicateEnvelope.Data.IntentID != intent.ID ||
		duplicateEnvelope.Data.IntentStatus != string(store.ACMEDNS01ChallengeIntentCleanupDesired) ||
		duplicateEnvelope.Data.ProviderStatus != "cleanup_intent_recorded" ||
		duplicateEnvelope.Data.PropagationState != "awaiting_agent_cleanup" ||
		!duplicateEnvelope.Data.Retryable ||
		duplicateEnvelope.Data.Evidence.Source != "manager-durable-cleanup-intent" ||
		duplicateEnvelope.Data.Evidence.Mode != "fenced-agent-intent" ||
		duplicateEnvelope.Data.Evidence.ProviderReadbackObserved ||
		duplicateEnvelope.Data.Evidence.IndependentAuthoritativeObserved {
		t.Fatalf("duplicate cleanup response = %#v, want retained cleanup_desired intent", duplicateEnvelope.Data)
	}
	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("durable cleanup intent reached provider: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
	records, err := seed.SearchRecords(context.Background(), store.RecordSearchFilter{ZoneID: "z1", Type: models.RecordTypeTXT})
	if err != nil {
		t.Fatalf("SearchRecords after intent cleanup: %v", err)
	}
	for _, record := range records {
		if record.Owner == acmeDNS01Owner {
			t.Fatalf("durable cleanup intent created or mutated Manager DNS record before Agent delivery: %#v", records)
		}
	}
	if strings.Contains(fmt.Sprintf("%#v", seed.AuditEvents()), rawValue) {
		t.Fatalf("cleanup intent audit leaked raw ACME DNS-01 value: %#v", seed.AuditEvents())
	}
}

func TestACMEDNS01CleanupRejectsCleanupRequestedReplayWithFutureProof(t *testing.T) {
	const rawValue = "ZcCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}})}
	seed := store.NewSeedStore()
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	manager, err := secrets.New(secrets.Config{
		Mode: secrets.ModeDevAuto, KeyFile: filepath.Join(dir, "secrets.key"),
		KeyID: "acme-dns01-cleanup-replay-key", DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create secrets manager: %v", err)
	}
	srv := newTestServerWithSlice7Config(seed, provider, ServerConfig{
		RequireAgentZoneDeliveryFences: true,
		EnableAgentZoneRecordSets:      true,
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		SecretsManager:                 manager,
	})
	token := addScopedACMEDNS01Token(t, seed, "corp.internal.")
	intent := seedACMEDNS01ObservationPendingIntent(t, seed, "_acme-challenge.api.corp.internal.", rawValue)
	if _, err := seed.MarkACMEDNS01ChallengeIntentsObserved(context.Background(), "z1", "_acme-challenge.api.corp.internal.", intent.ValueFingerprint, audit.Event{
		ActorID: "securecomm-acme", ActorType: "service", Action: "acme_dns01.intent.observed", Result: "success",
	}); err != nil {
		t.Fatalf("mark observed seed intent: %v", err)
	}
	body := `{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"` + rawValue + `"}`

	first := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup", bytes.NewBufferString(body))
	first.Header.Set("Idempotency-Key", "acme-agent-intent-cleanup-requested-future-proof")
	authorize(first, token)
	firstRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(firstRec, first)
	if firstRec.Code != http.StatusAccepted {
		t.Fatalf("initial cleanup intent status=%d body=%s", firstRec.Code, firstRec.Body.String())
	}
	setSeedACMEDNS01IntentCleanupRequestedFutureProof(t, seed, intent.ID, 53)

	replay := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup", bytes.NewBufferString(body))
	replay.Header.Set("Idempotency-Key", "acme-agent-intent-cleanup-requested-future-proof-replay")
	authorize(replay, token)
	replayRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(replayRec, replay)
	if replayRec.Code != http.StatusConflict || responseErrorCode(t, replayRec) != "ACME_DNS01_INTENT_NOT_OBSERVED" {
		t.Fatalf("cleanup-requested future-proof replay status/code=%d/%s body=%s", replayRec.Code, responseErrorCode(t, replayRec), replayRec.Body.String())
	}
	if strings.Contains(replayRec.Body.String(), rawValue) {
		t.Fatalf("cleanup-requested future-proof replay leaked raw ACME DNS-01 value: %s", replayRec.Body.String())
	}
	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("cleanup-requested future-proof replay reached provider: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
}

func TestACMEDNS01CleanupStaleRecordsDurableIntentsWhenAgentPublicationPrerequisitesAreConfigured(t *testing.T) {
	const staleValue = "VcCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	const freshValue = "WcCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}})}
	seed := store.NewSeedStore()
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	manager, err := secrets.New(secrets.Config{
		Mode: secrets.ModeDevAuto, KeyFile: filepath.Join(dir, "secrets.key"),
		KeyID: "acme-dns01-stale-cleanup-key", DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create secrets manager: %v", err)
	}
	srv := newTestServerWithSlice7Config(seed, provider, ServerConfig{
		RequireAgentZoneDeliveryFences: true,
		EnableAgentZoneRecordSets:      true,
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		SecretsManager:                 manager,
	})
	token := addScopedACMEDNS01Token(t, seed, "corp.internal.")
	createObservedIntent := func(idempotencyKey string, challengeFQDN string, rawValue string, presentRequestedAt time.Time) store.ACMEDNS01ChallengeIntent {
		t.Helper()
		intent, err := seed.CreateACMEDNS01ChallengeIntent(context.Background(), store.ACMEDNS01ChallengeIntentCreate{
			ZoneID:               "z1",
			ChallengeFQDN:        challengeFQDN,
			ValueFingerprint:     acmeDNS01ValueFingerprint(rawValue),
			ProtectedValue:       `{"algorithm":"AES-256-GCM","keyId":"acme-key","nonce":"nonce-for-acme-key","ciphertext":"ciphertext-for-acme-key"}`,
			ProtectedValueKeyID:  "acme-key",
			Owner:                acmeDNS01Owner,
			RequesterIdentity:    "securecomm-acme",
			CertificateRequestID: "certreq-20260725-stale",
			TTL:                  60,
			ExpiresAt:            time.Now().UTC().Add(15 * time.Minute),
			IdempotencyKey:       idempotencyKey,
			CorrelationID:        idempotencyKey + "-correlation",
		}, audit.Event{ActorID: "securecomm-acme", ActorType: "service", Action: "acme_dns01.intent.created", Result: "success"})
		if err != nil {
			t.Fatalf("CreateACMEDNS01ChallengeIntent %s: %v", idempotencyKey, err)
		}
		setSeedACMEDNS01IntentPresentRequestedAt(t, seed, intent.ID, presentRequestedAt)
		setSeedACMEDNS01IntentObserved(t, seed, intent.ID, idempotencyKey+"-delivery", 41)
		return intent
	}
	now := time.Now().UTC()
	stale := createObservedIntent("acme-agent-intent-cleanup-stale", "_acme-challenge.stale.corp.internal.", staleValue, now.Add(-2*time.Hour))
	fresh := createObservedIntent("acme-agent-intent-cleanup-fresh", "_acme-challenge.fresh.corp.internal.", freshValue, now.Add(-time.Minute))

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup-stale", bytes.NewBufferString(`{"zone":"corp.internal.","older_than_seconds":300}`))
	req.Header.Set("Idempotency-Key", "acme-agent-intent-cleanup-stale-request")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("fenced ACME cleanup-stale intent status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), staleValue) || strings.Contains(rec.Body.String(), freshValue) {
		t.Fatalf("cleanup-stale intent response leaked raw ACME DNS-01 value: %s", rec.Body.String())
	}
	var envelope struct {
		Data acmeDNS01CleanupStaleResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode cleanup-stale intent response: %v", err)
	}
	if envelope.Data.CleanedRecords != 0 ||
		envelope.Data.IntentCount != 1 ||
		len(envelope.Data.IntentIDs) != 1 ||
		envelope.Data.IntentIDs[0] != stale.ID ||
		envelope.Data.ProviderStatus != "cleanup_intent_recorded" ||
		envelope.Data.PropagationState != "awaiting_agent_cleanup" ||
		!envelope.Data.Retryable ||
		envelope.Data.Evidence.Source != "manager-durable-cleanup-intent" ||
		envelope.Data.Evidence.Mode != "fenced-agent-intent" ||
		envelope.Data.Evidence.ProviderReadbackObserved ||
		envelope.Data.Evidence.IndependentAuthoritativeObserved {
		t.Fatalf("cleanup-stale intent response = %#v, want one durable stale cleanup intent without provider proof", envelope.Data)
	}
	retainedStale, err := seed.GetACMEDNS01ChallengeIntent(context.Background(), stale.ID)
	if err != nil || retainedStale.Status != store.ACMEDNS01ChallengeIntentCleanupRequested || retainedStale.CleanupRequestedAt == "" {
		t.Fatalf("stale intent after cleanup-stale = %#v err=%v, want cleanup_requested", retainedStale, err)
	}
	retainedFresh, err := seed.GetACMEDNS01ChallengeIntent(context.Background(), fresh.ID)
	if err != nil || retainedFresh.Status != store.ACMEDNS01ChallengeIntentObserved {
		t.Fatalf("fresh intent after cleanup-stale = %#v err=%v, want observed", retainedFresh, err)
	}
	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("durable cleanup-stale intent reached provider: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
	records, err := seed.SearchRecords(context.Background(), store.RecordSearchFilter{ZoneID: "z1", Type: models.RecordTypeTXT})
	if err != nil {
		t.Fatalf("SearchRecords after cleanup-stale intent: %v", err)
	}
	for _, record := range records {
		if record.Owner == acmeDNS01Owner {
			t.Fatalf("durable cleanup-stale intent created or mutated Manager ACME DNS record before Agent delivery: %#v", records)
		}
	}
	if strings.Contains(fmt.Sprintf("%#v", seed.AuditEvents()), staleValue) ||
		strings.Contains(fmt.Sprintf("%#v", seed.AuditEvents()), freshValue) {
		t.Fatalf("cleanup-stale intent audit leaked raw ACME DNS-01 value: %#v", seed.AuditEvents())
	}
}

func TestACMEDNS01CleanupStaleIgnoresMalformedRetainedIntentID(t *testing.T) {
	const staleValue = "XcCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}})}
	seed := store.NewSeedStore()
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	manager, err := secrets.New(secrets.Config{
		Mode: secrets.ModeDevAuto, KeyFile: filepath.Join(dir, "secrets.key"),
		KeyID: "acme-dns01-stale-cleanup-id-key", DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create secrets manager: %v", err)
	}
	srv := newTestServerWithSlice7Config(seed, provider, ServerConfig{
		RequireAgentZoneDeliveryFences: true,
		EnableAgentZoneRecordSets:      true,
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		SecretsManager:                 manager,
	})
	token := addScopedACMEDNS01Token(t, seed, "corp.internal.")
	intent, err := seed.CreateACMEDNS01ChallengeIntent(context.Background(), store.ACMEDNS01ChallengeIntentCreate{
		ZoneID:              "z1",
		ChallengeFQDN:       "_acme-challenge.stale.corp.internal.",
		ValueFingerprint:    acmeDNS01ValueFingerprint(staleValue),
		ProtectedValue:      `{"algorithm":"AES-256-GCM","keyId":"acme-key","nonce":"nonce-for-acme-key","ciphertext":"ciphertext-for-acme-key"}`,
		ProtectedValueKeyID: "acme-key",
		Owner:               acmeDNS01Owner,
		RequesterIdentity:   "securecomm-acme",
		TTL:                 60,
		ExpiresAt:           time.Now().UTC().Add(15 * time.Minute),
		IdempotencyKey:      "acme-agent-intent-cleanup-stale-malformed-id",
	}, audit.Event{ActorID: "securecomm-acme", ActorType: "service", Action: "acme_dns01.intent.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	setSeedACMEDNS01IntentObserved(t, seed, intent.ID, "acme-agent-stale-malformed-id-delivery", 41)
	setSeedACMEDNS01IntentPresentRequestedAt(t, seed, intent.ID, time.Now().UTC().Add(-2*time.Hour))
	setSeedACMEDNS01IntentID(t, seed, intent.ID, "adci-stale,malformed")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup-stale", bytes.NewBufferString(`{"zone":"corp.internal.","older_than_seconds":300}`))
	req.Header.Set("Idempotency-Key", "acme-agent-intent-cleanup-stale-malformed-id-request")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("fenced ACME cleanup-stale malformed intent ID status=%d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data acmeDNS01CleanupStaleResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode cleanup-stale malformed intent ID response: %v", err)
	}
	if envelope.Data.IntentCount != 0 || len(envelope.Data.IntentIDs) != 0 ||
		envelope.Data.ProviderStatus != "no_stale_intents" ||
		envelope.Data.PropagationState != "no_stale_intents" ||
		envelope.Data.Retryable {
		t.Fatalf("cleanup-stale malformed intent ID response = %#v, want no stale intents and no retained ID disclosure", envelope.Data)
	}
	if strings.Contains(rec.Body.String(), "adci-stale,malformed") || strings.Contains(rec.Body.String(), staleValue) {
		t.Fatalf("cleanup-stale malformed intent ID response leaked retained ACME state: %s", rec.Body.String())
	}
	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("malformed retained intent ID cleanup-stale reached provider: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
}

func TestACMEDNS01CleanupRecordsCleanedIntentAfterAgentCleanupAbsenceProof(t *testing.T) {
	const rawValue = "UcCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300, Serial: 91,
		Records: []dns.RecordSet{{
			Name:   "_acme-challenge.api",
			Type:   models.RecordTypeTXT,
			TTL:    60,
			Values: []string{"retained-proof-sibling"},
		}},
	}})}
	seed := store.NewSeedStore()
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	manager, err := secrets.New(secrets.Config{
		Mode: secrets.ModeDevAuto, KeyFile: filepath.Join(dir, "secrets.key"),
		KeyID: "acme-dns01-cleaned-key", DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create secrets manager: %v", err)
	}
	srv := newTestServerWithSlice7Config(seed, provider, ServerConfig{
		RequireAgentZoneDeliveryFences: true,
		EnableAgentZoneRecordSets:      true,
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		SecretsManager:                 manager,
		ACMEDNS01AuthoritativeServer:   "auth.corp.internal.",
		ACMEDNS01AuthoritativePort:     5353,
		ACMEDNS01AuthoritativeProtocol: "tcp",
		ACMEDNS01AuthoritativeTimeout:  750 * time.Millisecond,
	})
	srv.acmeDNS01Probe = func(_ context.Context, probe dnsprobe.Probe) dnsprobe.Result {
		if probe.QueryName != "_acme-challenge.api.corp.internal." || probe.QueryType != "TXT" || len(probe.ExpectedAnswers) != 0 {
			t.Fatalf("cleanup authoritative probe = %#v", probe)
		}
		return dnsprobe.Result{Status: "passed", RCode: "NOERROR", Answers: []string{"retained-proof-sibling"}}
	}
	token := addScopedACMEDNS01Token(t, seed, "corp.internal.")
	intent := seedACMEDNS01ObservationPendingIntent(t, seed, "_acme-challenge.api.corp.internal.", rawValue)
	setSeedACMEDNS01IntentCleanupDelivered(t, seed, intent.ID, "acme-cleanup-delivery-v1", 43)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup", bytes.NewBufferString(
		`{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"`+rawValue+`"}`))
	req.Header.Set("Idempotency-Key", "acme-agent-intent-cleaned")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("fenced ACME cleanup proof status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), rawValue) {
		t.Fatalf("cleanup proof response leaked raw ACME DNS-01 value: %s", rec.Body.String())
	}
	var envelope struct {
		Data acmeDNS01RecordResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode cleanup proof response: %v", err)
	}
	if envelope.Data.IntentID != intent.ID ||
		envelope.Data.IntentStatus != string(store.ACMEDNS01ChallengeIntentCleaned) ||
		envelope.Data.ProviderStatus != "cleanup_observed" ||
		envelope.Data.PropagationState != "cleaned" ||
		envelope.Data.ValuePresent ||
		!envelope.Data.Evidence.ProviderReadbackObserved ||
		!envelope.Data.Evidence.ProviderAbsenceObserved ||
		envelope.Data.Evidence.ObservedSOASerial != 91 ||
		!envelope.Data.Evidence.IndependentAuthoritativeObserved ||
		!envelope.Data.Evidence.CleanupAbsenceObserved ||
		envelope.Data.Evidence.Mode != "fenced-agent-cleanup-observation" {
		t.Fatalf("cleanup proof response = %#v, want cleaned intent with request-time readback evidence", envelope.Data)
	}
	cleaned, err := seed.GetACMEDNS01ChallengeIntent(context.Background(), intent.ID)
	if err != nil || cleaned.Status != store.ACMEDNS01ChallengeIntentCleaned || cleaned.CleanedAt == "" ||
		cleaned.CleanupDeliveredAt == "" || cleaned.CleanupGeneration != 43 {
		t.Fatalf("stored cleaned intent = %#v err=%v", cleaned, err)
	}
	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("cleanup proof reached provider mutations: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
	if got := providerTXTValues(t, provider, "corp.internal.", "_acme-challenge.api"); !reflect.DeepEqual(got, []string{"retained-proof-sibling"}) {
		t.Fatalf("cleanup proof changed provider values: %#v", got)
	}
	if strings.Contains(fmt.Sprintf("%#v", seed.AuditEvents()), rawValue) {
		t.Fatalf("cleanup proof audit leaked raw ACME DNS-01 value: %#v", seed.AuditEvents())
	}
	if !strings.Contains(fmt.Sprintf("%#v", seed.AuditEvents()), "acme_dns01.intent.cleaned") {
		t.Fatalf("cleanup proof audit missing cleaned transition: %#v", seed.AuditEvents())
	}
}

func TestACMEDNS01CleanupProofIgnoresMalformedRetainedIntentID(t *testing.T) {
	const rawValue = "YcCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300, Serial: 92,
		Records: []dns.RecordSet{{
			Name:   "_acme-challenge.api",
			Type:   models.RecordTypeTXT,
			TTL:    60,
			Values: []string{"retained-proof-sibling"},
		}},
	}})}
	seed := store.NewSeedStore()
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	manager, err := secrets.New(secrets.Config{
		Mode: secrets.ModeDevAuto, KeyFile: filepath.Join(dir, "secrets.key"),
		KeyID: "acme-dns01-cleaned-malformed-id-key", DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create secrets manager: %v", err)
	}
	srv := newTestServerWithSlice7Config(seed, provider, ServerConfig{
		RequireAgentZoneDeliveryFences: true,
		EnableAgentZoneRecordSets:      true,
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		SecretsManager:                 manager,
		ACMEDNS01AuthoritativeServer:   "auth.corp.internal.",
		ACMEDNS01AuthoritativePort:     5353,
		ACMEDNS01AuthoritativeProtocol: "tcp",
		ACMEDNS01AuthoritativeTimeout:  750 * time.Millisecond,
	})
	srv.acmeDNS01Probe = func(_ context.Context, probe dnsprobe.Probe) dnsprobe.Result {
		if probe.QueryName != "_acme-challenge.api.corp.internal." || probe.QueryType != "TXT" || len(probe.ExpectedAnswers) != 0 {
			t.Fatalf("cleanup authoritative probe = %#v", probe)
		}
		return dnsprobe.Result{Status: "passed", RCode: "NOERROR", Answers: []string{"retained-proof-sibling"}}
	}
	token := addScopedACMEDNS01Token(t, seed, "corp.internal.")
	intent := seedACMEDNS01ObservationPendingIntent(t, seed, "_acme-challenge.api.corp.internal.", rawValue)
	setSeedACMEDNS01IntentCleanupDelivered(t, seed, intent.ID, "acme-cleanup-delivery-malformed-id", 43)
	setSeedACMEDNS01IntentID(t, seed, intent.ID, "adci-cleaned,malformed")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup", bytes.NewBufferString(
		`{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"`+rawValue+`"}`))
	req.Header.Set("Idempotency-Key", "acme-agent-intent-cleaned-malformed-id")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != "ACME_DNS01_INTENT_NOT_CLEANUP_DELIVERED" {
		t.Fatalf("cleanup proof malformed retained ID status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "adci-cleaned,malformed") || strings.Contains(rec.Body.String(), rawValue) {
		t.Fatalf("cleanup proof malformed retained ID response leaked retained ACME state: %s", rec.Body.String())
	}
	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("malformed retained intent ID cleanup proof reached provider mutation: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
}

func TestACMEDNS01RequestedIntentCompilesIntoAgentZoneRecordSets(t *testing.T) {
	const rawValue = "DcCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	manager, err := secrets.New(secrets.Config{
		Mode: secrets.ModeDevAuto, KeyFile: filepath.Join(dir, "secrets.key"),
		KeyID: "acme-dns01-compile-key", DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create secrets manager: %v", err)
	}
	st := store.NewSeedStore()
	baseline := makeAPISeedZoneManagedForDeliveryFence(t, st, "z2")
	managed, err := st.ApplyZoneChangeSet(context.Background(), "z2", store.ZoneChangeSetApply{
		SchemaVersion: models.ZoneChangeSetSchemaVersion, CanonicalizerVersion: dns.CanonicalizerVersion,
		ExpectedZoneGeneration: baseline.ZoneGeneration, ExpectedDesiredZoneHash: baseline.DesiredZoneHash,
		Operations: []models.ZoneChangeSetOperation{{
			Action: models.ZoneChangeSetReplace,
			Name:   "_acme-challenge.app",
			Type:   models.RecordTypeTXT,
			TTL:    300,
			Values: []string{"manual-proof-sibling"},
		}},
		IdempotencyKey: "acme-dns01-compile-agent-baseline", RequestHash: strings.Repeat("2", 64),
	}, audit.Event{Action: "zone.change_set.apply", Result: "success"})
	if err != nil {
		t.Fatalf("seed managed ACME sibling: %v", err)
	}
	protected, err := manager.Encrypt(rawValue)
	if err != nil {
		t.Fatalf("encrypt ACME DNS-01 value: %v", err)
	}
	intent, err := st.CreateACMEDNS01ChallengeIntent(context.Background(), store.ACMEDNS01ChallengeIntentCreate{
		ZoneID:              "z2",
		ChallengeFQDN:       "_acme-challenge.app.prod.corp.internal.",
		ValueFingerprint:    acmeDNS01ValueFingerprint(rawValue),
		ProtectedValue:      protected,
		ProtectedValueKeyID: manager.KeyID(),
		Owner:               acmeDNS01Owner,
		RequesterIdentity:   "securecomm-acme",
		TTL:                 60,
		ExpiresAt:           time.Now().UTC().Add(15 * time.Minute),
		IdempotencyKey:      "acme-dns01-compile-agent-intent",
	}, audit.Event{ActorID: "securecomm-acme", ActorType: "service", Action: "acme_dns01.intent.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	adminToken := addAuthenticatedUser(t, st, "acme-compile-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		DesiredStateMaxAge:             5 * time.Minute,
		RequireAgentZoneDeliveryFences: true,
		EnableAgentZoneRecordSets:      true,
		SecretsManager:                 manager,
	})
	desiredRequest := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/node-dc1-auth1/desired-state", bytes.NewBufferString(`{
		"configVersion":"acme-compile-agent-v1",
		"roles":["auth-primary"],
		"internalZones":["prod.corp.internal."],
		"strictAirgap":true
	}`))
	desiredRequest.Header.Set("Idempotency-Key", "acme-compile-agent-request-v1")
	authorize(desiredRequest, adminToken)
	desiredRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(desiredRecorder, desiredRequest)
	if desiredRecorder.Code != http.StatusOK {
		retainedIntent, _ := st.GetACMEDNS01ChallengeIntent(context.Background(), intent.ID)
		retainedZone, _ := st.GetZoneDesiredState(context.Background(), "z2")
		t.Fatalf("set ACME compile desired state status=%d body=%s retainedIntent=%#v retainedZoneGeneration=%d hash=%s",
			desiredRecorder.Code, desiredRecorder.Body.String(), retainedIntent, retainedZone.ZoneGeneration, retainedZone.DesiredZoneHash)
	}
	var envelope struct {
		Data models.NodeDesiredState `json:"data"`
	}
	if err := json.Unmarshal(desiredRecorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode desired-state response: %v", err)
	}
	desired := envelope.Data
	if len(desired.ZoneRecordSets) != 1 || len(desired.ZoneDeliveryFences) != 1 || desired.Signature == nil {
		t.Fatalf("desired Agent zone delivery payload incomplete: %#v", desired)
	}
	if desired.Environment != models.NodeDesiredStateEnvironmentLab {
		t.Fatalf("desired Agent zone delivery environment = %q, want %q", desired.Environment, models.NodeDesiredStateEnvironmentLab)
	}
	if desired.ZoneRecordSets[0].ZoneGeneration != managed.ZoneGeneration+1 ||
		desired.ZoneRecordSets[0].DesiredZoneHash == managed.DesiredZoneHash ||
		desired.ZoneDeliveryFences[0].ZoneGeneration != desired.ZoneRecordSets[0].ZoneGeneration ||
		desired.ZoneDeliveryFences[0].DesiredZoneHash != desired.ZoneRecordSets[0].DesiredZoneHash {
		t.Fatalf("ACME compiled desired state was not bound by zone fence: desired=%#v baseline=%#v", desired.ZoneRecordSets, managed)
	}
	recordSet := desiredNodeZoneRecordSet(t, desired.ZoneRecordSets[0], "_acme-challenge.app", models.RecordTypeTXT)
	if recordSet.TTL != 60 || !reflect.DeepEqual(recordSet.Values, []string{rawValue, "manual-proof-sibling"}) {
		t.Fatalf("compiled Agent ACME TXT RRset = %#v, want ACME value plus manual sibling", recordSet)
	}
	compiled, err := st.GetACMEDNS01ChallengeIntent(context.Background(), intent.ID)
	if err != nil {
		t.Fatalf("GetACMEDNS01ChallengeIntent after compile: %v", err)
	}
	if compiled.Status != store.ACMEDNS01ChallengeIntentDesired ||
		compiled.DesiredGeneration != desired.Generation ||
		compiled.DeliveryID != desired.Nonce {
		t.Fatalf("compiled intent = %#v, want desired generation %d delivery %q", compiled, desired.Generation, desired.Nonce)
	}
	if strings.Contains(fmt.Sprintf("%#v", st.AuditEvents()), rawValue) {
		t.Fatalf("ACME desired-state compile audit leaked raw DNS-01 value: %#v", st.AuditEvents())
	}
	verifyZoneDeliveryFenceSignature(t, desired)
}

func TestACMEDNS01StatusRejectsQueryBeforeIntentLookup(t *testing.T) {
	srv, adminToken := newAuthenticatedTestServer(t, false)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/acme-dns01/status/missing-intent?intentId=query-acme-secret", nil)
	authorize(req, adminToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("query-bearing ACME DNS-01 status status/code=%d/%s body=%s, want query rejection", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "query-acme-secret") || strings.Contains(rec.Body.String(), "could not find ACME DNS-01 challenge intent") {
		t.Fatalf("query-bearing ACME DNS-01 status response reflected query value or performed intent lookup: %s", rec.Body.String())
	}
}

func TestACMEDNS01StatusRejectsNonCanonicalPathBeforeIntentLookup(t *testing.T) {
	srv, adminToken := newAuthenticatedTestServer(t, false)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/acme-dns01/status/%20missing-intent%20", nil)
	authorize(req, adminToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "ACME_DNS01_INTENT_ID_INVALID" {
		t.Fatalf("non-canonical ACME DNS-01 status path status/code=%d/%s body=%s, want path rejection", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "missing-intent") || strings.Contains(rec.Body.String(), "could not find ACME DNS-01 challenge intent") {
		t.Fatalf("non-canonical ACME DNS-01 status path response reflected path value or performed intent lookup: %s", rec.Body.String())
	}
}

func TestACMEDNS01StatusRejectsCommaDelimitedPathBeforeIntentLookup(t *testing.T) {
	srv, adminToken := newAuthenticatedTestServer(t, false)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/acme-dns01/status/intent-a%2Cintent-b", nil)
	authorize(req, adminToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "ACME_DNS01_INTENT_ID_INVALID" {
		t.Fatalf("comma-delimited ACME DNS-01 status path status/code=%d/%s body=%s, want path rejection", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "intent-a") || strings.Contains(rec.Body.String(), "intent-b") ||
		strings.Contains(rec.Body.String(), "could not find ACME DNS-01 challenge intent") {
		t.Fatalf("comma-delimited ACME DNS-01 status path response reflected path value or performed intent lookup: %s", rec.Body.String())
	}
}

func TestACMEDNS01StatusRejectsPathLikeIntentIDBeforeIntentLookup(t *testing.T) {
	srv, adminToken := newAuthenticatedTestServer(t, false)
	for _, tc := range []struct {
		name      string
		path      string
		reflected string
	}{
		{name: "slash", path: "/api/v1/integrations/acme-dns01/status/intent-a%2Fintent-b", reflected: "intent-a"},
		{name: "backslash", path: "/api/v1/integrations/acme-dns01/status/intent-a%5Cintent-b", reflected: "intent-a"},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		authorize(req, adminToken)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "ACME_DNS01_INTENT_ID_INVALID" {
			t.Fatalf("%s ACME DNS-01 status path status/code=%d/%s body=%s, want path rejection", tc.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), tc.reflected) || strings.Contains(rec.Body.String(), "could not find ACME DNS-01 challenge intent") {
			t.Fatalf("%s ACME DNS-01 status path response reflected path value or performed intent lookup: %s", tc.name, rec.Body.String())
		}
	}
}

func TestACMEDNS01StatusMasksOutOfScopeIntentForAPIToken(t *testing.T) {
	st := store.NewSeedStore()
	servicesZone, err := st.CreateZone(context.Background(), store.ZoneCreate{
		Name:       "services.internal.",
		Type:       models.ZoneTypePrimary,
		Status:     models.ZoneStatusActive,
		DefaultTTL: 300,
		Owner:      "test",
	}, audit.Event{EventType: "test", Action: "zone.create", ObjectType: "zone", Result: "success"})
	if err != nil {
		t.Fatalf("CreateZone services.internal: %v", err)
	}
	manager, err := secrets.New(secrets.Config{
		Mode:          secrets.ModeDevAuto,
		KeyFile:       filepath.Join(t.TempDir(), "acme-status-mask.key"),
		KeyID:         "acme-status-mask-key",
		DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create secrets manager: %v", err)
	}
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider([]dns.Zone{
		{Name: "corp.internal.", Kind: models.ZoneTypePrimary},
		{Name: "services.internal.", Kind: models.ZoneTypePrimary},
	}), ServerConfig{SecretsManager: manager})
	protected, err := srv.prepareACMEDNS01ProtectedValueForStorage("AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE")
	if err != nil {
		t.Fatalf("prepare protected ACME DNS-01 value: %v", err)
	}
	intent, err := st.CreateACMEDNS01ChallengeIntent(context.Background(), store.ACMEDNS01ChallengeIntentCreate{
		ZoneID:              servicesZone.ID,
		ChallengeFQDN:       "_acme-challenge.api.services.internal.",
		ValueFingerprint:    protected.valueFingerprint,
		ProtectedValue:      protected.protectedValue,
		ProtectedValueKeyID: protected.protectedValueKeyID,
		Owner:               acmeDNS01Owner,
		RequesterIdentity:   "securecomm-acme",
		TTL:                 60,
		ExpiresAt:           time.Now().UTC().Add(15 * time.Minute),
		IdempotencyKey:      "acme-status-mask-seeded-intent",
	}, audit.Event{ActorID: "securecomm-acme", ActorType: "service", Action: "acme_dns01.intent.created", ObjectType: "acme_dns01_challenge_intent", Result: "success"})
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/acme-dns01/status/"+intent.ID, nil)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound || responseErrorCode(t, rec) != "NOT_FOUND" {
		t.Fatalf("out-of-scope status status/code=%d/%s body=%s, want masked not-found", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), intent.ID) ||
		strings.Contains(rec.Body.String(), "services.internal") ||
		strings.Contains(rec.Body.String(), "_acme-challenge.api.services.internal") ||
		strings.Contains(rec.Body.String(), "ACME_DNS01_ZONE_FORBIDDEN") {
		t.Fatalf("out-of-scope status leaked retained intent or zone metadata: %s", rec.Body.String())
	}
}

func TestACMEDNS01StatusRequiresRetainedPublicationIdentityProof(t *testing.T) {
	srv := newTestServerWithSlice7Config(store.NewSeedStore(), dns.NewMockProvider(nil), ServerConfig{})
	nowTime := time.Now().UTC()
	now := nowTime.Format(time.RFC3339Nano)
	intent := store.ACMEDNS01ChallengeIntent{
		ID:                 "adci-status-retained-proof",
		ZoneID:             "z-acme-status-retained-proof",
		ChallengeFQDN:      "_acme-challenge.app.prod.corp.internal.",
		ValueFingerprint:   strings.Repeat("a", sha256.Size*2),
		Owner:              acmeDNS01Owner,
		RequesterIdentity:  "securecomm-acme",
		Status:             store.ACMEDNS01ChallengeIntentRequested,
		TTL:                60,
		PresentRequestedAt: now,
		ExpiresAt:          nowTime.Add(15 * time.Minute).Format(time.RFC3339Nano),
		IdempotencyKey:     "acme-dns01-status-retained-proof",
		CreatedAt:          now,
		UpdatedAt:          now,
	}

	response := srv.acmeDNS01StatusResponseWithRetainedPublicationProof(
		models.Zone{ID: intent.ZoneID, Name: "prod.corp.internal."},
		intent,
		false,
	)
	if response.IntentStatus != string(store.ACMEDNS01ChallengeIntentAmbiguous) ||
		response.ProviderStatus != "ambiguous" ||
		response.AgentStatus != "ambiguous" ||
		response.PropagationState != "ambiguous" ||
		response.Retryable ||
		response.AuthoritativeObservationPending ||
		response.AuthoritativeObserved ||
		response.Evidence.IndependentAuthoritativeObserved {
		t.Fatalf("status with corrupt retained publication proof = %#v, want ambiguous without pending/observed claims", response)
	}
	if response.IntentID != intent.ID || response.AuditEvidenceReference != "" {
		t.Fatalf("status with corrupt retained publication proof exposed invalid evidence reference: %#v", response)
	}
}

func TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof(t *testing.T) {
	srv := newTestServerWithSlice7Config(store.NewSeedStore(), dns.NewMockProvider(nil), ServerConfig{})
	zone := models.Zone{ID: "z-acme-status-truth", Name: "prod.corp.internal"}
	nowTime := time.Now().UTC()
	now := nowTime.Format(time.RFC3339Nano)
	requestedAt := nowTime.Add(-2 * time.Minute).Format(time.RFC3339Nano)
	beforePresentRequestedAt := nowTime.Add(-3 * time.Minute).Format(time.RFC3339Nano)
	beforeAgentAcknowledgement := nowTime.Add(-time.Minute).Format(time.RFC3339Nano)
	orderedAgentAcknowledgedAt := nowTime.Add(-4 * time.Minute).Format(time.RFC3339Nano)
	orderedObservationPendingAt := nowTime.Add(-3 * time.Minute).Format(time.RFC3339Nano)
	orderedObservedAt := nowTime.Add(-2 * time.Minute).Format(time.RFC3339Nano)
	orderedCleanupRequestedAt := nowTime.Add(-time.Minute).Format(time.RFC3339Nano)
	orderedCleanupDeliveredAt := nowTime.Add(-30 * time.Second).Format(time.RFC3339Nano)
	orderedPostRequestAgentAcknowledgedAt := nowTime.Add(-90 * time.Second).Format(time.RFC3339Nano)
	orderedPostRequestObservationPendingAt := nowTime.Add(-80 * time.Second).Format(time.RFC3339Nano)
	orderedPostRequestObservedAt := nowTime.Add(-70 * time.Second).Format(time.RFC3339Nano)
	orderedPostRequestCleanupRequestedAt := nowTime.Add(-60 * time.Second).Format(time.RFC3339Nano)
	orderedPostRequestCleanupDeliveredAt := nowTime.Add(-30 * time.Second).Format(time.RFC3339Nano)
	futureExpiresAt := nowTime.Add(time.Hour).Format(time.RFC3339Nano)
	expiredAt := nowTime.Add(-time.Minute).Format(time.RFC3339Nano)
	staleExpiryUpdatedAt := nowTime.Add(-2 * time.Minute).Format(time.RFC3339Nano)
	baseIntent := store.ACMEDNS01ChallengeIntent{
		ID:                   "adci-status-truth",
		ZoneID:               zone.ID,
		ChallengeFQDN:        "_acme-challenge.app.prod.corp.internal.",
		ValueFingerprint:     strings.Repeat("a", sha256.Size*2),
		Owner:                acmeDNS01Owner,
		RequesterIdentity:    "securecomm-acme",
		CertificateRequestID: "certreq-20260728-001",
		Status:               store.ACMEDNS01ChallengeIntentCleanupRequested,
		TTL:                  60,
		CreatedAt:            requestedAt,
		UpdatedAt:            now,
		IdempotencyKey:       "acme-dns01-status-truth",
		CorrelationID:        "acme-status-truth-correlation",
		PresentRequestedAt:   requestedAt,
	}

	for _, tc := range []struct {
		name                              string
		intentID                          string
		status                            store.ACMEDNS01ChallengeIntentStatus
		observedAt                        string
		agentAcknowledgedAt               string
		observationPendingAt              string
		cleanupRequestedAt                string
		cleanupDeliveredAt                string
		cleanedAt                         string
		expiresAt                         string
		createdAt                         string
		updatedAt                         string
		failureCode                       string
		failureReason                     string
		challengeFQDN                     string
		valueFingerprint                  string
		owner                             string
		requesterIdentity                 string
		certificateRequestID              string
		idempotencyKey                    string
		correlationID                     string
		presentRequestedAt                string
		ttl                               int
		desiredGeneration                 int64
		cleanupGeneration                 int64
		deliveryID                        string
		wantChallengeMasked               bool
		wantIntentIDMasked                bool
		wantTTL                           int
		wantProviderStatus                string
		wantAgentStatus                   string
		wantPropagationState              string
		wantAgentAcknowledged             bool
		wantAuthoritativePending          bool
		wantCleanupPending                bool
		wantRetryable                     bool
		wantAuthoritativeObserved         bool
		wantCleanupObserved               bool
		wantIndependentAuthoritativeTruth bool
		wantFailureCode                   string
		wantFailureReason                 string
	}{
		{
			name:                              "requested with malformed retained intent id",
			intentID:                          "adci-status,truth",
			status:                            store.ACMEDNS01ChallengeIntentRequested,
			wantIntentIDMasked:                true,
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "observed without observation timestamp",
			status:                            store.ACMEDNS01ChallengeIntentObserved,
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "requested with future observed proof",
			status:                            store.ACMEDNS01ChallengeIntentRequested,
			observedAt:                        now,
			agentAcknowledgedAt:               now,
			observationPendingAt:              now,
			desiredGeneration:                 41,
			deliveryID:                        "valid-requested-future-proof-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "requested with future desired generation marker",
			status:                            store.ACMEDNS01ChallengeIntentRequested,
			desiredGeneration:                 41,
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "requested with future delivery id marker",
			status:                            store.ACMEDNS01ChallengeIntentRequested,
			deliveryID:                        "valid-requested-future-delivery-marker",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "desired with comma delivery id proof",
			status:                            store.ACMEDNS01ChallengeIntentDesired,
			desiredGeneration:                 41,
			deliveryID:                        "valid-desired-delivery,fragment",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "desired with stale delivery updatedAt proof",
			status:                            store.ACMEDNS01ChallengeIntentDesired,
			desiredGeneration:                 41,
			deliveryID:                        "valid-desired-stale-updated-at-delivery",
			updatedAt:                         requestedAt,
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "requested with malformed expiresAt proof",
			status:                            store.ACMEDNS01ChallengeIntentRequested,
			expiresAt:                         "not-a-time",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "requested with malformed retained ttl",
			status:                            store.ACMEDNS01ChallengeIntentRequested,
			ttl:                               acmeDNS01MaxTTL + 1,
			wantTTL:                           acmeDNS01DefaultTTL,
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "requested with out-of-zone retained challenge fqdn",
			status:                            store.ACMEDNS01ChallengeIntentRequested,
			challengeFQDN:                     "_acme-challenge.app.other.corp.internal.",
			wantChallengeMasked:               true,
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "requested with malformed retained value fingerprint",
			status:                            store.ACMEDNS01ChallengeIntentRequested,
			valueFingerprint:                  "not-a-sha256",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "requested with malformed retained owner",
			status:                            store.ACMEDNS01ChallengeIntentRequested,
			owner:                             "manual_operator",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "requested with malformed retained requester identity",
			status:                            store.ACMEDNS01ChallengeIntentRequested,
			requesterIdentity:                 "securecomm\nacme",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "requested with malformed retained certificate request identity",
			status:                            store.ACMEDNS01ChallengeIntentRequested,
			certificateRequestID:              "certreq\n20260728",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "requested with comma retained certificate request identity",
			status:                            store.ACMEDNS01ChallengeIntentRequested,
			certificateRequestID:              "certreq-20260728,fragment",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "requested with malformed retained idempotency key",
			status:                            store.ACMEDNS01ChallengeIntentRequested,
			idempotencyKey:                    "short",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "requested with malformed retained correlation identity",
			status:                            store.ACMEDNS01ChallengeIntentRequested,
			correlationID:                     "acme-status\rtruth",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "requested with comma retained correlation identity",
			status:                            store.ACMEDNS01ChallengeIntentRequested,
			correlationID:                     "acme-status-truth,fragment",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "requested with malformed retained presentRequestedAt metadata",
			status:                            store.ACMEDNS01ChallengeIntentRequested,
			presentRequestedAt:                "not-a-timestamp",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "requested with malformed createdAt metadata",
			status:                            store.ACMEDNS01ChallengeIntentRequested,
			createdAt:                         "not-a-time",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "requested with malformed updatedAt metadata",
			status:                            store.ACMEDNS01ChallengeIntentRequested,
			updatedAt:                         "not-a-time",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "requested with createdAt after presentRequestedAt metadata",
			status:                            store.ACMEDNS01ChallengeIntentRequested,
			createdAt:                         now,
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "desired label without delivery proof",
			status:                            store.ACMEDNS01ChallengeIntentDesired,
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "queued label with malformed delivery proof",
			status:                            store.ACMEDNS01ChallengeIntentQueued,
			desiredGeneration:                 41,
			deliveryID:                        "bad\nqueued-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "delivered label with retained delivery proof",
			status:                            store.ACMEDNS01ChallengeIntentDelivered,
			desiredGeneration:                 41,
			deliveryID:                        "valid-delivered-proof-delivery",
			wantProviderStatus:                "intent_recorded",
			wantAgentStatus:                   "pending_agent_delivery",
			wantPropagationState:              "awaiting_agent_publication",
			wantRetryable:                     true,
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "agent acknowledged label without acknowledgement proof",
			status:                            store.ACMEDNS01ChallengeIntentAgentAcknowledged,
			desiredGeneration:                 41,
			deliveryID:                        "valid-agent-ack-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "agent acknowledged with same-instant acknowledgement proof",
			status:                            store.ACMEDNS01ChallengeIntentAgentAcknowledged,
			agentAcknowledgedAt:               requestedAt,
			desiredGeneration:                 41,
			deliveryID:                        "valid-agent-ack-same-instant-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "observation pending label without acknowledgement proof",
			status:                            store.ACMEDNS01ChallengeIntentObservationPending,
			observationPendingAt:              now,
			desiredGeneration:                 41,
			deliveryID:                        "valid-observation-pending-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "observation pending with malformed acknowledgement timestamp",
			status:                            store.ACMEDNS01ChallengeIntentObservationPending,
			agentAcknowledgedAt:               "not-a-time",
			observationPendingAt:              now,
			desiredGeneration:                 41,
			deliveryID:                        "valid-observation-pending-malformed-ack-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "observation pending with publication proof after updatedAt",
			status:                            store.ACMEDNS01ChallengeIntentObservationPending,
			agentAcknowledgedAt:               now,
			observationPendingAt:              now,
			createdAt:                         requestedAt,
			updatedAt:                         requestedAt,
			desiredGeneration:                 41,
			deliveryID:                        "valid-observation-pending-after-updated-at-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "observation pending with same-instant publication proof",
			status:                            store.ACMEDNS01ChallengeIntentObservationPending,
			agentAcknowledgedAt:               orderedPostRequestAgentAcknowledgedAt,
			observationPendingAt:              orderedPostRequestAgentAcknowledgedAt,
			desiredGeneration:                 41,
			deliveryID:                        "valid-observation-pending-same-instant-publication-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "observed with Agent acknowledgement before present request",
			status:                            store.ACMEDNS01ChallengeIntentObserved,
			observedAt:                        now,
			agentAcknowledgedAt:               beforePresentRequestedAt,
			observationPendingAt:              now,
			desiredGeneration:                 41,
			deliveryID:                        "valid-observed-agent-ack-before-request-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "observed timestamp without Agent publication proof",
			status:                            store.ACMEDNS01ChallengeIntentObserved,
			observedAt:                        now,
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "observed with malformed observation timestamp",
			status:                            store.ACMEDNS01ChallengeIntentObserved,
			observedAt:                        "not-a-time",
			agentAcknowledgedAt:               now,
			observationPendingAt:              now,
			desiredGeneration:                 41,
			deliveryID:                        "valid-observed-malformed-observed-at-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "observed with observation pending before Agent acknowledgement",
			status:                            store.ACMEDNS01ChallengeIntentObserved,
			observedAt:                        now,
			agentAcknowledgedAt:               now,
			observationPendingAt:              beforeAgentAcknowledgement,
			desiredGeneration:                 41,
			deliveryID:                        "valid-observed-reordered-agent-publication-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "observed before observation pending",
			status:                            store.ACMEDNS01ChallengeIntentObserved,
			observedAt:                        orderedAgentAcknowledgedAt,
			agentAcknowledgedAt:               orderedAgentAcknowledgedAt,
			observationPendingAt:              orderedObservationPendingAt,
			desiredGeneration:                 41,
			deliveryID:                        "valid-observed-reordered-observation-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "observed with same-instant authoritative observation proof",
			status:                            store.ACMEDNS01ChallengeIntentObserved,
			observedAt:                        orderedPostRequestObservationPendingAt,
			agentAcknowledgedAt:               orderedPostRequestAgentAcknowledgedAt,
			observationPendingAt:              orderedPostRequestObservationPendingAt,
			desiredGeneration:                 41,
			deliveryID:                        "valid-observed-same-instant-observation-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "observed with observation proof after updatedAt",
			status:                            store.ACMEDNS01ChallengeIntentObserved,
			observedAt:                        now,
			agentAcknowledgedAt:               now,
			observationPendingAt:              now,
			createdAt:                         requestedAt,
			updatedAt:                         requestedAt,
			desiredGeneration:                 41,
			deliveryID:                        "valid-observed-after-updated-at-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "observed with retained Agent publication proof",
			status:                            store.ACMEDNS01ChallengeIntentObserved,
			observedAt:                        orderedPostRequestObservedAt,
			agentAcknowledgedAt:               orderedPostRequestAgentAcknowledgedAt,
			observationPendingAt:              orderedPostRequestObservationPendingAt,
			desiredGeneration:                 41,
			deliveryID:                        "valid-present-proof-delivery",
			wantProviderStatus:                "authoritative_observed",
			wantAgentStatus:                   "observed",
			wantPropagationState:              "observed",
			wantAgentAcknowledged:             true,
			wantAuthoritativeObserved:         true,
			wantIndependentAuthoritativeTruth: true,
		},
		{
			name:                              "observed with retained failure marker",
			status:                            store.ACMEDNS01ChallengeIntentObserved,
			observedAt:                        now,
			agentAcknowledgedAt:               now,
			observationPendingAt:              now,
			failureCode:                       "ACME_DNS01_PROPAGATION_NOT_VERIFIED",
			failureReason:                     "stale retained failure marker",
			desiredGeneration:                 41,
			deliveryID:                        "valid-observed-retained-failure-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "observed with future cleanup request marker",
			status:                            store.ACMEDNS01ChallengeIntentObserved,
			observedAt:                        now,
			agentAcknowledgedAt:               now,
			observationPendingAt:              now,
			cleanupRequestedAt:                now,
			desiredGeneration:                 41,
			deliveryID:                        "valid-observed-future-cleanup-request-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "observed with future cleanup generation marker",
			status:                            store.ACMEDNS01ChallengeIntentObserved,
			observedAt:                        now,
			agentAcknowledgedAt:               now,
			observationPendingAt:              now,
			desiredGeneration:                 41,
			cleanupGeneration:                 42,
			deliveryID:                        "valid-observed-future-cleanup-generation-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "cleanup requested without present observation",
			status:                            store.ACMEDNS01ChallengeIntentCleanupRequested,
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "cleanup requested without cleanup request timestamp",
			status:                            store.ACMEDNS01ChallengeIntentCleanupRequested,
			observedAt:                        now,
			agentAcknowledgedAt:               now,
			observationPendingAt:              now,
			desiredGeneration:                 41,
			deliveryID:                        "valid-cleanup-request-missing-timestamp-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "cleanup requested with future cleanup generation marker",
			status:                            store.ACMEDNS01ChallengeIntentCleanupRequested,
			observedAt:                        now,
			agentAcknowledgedAt:               now,
			observationPendingAt:              now,
			cleanupRequestedAt:                now,
			desiredGeneration:                 41,
			cleanupGeneration:                 42,
			deliveryID:                        "valid-cleanup-request-future-generation-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "cleanup desired with stale cleanup generation updatedAt proof",
			status:                            store.ACMEDNS01ChallengeIntentCleanupDesired,
			observedAt:                        now,
			agentAcknowledgedAt:               now,
			observationPendingAt:              now,
			cleanupRequestedAt:                now,
			updatedAt:                         now,
			desiredGeneration:                 41,
			cleanupGeneration:                 42,
			deliveryID:                        "valid-cleanup-desired-stale-updated-at-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "cleanup delivered without present observation",
			status:                            store.ACMEDNS01ChallengeIntentCleanupDelivered,
			cleanupDeliveredAt:                now,
			cleanupGeneration:                 42,
			deliveryID:                        "valid-cleanup-delivery-without-present-proof",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "cleanup delivered with stale delivered timestamp proof",
			status:                            store.ACMEDNS01ChallengeIntentCleanupDelivered,
			observedAt:                        orderedObservedAt,
			agentAcknowledgedAt:               orderedAgentAcknowledgedAt,
			observationPendingAt:              orderedObservationPendingAt,
			cleanupRequestedAt:                orderedCleanupRequestedAt,
			cleanupDeliveredAt:                orderedCleanupRequestedAt,
			updatedAt:                         now,
			desiredGeneration:                 41,
			cleanupGeneration:                 42,
			deliveryID:                        "valid-cleanup-delivered-stale-timestamp-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "cleanup delivered with future cleaned marker",
			status:                            store.ACMEDNS01ChallengeIntentCleanupDelivered,
			observedAt:                        now,
			agentAcknowledgedAt:               now,
			observationPendingAt:              now,
			cleanupRequestedAt:                now,
			cleanupDeliveredAt:                now,
			cleanedAt:                         now,
			desiredGeneration:                 41,
			cleanupGeneration:                 42,
			deliveryID:                        "valid-cleanup-delivered-future-cleaned-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "cleaned without cleanup proof chain",
			status:                            store.ACMEDNS01ChallengeIntentCleaned,
			cleanedAt:                         now,
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "expired without terminal failure proof",
			status:                            store.ACMEDNS01ChallengeIntentExpired,
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "expired with partial terminal failure proof",
			status:                            store.ACMEDNS01ChallengeIntentExpired,
			failureCode:                       "ACME_DNS01_INTENT_EXPIRED",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "expired with failed terminal failure code",
			status:                            store.ACMEDNS01ChallengeIntentExpired,
			failureCode:                       "ACME_DNS01_PROPAGATION_NOT_VERIFIED",
			failureReason:                     "authoritative TXT proof was not observed before timeout",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "expired with retained terminal failure proof",
			status:                            store.ACMEDNS01ChallengeIntentExpired,
			expiresAt:                         expiredAt,
			failureCode:                       "ACME_DNS01_INTENT_EXPIRED",
			failureReason:                     "challenge intent expired before authoritative observation",
			wantProviderStatus:                "expired",
			wantAgentStatus:                   "expired",
			wantPropagationState:              "expired",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
			wantFailureCode:                   "ACME_DNS01_INTENT_EXPIRED",
			wantFailureReason:                 "challenge intent expired before authoritative observation",
		},
		{
			name:                              "expired with desired generation fragment",
			status:                            store.ACMEDNS01ChallengeIntentExpired,
			expiresAt:                         expiredAt,
			failureCode:                       "ACME_DNS01_INTENT_EXPIRED",
			failureReason:                     "challenge intent expired before authoritative observation",
			desiredGeneration:                 41,
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "expired with delivery id fragment",
			status:                            store.ACMEDNS01ChallengeIntentExpired,
			expiresAt:                         expiredAt,
			failureCode:                       "ACME_DNS01_INTENT_EXPIRED",
			failureReason:                     "challenge intent expired before authoritative observation",
			deliveryID:                        "valid-expired-delivery-fragment",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "expired with future expiry proof",
			status:                            store.ACMEDNS01ChallengeIntentExpired,
			expiresAt:                         futureExpiresAt,
			failureCode:                       "ACME_DNS01_INTENT_EXPIRED",
			failureReason:                     "challenge intent expired before authoritative observation",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "expired with stale updatedAt expiry proof",
			status:                            store.ACMEDNS01ChallengeIntentExpired,
			expiresAt:                         expiredAt,
			updatedAt:                         staleExpiryUpdatedAt,
			failureCode:                       "ACME_DNS01_INTENT_EXPIRED",
			failureReason:                     "challenge intent expired before authoritative observation",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "expired with malformed terminal failure reason",
			status:                            store.ACMEDNS01ChallengeIntentExpired,
			expiresAt:                         expiredAt,
			failureCode:                       "ACME_DNS01_INTENT_EXPIRED",
			failureReason:                     "challenge intent expired before authoritative observation\n",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "expired with malformed Agent publication marker",
			status:                            store.ACMEDNS01ChallengeIntentExpired,
			agentAcknowledgedAt:               now,
			observationPendingAt:              "not-a-time",
			expiresAt:                         expiredAt,
			failureCode:                       "ACME_DNS01_INTENT_EXPIRED",
			failureReason:                     "challenge intent expired before authoritative observation",
			desiredGeneration:                 41,
			deliveryID:                        "valid-expired-malformed-agent-publication-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "expired with contradictory observed proof",
			status:                            store.ACMEDNS01ChallengeIntentExpired,
			observedAt:                        now,
			agentAcknowledgedAt:               now,
			observationPendingAt:              now,
			expiresAt:                         expiredAt,
			desiredGeneration:                 41,
			deliveryID:                        "valid-expired-contradictory-proof-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "expired with future cleanup request marker",
			status:                            store.ACMEDNS01ChallengeIntentExpired,
			cleanupRequestedAt:                now,
			expiresAt:                         expiredAt,
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "failed without terminal failure proof",
			status:                            store.ACMEDNS01ChallengeIntentFailed,
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "failed with partial terminal failure proof",
			status:                            store.ACMEDNS01ChallengeIntentFailed,
			failureReason:                     "authoritative TXT proof was not observed before timeout",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "failed with expired terminal failure code",
			status:                            store.ACMEDNS01ChallengeIntentFailed,
			failureCode:                       "ACME_DNS01_INTENT_EXPIRED",
			failureReason:                     "challenge intent expired before authoritative observation",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "failed with unknown terminal failure code",
			status:                            store.ACMEDNS01ChallengeIntentFailed,
			failureCode:                       "ACME_DNS01_UNKNOWN_TERMINAL_PROOF",
			failureReason:                     "authoritative TXT proof was not observed before timeout",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "failed with request validation failure code",
			status:                            store.ACMEDNS01ChallengeIntentFailed,
			failureCode:                       "ACME_DNS01_TTL_INVALID",
			failureReason:                     "ttl must be between 30 and 300",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "failed with malformed terminal failure reason",
			status:                            store.ACMEDNS01ChallengeIntentFailed,
			failureCode:                       "ACME_DNS01_PROPAGATION_NOT_VERIFIED",
			failureReason:                     "authoritative TXT proof was not observed\nbefore timeout",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "failed with retained terminal failure proof",
			status:                            store.ACMEDNS01ChallengeIntentFailed,
			failureCode:                       "ACME_DNS01_PROPAGATION_NOT_VERIFIED",
			failureReason:                     "authoritative TXT proof was not observed before timeout",
			wantProviderStatus:                "failed",
			wantAgentStatus:                   "failed",
			wantPropagationState:              "failed",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
			wantFailureCode:                   "ACME_DNS01_PROPAGATION_NOT_VERIFIED",
			wantFailureReason:                 "authoritative TXT proof was not observed before timeout",
		},
		{
			name:                              "failed with same-instant Agent acknowledgement progress proof",
			status:                            store.ACMEDNS01ChallengeIntentFailed,
			agentAcknowledgedAt:               requestedAt,
			desiredGeneration:                 41,
			deliveryID:                        "valid-failed-same-instant-agent-progress-delivery",
			failureCode:                       "ACME_DNS01_PROPAGATION_NOT_VERIFIED",
			failureReason:                     "authoritative TXT proof was not observed before timeout",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "failed with stale updatedAt terminal proof",
			status:                            store.ACMEDNS01ChallengeIntentFailed,
			updatedAt:                         requestedAt,
			failureCode:                       "ACME_DNS01_PROPAGATION_NOT_VERIFIED",
			failureReason:                     "authoritative TXT proof was not observed before timeout",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "failed with desired generation fragment",
			status:                            store.ACMEDNS01ChallengeIntentFailed,
			failureCode:                       "ACME_DNS01_PROPAGATION_NOT_VERIFIED",
			failureReason:                     "authoritative TXT proof was not observed before timeout",
			desiredGeneration:                 41,
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "failed with delivery id fragment",
			status:                            store.ACMEDNS01ChallengeIntentFailed,
			failureCode:                       "ACME_DNS01_PROPAGATION_NOT_VERIFIED",
			failureReason:                     "authoritative TXT proof was not observed before timeout",
			deliveryID:                        "valid-failed-delivery-fragment",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "failed with malformed observation marker",
			status:                            store.ACMEDNS01ChallengeIntentFailed,
			observedAt:                        "not-a-time",
			agentAcknowledgedAt:               now,
			observationPendingAt:              now,
			failureCode:                       "ACME_DNS01_PROPAGATION_NOT_VERIFIED",
			failureReason:                     "authoritative TXT proof was not observed before timeout",
			desiredGeneration:                 41,
			deliveryID:                        "valid-failed-malformed-observation-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "failed with contradictory observed proof",
			status:                            store.ACMEDNS01ChallengeIntentFailed,
			observedAt:                        now,
			agentAcknowledgedAt:               now,
			observationPendingAt:              now,
			desiredGeneration:                 41,
			deliveryID:                        "valid-failed-contradictory-proof-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "ambiguous with contradictory observed proof",
			status:                            store.ACMEDNS01ChallengeIntentAmbiguous,
			observedAt:                        now,
			agentAcknowledgedAt:               now,
			observationPendingAt:              now,
			desiredGeneration:                 41,
			deliveryID:                        "valid-ambiguous-contradictory-proof-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "ambiguous with retained Agent marker",
			status:                            store.ACMEDNS01ChallengeIntentAmbiguous,
			agentAcknowledgedAt:               now,
			desiredGeneration:                 41,
			deliveryID:                        "valid-ambiguous-retained-agent-marker-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "ambiguous with retained desired generation marker",
			status:                            store.ACMEDNS01ChallengeIntentAmbiguous,
			desiredGeneration:                 41,
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "ambiguous with retained delivery id marker",
			status:                            store.ACMEDNS01ChallengeIntentAmbiguous,
			deliveryID:                        "valid-ambiguous-delivery-fragment",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "unknown retained status label",
			status:                            store.ACMEDNS01ChallengeIntentStatus("unknown_future_status"),
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "cleanup requested after present observation",
			status:                            store.ACMEDNS01ChallengeIntentCleanupRequested,
			observedAt:                        orderedPostRequestObservedAt,
			agentAcknowledgedAt:               orderedPostRequestAgentAcknowledgedAt,
			observationPendingAt:              orderedPostRequestObservationPendingAt,
			cleanupRequestedAt:                orderedPostRequestCleanupRequestedAt,
			desiredGeneration:                 41,
			deliveryID:                        "valid-cleanup-request-proof-delivery",
			wantProviderStatus:                "cleanup_intent_recorded",
			wantAgentStatus:                   "pending_agent_cleanup",
			wantPropagationState:              "awaiting_agent_cleanup",
			wantAgentAcknowledged:             true,
			wantAuthoritativeObserved:         true,
			wantRetryable:                     true,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: true,
		},
		{
			name:                              "cleanup requested with same-instant cleanup request proof",
			status:                            store.ACMEDNS01ChallengeIntentCleanupRequested,
			observedAt:                        orderedPostRequestObservedAt,
			agentAcknowledgedAt:               orderedPostRequestAgentAcknowledgedAt,
			observationPendingAt:              orderedPostRequestObservationPendingAt,
			cleanupRequestedAt:                orderedPostRequestObservedAt,
			desiredGeneration:                 41,
			deliveryID:                        "valid-cleanup-request-same-instant-proof-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "cleanup requested before present observation",
			status:                            store.ACMEDNS01ChallengeIntentCleanupRequested,
			observedAt:                        orderedObservedAt,
			agentAcknowledgedAt:               orderedAgentAcknowledgedAt,
			observationPendingAt:              orderedObservationPendingAt,
			cleanupRequestedAt:                orderedObservationPendingAt,
			desiredGeneration:                 41,
			deliveryID:                        "valid-cleanup-request-reordered-proof-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "cleanup delivered before cleanup requested",
			status:                            store.ACMEDNS01ChallengeIntentCleanupDelivered,
			observedAt:                        orderedObservedAt,
			agentAcknowledgedAt:               orderedAgentAcknowledgedAt,
			observationPendingAt:              orderedObservationPendingAt,
			cleanupRequestedAt:                orderedCleanupRequestedAt,
			cleanupDeliveredAt:                orderedObservedAt,
			desiredGeneration:                 41,
			cleanupGeneration:                 42,
			deliveryID:                        "valid-cleanup-delivery-reordered-proof-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "cleanup delivered with stale cleanup generation",
			status:                            store.ACMEDNS01ChallengeIntentCleanupDelivered,
			observedAt:                        now,
			agentAcknowledgedAt:               now,
			observationPendingAt:              now,
			cleanupRequestedAt:                now,
			cleanupDeliveredAt:                now,
			desiredGeneration:                 42,
			cleanupGeneration:                 42,
			deliveryID:                        "valid-cleanup-stale-generation-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "cleaned with malformed cleaned timestamp",
			status:                            store.ACMEDNS01ChallengeIntentCleaned,
			observedAt:                        now,
			agentAcknowledgedAt:               now,
			observationPendingAt:              now,
			cleanupRequestedAt:                now,
			cleanupDeliveredAt:                now,
			cleanedAt:                         "not-a-time",
			desiredGeneration:                 41,
			cleanupGeneration:                 42,
			deliveryID:                        "valid-cleaned-malformed-cleaned-at-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "cleaned before cleanup delivered",
			status:                            store.ACMEDNS01ChallengeIntentCleaned,
			observedAt:                        orderedObservedAt,
			agentAcknowledgedAt:               orderedAgentAcknowledgedAt,
			observationPendingAt:              orderedObservationPendingAt,
			cleanupRequestedAt:                orderedCleanupRequestedAt,
			cleanupDeliveredAt:                orderedCleanupDeliveredAt,
			cleanedAt:                         orderedCleanupRequestedAt,
			desiredGeneration:                 41,
			cleanupGeneration:                 42,
			deliveryID:                        "valid-cleaned-reordered-proof-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "cleaned with stale cleaned timestamp proof",
			status:                            store.ACMEDNS01ChallengeIntentCleaned,
			observedAt:                        orderedObservedAt,
			agentAcknowledgedAt:               orderedAgentAcknowledgedAt,
			observationPendingAt:              orderedObservationPendingAt,
			cleanupRequestedAt:                orderedCleanupRequestedAt,
			cleanupDeliveredAt:                orderedCleanupDeliveredAt,
			cleanedAt:                         orderedCleanupDeliveredAt,
			updatedAt:                         now,
			desiredGeneration:                 41,
			cleanupGeneration:                 42,
			deliveryID:                        "valid-cleaned-stale-cleaned-at-delivery",
			wantProviderStatus:                "ambiguous",
			wantAgentStatus:                   "ambiguous",
			wantPropagationState:              "ambiguous",
			wantAuthoritativeObserved:         false,
			wantCleanupObserved:               false,
			wantIndependentAuthoritativeTruth: false,
		},
		{
			name:                              "cleaned with retained cleanup proof chain",
			status:                            store.ACMEDNS01ChallengeIntentCleaned,
			observedAt:                        orderedPostRequestObservedAt,
			agentAcknowledgedAt:               orderedPostRequestAgentAcknowledgedAt,
			observationPendingAt:              orderedPostRequestObservationPendingAt,
			cleanupRequestedAt:                orderedPostRequestCleanupRequestedAt,
			cleanupDeliveredAt:                orderedPostRequestCleanupDeliveredAt,
			cleanedAt:                         now,
			updatedAt:                         now,
			desiredGeneration:                 41,
			cleanupGeneration:                 42,
			deliveryID:                        "valid-cleanup-proof-delivery",
			wantProviderStatus:                "cleanup_observed",
			wantAgentStatus:                   "cleaned",
			wantPropagationState:              "cleaned",
			wantAgentAcknowledged:             true,
			wantAuthoritativeObserved:         true,
			wantCleanupObserved:               true,
			wantIndependentAuthoritativeTruth: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			intent := baseIntent
			if tc.intentID != "" {
				intent.ID = tc.intentID
			}
			intent.Status = tc.status
			intent.ObservedAt = tc.observedAt
			intent.AgentAcknowledgedAt = tc.agentAcknowledgedAt
			intent.ObservationPendingAt = tc.observationPendingAt
			intent.CleanupRequestedAt = tc.cleanupRequestedAt
			intent.CleanupDeliveredAt = tc.cleanupDeliveredAt
			intent.CleanedAt = tc.cleanedAt
			intent.ExpiresAt = tc.expiresAt
			if intent.ExpiresAt == "" {
				intent.ExpiresAt = futureExpiresAt
			}
			intent.CreatedAt = tc.createdAt
			if intent.CreatedAt == "" {
				intent.CreatedAt = baseIntent.CreatedAt
			}
			intent.UpdatedAt = tc.updatedAt
			if intent.UpdatedAt == "" {
				intent.UpdatedAt = baseIntent.UpdatedAt
			}
			intent.FailureCode = tc.failureCode
			intent.FailureReason = tc.failureReason
			if tc.challengeFQDN != "" {
				intent.ChallengeFQDN = tc.challengeFQDN
			}
			if tc.valueFingerprint != "" {
				intent.ValueFingerprint = tc.valueFingerprint
			}
			if tc.owner != "" {
				intent.Owner = tc.owner
			}
			if tc.requesterIdentity != "" {
				intent.RequesterIdentity = tc.requesterIdentity
			}
			if tc.certificateRequestID != "" {
				intent.CertificateRequestID = tc.certificateRequestID
			}
			if tc.idempotencyKey != "" {
				intent.IdempotencyKey = tc.idempotencyKey
			}
			if tc.correlationID != "" {
				intent.CorrelationID = tc.correlationID
			}
			if tc.presentRequestedAt != "" {
				intent.PresentRequestedAt = tc.presentRequestedAt
			}
			if tc.ttl != 0 {
				intent.TTL = tc.ttl
			}
			intent.DesiredGeneration = tc.desiredGeneration
			intent.CleanupGeneration = tc.cleanupGeneration
			intent.DeliveryID = tc.deliveryID
			got := srv.acmeDNS01StatusResponse(zone, intent)
			wantTTL := tc.wantTTL
			if wantTTL == 0 {
				wantTTL = intent.TTL
			}
			wantChallengeFQDN := intent.ChallengeFQDN
			wantRecordName := relativeACMEDNS01RecordName(intent.ChallengeFQDN, zone.Name)
			if tc.wantChallengeMasked {
				wantChallengeFQDN = ""
				wantRecordName = ""
			}
			wantIntentID := intent.ID
			if tc.wantIntentIDMasked {
				wantIntentID = ""
			}
			wantEvidenceSource := "manager-durable-intent"
			if tc.wantProviderStatus != "ambiguous" && acmeDNS01IntentUsesCleanupEvidenceSource(tc.status) {
				wantEvidenceSource = "manager-durable-cleanup-intent"
			}
			if got.ProviderStatus != tc.wantProviderStatus ||
				got.ChallengeFQDN != wantChallengeFQDN ||
				got.IntentID != wantIntentID ||
				got.RecordName != wantRecordName ||
				got.TTL != wantTTL ||
				got.AgentStatus != tc.wantAgentStatus ||
				got.PropagationState != tc.wantPropagationState ||
				got.AgentAcknowledged != tc.wantAgentAcknowledged ||
				got.AuthoritativeObservationPending != tc.wantAuthoritativePending ||
				got.CleanupObservationPending != tc.wantCleanupPending ||
				got.Retryable != tc.wantRetryable ||
				got.AuthoritativeObserved != tc.wantAuthoritativeObserved ||
				got.CleanupObserved != tc.wantCleanupObserved ||
				got.Evidence.ProviderAbsenceObserved != tc.wantCleanupObserved ||
				got.Evidence.CleanupAbsenceObserved != tc.wantCleanupObserved ||
				got.Evidence.IndependentAuthoritativeObserved != tc.wantIndependentAuthoritativeTruth ||
				got.Evidence.Source != wantEvidenceSource ||
				got.FailureCode != tc.wantFailureCode ||
				got.FailureReason != tc.wantFailureReason {
				t.Fatalf("status response = %#v", got)
			}
			if got.ProviderStatus == "ambiguous" &&
				got.IntentStatus != string(store.ACMEDNS01ChallengeIntentAmbiguous) {
				t.Fatalf("ambiguous status response exposed retained intent status %q", got.IntentStatus)
			}
			if got.ProviderStatus == "ambiguous" &&
				(got.AgentAcknowledgedAt != "" ||
					got.ObservedAt != "" ||
					got.CleanupRequestedAt != "" ||
					got.CleanupDeliveredAt != "" ||
					got.CleanedAt != "") {
				t.Fatalf("ambiguous status response exposed proof timestamps: %#v", got)
			}
			if got.ProviderStatus == "ambiguous" &&
				(got.DesiredGeneration != 0 ||
					got.CleanupGeneration != 0 ||
					got.DeliveryID != "") {
				t.Fatalf("ambiguous status response exposed delivery proof markers: %#v", got)
			}
			if got.ProviderStatus == "ambiguous" &&
				(got.FailureCode != "" || got.FailureReason != "") {
				t.Fatalf("ambiguous status response exposed stale failure markers: %#v", got)
			}
			if tc.wantIntentIDMasked &&
				(strings.Contains(got.IntentID, tc.intentID) || strings.Contains(got.AuditEvidenceReference, tc.intentID)) {
				t.Fatalf("ambiguous status response exposed malformed retained intent id: %#v", got)
			}
			for field, value := range map[string]string{
				"expiresAt": got.ExpiresAt,
				"createdAt": got.CreatedAt,
				"updatedAt": got.UpdatedAt,
			} {
				if value != "" && !validACMEDNS01ProofTimestamp(value) {
					t.Fatalf("status response exposed malformed %s timestamp %q", field, value)
				}
			}
			if (tc.expiresAt != "" && !validACMEDNS01ProofTimestamp(tc.expiresAt) && got.ExpiresAt != "") ||
				(tc.createdAt != "" && !validACMEDNS01ProofTimestamp(tc.createdAt) && got.CreatedAt != "") ||
				(tc.updatedAt != "" && !validACMEDNS01ProofTimestamp(tc.updatedAt) && got.UpdatedAt != "") {
				t.Fatalf("status response exposed malformed lifecycle timestamp: %#v", got)
			}
		})
	}
}

func TestACMEDNS01ManagedZoneAgentPublicationJourneyThroughPublicAPIs(t *testing.T) {
	const rawValue = "VcCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	const siblingValue = "manual-proof-sibling"
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	manager, err := secrets.New(secrets.Config{
		Mode: secrets.ModeDevAuto, KeyFile: filepath.Join(dir, "secrets.key"),
		KeyID: "acme-dns01-public-agent-key", DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create secrets manager: %v", err)
	}
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name: "prod.corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}})}
	st := store.NewSeedStore()
	baseline := makeAPISeedZoneManagedForDeliveryFence(t, st, "z2")
	if _, err := st.ApplyZoneChangeSet(context.Background(), "z2", store.ZoneChangeSetApply{
		SchemaVersion: models.ZoneChangeSetSchemaVersion, CanonicalizerVersion: dns.CanonicalizerVersion,
		ExpectedZoneGeneration: baseline.ZoneGeneration, ExpectedDesiredZoneHash: baseline.DesiredZoneHash,
		Operations: []models.ZoneChangeSetOperation{{
			Action: models.ZoneChangeSetReplace,
			Name:   "_acme-challenge.app",
			Type:   models.RecordTypeTXT,
			TTL:    300,
			Values: []string{siblingValue},
		}},
		IdempotencyKey: "acme-public-agent-sibling-baseline", RequestHash: strings.Repeat("6", 64),
	}, audit.Event{Action: "zone.change_set.apply", Result: "success"}); err != nil {
		t.Fatalf("seed managed ACME sibling: %v", err)
	}
	adminToken := addAuthenticatedUser(t, st, "acme-public-agent-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		DesiredStateMaxAge:             5 * time.Minute,
		RequireAgentZoneDeliveryFences: true,
		EnableAgentZoneRecordSets:      true,
		SecretsManager:                 manager,
		ACMEDNS01AuthoritativeServer:   "auth.prod.corp.internal.",
		ACMEDNS01AuthoritativePort:     5353,
		ACMEDNS01AuthoritativeProtocol: "tcp",
		ACMEDNS01AuthoritativeTimeout:  750 * time.Millisecond,
	})
	node, credential := enrollTestNode(t, srv, adminToken, "acme-public-agent-primary")
	authPrimaryRoles := []models.NodeRole{models.NodeRoleAuthPrimary}
	if _, err := st.UpdateNode(context.Background(), node.ID, store.NodeUpdate{Roles: &authPrimaryRoles}, audit.Event{
		ActorID: "test", ActorType: "system", Action: "node.update", Result: "success",
	}); err != nil {
		t.Fatalf("promote enrolled node to auth-primary: %v", err)
	}
	token := addScopedACMEDNS01Token(t, st, "prod.corp.internal.")

	present := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(
		`{"zone":"prod.corp.internal.","fqdn":"app.prod.corp.internal.","challenge_fqdn":"_acme-challenge.app.prod.corp.internal.","value":"`+rawValue+`","ttl":60}`))
	present.Header.Set("Idempotency-Key", "acme-public-agent-present")
	authorize(present, token)
	presentRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(presentRec, present)
	if presentRec.Code != http.StatusAccepted {
		t.Fatalf("managed-zone Agent intent present status=%d body=%s", presentRec.Code, presentRec.Body.String())
	}
	if strings.Contains(presentRec.Body.String(), rawValue) {
		t.Fatalf("present response leaked raw ACME DNS-01 value")
	}
	var presentEnvelope struct {
		Data acmeDNS01RecordResponse `json:"data"`
	}
	if err := json.Unmarshal(presentRec.Body.Bytes(), &presentEnvelope); err != nil {
		t.Fatalf("decode present response: %v", err)
	}
	if presentEnvelope.Data.IntentID == "" ||
		presentEnvelope.Data.IntentStatus != string(store.ACMEDNS01ChallengeIntentRequested) ||
		presentEnvelope.Data.ProviderStatus != "intent_recorded" ||
		presentEnvelope.Data.PropagationState != "awaiting_agent_publication" ||
		presentEnvelope.Data.ValuePresent {
		t.Fatalf("present response = %#v, want durable Agent intent only", presentEnvelope.Data)
	}
	assertStatus := func(label string, wantStatus store.ACMEDNS01ChallengeIntentStatus, wantProviderStatus string, wantAgentStatus string, wantPropagationState string, wantAgentAck bool, wantObservationPending bool, wantAuthoritativeObserved bool, wantCleanupRequested bool, wantCleanupDelivered bool, wantCleanupObservationPending bool, wantCleanupObserved bool, wantRetryable bool) acmeDNS01StatusResponse {
		t.Helper()
		statusReq := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/acme-dns01/status/"+presentEnvelope.Data.IntentID, nil)
		authorize(statusReq, token)
		statusRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(statusRec, statusReq)
		if statusRec.Code != http.StatusOK {
			t.Fatalf("%s status poll HTTP status=%d body=%s", label, statusRec.Code, statusRec.Body.String())
		}
		if strings.Contains(statusRec.Body.String(), rawValue) {
			t.Fatalf("%s status response leaked raw ACME DNS-01 value", label)
		}
		var statusEnvelope struct {
			Data acmeDNS01StatusResponse `json:"data"`
		}
		if err := json.Unmarshal(statusRec.Body.Bytes(), &statusEnvelope); err != nil {
			t.Fatalf("%s decode status response: %v", label, err)
		}
		status := statusEnvelope.Data
		wantEvidenceSource := "manager-durable-intent"
		if wantProviderStatus != "ambiguous" && acmeDNS01IntentUsesCleanupEvidenceSource(wantStatus) {
			wantEvidenceSource = "manager-durable-cleanup-intent"
		}
		if status.IntentID != presentEnvelope.Data.IntentID ||
			status.Zone != "prod.corp.internal" ||
			status.ChallengeFQDN != "_acme-challenge.app.prod.corp.internal." ||
			status.RecordName != "_acme-challenge.app" ||
			status.IntentStatus != string(wantStatus) ||
			status.ProviderStatus != wantProviderStatus ||
			status.AgentStatus != wantAgentStatus ||
			status.PropagationState != wantPropagationState ||
			status.AgentAcknowledged != wantAgentAck ||
			status.AuthoritativeObservationPending != wantObservationPending ||
			status.AuthoritativeObserved != wantAuthoritativeObserved ||
			status.CleanupRequested != wantCleanupRequested ||
			status.CleanupDelivered != wantCleanupDelivered ||
			status.CleanupObservationPending != wantCleanupObservationPending ||
			status.CleanupObserved != wantCleanupObserved ||
			status.Retryable != wantRetryable ||
			status.Evidence.Source != wantEvidenceSource ||
			status.Evidence.Mode != "fenced-agent-status" ||
			status.Evidence.ProviderReadbackObserved ||
			status.TTL != 60 {
			t.Fatalf("%s status response = %#v", label, status)
		}
		if status.Evidence.IndependentAuthoritativeObserved != (wantAuthoritativeObserved || wantCleanupObserved) {
			t.Fatalf("%s status evidence = %#v, want independent authoritative observation truth to match lifecycle", label, status.Evidence)
		}
		if status.Evidence.CleanupAbsenceObserved != wantCleanupObserved {
			t.Fatalf("%s status evidence = %#v, want cleanup absence proof truth to match cleanup lifecycle", label, status.Evidence)
		}
		if status.Evidence.ProviderAbsenceObserved != wantCleanupObserved {
			t.Fatalf("%s status evidence = %#v, want provider absence proof truth to match cleanup lifecycle", label, status.Evidence)
		}
		return status
	}
	requestedStatus := assertStatus("requested", store.ACMEDNS01ChallengeIntentRequested, "intent_recorded", "pending_agent_delivery", "awaiting_agent_publication", false, false, false, false, false, false, false, true)
	if requestedStatus.DesiredGeneration != 0 || requestedStatus.DeliveryID != "" {
		t.Fatalf("requested status = %#v, want no desired generation or delivery ID yet", requestedStatus)
	}

	desired := setZoneDeliveryFenceDesiredState(t, srv, adminToken, node.ID, "acme-public-agent-v1", "acme-public-agent-desired-v1", `{
		"configVersion":"acme-public-agent-v1",
		"roles":["auth-primary"],
		"internalZones":["prod.corp.internal."],
		"strictAirgap":true
	}`)
	if len(desired.ZoneRecordSets) != 1 || len(desired.ZoneDeliveryFences) != 1 || desired.Signature == nil {
		t.Fatalf("desired Agent zone delivery payload incomplete: %#v", desired)
	}
	if desired.Environment != models.NodeDesiredStateEnvironmentLab {
		t.Fatalf("desired Agent zone delivery environment = %q, want %q", desired.Environment, models.NodeDesiredStateEnvironmentLab)
	}
	recordSet := desiredNodeZoneRecordSet(t, desired.ZoneRecordSets[0], "_acme-challenge.app", models.RecordTypeTXT)
	if recordSet.TTL != 60 || len(recordSet.Values) != 2 ||
		!stringSliceHas(recordSet.Values, rawValue) ||
		!stringSliceHas(recordSet.Values, siblingValue) {
		t.Fatalf("compiled public Agent ACME TXT RRset = %#v, want challenge value plus manual sibling", recordSet)
	}
	intent, err := st.GetACMEDNS01ChallengeIntent(context.Background(), presentEnvelope.Data.IntentID)
	if err != nil || intent.Status != store.ACMEDNS01ChallengeIntentDesired ||
		intent.DesiredGeneration != desired.Generation || intent.DeliveryID != desired.Nonce {
		t.Fatalf("intent after desired-state compile = %#v err=%v", intent, err)
	}
	desiredStatus := assertStatus("desired", store.ACMEDNS01ChallengeIntentDesired, "intent_recorded", "pending_agent_delivery", "awaiting_agent_publication", false, false, false, false, false, false, false, true)
	if desiredStatus.DesiredGeneration != desired.Generation || desiredStatus.DeliveryID != desired.Nonce {
		t.Fatalf("desired status = %#v, want generation %d delivery %q", desiredStatus, desired.Generation, desired.Nonce)
	}

	claim := claimDesiredStateForApplyDelivery(t, srv, credential)
	if claim.DesiredState.Nonce != desired.Nonce || len(claim.DesiredState.ZoneRecordSets) != 1 {
		t.Fatalf("claimed desired state = %#v, want ACME publication delivery %q", claim.DesiredState, desired.Nonce)
	}
	queued, err := st.GetACMEDNS01ChallengeIntent(context.Background(), presentEnvelope.Data.IntentID)
	if err != nil || queued.Status != store.ACMEDNS01ChallengeIntentQueued {
		t.Fatalf("intent after Agent claim = %#v err=%v, want queued", queued, err)
	}
	assertStatus("queued", store.ACMEDNS01ChallengeIntentQueued, "intent_recorded", "pending_agent_delivery", "awaiting_agent_publication", false, false, false, false, false, false, false, true)
	soaSerial := desiredNodeZoneSOASerialNumber(t, claim.DesiredState.ZoneRecordSets[0])
	hash := claim.DesiredState.ZoneRecordSets[0].DesiredZoneHash
	applyPayload, err := json.Marshal(map[string]any{
		"deliveryId":         claim.DesiredState.Nonce,
		"deliveryClaimToken": claim.ClaimToken,
		"configVersion":      claim.DesiredState.ConfigVersion,
		"status":             "succeeded",
		"signatureStatus":    "verified",
		"result": map[string]any{"zoneWriter": map[string]any{
			"status": "succeeded",
			"results": []any{map[string]any{
				"zoneId": "z2", "zoneName": "prod.corp.internal.",
				"applied": true, "desiredStateHash": hash, "observedStateHash": hash, "observedSoaSerial": soaSerial,
			}},
		}},
	})
	if err != nil {
		t.Fatalf("marshal apply payload: %v", err)
	}
	applyRec := postAgentApplyResult(t, srv, credential, string(applyPayload))
	if applyRec.Code != http.StatusOK {
		t.Fatalf("Agent apply result status=%d body=%s", applyRec.Code, applyRec.Body.String())
	}
	pending, err := st.GetACMEDNS01ChallengeIntent(context.Background(), presentEnvelope.Data.IntentID)
	if err != nil || pending.Status != store.ACMEDNS01ChallengeIntentObservationPending ||
		pending.AgentAcknowledgedAt == "" || pending.ObservationPendingAt == "" || pending.ObservedAt != "" {
		t.Fatalf("intent after Agent apply result = %#v err=%v, want observation_pending", pending, err)
	}
	pendingStatus := assertStatus("observation pending", store.ACMEDNS01ChallengeIntentObservationPending, "agent_applied", "agent_applied", "awaiting_authoritative_observation", true, true, false, false, false, false, false, true)
	if pendingStatus.AgentAcknowledgedAt == "" {
		t.Fatalf("observation-pending status = %#v, want retained Agent acknowledgement timestamp", pendingStatus)
	}

	if _, err := provider.Provider.UpsertRecordSet(context.Background(), "prod.corp.internal.", dns.RecordSet{
		Name: "_acme-challenge.app", Type: models.RecordTypeTXT, TTL: 60, Values: []string{rawValue, siblingValue},
	}, dns.ApplyOptions{}); err != nil {
		t.Fatalf("simulate external Agent PowerDNS publication: %v", err)
	}
	srv.acmeDNS01Probe = func(_ context.Context, probe dnsprobe.Probe) dnsprobe.Result {
		if probe.QueryName != "_acme-challenge.app.prod.corp.internal." ||
			probe.QueryType != "TXT" ||
			len(probe.ExpectedAnswers) != 1 ||
			probe.ExpectedAnswers[0] != rawValue {
			t.Fatalf("authoritative probe = %#v", probe)
		}
		return dnsprobe.Result{Status: "passed", RCode: "NOERROR"}
	}
	check := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/check", bytes.NewBufferString(
		`{"zone":"prod.corp.internal.","challenge_fqdn":"_acme-challenge.app.prod.corp.internal.","expected_value":"`+rawValue+`","timeout_seconds":1}`))
	check.Header.Set("Idempotency-Key", "acme-public-agent-check")
	authorize(check, token)
	checkRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(checkRec, check)
	if checkRec.Code != http.StatusOK {
		t.Fatalf("ACME check after Agent publication status=%d body=%s", checkRec.Code, checkRec.Body.String())
	}
	if strings.Contains(checkRec.Body.String(), rawValue) {
		t.Fatalf("check response leaked raw ACME DNS-01 value")
	}
	var checkEnvelope struct {
		Data acmeDNS01CheckResponse `json:"data"`
	}
	if err := json.Unmarshal(checkRec.Body.Bytes(), &checkEnvelope); err != nil {
		t.Fatalf("decode check response: %v", err)
	}
	if !checkEnvelope.Data.Propagated ||
		!checkEnvelope.Data.AuthoritativeObserved ||
		checkEnvelope.Data.Retryable ||
		!checkEnvelope.Data.Evidence.ProviderExportObserved ||
		!checkEnvelope.Data.Evidence.AuthoritativeDNSQueryObserved {
		t.Fatalf("check response = %#v, want provider export plus independent authoritative observation", checkEnvelope.Data)
	}
	observed, err := st.GetACMEDNS01ChallengeIntent(context.Background(), presentEnvelope.Data.IntentID)
	if err != nil || observed.Status != store.ACMEDNS01ChallengeIntentObserved ||
		observed.AgentAcknowledgedAt == "" || observed.ObservationPendingAt == "" || observed.ObservedAt == "" {
		t.Fatalf("intent after authoritative check = %#v err=%v, want observed", observed, err)
	}
	observedStatus := assertStatus("observed", store.ACMEDNS01ChallengeIntentObserved, "authoritative_observed", "observed", "observed", true, false, true, false, false, false, false, false)
	if observedStatus.ObservedAt == "" {
		t.Fatalf("observed status = %#v, want authoritative observation timestamp", observedStatus)
	}

	cleanup := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup", bytes.NewBufferString(
		`{"zone":"prod.corp.internal.","challenge_fqdn":"_acme-challenge.app.prod.corp.internal.","value":"`+rawValue+`"}`))
	cleanup.Header.Set("Idempotency-Key", "acme-public-agent-cleanup")
	authorize(cleanup, token)
	cleanupRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cleanupRec, cleanup)
	if cleanupRec.Code != http.StatusAccepted {
		t.Fatalf("managed-zone Agent cleanup status=%d body=%s", cleanupRec.Code, cleanupRec.Body.String())
	}
	if strings.Contains(cleanupRec.Body.String(), rawValue) {
		t.Fatalf("cleanup response leaked raw ACME DNS-01 value")
	}
	cleanupIntent, err := st.GetACMEDNS01ChallengeIntent(context.Background(), presentEnvelope.Data.IntentID)
	if err != nil || cleanupIntent.Status != store.ACMEDNS01ChallengeIntentCleanupDesired ||
		cleanupIntent.CleanupRequestedAt == "" || cleanupIntent.ObservedAt == "" {
		t.Fatalf("intent after cleanup request = %#v err=%v, want automatically enqueued cleanup_desired with observation retained", cleanupIntent, err)
	}
	cleanupDesiredStatus := assertStatus("cleanup desired", store.ACMEDNS01ChallengeIntentCleanupDesired, "cleanup_intent_recorded", "pending_agent_cleanup", "awaiting_agent_cleanup", true, false, true, true, false, false, false, true)
	if cleanupDesiredStatus.CleanupRequestedAt == "" {
		t.Fatalf("cleanup-desired status = %#v, want cleanup request timestamp", cleanupDesiredStatus)
	}

	cleanupDesired, err := st.GetNodeDesiredState(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("get automatically enqueued cleanup desired state: %v", err)
	}
	cleanedSet := desiredNodeZoneRecordSet(t, cleanupDesired.ZoneRecordSets[0], "_acme-challenge.app", models.RecordTypeTXT)
	if cleanedSet.TTL != 60 || len(cleanedSet.Values) != 1 ||
		cleanedSet.Values[0] != siblingValue ||
		stringSliceHas(cleanedSet.Values, rawValue) {
		t.Fatalf("cleanup desired Agent TXT RRset = %#v, want exact ACME value removed and sibling retained", cleanedSet)
	}
	cleanupCompiled, err := st.GetACMEDNS01ChallengeIntent(context.Background(), presentEnvelope.Data.IntentID)
	if err != nil || cleanupCompiled.Status != store.ACMEDNS01ChallengeIntentCleanupDesired ||
		cleanupCompiled.CleanupGeneration != cleanupDesired.Generation ||
		cleanupCompiled.DeliveryID != cleanupDesired.Nonce ||
		cleanupCompiled.DesiredGeneration != desired.Generation {
		t.Fatalf("intent after cleanup desired-state compile = %#v err=%v", cleanupCompiled, err)
	}
	if cleanupDesiredStatus.CleanupGeneration != cleanupDesired.Generation || cleanupDesiredStatus.DeliveryID != cleanupDesired.Nonce {
		t.Fatalf("cleanup-desired status = %#v, want cleanup generation %d delivery %q", cleanupDesiredStatus, cleanupDesired.Generation, cleanupDesired.Nonce)
	}
	cleanupClaim := claimDesiredStateForApplyDelivery(t, srv, credential)
	if cleanupClaim.DesiredState.Nonce != cleanupDesired.Nonce || len(cleanupClaim.DesiredState.ZoneRecordSets) != 1 {
		t.Fatalf("claimed cleanup desired state = %#v, want cleanup delivery %q", cleanupClaim.DesiredState, cleanupDesired.Nonce)
	}
	cleanupSOASerial := desiredNodeZoneSOASerialNumber(t, cleanupClaim.DesiredState.ZoneRecordSets[0])
	cleanupHash := cleanupClaim.DesiredState.ZoneRecordSets[0].DesiredZoneHash
	cleanupApplyPayload, err := json.Marshal(map[string]any{
		"deliveryId":         cleanupClaim.DesiredState.Nonce,
		"deliveryClaimToken": cleanupClaim.ClaimToken,
		"configVersion":      cleanupClaim.DesiredState.ConfigVersion,
		"status":             "succeeded",
		"signatureStatus":    "verified",
		"result": map[string]any{"zoneWriter": map[string]any{
			"status": "succeeded",
			"results": []any{map[string]any{
				"zoneId": "z2", "zoneName": "prod.corp.internal.",
				"applied": true, "desiredStateHash": cleanupHash, "observedStateHash": cleanupHash, "observedSoaSerial": cleanupSOASerial,
			}},
		}},
	})
	if err != nil {
		t.Fatalf("marshal cleanup apply payload: %v", err)
	}
	cleanupApplyRec := postAgentApplyResult(t, srv, credential, string(cleanupApplyPayload))
	if cleanupApplyRec.Code != http.StatusOK {
		t.Fatalf("Agent cleanup apply result status=%d body=%s", cleanupApplyRec.Code, cleanupApplyRec.Body.String())
	}
	deliveredCleanup, err := st.GetACMEDNS01ChallengeIntent(context.Background(), presentEnvelope.Data.IntentID)
	if err != nil || deliveredCleanup.Status != store.ACMEDNS01ChallengeIntentCleanupDelivered ||
		deliveredCleanup.CleanupDeliveredAt == "" || deliveredCleanup.CleanedAt != "" {
		t.Fatalf("intent after cleanup Agent apply result = %#v err=%v, want cleanup_delivered without cleaned proof", deliveredCleanup, err)
	}
	cleanupDeliveredStatus := assertStatus("cleanup delivered", store.ACMEDNS01ChallengeIntentCleanupDelivered, "cleanup_agent_applied", "cleanup_agent_applied", "awaiting_cleanup_observation", true, false, true, true, true, true, false, true)
	if cleanupDeliveredStatus.CleanupDeliveredAt == "" || cleanupDeliveredStatus.CleanedAt != "" {
		t.Fatalf("cleanup-delivered status = %#v, want delivered cleanup awaiting absence proof", cleanupDeliveredStatus)
	}
	if _, err := provider.Provider.UpsertRecordSet(context.Background(), "prod.corp.internal.", dns.RecordSet{
		Name: "_acme-challenge.app", Type: models.RecordTypeTXT, TTL: 60, Values: []string{siblingValue},
	}, dns.ApplyOptions{}); err != nil {
		t.Fatalf("simulate external Agent PowerDNS cleanup publication: %v", err)
	}
	srv.acmeDNS01Probe = func(_ context.Context, probe dnsprobe.Probe) dnsprobe.Result {
		if probe.QueryName != "_acme-challenge.app.prod.corp.internal." ||
			probe.QueryType != "TXT" ||
			len(probe.ExpectedAnswers) != 0 {
			t.Fatalf("cleanup authoritative probe = %#v", probe)
		}
		return dnsprobe.Result{Status: "passed", RCode: "NOERROR", Answers: []string{siblingValue}}
	}
	cleanupProof := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup", bytes.NewBufferString(
		`{"zone":"prod.corp.internal.","challenge_fqdn":"_acme-challenge.app.prod.corp.internal.","value":"`+rawValue+`"}`))
	cleanupProof.Header.Set("Idempotency-Key", "acme-public-agent-cleanup-proof")
	authorize(cleanupProof, token)
	cleanupProofRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cleanupProofRec, cleanupProof)
	if cleanupProofRec.Code != http.StatusOK {
		t.Fatalf("managed-zone Agent cleanup proof status=%d body=%s", cleanupProofRec.Code, cleanupProofRec.Body.String())
	}
	if strings.Contains(cleanupProofRec.Body.String(), rawValue) {
		t.Fatalf("cleanup proof response leaked raw ACME DNS-01 value")
	}
	cleanedIntent, err := st.GetACMEDNS01ChallengeIntent(context.Background(), presentEnvelope.Data.IntentID)
	if err != nil || cleanedIntent.Status != store.ACMEDNS01ChallengeIntentCleaned ||
		cleanedIntent.CleanedAt == "" ||
		cleanedIntent.CleanupDeliveredAt == "" ||
		cleanedIntent.ObservedAt == "" {
		t.Fatalf("intent after cleanup proof = %#v err=%v, want cleaned with observation retained", cleanedIntent, err)
	}
	cleanedStatus := assertStatus("cleaned", store.ACMEDNS01ChallengeIntentCleaned, "cleanup_observed", "cleaned", "cleaned", true, false, true, true, true, false, true, false)
	if cleanedStatus.CleanedAt == "" {
		t.Fatalf("cleaned status = %#v, want cleanup observation timestamp", cleanedStatus)
	}
	if upsertCalls, deleteCalls := provider.mutationCalls(); upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("Manager API mutated provider during fenced Agent DNS-01 journey: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
	auditJSON := fmt.Sprintf("%#v", st.AuditEvents())
	if strings.Contains(auditJSON, rawValue) ||
		strings.Contains(auditJSON, claim.ClaimToken) ||
		strings.Contains(auditJSON, cleanupClaim.ClaimToken) {
		t.Fatalf("ACME Agent journey audit leaked raw value or claim token: %#v", st.AuditEvents())
	}
	if !strings.Contains(auditJSON, "acme_dns01.intent.queued") ||
		!strings.Contains(auditJSON, "acme_dns01.intent.agent_acknowledged") ||
		!strings.Contains(auditJSON, "acme_dns01.intent.observation_pending") ||
		!strings.Contains(auditJSON, "acme_dns01.intent.observed") ||
		!strings.Contains(auditJSON, "acme_dns01.intent.cleanup_requested") ||
		!strings.Contains(auditJSON, "acme_dns01.intent.cleanup_desired") ||
		!strings.Contains(auditJSON, "acme_dns01.intent.cleanup_delivered") ||
		!strings.Contains(auditJSON, "acme_dns01.intent.cleaned") {
		t.Fatalf("ACME Agent journey audit missing state transitions: %s", auditJSON)
	}
}

func TestACMEDNS01CleanupRequestedIntentCompilesRemovalIntoAgentZoneRecordSets(t *testing.T) {
	const cleanupValue = "CcCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	const retainedValue = "YcCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	manager, err := secrets.New(secrets.Config{
		Mode: secrets.ModeDevAuto, KeyFile: filepath.Join(dir, "secrets.key"),
		KeyID: "acme-dns01-cleanup-compile-key", DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create secrets manager: %v", err)
	}
	st := store.NewSeedStore()
	managed := makeAPISeedZoneManagedForDeliveryFence(t, st, "z2")
	changeSet, err := st.ApplyZoneChangeSet(context.Background(), "z2", store.ZoneChangeSetApply{
		SchemaVersion: models.ZoneChangeSetSchemaVersion, CanonicalizerVersion: dns.CanonicalizerVersion,
		ExpectedZoneGeneration: managed.ZoneGeneration, ExpectedDesiredZoneHash: managed.DesiredZoneHash,
		Operations: []models.ZoneChangeSetOperation{{
			Action: models.ZoneChangeSetReplace,
			Name:   "_acme-challenge.app",
			Type:   models.RecordTypeTXT,
			TTL:    300,
			Values: []string{"manual-proof-sibling"},
		}},
		IdempotencyKey: "acme-dns01-cleanup-agent-baseline", RequestHash: strings.Repeat("4", 64),
	}, audit.Event{Action: "zone.change_set.apply", Result: "success"})
	if err != nil {
		t.Fatalf("seed managed ACME sibling: %v", err)
	}
	managed = changeSet.ZoneDesiredState
	cleanupProtected, err := manager.Encrypt(cleanupValue)
	if err != nil {
		t.Fatalf("encrypt cleanup ACME DNS-01 value: %v", err)
	}
	retainedProtected, err := manager.Encrypt(retainedValue)
	if err != nil {
		t.Fatalf("encrypt retained ACME DNS-01 value: %v", err)
	}
	cleanupIntent, err := st.CreateACMEDNS01ChallengeIntent(context.Background(), store.ACMEDNS01ChallengeIntentCreate{
		ZoneID:              "z2",
		ChallengeFQDN:       "_acme-challenge.app.prod.corp.internal.",
		ValueFingerprint:    acmeDNS01ValueFingerprint(cleanupValue),
		ProtectedValue:      cleanupProtected,
		ProtectedValueKeyID: manager.KeyID(),
		Owner:               acmeDNS01Owner,
		RequesterIdentity:   "securecomm-acme",
		TTL:                 60,
		ExpiresAt:           time.Now().UTC().Add(15 * time.Minute),
		IdempotencyKey:      "acme-dns01-cleanup-agent-intent-1",
	}, audit.Event{ActorID: "securecomm-acme", ActorType: "service", Action: "acme_dns01.intent.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent cleanup: %v", err)
	}
	retainedIntent, err := st.CreateACMEDNS01ChallengeIntent(context.Background(), store.ACMEDNS01ChallengeIntentCreate{
		ZoneID:              "z2",
		ChallengeFQDN:       "_acme-challenge.app.prod.corp.internal.",
		ValueFingerprint:    acmeDNS01ValueFingerprint(retainedValue),
		ProtectedValue:      retainedProtected,
		ProtectedValueKeyID: manager.KeyID(),
		Owner:               acmeDNS01Owner,
		RequesterIdentity:   "securecomm-acme",
		TTL:                 60,
		ExpiresAt:           time.Now().UTC().Add(15 * time.Minute),
		IdempotencyKey:      "acme-dns01-cleanup-agent-intent-2",
	}, audit.Event{ActorID: "securecomm-acme", ActorType: "service", Action: "acme_dns01.intent.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent retained: %v", err)
	}
	adminToken := addAuthenticatedUser(t, st, "acme-cleanup-compile-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		DesiredStateMaxAge:             5 * time.Minute,
		RequireAgentZoneDeliveryFences: true,
		EnableAgentZoneRecordSets:      true,
		SecretsManager:                 manager,
	})
	presentDesired := setZoneDeliveryFenceDesiredState(t, srv, adminToken, "node-dc1-auth1", "acme-cleanup-present-v1", "acme-cleanup-present-request-v1", `{
		"configVersion":"acme-cleanup-present-v1",
		"roles":["auth-primary"],
		"internalZones":["prod.corp.internal."],
		"strictAirgap":true
	}`)
	publishedSet := desiredNodeZoneRecordSet(t, presentDesired.ZoneRecordSets[0], "_acme-challenge.app", models.RecordTypeTXT)
	if len(publishedSet.Values) != 3 ||
		!stringSliceHas(publishedSet.Values, cleanupValue) ||
		!stringSliceHas(publishedSet.Values, retainedValue) ||
		!stringSliceHas(publishedSet.Values, "manual-proof-sibling") {
		t.Fatalf("published Agent ACME TXT RRset = %#v, want both ACME values plus manual sibling", publishedSet)
	}
	setSeedACMEDNS01IntentObserved(t, st, cleanupIntent.ID, presentDesired.Nonce, presentDesired.Generation)
	setSeedACMEDNS01IntentObserved(t, st, retainedIntent.ID, presentDesired.Nonce, presentDesired.Generation)
	if _, err := st.MarkACMEDNS01ChallengeIntentsCleanupRequested(context.Background(), "z2", cleanupIntent.ChallengeFQDN, cleanupIntent.ValueFingerprint, audit.Event{
		ActorID: "securecomm-acme", ActorType: "service", Action: "acme_dns01.intent.cleanup_requested", Result: "success",
	}); err != nil {
		t.Fatalf("mark cleanup requested: %v", err)
	}
	cleanupDesired := setZoneDeliveryFenceDesiredState(t, srv, adminToken, "node-dc1-auth1", "acme-cleanup-desired-v1", "acme-cleanup-desired-request-v1", `{
		"configVersion":"acme-cleanup-desired-v1",
		"roles":["auth-primary"],
		"internalZones":["prod.corp.internal."],
		"strictAirgap":true
	}`)
	cleanedSet := desiredNodeZoneRecordSet(t, cleanupDesired.ZoneRecordSets[0], "_acme-challenge.app", models.RecordTypeTXT)
	if len(cleanedSet.Values) != 2 ||
		stringSliceHas(cleanedSet.Values, cleanupValue) ||
		!stringSliceHas(cleanedSet.Values, retainedValue) ||
		!stringSliceHas(cleanedSet.Values, "manual-proof-sibling") {
		t.Fatalf("cleanup Agent ACME TXT RRset = %#v, want exact cleanup value removed and siblings retained", cleanedSet)
	}
	compiledCleanup, err := st.GetACMEDNS01ChallengeIntent(context.Background(), cleanupIntent.ID)
	if err != nil || compiledCleanup.Status != store.ACMEDNS01ChallengeIntentCleanupDesired ||
		compiledCleanup.CleanupGeneration != cleanupDesired.Generation ||
		compiledCleanup.DeliveryID != cleanupDesired.Nonce ||
		compiledCleanup.DesiredGeneration != presentDesired.Generation {
		t.Fatalf("compiled cleanup intent = %#v err=%v", compiledCleanup, err)
	}
	compiledRetained, err := st.GetACMEDNS01ChallengeIntent(context.Background(), retainedIntent.ID)
	if err != nil || compiledRetained.Status != store.ACMEDNS01ChallengeIntentObserved {
		t.Fatalf("retained intent = %#v err=%v, want observed until separately cleaned", compiledRetained, err)
	}
	if strings.Contains(fmt.Sprintf("%#v", st.AuditEvents()), cleanupValue) ||
		strings.Contains(fmt.Sprintf("%#v", st.AuditEvents()), retainedValue) {
		t.Fatalf("cleanup desired audit leaked raw ACME DNS-01 values: %#v", st.AuditEvents())
	}
	verifyZoneDeliveryFenceSignature(t, cleanupDesired)
}

func TestACMEDNS01CapabilitiesReportConfigurationAndAgentMutationBlockers(t *testing.T) {
	st := store.NewSeedStore()
	provider := dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}})
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{
		ACMEDNS01RequireAuthoritative:  true,
		RequireAgentZoneDeliveryFences: true,
	})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/acme-dns01/capabilities", nil)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("capabilities status=%d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode capabilities response: %v body=%s", err, rec.Body.String())
	}
	if envelope.Data["status"] != "configuration_required" {
		t.Fatalf("capabilities status = %#v, want configuration_required for missing authoritative observation", envelope.Data["status"])
	}
	if envelope.Data["mutationPath"] != "fenced-agent-required" {
		t.Fatalf("capabilities mutationPath = %#v, want fenced-agent-required", envelope.Data["mutationPath"])
	}
	requirements, ok := envelope.Data["blockingRequirements"].([]any)
	if !ok {
		t.Fatalf("capabilities blockingRequirements = %#v, want array", envelope.Data["blockingRequirements"])
	}
	if !stringSliceContainsAny(requirements, "authoritative_dns_query_configuration") ||
		!stringSliceContainsAny(requirements, "fenced_agent_dns01_publication") ||
		!stringSliceContainsAny(requirements, "agent_zone_record_sets_configuration") ||
		!stringSliceContainsAny(requirements, "signed_expiring_desired_state") {
		t.Fatalf("capabilities blockingRequirements = %#v, want configuration and Agent publication blockers", requirements)
	}
	propagation, ok := envelope.Data["propagationVerification"].(map[string]any)
	if !ok {
		t.Fatalf("capabilities propagationVerification = %#v, want object", envelope.Data["propagationVerification"])
	}
	if propagation["authoritativeDNSQueryRequired"] != true || propagation["authoritativeDNSQuery"] != false {
		t.Fatalf("capabilities propagation verification = %#v, want required but unconfigured", propagation)
	}
	agentPublication, ok := envelope.Data["agentPublication"].(map[string]any)
	if !ok {
		t.Fatalf("capabilities agentPublication = %#v, want object", envelope.Data["agentPublication"])
	}
	if agentPublication["required"] != true ||
		agentPublication["status"] != "blocked" ||
		agentPublication["zoneRecordSetsEnabled"] != false ||
		agentPublication["desiredStateSigningEnabled"] != false ||
		agentPublication["desiredStateExpiryEnforced"] != false ||
		agentPublication["encryptedValueCustodyEnabled"] != false ||
		agentPublication["publicationLaneImplemented"] != true ||
		agentPublication["hexDNSCertificateRole"] != "acme-dns01-txt-proof-only" ||
		agentPublication["certificateLifecycleOwner"] != "hexshield-or-site-pki" {
		t.Fatalf("capabilities agentPublication = %#v, want blocked truthful Agent publication prerequisites", agentPublication)
	}
	agentPublicationRequirements, ok := agentPublication["blockingRequirements"].([]any)
	if !ok ||
		!stringSliceContainsAny(agentPublicationRequirements, "fenced_agent_dns01_publication") ||
		!stringSliceContainsAny(agentPublicationRequirements, "agent_zone_record_sets_configuration") ||
		!stringSliceContainsAny(agentPublicationRequirements, "signed_expiring_desired_state") ||
		!stringSliceContainsAny(agentPublicationRequirements, "encrypted_challenge_value_custody") {
		t.Fatalf("capabilities agentPublication blockingRequirements = %#v, want missing publication prerequisites", agentPublication["blockingRequirements"])
	}
	evidence, ok := envelope.Data["evidence"].(map[string]any)
	if !ok {
		t.Fatalf("capabilities evidence = %#v, want object", envelope.Data["evidence"])
	}
	if evidence["source"] != "manager-runtime-configuration-and-store" ||
		evidence["status"] != "configuration_required" ||
		evidence["mode"] != "fenced-agent-required" ||
		evidence["freshness"] != "request-time" ||
		evidence["hexDNSCertificateRole"] != "acme-dns01-txt-proof-only" ||
		evidence["certificateLifecycleOwner"] != "hexshield-or-site-pki" {
		t.Fatalf("capabilities evidence = %#v, want truthful source/mode/freshness and certificate boundary", evidence)
	}
	evidenceRequirements, ok := evidence["blockingRequirements"].([]any)
	if !ok ||
		!stringSliceContainsAny(evidenceRequirements, "authoritative_dns_query_configuration") ||
		!stringSliceContainsAny(evidenceRequirements, "fenced_agent_dns01_publication") ||
		!stringSliceContainsAny(evidenceRequirements, "agent_zone_record_sets_configuration") ||
		!stringSliceContainsAny(evidenceRequirements, "signed_expiring_desired_state") {
		t.Fatalf("capabilities evidence blockingRequirements = %#v, want exact active blockers", evidence["blockingRequirements"])
	}
}

func TestACMEDNS01CapabilitiesReportConfiguredAgentPublicationLane(t *testing.T) {
	st := store.NewSeedStore()
	provider := dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}})
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	manager, err := secrets.New(secrets.Config{
		Mode: secrets.ModeDevAuto, KeyFile: filepath.Join(dir, "secrets.key"),
		KeyID: "acme-capabilities-key", DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create secrets manager: %v", err)
	}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{
		RequireAgentZoneDeliveryFences: true,
		EnableAgentZoneRecordSets:      true,
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		SecretsManager:                 manager,
		ACMEDNS01AuthoritativeServer:   "auth.corp.internal.",
	})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/acme-dns01/capabilities", nil)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("capabilities status=%d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode capabilities response: %v body=%s", err, rec.Body.String())
	}
	if envelope.Data["status"] != "ready_with_agent_publication" ||
		envelope.Data["mutationPath"] != "fenced-agent-publication" {
		t.Fatalf("capabilities state = status:%#v mutationPath:%#v, want ready fenced Agent publication",
			envelope.Data["status"], envelope.Data["mutationPath"])
	}
	requirements, ok := envelope.Data["blockingRequirements"].([]any)
	if !ok || len(requirements) != 0 {
		t.Fatalf("capabilities blockingRequirements = %#v, want no active Agent publication blockers", envelope.Data["blockingRequirements"])
	}
	agentPublication, ok := envelope.Data["agentPublication"].(map[string]any)
	if !ok {
		t.Fatalf("capabilities agentPublication = %#v, want object", envelope.Data["agentPublication"])
	}
	if agentPublication["required"] != true ||
		agentPublication["status"] != "ready" ||
		agentPublication["zoneRecordSetsEnabled"] != true ||
		agentPublication["desiredStateSigningEnabled"] != true ||
		agentPublication["desiredStateExpiryEnforced"] != true ||
		agentPublication["encryptedValueCustodyEnabled"] != true ||
		agentPublication["publicationLaneImplemented"] != true ||
		agentPublication["remainingImplementationWork"] != "" ||
		agentPublication["hexDNSCertificateRole"] != "acme-dns01-txt-proof-only" ||
		agentPublication["certificateLifecycleOwner"] != "hexshield-or-site-pki" {
		t.Fatalf("capabilities agentPublication = %#v, want configured implemented Agent publication lane", agentPublication)
	}
	agentRequirements, ok := agentPublication["blockingRequirements"].([]any)
	if !ok || len(agentRequirements) != 0 {
		t.Fatalf("capabilities agentPublication blockingRequirements = %#v, want none", agentPublication["blockingRequirements"])
	}
	propagation, ok := envelope.Data["propagationVerification"].(map[string]any)
	if !ok ||
		propagation["authoritativeDNSQuery"] != true ||
		propagation["authoritativeDNSQueryConfigured"] != true ||
		propagation["authoritativeDNSQueryValid"] != true ||
		propagation["authoritativeDNSQueryRequired"] != true {
		t.Fatalf("capabilities propagationVerification = %#v, want configured authoritative query required for propagation", envelope.Data["propagationVerification"])
	}
	evidence, ok := envelope.Data["evidence"].(map[string]any)
	if !ok || evidence["status"] != "ready_with_agent_publication" ||
		evidence["mode"] != "fenced-agent-publication" ||
		evidence["freshness"] != "request-time" ||
		evidence["certificateLifecycleOwner"] != "hexshield-or-site-pki" {
		t.Fatalf("capabilities evidence = %#v, want request-time fenced Agent publication evidence", envelope.Data["evidence"])
	}
}

func TestACMEDNS01CapabilitiesReportManagedZoneReadyAgentPublicationLane(t *testing.T) {
	st := store.NewSeedStore()
	provider := dns.NewMockProvider([]dns.Zone{{
		Name: "prod.corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}})
	baseline := makeAPISeedZoneManagedForDeliveryFence(t, st, "z2")
	if _, err := st.ApplyZoneChangeSet(context.Background(), "z2", store.ZoneChangeSetApply{
		SchemaVersion: models.ZoneChangeSetSchemaVersion, CanonicalizerVersion: dns.CanonicalizerVersion,
		ExpectedZoneGeneration: baseline.ZoneGeneration, ExpectedDesiredZoneHash: baseline.DesiredZoneHash,
		Operations: []models.ZoneChangeSetOperation{{
			Action: models.ZoneChangeSetReplace,
			Name:   "_acme-challenge.app",
			Type:   models.RecordTypeTXT,
			TTL:    60,
			Values: []string{"manual-proof-sibling"},
		}},
		IdempotencyKey: "acme-capabilities-managed-agent-ready", RequestHash: strings.Repeat("7", 64),
	}, audit.Event{Action: "zone.change_set.apply", Result: "success"}); err != nil {
		t.Fatalf("seed managed ACME zone: %v", err)
	}
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	manager, err := secrets.New(secrets.Config{
		Mode: secrets.ModeDevAuto, KeyFile: filepath.Join(dir, "secrets.key"),
		KeyID: "acme-capabilities-managed-agent-key", DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create secrets manager: %v", err)
	}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{
		RequireAgentZoneDeliveryFences: true,
		EnableAgentZoneRecordSets:      true,
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		SecretsManager:                 manager,
		ACMEDNS01AuthoritativeServer:   "auth.prod.corp.internal.",
	})
	token := addScopedACMEDNS01Token(t, st, "prod.corp.internal.")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/acme-dns01/capabilities?zone=prod.corp.internal.", nil)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("capabilities status=%d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode capabilities response: %v body=%s", err, rec.Body.String())
	}
	if envelope.Data["status"] != "ready_with_agent_publication" ||
		envelope.Data["mutationPath"] != "fenced-agent-publication" {
		t.Fatalf("managed-zone capabilities state = status:%#v mutationPath:%#v, want ready fenced Agent publication",
			envelope.Data["status"], envelope.Data["mutationPath"])
	}
	requirements, ok := envelope.Data["blockingRequirements"].([]any)
	if !ok || stringSliceContainsAny(requirements, "zone_change_set_mutation_lane") || len(requirements) != 0 {
		t.Fatalf("managed-zone capabilities blockingRequirements = %#v, want no change-set blocker when Agent lane is ready", envelope.Data["blockingRequirements"])
	}
	modes, ok := envelope.Data["mutationModes"].([]any)
	if !ok ||
		!stringSliceContainsAny(modes, "fenced-agent-publication") ||
		stringSliceContainsAny(modes, "zone-change-set-required") {
		t.Fatalf("managed-zone capabilities mutationModes = %#v, want only fenced Agent publication", envelope.Data["mutationModes"])
	}
	zoneMutation, ok := envelope.Data["zoneMutation"].(map[string]any)
	if !ok {
		t.Fatalf("capabilities zoneMutation = %#v, want object", envelope.Data["zoneMutation"])
	}
	if zoneMutation["zone"] != "prod.corp.internal" ||
		zoneMutation["zoneId"] != "z2" ||
		zoneMutation["managedByChangeSets"] != true ||
		zoneMutation["legacyMutationAllowed"] != false {
		t.Fatalf("capabilities zoneMutation = %#v, want managed zone with legacy lane closed", zoneMutation)
	}
	evidence, ok := envelope.Data["evidence"].(map[string]any)
	if !ok || evidence["status"] != "ready_with_agent_publication" ||
		evidence["mode"] != "fenced-agent-publication" ||
		evidence["freshness"] != "request-time" {
		t.Fatalf("managed-zone capabilities evidence = %#v, want request-time Agent publication evidence", envelope.Data["evidence"])
	}
	evidenceRequirements, ok := evidence["blockingRequirements"].([]any)
	if !ok || len(evidenceRequirements) != 0 {
		t.Fatalf("managed-zone capabilities evidence blockingRequirements = %#v, want none", evidence["blockingRequirements"])
	}
}

func TestACMEDNS01CapabilitiesBlockReadinessWithoutAuthoritativeProbe(t *testing.T) {
	st := store.NewSeedStore()
	provider := dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}})
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	manager, err := secrets.New(secrets.Config{
		Mode: secrets.ModeDevAuto, KeyFile: filepath.Join(dir, "secrets.key"),
		KeyID: "acme-capabilities-no-authoritative-key", DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create secrets manager: %v", err)
	}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{
		RequireAgentZoneDeliveryFences: true,
		EnableAgentZoneRecordSets:      true,
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		SecretsManager:                 manager,
	})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/acme-dns01/capabilities", nil)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("capabilities status=%d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode capabilities response: %v body=%s", err, rec.Body.String())
	}
	if envelope.Data["status"] != "configuration_required" ||
		envelope.Data["mutationPath"] != "fenced-agent-publication" {
		t.Fatalf("capabilities state = status:%#v mutationPath:%#v, want config-blocked Agent publication",
			envelope.Data["status"], envelope.Data["mutationPath"])
	}
	requirements, ok := envelope.Data["blockingRequirements"].([]any)
	if !ok || !stringSliceContainsAny(requirements, "authoritative_dns_query_configuration") {
		t.Fatalf("capabilities blockingRequirements = %#v, want authoritative query configuration blocker", envelope.Data["blockingRequirements"])
	}
	propagation, ok := envelope.Data["propagationVerification"].(map[string]any)
	if !ok ||
		propagation["authoritativeDNSQuery"] != false ||
		propagation["authoritativeDNSQueryConfigured"] != false ||
		propagation["authoritativeDNSQueryValid"] != true ||
		propagation["authoritativeDNSQueryRequired"] != true {
		t.Fatalf("capabilities propagationVerification = %#v, want provider-only mode blocked for propagation readiness", envelope.Data["propagationVerification"])
	}
	evidence, ok := envelope.Data["evidence"].(map[string]any)
	if !ok || evidence["status"] != "configuration_required" ||
		evidence["mode"] != "fenced-agent-publication" {
		t.Fatalf("capabilities evidence = %#v, want configuration-required Agent publication evidence", envelope.Data["evidence"])
	}
}

func TestACMEDNS01CapabilitiesTreatWhitespaceAuthoritativeProbeAsUnconfigured(t *testing.T) {
	st := store.NewSeedStore()
	provider := dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}})
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	manager, err := secrets.New(secrets.Config{
		Mode: secrets.ModeDevAuto, KeyFile: filepath.Join(dir, "secrets.key"),
		KeyID: "acme-capabilities-whitespace-authoritative-key", DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create secrets manager: %v", err)
	}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{
		RequireAgentZoneDeliveryFences: true,
		EnableAgentZoneRecordSets:      true,
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		SecretsManager:                 manager,
		ACMEDNS01AuthoritativeServer:   "   ",
	})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/acme-dns01/capabilities", nil)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("capabilities status=%d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode capabilities response: %v body=%s", err, rec.Body.String())
	}
	if envelope.Data["status"] != "configuration_required" {
		t.Fatalf("capabilities status = %#v, want configuration_required for whitespace authoritative server", envelope.Data["status"])
	}
	propagation, ok := envelope.Data["propagationVerification"].(map[string]any)
	if !ok {
		t.Fatalf("capabilities propagationVerification = %#v, want object", envelope.Data["propagationVerification"])
	}
	if propagation["authoritativeDNSQuery"] != false ||
		propagation["authoritativeDNSQueryConfigured"] != false ||
		propagation["authoritativeDNSQueryValid"] != true ||
		propagation["authoritativeDNSQueryRequired"] != true {
		t.Fatalf("capabilities propagationVerification = %#v, want whitespace authoritative server treated as unconfigured", propagation)
	}
	requirements, ok := envelope.Data["blockingRequirements"].([]any)
	if !ok || !stringSliceContainsAny(requirements, "authoritative_dns_query_configuration") {
		t.Fatalf("capabilities blockingRequirements = %#v, want authoritative query configuration blocker", envelope.Data["blockingRequirements"])
	}
}

func TestACMEDNS01CapabilitiesReportInvalidAuthoritativeProbeConfiguration(t *testing.T) {
	st := store.NewSeedStore()
	provider := dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}})
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{
		ACMEDNS01AuthoritativeServer:   " udp://auth.corp.internal.",
		ACMEDNS01AuthoritativeProtocol: "udp",
		ACMEDNS01AuthoritativePort:     53,
		ACMEDNS01AuthoritativeTimeout:  25 * time.Millisecond,
	})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/acme-dns01/capabilities", nil)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("capabilities status=%d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode capabilities response: %v body=%s", err, rec.Body.String())
	}
	if envelope.Data["status"] != "configuration_required" {
		t.Fatalf("capabilities status = %#v, want configuration_required for invalid authoritative probe", envelope.Data["status"])
	}
	requirements, ok := envelope.Data["blockingRequirements"].([]any)
	if !ok || !stringSliceContainsAny(requirements, "authoritative_dns_query_configuration") {
		t.Fatalf("capabilities blockingRequirements = %#v, want authoritative config blocker", envelope.Data["blockingRequirements"])
	}
	propagation, ok := envelope.Data["propagationVerification"].(map[string]any)
	if !ok {
		t.Fatalf("capabilities propagationVerification = %#v, want object", envelope.Data["propagationVerification"])
	}
	if propagation["authoritativeDNSQuery"] != false ||
		propagation["authoritativeDNSQueryConfigured"] != true ||
		propagation["authoritativeDNSQueryValid"] != false ||
		propagation["authoritativeDNSQueryRequired"] != true {
		t.Fatalf("capabilities propagation verification = %#v, want configured but invalid authoritative query", propagation)
	}
}

func TestACMEDNS01CapabilitiesRejectUnexpectedBodyBeforeEvidenceCalculation(t *testing.T) {
	st := store.NewSeedStore()
	provider := dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}})
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{
		ACMEDNS01RequireAuthoritative:  true,
		RequireAgentZoneDeliveryFences: true,
	})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	auditsBefore := len(st.AuditEvents())
	req := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/acme-dns01/capabilities", bytes.NewBufferString(`{"zone":"corp.internal."}`))
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "REQUEST_BODY_NOT_ALLOWED" {
		t.Fatalf("body-bearing ACME capabilities status/code=%d/%s body=%s, want body-not-allowed",
			rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	for _, forbidden := range []string{"ready_with_adapter", "configuration_required", "fenced-agent-required", "hexshield-or-site-pki"} {
		if strings.Contains(rec.Body.String(), forbidden) {
			t.Fatalf("body-bearing ACME capabilities returned evidence marker %q: %s", forbidden, rec.Body.String())
		}
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("body-bearing ACME capabilities appended audits: before=%d after=%d events=%#v",
			auditsBefore, len(st.AuditEvents()), st.AuditEvents())
	}
}

func TestACMEDNS01CapabilitiesReportZoneChangeSetMutationBlocker(t *testing.T) {
	st := store.NewSeedStore()
	provider := dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}})
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{EnableZoneChangeSets: true})
	adminToken := addAuthenticatedUser(t, st, "zone-admin", []string{rbac.RolePlatformAdmin})
	dns01Token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	baseline := getZoneDesiredState(t, srv, adminToken, "z1")
	changeSet := applyZoneChangeSetRequest(t, srv, adminToken, "z1", "dns01-capabilities-managed-zone", baseline, []models.ZoneChangeSetOperation{{
		Action: models.ZoneChangeSetReplace,
		Name:   "_acme-challenge.api",
		Type:   models.RecordTypeTXT,
		TTL:    60,
		Values: []string{"managed-proof"},
	}})
	if changeSet.Code != http.StatusCreated {
		t.Fatalf("change-set status=%d body=%s", changeSet.Code, changeSet.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/acme-dns01/capabilities?zone=corp.internal.", nil)
	authorize(req, dns01Token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("capabilities status=%d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode capabilities response: %v body=%s", err, rec.Body.String())
	}
	if envelope.Data["status"] != "configuration_required" {
		t.Fatalf("capabilities status = %#v, want configuration_required while authoritative query is missing", envelope.Data["status"])
	}
	if envelope.Data["mutationPath"] != "zone-change-set-required" {
		t.Fatalf("capabilities mutationPath = %#v, want zone-change-set-required", envelope.Data["mutationPath"])
	}
	requirements, ok := envelope.Data["blockingRequirements"].([]any)
	if !ok ||
		!stringSliceContainsAny(requirements, "authoritative_dns_query_configuration") ||
		!stringSliceContainsAny(requirements, "zone_change_set_mutation_lane") {
		t.Fatalf("capabilities blockingRequirements = %#v, want authoritative query and zone change-set blockers", envelope.Data["blockingRequirements"])
	}
	zoneMutation, ok := envelope.Data["zoneMutation"].(map[string]any)
	if !ok {
		t.Fatalf("capabilities zoneMutation = %#v, want object", envelope.Data["zoneMutation"])
	}
	if zoneMutation["zone"] != "corp.internal" || zoneMutation["zoneId"] != "z1" ||
		zoneMutation["managedByChangeSets"] != true || zoneMutation["legacyMutationAllowed"] != false {
		t.Fatalf("capabilities zoneMutation = %#v, want managed zone blocker evidence", zoneMutation)
	}
	evidence, ok := envelope.Data["evidence"].(map[string]any)
	if !ok || evidence["status"] != "configuration_required" || evidence["mode"] != "zone-change-set-required" || evidence["freshness"] != "request-time" {
		t.Fatalf("capabilities evidence = %#v, want request-time config-blocked zone change-set mode evidence", envelope.Data["evidence"])
	}
	evidenceRequirements, ok := evidence["blockingRequirements"].([]any)
	if !ok ||
		!stringSliceContainsAny(evidenceRequirements, "authoritative_dns_query_configuration") ||
		!stringSliceContainsAny(evidenceRequirements, "zone_change_set_mutation_lane") {
		t.Fatalf("capabilities evidence blockingRequirements = %#v, want authoritative query and zone change-set blockers", evidence["blockingRequirements"])
	}
}

func TestACMEDNS01CapabilitiesReportCombinedMutationModes(t *testing.T) {
	st := store.NewSeedStore()
	provider := dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}})
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{
		EnableZoneChangeSets:           true,
		RequireAgentZoneDeliveryFences: true,
	})
	adminToken := addAuthenticatedUser(t, st, "combined-zone-admin", []string{rbac.RolePlatformAdmin})
	dns01Token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	baseline := getZoneDesiredState(t, srv, adminToken, "z1")
	changeSet := applyZoneChangeSetRequest(t, srv, adminToken, "z1", "dns01-capabilities-combined-zone", baseline, []models.ZoneChangeSetOperation{{
		Action: models.ZoneChangeSetReplace,
		Name:   "_acme-challenge.api",
		Type:   models.RecordTypeTXT,
		TTL:    60,
		Values: []string{"managed-proof"},
	}})
	if changeSet.Code != http.StatusCreated {
		t.Fatalf("change-set status=%d body=%s", changeSet.Code, changeSet.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/acme-dns01/capabilities?zone=corp.internal.", nil)
	authorize(req, dns01Token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("capabilities status=%d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode capabilities response: %v body=%s", err, rec.Body.String())
	}
	if envelope.Data["mutationPath"] != "zone-change-set-required" {
		t.Fatalf("capabilities mutationPath = %#v, want compatibility primary mode", envelope.Data["mutationPath"])
	}
	modes, ok := envelope.Data["mutationModes"].([]any)
	if !ok ||
		!stringSliceContainsAny(modes, "fenced-agent-required") ||
		!stringSliceContainsAny(modes, "zone-change-set-required") {
		t.Fatalf("capabilities mutationModes = %#v, want both Agent fence and zone change-set modes", envelope.Data["mutationModes"])
	}
	requirements, ok := envelope.Data["blockingRequirements"].([]any)
	if !ok ||
		!stringSliceContainsAny(requirements, "fenced_agent_dns01_publication") ||
		!stringSliceContainsAny(requirements, "zone_change_set_mutation_lane") {
		t.Fatalf("capabilities blockingRequirements = %#v, want both Agent and change-set blockers", envelope.Data["blockingRequirements"])
	}
	evidence, ok := envelope.Data["evidence"].(map[string]any)
	if !ok || evidence["status"] != "configuration_required" || evidence["mode"] != "zone-change-set-required" || evidence["freshness"] != "request-time" {
		t.Fatalf("capabilities evidence = %#v, want request-time config-blocked primary mode evidence", envelope.Data["evidence"])
	}
	evidenceRequirements, ok := evidence["blockingRequirements"].([]any)
	if !ok ||
		!stringSliceContainsAny(evidenceRequirements, "authoritative_dns_query_configuration") ||
		!stringSliceContainsAny(evidenceRequirements, "fenced_agent_dns01_publication") ||
		!stringSliceContainsAny(evidenceRequirements, "zone_change_set_mutation_lane") {
		t.Fatalf("capabilities evidence blockingRequirements = %#v, want authoritative query, Agent and change-set blockers", evidence["blockingRequirements"])
	}
	evidenceModes, ok := evidence["mutationModes"].([]any)
	if !ok ||
		!stringSliceContainsAny(evidenceModes, "fenced-agent-required") ||
		!stringSliceContainsAny(evidenceModes, "zone-change-set-required") {
		t.Fatalf("capabilities evidence mutationModes = %#v, want both active modes", evidence["mutationModes"])
	}
}

func TestProviderRecordMutationIdempotencyKeyIsRecordScopedAndBounded(t *testing.T) {
	first := providerRecordMutationIdempotencyKey(string(dns.OperationUpsertRecordSet), "_acme-challenge.api", models.RecordTypeTXT, "acme-request-0001")
	second := providerRecordMutationIdempotencyKey(string(dns.OperationUpsertRecordSet), "_acme-challenge.other", models.RecordTypeTXT, "acme-request-0001")
	if first == second {
		t.Fatal("different record names shared a provider idempotency key")
	}
	otherType := providerRecordMutationIdempotencyKey(string(dns.OperationUpsertRecordSet), "_acme-challenge.api", models.RecordTypeCAA, "acme-request-0001")
	if first == otherType {
		t.Fatal("different record types shared a provider idempotency key")
	}
	if first != providerRecordMutationIdempotencyKey(string(dns.OperationUpsertRecordSet), "_acme-challenge.api", models.RecordTypeTXT, "acme-request-0001") {
		t.Fatal("same record and request did not produce a stable provider idempotency key")
	}
	if first == providerRecordMutationIdempotencyKey(string(dns.OperationUpsertRecordSet), "_acme-challenge.api", models.RecordTypeTXT, " acme-request-0001") {
		t.Fatal("leading-space request key aliased a valid provider idempotency key")
	}
	if first == providerRecordMutationIdempotencyKey(string(dns.OperationUpsertRecordSet), "_acme-challenge.api", models.RecordTypeTXT, "acme-request-0001 ") {
		t.Fatal("trailing-space request key aliased a valid provider idempotency key")
	}
	zoneKey := providerZoneMutationIdempotencyKey(dns.OperationUpdateZone, "zone-request-0001")
	if zoneKey == providerZoneMutationIdempotencyKey(dns.OperationUpdateZone, " zone-request-0001") ||
		zoneKey == providerZoneMutationIdempotencyKey(dns.OperationUpdateZone, "zone-request-0001 ") {
		t.Fatal("space-padded zone request key aliased a valid provider idempotency key")
	}
	if zoneKey == providerZoneMutationIdempotencyKey(dns.OperationCreateZone, "zone-request-0001") {
		t.Fatal("different zone operations shared a provider idempotency key")
	}
	if zoneKey != providerZoneMutationIdempotencyKey(dns.OperationUpdateZone, "zone-request-0001") {
		t.Fatal("same zone operation and request did not produce a stable provider idempotency key")
	}
	longZoneKey := providerZoneMutationIdempotencyKey(dns.OperationUpdateZone, strings.Repeat("z", 512))
	if len(longZoneKey) > maxZoneProviderMutationIdempotencyKeyLength || !strings.HasPrefix(longZoneKey, "zone-sha256:") {
		t.Fatalf("long zone provider idempotency key was not bounded: %q", longZoneKey)
	}
	longKey := providerRecordMutationIdempotencyKey(string(dns.OperationUpsertRecordSet), "_acme-challenge.api", models.RecordTypeTXT, strings.Repeat("k", 512))
	if len(longKey) > maxZoneProviderMutationIdempotencyKeyLength || !strings.HasPrefix(longKey, "record-sha256:") {
		t.Fatalf("long provider idempotency key was not bounded: %q", longKey)
	}
}

func TestACMEDNS01StaleRecordMutationKeyIsRecordScopedAndBounded(t *testing.T) {
	first := acmeDNS01StaleRecordMutationKey("dns01-stale-cleanup", "record-a")
	second := acmeDNS01StaleRecordMutationKey("dns01-stale-cleanup", "record-b")
	if first == second {
		t.Fatal("different stale ACME records shared an internal provider mutation key")
	}
	if first != acmeDNS01StaleRecordMutationKey("dns01-stale-cleanup", "record-a") {
		t.Fatal("same stale ACME record did not produce a stable internal provider mutation key")
	}
	if first == acmeDNS01StaleRecordMutationKey(" dns01-stale-cleanup", "record-a") ||
		first == acmeDNS01StaleRecordMutationKey("dns01-stale-cleanup ", "record-a") {
		t.Fatal("space-padded stale cleanup request key aliased a valid internal provider mutation key")
	}
	if first == acmeDNS01StaleRecordMutationKey("dns01-stale-cleanup", " record-a") ||
		first == acmeDNS01StaleRecordMutationKey("dns01-stale-cleanup", "record-a ") {
		t.Fatal("space-padded stale cleanup record id aliased a valid internal provider mutation key")
	}
	longKey := acmeDNS01StaleRecordMutationKey(strings.Repeat("k", 512), "record-a")
	if utf8.RuneCountInString(longKey) > maxZoneProviderMutationIdempotencyKeyLength || !strings.HasPrefix(longKey, "acme-record-sha256:") {
		t.Fatalf("long stale ACME provider mutation key was not bounded: %q", longKey)
	}
}

func TestDNS01ZoneScopesUseOnlyCanonicalStoredScopes(t *testing.T) {
	got := dns01ZoneScopes([]string{
		"dns01:zone:corp.internal.",
		"dns01:zone:corp.internal.",
		"dns01:zone:Corp.Internal",
		"DNS01:ZONE:corp.internal.",
		" dns01:zone:corp.internal. ",
		"DNS01:ZONE:extra.internal.",
		"dns01:zone:extra.internal",
		"dns01:zone:services.internal.",
		"dns01:zone:*",
		"dns01:zone:bad..internal.",
		"records:read",
	})
	want := []string{"dns01:zone:corp.internal.", "dns01:zone:services.internal."}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("dns01ZoneScopes() = %#v, want %#v", got, want)
	}
}

func TestValidateTokenScopesCanonicalizesCaseInsensitiveDNS01Scopes(t *testing.T) {
	actor := auth.Actor{Roles: []string{rbac.RolePlatformAdmin}}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/api-tokens", nil)
	rec := httptest.NewRecorder()

	got, ok := validateTokenScopes(rec, req, actor, []string{
		"DNS01:ZONE:Corp.Internal",
		"dns01:zone:corp.internal.",
	})
	if !ok {
		t.Fatalf("validateTokenScopes returned false: %s", rec.Body.String())
	}
	want := []string{"dns01:zone:corp.internal."}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("validateTokenScopes() = %#v, want %#v", got, want)
	}
}

func TestDNS01ScopeAllowsZoneRejectsMalformedStoredScopes(t *testing.T) {
	tests := []struct {
		name   string
		scopes []string
		zone   string
		want   bool
	}{
		{
			name:   "canonical stored scope",
			scopes: []string{"dns01:zone:corp.internal."},
			zone:   "corp.internal.",
			want:   true,
		},
		{
			name:   "case whitespace and missing trailing dot",
			scopes: []string{" DNS01:ZONE:Corp.Internal "},
			zone:   "corp.internal.",
			want:   false,
		},
		{
			name:   "missing trailing dot",
			scopes: []string{"dns01:zone:corp.internal"},
			zone:   "corp.internal.",
			want:   false,
		},
		{
			name:   "different zone",
			scopes: []string{"dns01:zone:other.internal."},
			zone:   "corp.internal.",
			want:   false,
		},
		{
			name:   "wildcard and malformed scopes",
			scopes: []string{"dns01:zone:*", "dns01:zone:bad..internal."},
			zone:   "corp.internal.",
			want:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := dns01ScopeAllowsZone(tt.scopes, tt.zone); got != tt.want {
				t.Fatalf("dns01ScopeAllowsZone(%#v, %q) = %v, want %v", tt.scopes, tt.zone, got, tt.want)
			}
		})
	}
}

func TestACMEDNS01PresentCheckCleanupPreservesOtherTXTValues(t *testing.T) {
	st := store.NewSeedStore()
	provider := dns.NewMockProvider([]dns.Zone{{
		Name:       "corp.internal.",
		Kind:       models.ZoneTypePrimary,
		DefaultTTL: 300,
	}})
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	manual, err := st.CreateRecord(context.Background(), "z1", store.RecordCreate{
		Name:   "_acme-challenge.api",
		Type:   models.RecordTypeTXT,
		TTL:    60,
		Value:  "manual-challenge-value",
		Status: models.RecordStatusActive,
		Owner:  "manual",
	}, audit.Event{EventType: "test", Action: "record.create", ObjectType: "record", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRecord manual TXT returned error: %v", err)
	}

	presentBody := `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}`
	present := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(presentBody))
	present.Header.Set("Idempotency-Key", "dns01-present-test")
	authorize(present, token)
	presentRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(presentRec, present)
	if presentRec.Code != http.StatusCreated {
		t.Fatalf("present status=%d body=%s", presentRec.Code, presentRec.Body.String())
	}
	if strings.Contains(presentRec.Body.String(), "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE") {
		t.Fatal("present response leaked raw DNS-01 value")
	}
	presentEvidence := acmeDNS01RecordEvidenceMap(t, presentRec.Body.Bytes())
	if presentEvidence["source"] != "manager-store-and-provider-readback" ||
		presentEvidence["mode"] != "manager-provider-compatibility" ||
		presentEvidence["freshness"] != "request-time" ||
		presentEvidence["providerReadbackObserved"] != true ||
		presentEvidence["independentAuthoritativeObserved"] != false ||
		presentEvidence["hexDNSCertificateRole"] != "acme-dns01-txt-proof-only" ||
		presentEvidence["certificateLifecycleOwner"] != "hexshield-or-site-pki" ||
		!positiveJSONNumber(presentEvidence["observedSoaSerial"]) {
		t.Fatalf("present evidence = %#v, want request-time provider-readback evidence", presentEvidence)
	}

	// Same value is idempotent and still does not require broad records:write.
	again := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(presentBody))
	again.Header.Set("Idempotency-Key", "dns01-present-test-again")
	authorize(again, token)
	againRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(againRec, again)
	if againRec.Code != http.StatusOK {
		t.Fatalf("idempotent present status=%d body=%s", againRec.Code, againRec.Body.String())
	}
	idempotentEvidence := acmeDNS01RecordEvidenceMap(t, againRec.Body.Bytes())
	if idempotentEvidence["mode"] != "manager-provider-compatibility" ||
		idempotentEvidence["providerReadbackObserved"] != true ||
		!positiveJSONNumber(idempotentEvidence["observedSoaSerial"]) {
		t.Fatalf("idempotent present evidence = %#v, want provider-readback evidence", idempotentEvidence)
	}

	check := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/check", bytes.NewBufferString(`{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","expected_value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","timeout_seconds":1}`))
	check.Header.Set("Idempotency-Key", "dns01-check-test")
	authorize(check, token)
	checkRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(checkRec, check)
	if checkRec.Code != http.StatusOK {
		t.Fatalf("check status=%d body=%s", checkRec.Code, checkRec.Body.String())
	}
	var checkEnvelope struct {
		Data acmeDNS01CheckResponse `json:"data"`
	}
	if err := json.Unmarshal(checkRec.Body.Bytes(), &checkEnvelope); err != nil {
		t.Fatalf("decode check: %v", err)
	}
	if checkEnvelope.Data.Propagated || checkEnvelope.Data.AuthoritativeObserved || !checkEnvelope.Data.Retryable ||
		checkEnvelope.Data.FailureCode != "ACME_DNS01_PROPAGATION_NOT_VERIFIED" ||
		!checkEnvelope.Data.Evidence.ProviderExportObserved ||
		checkEnvelope.Data.Evidence.AuthoritativeDNSQueryConfigured ||
		checkEnvelope.Data.Evidence.AuthoritativeDNSQueryObserved {
		t.Fatalf("provider-only check response = %#v, want provider evidence without propagation claim", checkEnvelope.Data)
	}
	if strings.Contains(checkRec.Body.String(), "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE") {
		t.Fatal("check response leaked raw DNS-01 value")
	}

	cleanup := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup", bytes.NewBufferString(`{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"}`))
	cleanup.Header.Set("Idempotency-Key", "dns01-cleanup-test")
	authorize(cleanup, token)
	cleanupRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cleanupRec, cleanup)
	if cleanupRec.Code != http.StatusOK {
		t.Fatalf("cleanup status=%d body=%s", cleanupRec.Code, cleanupRec.Body.String())
	}
	cleanupEvidence := acmeDNS01RecordEvidenceMap(t, cleanupRec.Body.Bytes())
	if cleanupEvidence["source"] != "manager-store-and-provider-readback" ||
		cleanupEvidence["mode"] != "manager-provider-compatibility" ||
		cleanupEvidence["freshness"] != "request-time" ||
		cleanupEvidence["providerReadbackObserved"] != true ||
		cleanupEvidence["independentAuthoritativeObserved"] != false ||
		cleanupEvidence["hexDNSCertificateRole"] != "acme-dns01-txt-proof-only" ||
		cleanupEvidence["certificateLifecycleOwner"] != "hexshield-or-site-pki" ||
		!positiveJSONNumber(cleanupEvidence["observedSoaSerial"]) {
		t.Fatalf("cleanup evidence = %#v, want request-time provider-readback evidence", cleanupEvidence)
	}

	records, err := st.SearchRecords(context.Background(), store.RecordSearchFilter{ZoneID: "z1", Type: models.RecordTypeTXT})
	if err != nil {
		t.Fatalf("SearchRecords returned error: %v", err)
	}
	foundManual := false
	foundCleaned := false
	for _, record := range records {
		if record.ID == manual.ID && record.Value == "manual-challenge-value" {
			foundManual = true
		}
		if record.Name == "_acme-challenge.api" && record.Value == "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE" {
			foundCleaned = true
		}
	}
	if !foundManual {
		t.Fatal("manual TXT value was not preserved")
	}
	if foundCleaned {
		t.Fatal("automation TXT value was still active after cleanup")
	}

	auditBytes, err := json.Marshal(st.AuditEvents())
	if err != nil {
		t.Fatalf("marshal audit: %v", err)
	}
	auditJSON := string(auditBytes)
	for _, action := range []string{"acme_dns01.present", "acme_dns01.check", "acme_dns01.cleanup"} {
		assertACMEDNS01AuditMetadata(t, st.AuditEvents(), action, "_acme-challenge.api.corp.internal.")
	}
	assertACMEDNS01AuditAutomationOwned(t, st.AuditEvents(), "acme_dns01.present", "_acme-challenge.api.corp.internal.", true)
	assertACMEDNS01AuditAutomationOwned(t, st.AuditEvents(), "acme_dns01.check", "_acme-challenge.api.corp.internal.", false)
	assertACMEDNS01AuditAutomationOwned(t, st.AuditEvents(), "acme_dns01.cleanup", "_acme-challenge.api.corp.internal.", true)
	if strings.Contains(auditJSON, "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE") {
		t.Fatal("audit events leaked raw DNS-01 value")
	}
	if strings.Contains(auditJSON, "Authorization") || strings.Contains(auditJSON, token) {
		t.Fatal("audit events leaked authorization metadata or raw token")
	}
}

func acmeDNS01RecordEvidenceMap(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var envelope map[string]any
	if err := json.Unmarshal(body, &envelope); err != nil {
		t.Fatalf("decode ACME record response: %v", err)
	}
	data, _ := envelope["data"].(map[string]any)
	evidence, ok := data["evidence"].(map[string]any)
	if !ok {
		t.Fatalf("ACME record evidence = %#v, want object", data["evidence"])
	}
	return evidence
}

func positiveJSONNumber(value any) bool {
	number, ok := value.(float64)
	return ok && number > 0
}

func TestACMEDNS01AuditDoesNotClaimOwnershipForAbsentOrDeniedOutcomes(t *testing.T) {
	st := store.NewSeedStore()
	provider := dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary}})
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	cleanup := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup", bytes.NewBufferString(`{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.absent.corp.internal.","value":"IbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"}`))
	cleanup.Header.Set("Idempotency-Key", "dns01-cleanup-absent-audit")
	authorize(cleanup, token)
	cleanupRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cleanupRec, cleanup)
	if cleanupRec.Code != http.StatusOK {
		t.Fatalf("absent cleanup status=%d body=%s", cleanupRec.Code, cleanupRec.Body.String())
	}
	assertACMEDNS01AuditAutomationOwned(t, st.AuditEvents(), "acme_dns01.cleanup.idempotent", "_acme-challenge.absent.corp.internal.", false)

	fenced := newTestServerWithSlice7Config(st, provider, ServerConfig{RequireAgentZoneDeliveryFences: true})
	present := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(`{"zone":"corp.internal.","fqdn":"blocked.corp.internal.","challenge_fqdn":"_acme-challenge.blocked.corp.internal.","value":"JbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}`))
	present.Header.Set("Idempotency-Key", "dns01-present-denied-audit")
	authorize(present, token)
	presentRec := httptest.NewRecorder()
	fenced.Handler().ServeHTTP(presentRec, present)
	if presentRec.Code != http.StatusConflict || responseErrorCode(t, presentRec) != "ACME_DNS01_AGENT_REQUIRED" {
		t.Fatalf("fenced present status/code=%d/%s body=%s", presentRec.Code, responseErrorCode(t, presentRec), presentRec.Body.String())
	}
	assertACMEDNS01AuditAutomationOwned(t, st.AuditEvents(), "acme_dns01.present.denied", "_acme-challenge.blocked.corp.internal.", false)
}

func TestACMEDNS01CleanupRejectsWrongZoneProviderAbsenceReadback(t *testing.T) {
	st := store.NewSeedStore()
	base := dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary}})
	provider := &acmeWrongZoneReadbackProvider{Provider: base}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	cleanup := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup", bytes.NewBufferString(`{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"SbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"}`))
	cleanup.Header.Set("Idempotency-Key", "dns01-cleanup-wrong-zone-absence-readback")
	authorize(cleanup, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, cleanup)

	if rec.Code != http.StatusBadGateway || responseErrorCode(t, rec) != "DNS_APPLY_OUTCOME_UNKNOWN" {
		t.Fatalf("wrong-zone absence readback cleanup status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if !hasAuditEventWithCode(st.AuditEvents(), "acme_dns01.cleanup.failed", "failure", "ACME_DNS01_PROVIDER_SYNC_FAILED") {
		t.Fatalf("wrong-zone absence readback was not audited as cleanup sync failure: %#v", st.AuditEvents())
	}
	if provider.upsertCalls != 0 {
		t.Fatalf("wrong-zone absence readback reached provider upsert %d times", provider.upsertCalls)
	}
}

func TestACMEDNS01CleanupRetryPreservesProviderOnlyTXTValues(t *testing.T) {
	st := store.NewSeedStore()
	provider := dns.NewMockProvider([]dns.Zone{{
		Name:       "corp.internal.",
		Kind:       models.ZoneTypePrimary,
		DefaultTTL: 300,
		Records: []dns.RecordSet{{
			Name:   "_acme-challenge.orphan",
			Type:   models.RecordTypeTXT,
			TTL:    60,
			Values: []string{"DbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE", "provider-only-value"},
		}},
	}})
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	cleanup := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup", bytes.NewBufferString(`{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.orphan.corp.internal.","value":"DbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"}`))
	cleanup.Header.Set("Idempotency-Key", "dns01-cleanup-provider-only-sibling")
	authorize(cleanup, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, cleanup)
	if rec.Code != http.StatusOK {
		t.Fatalf("cleanup retry status=%d body=%s", rec.Code, rec.Body.String())
	}

	zone, err := provider.ReadZone(context.Background(), "corp.internal.")
	if err != nil {
		t.Fatalf("provider ReadZone returned error: %v", err)
	}
	var values []string
	for _, recordSet := range zone.Records {
		if dns.RecordSetKey(recordSet.Name, recordSet.Type) == dns.RecordSetKey("_acme-challenge.orphan", models.RecordTypeTXT) {
			values = append(values, recordSet.Values...)
		}
	}
	if !reflect.DeepEqual(values, []string{"provider-only-value"}) {
		t.Fatalf("provider-only TXT sibling was not preserved: %#v", values)
	}
}

func TestACMEDNS01PresentPreservesProviderOnlyTXTValues(t *testing.T) {
	st := store.NewSeedStore()
	provider := dns.NewMockProvider([]dns.Zone{{
		Name:       "corp.internal.",
		Kind:       models.ZoneTypePrimary,
		DefaultTTL: 300,
		Records: []dns.RecordSet{{
			Name:   "_acme-challenge.api",
			Type:   models.RecordTypeTXT,
			TTL:    180,
			Values: []string{"provider-only-value"},
		}},
	}})
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(`{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}`))
	req.Header.Set("Idempotency-Key", "dns01-present-provider-only-sibling")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("present status=%d body=%s", rec.Code, rec.Body.String())
	}

	values := providerTXTValues(t, provider, "corp.internal.", "_acme-challenge.api")
	if !reflect.DeepEqual(values, []string{"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE", "provider-only-value"}) {
		t.Fatalf("provider-only TXT sibling was not preserved on present: %#v", values)
	}
}

func TestACMEDNS01PresentRejectsWrongZoneProviderMergeReadback(t *testing.T) {
	st := store.NewSeedStore()
	base := dns.NewMockProvider([]dns.Zone{{
		Name:       "corp.internal.",
		Kind:       models.ZoneTypePrimary,
		DefaultTTL: 300,
	}})
	provider := &acmeWrongZoneReadbackProvider{Provider: base}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(`{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"QbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}`))
	req.Header.Set("Idempotency-Key", "dns01-present-wrong-zone-readback")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway || responseErrorCode(t, rec) != "DNS_APPLY_OUTCOME_UNKNOWN" {
		t.Fatalf("wrong-zone provider readback status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if provider.upsertCalls != 0 {
		t.Fatalf("wrong-zone provider readback reached provider upsert %d times", provider.upsertCalls)
	}
	observed, err := base.ReadZone(context.Background(), "corp.internal.")
	if err != nil {
		t.Fatalf("ReadZone returned error: %v", err)
	}
	if len(observed.Records) != 0 {
		t.Fatalf("wrong-zone readback contaminated ACME provider RRsets: %#v", observed.Records)
	}
}

func TestACMEDNS01PresentRejectsAliasedProviderZoneReadback(t *testing.T) {
	st := store.NewSeedStore()
	base := dns.NewMockProvider([]dns.Zone{{
		Name:       "corp.internal.",
		Kind:       models.ZoneTypePrimary,
		DefaultTTL: 300,
	}})
	provider := &acmeCountingProvider{Provider: &workflowReadbackProvider{
		Provider: base,
		readZone: func(ctx context.Context, zoneName string) (dns.Zone, error) {
			zone, err := base.ReadZone(ctx, zoneName)
			if err != nil {
				return dns.Zone{}, err
			}
			zone.Name = "Corp.Internal."
			return zone, nil
		},
	}}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(`{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"NbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}`))
	req.Header.Set("Idempotency-Key", "dns01-present-aliased-zone-readback")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway || responseErrorCode(t, rec) != "DNS_APPLY_OUTCOME_UNKNOWN" {
		t.Fatalf("aliased-zone provider readback status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if upsertCalls, deleteCalls := provider.mutationCalls(); upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("aliased-zone provider readback reached provider mutation: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
	observed, err := base.ReadZone(context.Background(), "corp.internal.")
	if err != nil {
		t.Fatalf("ReadZone returned error: %v", err)
	}
	if len(observed.Records) != 0 {
		t.Fatalf("aliased-zone readback contaminated ACME provider RRsets: %#v", observed.Records)
	}
}

func TestACMEDNS01PresentRejectsWrongZoneProviderSyncReadback(t *testing.T) {
	const rawValue = "RbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	st := store.NewSeedStore()
	base := dns.NewMockProvider([]dns.Zone{{
		Name:       "corp.internal.",
		Kind:       models.ZoneTypePrimary,
		DefaultTTL: 300,
	}})
	provider := &acmeWrongZoneReadbackProvider{Provider: base}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	if _, err := st.CreateACMEDNS01Record(context.Background(), "z1", store.RecordCreate{
		Name: "_acme-challenge.api", Type: models.RecordTypeTXT, TTL: 60,
		Value: rawValue, Status: models.RecordStatusActive, Owner: acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_present", ObjectType: "record", Result: "success"}); err != nil {
		t.Fatalf("CreateACMEDNS01Record returned error: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(`{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"`+rawValue+`","ttl":60}`))
	req.Header.Set("Idempotency-Key", "dns01-present-wrong-zone-sync-readback")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway || responseErrorCode(t, rec) != "DNS_APPLY_OUTCOME_UNKNOWN" {
		t.Fatalf("wrong-zone provider sync readback status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if !hasAuditEventWithCode(st.AuditEvents(), "acme_dns01.present.failed", "failure", "ACME_DNS01_PROVIDER_READBACK_FAILED") {
		t.Fatalf("wrong-zone sync readback was not classified as provider readback failure: %#v", st.AuditEvents())
	}
	if provider.upsertCalls != 0 {
		t.Fatalf("wrong-zone provider sync readback reached provider upsert %d times", provider.upsertCalls)
	}
}

func TestACMEDNS01MergeRejectsDuplicateProviderTXTReadbackRRsets(t *testing.T) {
	st := store.NewSeedStore()
	provider := dns.NewMockProvider([]dns.Zone{{
		Name:       "corp.internal.",
		Kind:       models.ZoneTypePrimary,
		DefaultTTL: 300,
		Records: []dns.RecordSet{{
			Name:   "_acme-challenge.api",
			Type:   models.RecordTypeTXT,
			TTL:    180,
			Values: []string{"provider-only-a"},
		}, {
			Name:   "_acme-challenge.api",
			Type:   models.RecordTypeTXT,
			TTL:    180,
			Values: []string{"provider-only-b"},
		}},
	}})
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	zone := models.Zone{ID: "z1", Name: "corp.internal.", Type: models.ZoneTypePrimary, DefaultTTL: 300}
	values, ttl, err := srv.mergeACMEDNS01ProviderTXTValues(context.Background(), zone, "_acme-challenge.api", []string{"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"}, 60, "")
	if !dns.IsMutationOutcomeUnknown(err) {
		t.Fatalf("duplicate provider TXT readback error = %v, want unknown outcome", err)
	}
	if values != nil || ttl != 0 {
		t.Fatalf("duplicate provider TXT readback returned values/ttl=%#v/%d, want no merge evidence", values, ttl)
	}
}

func TestACMEDNS01MergeRejectsCaseVariantDuplicateProviderTXTReadbackRRsets(t *testing.T) {
	observed := dns.Zone{
		Name:       "corp.internal.",
		Kind:       models.ZoneTypePrimary,
		DefaultTTL: 300,
		Serial:     4,
		Records: []dns.RecordSet{{
			Name:   "_acme-challenge.api",
			Type:   models.RecordTypeTXT,
			TTL:    180,
			Values: []string{"provider-only-a"},
		}, {
			Name:   "_acme-challenge.api",
			Type:   models.RecordType("txt"),
			TTL:    180,
			Values: []string{"provider-only-b"},
		}},
	}
	values, ttl, err := mergeACMEDNS01ProviderTXTValuesFromZone(observed, "_acme-challenge.api", []string{"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"}, 60, "")
	if !dns.IsMutationOutcomeUnknown(err) {
		t.Fatalf("case-variant duplicate provider TXT readback error = %v, want unknown outcome", err)
	}
	if values != nil || ttl != 0 {
		t.Fatalf("case-variant duplicate provider TXT readback returned values/ttl=%#v/%d, want no merge evidence", values, ttl)
	}
}

func TestACMEDNS01MergeRejectsPaddedProviderTXTReadbackRRsetIdentity(t *testing.T) {
	for _, tc := range []struct {
		name   string
		rrset  dns.RecordSet
		reason string
	}{
		{
			name:   "padded owner",
			rrset:  dns.RecordSet{Name: " _acme-challenge.api ", Type: models.RecordTypeTXT, TTL: 180, Values: []string{"provider-only"}},
			reason: "whitespace-padded TXT owner must not alias trusted ACME readback",
		},
		{
			name:   "padded type",
			rrset:  dns.RecordSet{Name: "_acme-challenge.api", Type: models.RecordType(" TXT "), TTL: 180, Values: []string{"provider-only"}},
			reason: "whitespace-padded TXT type must not alias trusted ACME readback",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observed := dns.Zone{
				Name:       "corp.internal.",
				Kind:       models.ZoneTypePrimary,
				DefaultTTL: 300,
				Serial:     4,
				Records:    []dns.RecordSet{tc.rrset},
			}
			values, ttl, err := mergeACMEDNS01ProviderTXTValuesFromZone(observed, "_acme-challenge.api", []string{"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"}, 60, "")
			if !dns.IsMutationOutcomeUnknown(err) {
				t.Fatalf("%s: padded provider TXT readback error = %v, want unknown outcome", tc.reason, err)
			}
			if values != nil || ttl != 0 {
				t.Fatalf("%s: padded provider TXT readback returned values/ttl=%#v/%d, want no merge evidence", tc.reason, values, ttl)
			}
		})
	}
}

func TestACMEDNS01MergeRejectsCaseVariantProviderTXTReadbackRRsetIdentity(t *testing.T) {
	for _, tc := range []struct {
		name   string
		rrset  dns.RecordSet
		reason string
	}{
		{
			name:   "uppercase owner",
			rrset:  dns.RecordSet{Name: "_ACME-CHALLENGE.API", Type: models.RecordTypeTXT, TTL: 180, Values: []string{"provider-only"}},
			reason: "uppercase TXT owner must not alias trusted ACME readback",
		},
		{
			name:   "lowercase type",
			rrset:  dns.RecordSet{Name: "_acme-challenge.api", Type: models.RecordType("txt"), TTL: 180, Values: []string{"provider-only"}},
			reason: "lowercase TXT type must not alias trusted ACME readback",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observed := dns.Zone{
				Name:       "corp.internal.",
				Kind:       models.ZoneTypePrimary,
				DefaultTTL: 300,
				Serial:     4,
				Records:    []dns.RecordSet{tc.rrset},
			}
			values, ttl, err := mergeACMEDNS01ProviderTXTValuesFromZone(observed, "_acme-challenge.api", []string{"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"}, 60, "")
			if !dns.IsMutationOutcomeUnknown(err) {
				t.Fatalf("%s: case-variant provider TXT readback error = %v, want unknown outcome", tc.reason, err)
			}
			if values != nil || ttl != 0 {
				t.Fatalf("%s: case-variant provider TXT readback returned values/ttl=%#v/%d, want no merge evidence", tc.reason, values, ttl)
			}
		})
	}
}

func TestACMEDNS01PresentRejectsDuplicateProviderTXTReadbackBeforeMutation(t *testing.T) {
	const rawValue = "SbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	st := store.NewSeedStore()
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name:       "corp.internal.",
		Kind:       models.ZoneTypePrimary,
		DefaultTTL: 300,
		Records: []dns.RecordSet{{
			Name:   "_acme-challenge.api",
			Type:   models.RecordTypeTXT,
			TTL:    60,
			Values: []string{rawValue},
		}, {
			Name:   "_acme-challenge.api",
			Type:   models.RecordTypeTXT,
			TTL:    60,
			Values: []string{"provider-only-duplicate"},
		}},
	}})}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	record, err := st.CreateACMEDNS01Record(context.Background(), "z1", store.RecordCreate{
		Name: "_acme-challenge.api", Type: models.RecordTypeTXT, TTL: 60,
		Value: rawValue, Status: models.RecordStatusActive, Owner: acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_present", ObjectType: "record", Result: "success"})
	if err != nil {
		t.Fatalf("CreateACMEDNS01Record returned error: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(`{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"`+rawValue+`","ttl":60}`))
	req.Header.Set("Idempotency-Key", "dns01-present-duplicate-provider-readback")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway || responseErrorCode(t, rec) != "DNS_APPLY_OUTCOME_UNKNOWN" {
		t.Fatalf("duplicate provider TXT readback status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if !hasAuditEventWithCode(st.AuditEvents(), "acme_dns01.present.failed", "failure", "ACME_DNS01_PROVIDER_READBACK_FAILED") {
		t.Fatalf("duplicate provider TXT readback was not classified as provider readback failure: %#v", st.AuditEvents())
	}
	if upsertCalls, deleteCalls := provider.mutationCalls(); upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("duplicate provider TXT readback reached provider mutation: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
	assertRecordActive(t, st, record.ID)
}

func TestACMEDNS01PresentRejectsMalformedProviderTXTReadbackBeforeMutation(t *testing.T) {
	for _, tc := range []struct {
		name           string
		rawValue       string
		malformedValue string
	}{
		{name: "control", rawValue: "TbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE", malformedValue: "provider-only\nvalue"},
		{name: "replacement rune", rawValue: "VbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE", malformedValue: "provider-only\ufffdvalue"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := store.NewSeedStore()
			provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
				Name:       "corp.internal.",
				Kind:       models.ZoneTypePrimary,
				DefaultTTL: 300,
				Records: []dns.RecordSet{{
					Name:   "_acme-challenge.api",
					Type:   models.RecordTypeTXT,
					TTL:    60,
					Values: []string{tc.malformedValue},
				}},
			}})}
			srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
			token := addScopedACMEDNS01Token(t, st, "corp.internal.")

			req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(`{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"`+tc.rawValue+`","ttl":60}`))
			req.Header.Set("Idempotency-Key", "dns01-present-malformed-provider-readback-"+strings.ReplaceAll(tc.name, " ", "-"))
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadGateway || responseErrorCode(t, rec) != "DNS_APPLY_OUTCOME_UNKNOWN" {
				t.Fatalf("malformed provider TXT readback status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if !hasAuditEventWithCode(st.AuditEvents(), "acme_dns01.present.failed", "failure", "ACME_DNS01_PROVIDER_SYNC_FAILED") {
				t.Fatalf("malformed provider TXT readback was not classified as provider sync failure: %#v", st.AuditEvents())
			}
			if upsertCalls, deleteCalls := provider.mutationCalls(); upsertCalls != 0 || deleteCalls != 0 {
				t.Fatalf("malformed provider TXT readback reached provider mutation: upsert=%d delete=%d", upsertCalls, deleteCalls)
			}
			record := acmeRecordByValue(t, st, tc.rawValue)
			if record.Status != models.RecordStatusPending {
				t.Fatalf("failed provider readback should retain pending ACME intent, got %#v", record)
			}
			if got := providerTXTValues(t, provider, "corp.internal.", "_acme-challenge.api"); !reflect.DeepEqual(got, []string{tc.malformedValue}) {
				t.Fatalf("provider state changed despite malformed readback: %#v", got)
			}
		})
	}
}

func TestACMEDNS01CleanupPreservesProviderOnlyTXTValuesWithManagerRecord(t *testing.T) {
	const rawValue = "LbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	st := store.NewSeedStore()
	provider := dns.NewMockProvider([]dns.Zone{{
		Name:       "corp.internal.",
		Kind:       models.ZoneTypePrimary,
		DefaultTTL: 300,
		Records: []dns.RecordSet{{
			Name:   "_acme-challenge.api",
			Type:   models.RecordTypeTXT,
			TTL:    180,
			Values: []string{rawValue, "provider-only-value"},
		}},
	}})
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	if _, err := st.CreateACMEDNS01Record(context.Background(), "z1", store.RecordCreate{
		Name: "_acme-challenge.api", Type: models.RecordTypeTXT, TTL: 60,
		Value: rawValue, Status: models.RecordStatusActive, Owner: acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_cleanup", ObjectType: "record", Result: "success"}); err != nil {
		t.Fatalf("CreateACMEDNS01Record returned error: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup", bytes.NewBufferString(`{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"LbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"}`))
	req.Header.Set("Idempotency-Key", "dns01-cleanup-manager-provider-only-sibling")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("cleanup status=%d body=%s", rec.Code, rec.Body.String())
	}

	values := providerTXTValues(t, provider, "corp.internal.", "_acme-challenge.api")
	if !reflect.DeepEqual(values, []string{"provider-only-value"}) {
		t.Fatalf("cleanup removed provider-only TXT sibling or retained target: %#v", values)
	}
}

func TestACMEDNS01CleanupRejectsMalformedProviderTXTReadbackBeforeMutation(t *testing.T) {
	const rawValue = "UbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	for _, tc := range []struct {
		name           string
		malformedValue string
	}{
		{name: "control", malformedValue: "provider-only\nvalue"},
		{name: "replacement rune", malformedValue: "provider-only\ufffdvalue"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := store.NewSeedStore()
			provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
				Name:       "corp.internal.",
				Kind:       models.ZoneTypePrimary,
				DefaultTTL: 300,
				Records: []dns.RecordSet{{
					Name:   "_acme-challenge.api",
					Type:   models.RecordTypeTXT,
					TTL:    60,
					Values: []string{rawValue, tc.malformedValue},
				}},
			}})}
			srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
			token := addScopedACMEDNS01Token(t, st, "corp.internal.")

			req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup", bytes.NewBufferString(`{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"`+rawValue+`"}`))
			req.Header.Set("Idempotency-Key", "dns01-cleanup-malformed-provider-readback-"+strings.ReplaceAll(tc.name, " ", "-"))
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadGateway || responseErrorCode(t, rec) != "DNS_APPLY_OUTCOME_UNKNOWN" {
				t.Fatalf("malformed provider TXT cleanup status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if !hasAuditEventWithCode(st.AuditEvents(), "acme_dns01.cleanup.failed", "failure", "ACME_DNS01_PROVIDER_SYNC_FAILED") {
				t.Fatalf("malformed provider TXT cleanup was not classified as sync failure: %#v", st.AuditEvents())
			}
			if upsertCalls, deleteCalls := provider.mutationCalls(); upsertCalls != 0 || deleteCalls != 0 {
				t.Fatalf("malformed provider TXT cleanup reached provider mutation: upsert=%d delete=%d", upsertCalls, deleteCalls)
			}
			if got := providerTXTValues(t, provider, "corp.internal.", "_acme-challenge.api"); !reflect.DeepEqual(got, []string{rawValue, tc.malformedValue}) {
				t.Fatalf("provider state changed despite malformed cleanup readback: %#v", got)
			}
		})
	}
}

func TestACMEDNS01CleanupStaleFailsClosedOnMalformedAutomationOwnedSibling(t *testing.T) {
	const rawValue = "WbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	const malformedValue = "not-an-acme-dns01-digest"
	st := store.NewSeedStore()
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name:       "corp.internal.",
		Kind:       models.ZoneTypePrimary,
		DefaultTTL: 300,
		Records: []dns.RecordSet{{
			Name:   "_acme-challenge.api",
			Type:   models.RecordTypeTXT,
			TTL:    60,
			Values: []string{rawValue, malformedValue},
		}},
	}})}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	old := time.Now().UTC().Add(-2 * time.Hour)
	stale, err := st.CreateACMEDNS01Record(context.Background(), "z1", store.RecordCreate{
		Name: "_acme-challenge.api", Type: models.RecordTypeTXT, TTL: 60,
		Value: rawValue, Status: models.RecordStatusActive, Owner: acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_acme_stale", ObjectType: "record", Result: "success"})
	if err != nil {
		t.Fatalf("CreateACMEDNS01Record stale returned error: %v", err)
	}
	setSeedRecordLastChanged(t, st, stale.ID, old)
	malformed, err := st.CreateRecord(context.Background(), "z1", store.RecordCreate{
		Name: "_acme-challenge.api", Type: models.RecordTypeTXT, TTL: 60,
		Value: malformedValue, Status: models.RecordStatusActive, Owner: acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_malformed_acme", ObjectType: "record", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRecord malformed automation-owned TXT returned error: %v", err)
	}
	setSeedRecordLastChanged(t, st, malformed.ID, old)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup-stale", bytes.NewBufferString(`{"zone":"corp.internal.","older_than_seconds":300}`))
	req.Header.Set("Idempotency-Key", "dns01-stale-malformed-sibling")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != "ACME_DNS01_MALFORMED_AUTOMATION_RECORD" {
		t.Fatalf("malformed sibling cleanup-stale status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if upsertCalls, deleteCalls := provider.mutationCalls(); upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("malformed automation-owned sibling reached provider mutation: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
	assertRecordActive(t, st, stale.ID)
	assertRecordActive(t, st, malformed.ID)
	values := providerTXTValues(t, provider, "corp.internal.", "_acme-challenge.api")
	if !reflect.DeepEqual(values, []string{rawValue, malformedValue}) {
		t.Fatalf("provider state changed despite malformed automation-owned sibling: %#v", values)
	}
}

func TestACMEDNS01CleanupStaleFailsClosedOnRecentMalformedAutomationOwnedRecord(t *testing.T) {
	const rawValue = "WcCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	const malformedValue = "not-an-acme-dns01-digest"
	st := store.NewSeedStore()
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name:       "corp.internal.",
		Kind:       models.ZoneTypePrimary,
		DefaultTTL: 300,
		Records: []dns.RecordSet{{
			Name:   "_acme-challenge.api",
			Type:   models.RecordTypeTXT,
			TTL:    60,
			Values: []string{rawValue, malformedValue},
		}},
	}})}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	old := time.Now().UTC().Add(-2 * time.Hour)
	stale, err := st.CreateACMEDNS01Record(context.Background(), "z1", store.RecordCreate{
		Name: "_acme-challenge.api", Type: models.RecordTypeTXT, TTL: 60,
		Value: rawValue, Status: models.RecordStatusActive, Owner: acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_acme_stale", ObjectType: "record", Result: "success"})
	if err != nil {
		t.Fatalf("CreateACMEDNS01Record stale returned error: %v", err)
	}
	setSeedRecordLastChanged(t, st, stale.ID, old)
	malformed, err := st.CreateRecord(context.Background(), "z1", store.RecordCreate{
		Name: "_acme-challenge.api", Type: models.RecordTypeTXT, TTL: 60,
		Value: malformedValue, Status: models.RecordStatusActive, Owner: acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_recent_malformed_acme", ObjectType: "record", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRecord recent malformed automation-owned TXT returned error: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup-stale", bytes.NewBufferString(`{"zone":"corp.internal.","older_than_seconds":300}`))
	req.Header.Set("Idempotency-Key", "dns01-stale-recent-malformed")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != "ACME_DNS01_MALFORMED_AUTOMATION_RECORD" {
		t.Fatalf("recent malformed cleanup-stale status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if upsertCalls, deleteCalls := provider.mutationCalls(); upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("recent malformed automation-owned record reached provider mutation: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
	assertRecordActive(t, st, stale.ID)
	assertRecordActive(t, st, malformed.ID)
	values := providerTXTValues(t, provider, "corp.internal.", "_acme-challenge.api")
	if !reflect.DeepEqual(values, []string{rawValue, malformedValue}) {
		t.Fatalf("provider state changed despite recent malformed automation-owned record: %#v", values)
	}
	if !hasAuditEventWithCode(st.AuditEvents(), "acme_dns01.cleanup_stale.failed", "failure", "ACME_DNS01_MALFORMED_AUTOMATION_RECORD") {
		t.Fatalf("missing recent malformed stale cleanup audit: %#v", st.AuditEvents())
	}
}

func TestACMEDNS01CleanupStaleFailsClosedOnOnlyMalformedAutomationOwnedRecord(t *testing.T) {
	const malformedValue = "not-an-acme-dns01-digest"
	st := store.NewSeedStore()
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name:       "corp.internal.",
		Kind:       models.ZoneTypePrimary,
		DefaultTTL: 300,
		Records: []dns.RecordSet{{
			Name:   "_acme-challenge.api",
			Type:   models.RecordTypeTXT,
			TTL:    60,
			Values: []string{malformedValue},
		}},
	}})}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	old := time.Now().UTC().Add(-2 * time.Hour)
	malformed, err := st.CreateRecord(context.Background(), "z1", store.RecordCreate{
		Name:   "_acme-challenge.api",
		Type:   models.RecordTypeTXT,
		TTL:    60,
		Value:  malformedValue,
		Status: models.RecordStatusActive,
		Owner:  acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_malformed_acme", ObjectType: "record", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRecord malformed automation-owned TXT returned error: %v", err)
	}
	setSeedRecordLastChanged(t, st, malformed.ID, old)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup-stale", bytes.NewBufferString(`{"zone":"corp.internal.","older_than_seconds":300}`))
	req.Header.Set("Idempotency-Key", "dns01-stale-only-malformed")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != "ACME_DNS01_MALFORMED_AUTOMATION_RECORD" {
		t.Fatalf("only-malformed cleanup-stale status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if upsertCalls, deleteCalls := provider.mutationCalls(); upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("malformed automation-owned record reached provider mutation: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
	assertRecordActive(t, st, malformed.ID)
	values := providerTXTValues(t, provider, "corp.internal.", "_acme-challenge.api")
	if !reflect.DeepEqual(values, []string{malformedValue}) {
		t.Fatalf("provider state changed despite malformed automation-owned record: %#v", values)
	}
	if !hasAuditEventWithCode(st.AuditEvents(), "acme_dns01.cleanup_stale.failed", "failure", "ACME_DNS01_MALFORMED_AUTOMATION_RECORD") {
		t.Fatalf("missing malformed stale cleanup audit: %#v", st.AuditEvents())
	}
}

func TestACMEDNS01CleanupStaleFailsClosedOnMalformedAutomationTimestamp(t *testing.T) {
	const rawValue = "XbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	st := store.NewSeedStore()
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name:       "corp.internal.",
		Kind:       models.ZoneTypePrimary,
		DefaultTTL: 300,
		Records: []dns.RecordSet{{
			Name:   "_acme-challenge.api",
			Type:   models.RecordTypeTXT,
			TTL:    60,
			Values: []string{rawValue},
		}},
	}})}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	record, err := st.CreateACMEDNS01Record(context.Background(), "z1", store.RecordCreate{
		Name:   "_acme-challenge.api",
		Type:   models.RecordTypeTXT,
		TTL:    60,
		Value:  rawValue,
		Status: models.RecordStatusActive,
		Owner:  acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_malformed_timestamp_acme", ObjectType: "record", Result: "success"})
	if err != nil {
		t.Fatalf("CreateACMEDNS01Record malformed timestamp returned error: %v", err)
	}
	setSeedRecordLastChangedRaw(t, st, record.ID, "not-a-timestamp")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup-stale", bytes.NewBufferString(`{"zone":"corp.internal.","older_than_seconds":300}`))
	req.Header.Set("Idempotency-Key", "dns01-stale-bad-timestamp")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != "ACME_DNS01_MALFORMED_AUTOMATION_RECORD" {
		t.Fatalf("malformed timestamp cleanup-stale status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if upsertCalls, deleteCalls := provider.mutationCalls(); upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("malformed automation-owned timestamp reached provider mutation: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
	assertRecordActive(t, st, record.ID)
	values := providerTXTValues(t, provider, "corp.internal.", "_acme-challenge.api")
	if !reflect.DeepEqual(values, []string{rawValue}) {
		t.Fatalf("provider state changed despite malformed automation-owned timestamp: %#v", values)
	}
	if !hasAuditEventWithCode(st.AuditEvents(), "acme_dns01.cleanup_stale.failed", "failure", "ACME_DNS01_MALFORMED_AUTOMATION_RECORD") {
		t.Fatalf("missing malformed timestamp stale cleanup audit: %#v", st.AuditEvents())
	}
}

func TestACMEDNS01CleanupStaleFailsClosedOnMalformedAutomationTTL(t *testing.T) {
	const rawValue = "ZbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	st := store.NewSeedStore()
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name:       "corp.internal.",
		Kind:       models.ZoneTypePrimary,
		DefaultTTL: 300,
		Records: []dns.RecordSet{{
			Name:   "_acme-challenge.api",
			Type:   models.RecordTypeTXT,
			TTL:    60,
			Values: []string{rawValue},
		}},
	}})}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	old := time.Now().UTC().Add(-2 * time.Hour)
	record, err := st.CreateRecord(context.Background(), "z1", store.RecordCreate{
		Name:   "_acme-challenge.api",
		Type:   models.RecordTypeTXT,
		TTL:    acmeDNS01MaxTTL + 1,
		Value:  rawValue,
		Status: models.RecordStatusActive,
		Owner:  acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_malformed_ttl_acme", ObjectType: "record", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRecord malformed TTL returned error: %v", err)
	}
	setSeedRecordLastChanged(t, st, record.ID, old)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup-stale", bytes.NewBufferString(`{"zone":"corp.internal.","older_than_seconds":300}`))
	req.Header.Set("Idempotency-Key", "dns01-stale-bad-ttl")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != "ACME_DNS01_MALFORMED_AUTOMATION_RECORD" {
		t.Fatalf("malformed TTL cleanup-stale status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if upsertCalls, deleteCalls := provider.mutationCalls(); upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("malformed automation-owned TTL reached provider mutation: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
	assertRecordActive(t, st, record.ID)
	values := providerTXTValues(t, provider, "corp.internal.", "_acme-challenge.api")
	if !reflect.DeepEqual(values, []string{rawValue}) {
		t.Fatalf("provider state changed despite malformed automation-owned TTL: %#v", values)
	}
	if !hasAuditEventWithCode(st.AuditEvents(), "acme_dns01.cleanup_stale.failed", "failure", "ACME_DNS01_MALFORMED_AUTOMATION_RECORD") {
		t.Fatalf("missing malformed TTL stale cleanup audit: %#v", st.AuditEvents())
	}
}

func TestACMEDNS01PresentReadbackFailsClosedOnMalformedAutomationOwnedSibling(t *testing.T) {
	const rawValue = "YbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	const malformedValue = "not-an-acme-dns01-digest"
	st := store.NewSeedStore()
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name:       "corp.internal.",
		Kind:       models.ZoneTypePrimary,
		DefaultTTL: 300,
		Records: []dns.RecordSet{{
			Name:   "_acme-challenge.api",
			Type:   models.RecordTypeTXT,
			TTL:    60,
			Values: []string{rawValue, malformedValue},
		}},
	}})}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	if _, err := st.CreateACMEDNS01Record(context.Background(), "z1", store.RecordCreate{
		Name: "_acme-challenge.api", Type: models.RecordTypeTXT, TTL: 60,
		Value: rawValue, Status: models.RecordStatusActive, Owner: acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_acme_active", ObjectType: "record", Result: "success"}); err != nil {
		t.Fatalf("CreateACMEDNS01Record active returned error: %v", err)
	}
	malformed, err := st.CreateRecord(context.Background(), "z1", store.RecordCreate{
		Name: "_acme-challenge.api", Type: models.RecordTypeTXT, TTL: 60,
		Value: malformedValue, Status: models.RecordStatusActive, Owner: acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_malformed_acme", ObjectType: "record", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRecord malformed automation-owned TXT returned error: %v", err)
	}

	body := `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"YbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(body))
	req.Header.Set("Idempotency-Key", "dns01-present-malformed-sibling")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != "DNS_MUTATION_CONFLICT" {
		t.Fatalf("malformed sibling present status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if upsertCalls, deleteCalls := provider.mutationCalls(); upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("malformed automation-owned sibling reached provider mutation: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
	assertRecordActive(t, st, malformed.ID)
	values := providerTXTValues(t, provider, "corp.internal.", "_acme-challenge.api")
	if !reflect.DeepEqual(values, []string{rawValue, malformedValue}) {
		t.Fatalf("provider state changed despite malformed automation-owned sibling: %#v", values)
	}
}

func TestACMEDNS01PresentFailsClosedOnMalformedAutomationTTLBeforeProviderMutation(t *testing.T) {
	const rawValue = "YcCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	const malformedTTLValue = "YdCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	st := store.NewSeedStore()
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name:       "corp.internal.",
		Kind:       models.ZoneTypePrimary,
		DefaultTTL: 300,
		Records: []dns.RecordSet{{
			Name:   "_acme-challenge.api",
			Type:   models.RecordTypeTXT,
			TTL:    60,
			Values: []string{rawValue, malformedTTLValue},
		}},
	}})}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	if _, err := st.CreateACMEDNS01Record(context.Background(), "z1", store.RecordCreate{
		Name: "_acme-challenge.api", Type: models.RecordTypeTXT, TTL: 60,
		Value: rawValue, Status: models.RecordStatusActive, Owner: acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_acme_active", ObjectType: "record", Result: "success"}); err != nil {
		t.Fatalf("CreateACMEDNS01Record active returned error: %v", err)
	}
	malformed, err := st.CreateRecord(context.Background(), "z1", store.RecordCreate{
		Name: "_acme-challenge.api", Type: models.RecordTypeTXT, TTL: acmeDNS01MaxTTL + 1,
		Value: malformedTTLValue, Status: models.RecordStatusActive, Owner: acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_malformed_ttl_acme", ObjectType: "record", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRecord malformed automation-owned TTL returned error: %v", err)
	}

	body := `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"` + rawValue + `","ttl":60}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(body))
	req.Header.Set("Idempotency-Key", "dns01-present-malformed-ttl")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != "DNS_MUTATION_CONFLICT" {
		t.Fatalf("malformed TTL present status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if upsertCalls, deleteCalls := provider.mutationCalls(); upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("malformed automation-owned TTL reached provider mutation: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
	assertRecordActive(t, st, malformed.ID)
	values := providerTXTValues(t, provider, "corp.internal.", "_acme-challenge.api")
	if !reflect.DeepEqual(values, []string{rawValue, malformedTTLValue}) {
		t.Fatalf("provider state changed despite malformed automation-owned TTL: %#v", values)
	}
}

func TestACMEDNS01PresentFailsClosedOnUnsupportedAutomationStatusBeforeProviderMutation(t *testing.T) {
	const rawValue = "YeCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	const malformedStatusValue = "YfCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	st := store.NewSeedStore()
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name:       "corp.internal.",
		Kind:       models.ZoneTypePrimary,
		DefaultTTL: 300,
		Records: []dns.RecordSet{{
			Name:   "_acme-challenge.api",
			Type:   models.RecordTypeTXT,
			TTL:    60,
			Values: []string{rawValue, malformedStatusValue},
		}},
	}})}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	if _, err := st.CreateACMEDNS01Record(context.Background(), "z1", store.RecordCreate{
		Name: "_acme-challenge.api", Type: models.RecordTypeTXT, TTL: 60,
		Value: rawValue, Status: models.RecordStatusActive, Owner: acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_acme_active", ObjectType: "record", Result: "success"}); err != nil {
		t.Fatalf("CreateACMEDNS01Record active returned error: %v", err)
	}
	malformed, err := st.CreateRecord(context.Background(), "z1", store.RecordCreate{
		Name: "_acme-challenge.api", Type: models.RecordTypeTXT, TTL: 60,
		Value: malformedStatusValue, Status: models.RecordStatus("active "), Owner: acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_malformed_status_acme", ObjectType: "record", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRecord malformed automation-owned status returned error: %v", err)
	}

	body := `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"` + rawValue + `","ttl":60}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(body))
	req.Header.Set("Idempotency-Key", "dns01-present-malformed-status")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != "DNS_MUTATION_CONFLICT" {
		t.Fatalf("malformed status present status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if upsertCalls, deleteCalls := provider.mutationCalls(); upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("malformed automation-owned status reached provider mutation: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
	retained, err := st.GetRecord(context.Background(), malformed.ID)
	if err != nil || retained.Status != models.RecordStatus("active ") {
		t.Fatalf("malformed automation-owned status changed: record=%#v err=%v", retained, err)
	}
	values := providerTXTValues(t, provider, "corp.internal.", "_acme-challenge.api")
	if !reflect.DeepEqual(values, []string{rawValue, malformedStatusValue}) {
		t.Fatalf("provider state changed despite malformed automation-owned status: %#v", values)
	}
}

func TestACMEDNS01PresentDoesNotPublishStalePendingSibling(t *testing.T) {
	st := store.NewSeedStore()
	provider := dns.NewMockProvider([]dns.Zone{{
		Name:       "corp.internal.",
		Kind:       models.ZoneTypePrimary,
		DefaultTTL: 300,
	}})
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	if _, err := st.CreateACMEDNS01Record(context.Background(), "z1", store.RecordCreate{
		Name:   "_acme-challenge.api",
		Type:   models.RecordTypeTXT,
		TTL:    60,
		Value:  "QbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE",
		Status: models.RecordStatusPending,
		Owner:  acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_pending_acme", ObjectType: "record", Result: "success"}); err != nil {
		t.Fatalf("CreateACMEDNS01Record pending TXT returned error: %v", err)
	}
	if _, err := st.CreateRecord(context.Background(), "z1", store.RecordCreate{
		Name:   "_acme-challenge.api",
		Type:   models.RecordTypeTXT,
		TTL:    300,
		Value:  "manual-challenge-value",
		Status: models.RecordStatusActive,
		Owner:  "manual",
	}, audit.Event{EventType: "test", Action: "test.seed_manual_txt", ObjectType: "record", Result: "success"}); err != nil {
		t.Fatalf("CreateRecord manual TXT returned error: %v", err)
	}
	activeDesired, err := st.GetZoneDesiredState(context.Background(), "z1")
	if err != nil {
		t.Fatalf("GetZoneDesiredState before present returned error: %v", err)
	}
	if !desiredStateHasValue(activeDesired, "manual-challenge-value") || desiredStateHasValue(activeDesired, "stale-pending-value") {
		t.Fatalf("active desired state included pending ACME proof or lost active sibling: %#v", activeDesired.RecordSets)
	}

	presentBody := `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"FbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}`
	present := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(presentBody))
	present.Header.Set("Idempotency-Key", "dns01-present-no-stale-pending")
	authorize(present, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, present)
	if rec.Code != http.StatusCreated {
		t.Fatalf("present status=%d body=%s", rec.Code, rec.Body.String())
	}

	zone, err := provider.ReadZone(context.Background(), "corp.internal.")
	if err != nil {
		t.Fatalf("provider ReadZone returned error: %v", err)
	}
	values := []string{}
	ttl := 0
	for _, recordSet := range zone.Records {
		if dns.RecordSetKey(recordSet.Name, recordSet.Type) == dns.RecordSetKey("_acme-challenge.api", models.RecordTypeTXT) {
			values = append(values, recordSet.Values...)
			ttl = recordSet.TTL
		}
	}
	if !reflect.DeepEqual(values, []string{"FbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE", "manual-challenge-value"}) {
		t.Fatalf("provider ACME RRset values = %#v, want fresh value plus active manual sibling only", values)
	}
	if ttl != 60 {
		t.Fatalf("provider ACME RRset TTL = %d, want pending proof TTL 60", ttl)
	}
}

func TestACMEDNS01ScopedTokenCannotUseBroadRecordCRUD(t *testing.T) {
	st := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary}}), ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "A", body: `{"name":"acme-a","type":"A","ttl":60,"value":"10.0.0.9"}`},
		{name: "CNAME", body: `{"name":"acme-cname","type":"CNAME","ttl":60,"value":"repo.corp.internal."}`},
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z1/records", bytes.NewBufferString(tc.body))
		req.Header.Set("Idempotency-Key", "dns01-broad-record-"+strings.ToLower(tc.name))
		authorize(req, token)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("DNS-01 token should not create %s through generic CRUD, got %d body=%s", tc.name, rec.Code, rec.Body.String())
		}
	}
}

func TestACMEDNS01RejectsUnsafeInputsAndUnauthorizedZones(t *testing.T) {
	st := store.NewSeedStore()
	if _, err := st.CreateZone(context.Background(), store.ZoneCreate{
		Name:       "services.internal.",
		Type:       models.ZoneTypePrimary,
		Status:     models.ZoneStatusActive,
		DefaultTTL: 300,
		Owner:      "test",
	}, audit.Event{EventType: "test", Action: "zone.create", ObjectType: "zone", Result: "success"}); err != nil {
		t.Fatalf("CreateZone services.internal returned error: %v", err)
	}
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{
		{Name: "corp.internal.", Kind: models.ZoneTypePrimary},
		{Name: "services.internal.", Kind: models.ZoneTypePrimary},
	})}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	cases := []struct {
		name string
		body string
		want int
	}{
		{
			name: "unauthorized zone",
			body: `{"zone":"services.internal.","fqdn":"api.services.internal.","challenge_fqdn":"_acme-challenge.api.services.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}`,
			want: http.StatusForbidden,
		},
		{
			name: "unsafe ttl",
			body: `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":600}`,
			want: http.StatusBadRequest,
		},
		{
			name: "padded zone",
			body: `{"zone":" corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}`,
			want: http.StatusBadRequest,
		},
		{
			name: "uppercase zone",
			body: `{"zone":"Corp.Internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}`,
			want: http.StatusBadRequest,
		},
		{
			name: "control zone",
			body: `{"zone":"corp.internal.\u0000","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}`,
			want: http.StatusBadRequest,
		},
		{
			name: "replacement rune zone",
			body: `{"zone":"corp.internal.�","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}`,
			want: http.StatusBadRequest,
		},
		{
			name: "padded fqdn",
			body: `{"zone":"corp.internal.","fqdn":"api.corp.internal. ","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}`,
			want: http.StatusBadRequest,
		},
		{
			name: "uppercase fqdn",
			body: `{"zone":"corp.internal.","fqdn":"API.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}`,
			want: http.StatusBadRequest,
		},
		{
			name: "control fqdn",
			body: `{"zone":"corp.internal.","fqdn":"api.corp.internal.\u0000","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}`,
			want: http.StatusBadRequest,
		},
		{
			name: "replacement rune fqdn",
			body: `{"zone":"corp.internal.","fqdn":"api.corp.internal.�","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}`,
			want: http.StatusBadRequest,
		},
		{
			name: "padded challenge",
			body: `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":" _acme-challenge.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}`,
			want: http.StatusBadRequest,
		},
		{
			name: "uppercase challenge",
			body: `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_ACME-CHALLENGE.API.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}`,
			want: http.StatusBadRequest,
		},
		{
			name: "control challenge",
			body: `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.\u0000","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}`,
			want: http.StatusBadRequest,
		},
		{
			name: "replacement rune challenge",
			body: `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.�","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}`,
			want: http.StatusBadRequest,
		},
		{
			name: "zero ttl",
			body: `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":0}`,
			want: http.StatusBadRequest,
		},
		{
			name: "negative ttl",
			body: `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":-1}`,
			want: http.StatusBadRequest,
		},
		{
			name: "outside acme prefix",
			body: `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}`,
			want: http.StatusBadRequest,
		},
		{
			name: "wildcard challenge owner",
			body: `{"zone":"corp.internal.","fqdn":"*.api.corp.internal.","challenge_fqdn":"_acme-challenge.*.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}`,
			want: http.StatusBadRequest,
		},
		{
			name: "interior wildcard fqdn",
			body: `{"zone":"corp.internal.","fqdn":"api.*.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}`,
			want: http.StatusBadRequest,
		},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(tc.body))
		req.Header.Set("Idempotency-Key", "dns01-negative-"+strings.ReplaceAll(tc.name, " ", "-"))
		authorize(req, token)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("%s: got %d want %d body=%s", tc.name, rec.Code, tc.want, rec.Body.String())
		}
	}
	if upsertCalls, deleteCalls := provider.mutationCalls(); upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("unsafe ACME input reached provider mutations: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
}

func TestACMEDNS01RoutesRejectUppercaseZoneIdentifier(t *testing.T) {
	st := store.NewSeedStore()
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary}})}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	for _, tc := range []struct {
		name string
		path string
		body string
	}{
		{
			name: "present",
			path: "/api/v1/integrations/acme-dns01/present",
			body: `{"zone":"Corp.Internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}`,
		},
		{
			name: "cleanup",
			path: "/api/v1/integrations/acme-dns01/cleanup",
			body: `{"zone":"Corp.Internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"}`,
		},
		{
			name: "check",
			path: "/api/v1/integrations/acme-dns01/check",
			body: `{"zone":"Corp.Internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","expected_value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","timeout_seconds":1}`,
		},
		{
			name: "cleanup stale",
			path: "/api/v1/integrations/acme-dns01/cleanup-stale",
			body: `{"zone":"Corp.Internal.","older_than_seconds":300}`,
		},
	} {
		req := httptest.NewRequest(http.MethodPost, tc.path, bytes.NewBufferString(tc.body))
		req.Header.Set("Idempotency-Key", "dns01-uppercase-zone-"+strings.ReplaceAll(tc.name, " ", "-"))
		authorize(req, token)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "ACME_DNS01_ZONE_INVALID" {
			t.Fatalf("%s uppercase zone status/code=%d/%s body=%s", tc.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
		}
	}
	if upsertCalls, deleteCalls := provider.mutationCalls(); upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("uppercase ACME zone reached provider mutations: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
	if audits := acmeDNS01AuditEvents(st.AuditEvents()); len(audits) != 0 {
		t.Fatalf("uppercase ACME zone created audit events: %#v", audits)
	}
}

func TestACMEDNS01CleanupAndCheckBindFQDNWhenProvided(t *testing.T) {
	const rawValue = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	st := store.NewSeedStore()
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.",
		Kind: models.ZoneTypePrimary,
		Records: []dns.RecordSet{{
			Name: "_acme-challenge.api", Type: models.RecordTypeTXT, TTL: 60, Values: []string{rawValue},
		}},
	}})}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	if _, err := st.CreateACMEDNS01Record(context.Background(), "z1", store.RecordCreate{
		Name: "_acme-challenge.api", Type: models.RecordTypeTXT, TTL: 60,
		Value: rawValue, Status: models.RecordStatusActive, Owner: acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_acme_fqdn", ObjectType: "record", Result: "success"}); err != nil {
		t.Fatalf("CreateACMEDNS01Record returned error: %v", err)
	}

	check := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/check", bytes.NewBufferString(`{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","expected_value":"`+rawValue+`","timeout_seconds":1}`))
	check.Header.Set("Idempotency-Key", "dns01-check-contract-shaped-fqdn")
	authorize(check, token)
	checkRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(checkRec, check)
	if checkRec.Code != http.StatusOK {
		t.Fatalf("contract-shaped check status=%d body=%s", checkRec.Code, checkRec.Body.String())
	}
	if !strings.Contains(checkRec.Body.String(), `"providerExportObserved":true`) ||
		!strings.Contains(checkRec.Body.String(), `"propagated":false`) ||
		!strings.Contains(checkRec.Body.String(), `"failureCode":"ACME_DNS01_PROPAGATION_NOT_VERIFIED"`) {
		t.Fatalf("contract-shaped provider-only check overclaimed propagation or missed provider evidence: body=%s", checkRec.Body.String())
	}

	cleanup := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup", bytes.NewBufferString(`{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"`+rawValue+`"}`))
	cleanup.Header.Set("Idempotency-Key", "dns01-cleanup-contract-shaped-fqdn")
	authorize(cleanup, token)
	cleanupRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cleanupRec, cleanup)
	if cleanupRec.Code != http.StatusOK {
		t.Fatalf("contract-shaped cleanup status=%d body=%s", cleanupRec.Code, cleanupRec.Body.String())
	}
	if !strings.Contains(cleanupRec.Body.String(), `"valuePresent":false`) {
		t.Fatalf("contract-shaped cleanup did not remove value: body=%s", cleanupRec.Body.String())
	}
}

func TestACMEDNS01CleanupAndCheckRejectMismatchedFQDNBeforeProviderMutation(t *testing.T) {
	st := store.NewSeedStore()
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary}})}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	for _, tc := range []struct {
		name string
		path string
		body string
	}{
		{
			name: "cleanup",
			path: "/api/v1/integrations/acme-dns01/cleanup",
			body: `{"zone":"corp.internal.","fqdn":"other.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"}`,
		},
		{
			name: "check",
			path: "/api/v1/integrations/acme-dns01/check",
			body: `{"zone":"corp.internal.","fqdn":"other.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","expected_value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","timeout_seconds":1}`,
		},
	} {
		req := httptest.NewRequest(http.MethodPost, tc.path, bytes.NewBufferString(tc.body))
		req.Header.Set("Idempotency-Key", "dns01-"+tc.name+"-mismatched-fqdn")
		authorize(req, token)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "ACME_DNS01_CHALLENGE_MISMATCH" {
			t.Fatalf("%s mismatched fqdn status/code=%d/%s body=%s", tc.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
		}
	}
	if upsertCalls, deleteCalls := provider.mutationCalls(); upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("mismatched fqdn reached provider mutation: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
}

func TestACMEDNS01PresentSupportsLeadingWildcardIdentifier(t *testing.T) {
	st := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary}}), ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(`{"zone":"corp.internal.","fqdn":"*.api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"EbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}`))
	req.Header.Set("Idempotency-Key", "dns01-present-wildcard-identifier")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("wildcard identifier status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"recordName":"_acme-challenge.api"`) {
		t.Fatalf("wildcard identifier did not use base-domain challenge owner: body=%s", rec.Body.String())
	}
}

func TestACMEDNS01PresentUsesDefaultTTLWhenOmitted(t *testing.T) {
	st := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary}}), ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(`{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"}`))
	req.Header.Set("Idempotency-Key", "dns01-present-default-ttl")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("omitted ttl status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"ttl":60`) {
		t.Fatalf("omitted ttl did not use default response body=%s", rec.Body.String())
	}
}

func TestACMEDNS01PresentRejectsInvalidSerialProviderReadback(t *testing.T) {
	for _, serial := range []int64{0, 1 << 32} {
		t.Run(fmt.Sprintf("serial_%d", serial), func(t *testing.T) {
			st := store.NewSeedStore()
			rawValue := "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
			base := dns.NewMockProvider([]dns.Zone{{
				Name: "corp.internal.",
				Kind: models.ZoneTypePrimary,
				Records: []dns.RecordSet{{
					Name: "_acme-challenge.api", Type: models.RecordTypeTXT, TTL: 60, Values: []string{rawValue},
				}},
			}})
			provider := &workflowReadbackProvider{
				Provider: base,
				readZone: func(ctx context.Context, zoneName string) (dns.Zone, error) {
					zone, err := base.ReadZone(ctx, zoneName)
					if err != nil {
						return dns.Zone{}, err
					}
					zone.Serial = serial
					return zone, nil
				},
			}
			srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
			token := addScopedACMEDNS01Token(t, st, "corp.internal.")
			if _, err := st.CreateACMEDNS01Record(context.Background(), "z1", store.RecordCreate{
				Name: "_acme-challenge.api", Type: models.RecordTypeTXT, TTL: 60,
				Value: rawValue, Status: models.RecordStatusActive, Owner: acmeDNS01Owner,
			}, audit.Event{EventType: "test", Action: "test.seed_acme_invalid_serial", ObjectType: "record", Result: "success"}); err != nil {
				t.Fatalf("CreateACMEDNS01Record returned error: %v", err)
			}

			req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(`{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"`+rawValue+`","ttl":60}`))
			req.Header.Set("Idempotency-Key", fmt.Sprintf("dns01-present-invalid-serial-%d", serial))
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), `"code":"DNS_APPLY_OUTCOME_UNKNOWN"`) {
				t.Fatalf("invalid-serial provider readback status=%d body=%s", rec.Code, rec.Body.String())
			}
			records, err := st.SearchRecords(context.Background(), store.RecordSearchFilter{ZoneID: "z1", Type: models.RecordTypeTXT})
			if err != nil {
				t.Fatalf("SearchRecords after invalid-serial readback: %v", err)
			}
			for _, record := range records {
				if record.Name == "_acme-challenge.api" && record.Value == rawValue {
					if record.Status != models.RecordStatusActive {
						t.Fatalf("invalid-serial readback changed retained Manager record: %#v", record)
					}
					return
				}
			}
			t.Fatalf("invalid-serial readback hid retained Manager record: %#v", records)
		})
	}
}

func TestACMEDNS01RejectsNullNumericDefaults(t *testing.T) {
	st := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary}}), ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	for _, tc := range []struct {
		name string
		path string
		body string
	}{
		{
			name: "ttl",
			path: "/api/v1/integrations/acme-dns01/present",
			body: `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":null}`,
		},
		{
			name: "timeout",
			path: "/api/v1/integrations/acme-dns01/check",
			body: `{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","expected_value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","timeout_seconds":null}`,
		},
		{
			name: "stale threshold",
			path: "/api/v1/integrations/acme-dns01/cleanup-stale",
			body: `{"zone":"corp.internal.","older_than_seconds":null}`,
		},
	} {
		req := httptest.NewRequest(http.MethodPost, tc.path, bytes.NewBufferString(tc.body))
		req.Header.Set("Idempotency-Key", "dns01-null-numeric-"+strings.ReplaceAll(tc.name, " ", "-"))
		authorize(req, token)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_JSON" {
			t.Fatalf("%s null numeric status/code=%d/%s body=%s", tc.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
		}
	}
}

func TestACMEDNS01RejectsTrailingJSONOnAllRequestBodies(t *testing.T) {
	st := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary}}), ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	for _, tc := range []struct {
		name string
		path string
		body string
	}{
		{
			name: "present",
			path: "/api/v1/integrations/acme-dns01/present",
			body: `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}{}`,
		},
		{
			name: "cleanup",
			path: "/api/v1/integrations/acme-dns01/cleanup",
			body: `{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"} garbage`,
		},
		{
			name: "check",
			path: "/api/v1/integrations/acme-dns01/check",
			body: `{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","expected_value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","timeout_seconds":1}{}`,
		},
		{
			name: "cleanup stale",
			path: "/api/v1/integrations/acme-dns01/cleanup-stale",
			body: `{"zone":"corp.internal.","older_than_seconds":300} true`,
		},
	} {
		req := httptest.NewRequest(http.MethodPost, tc.path, bytes.NewBufferString(tc.body))
		req.Header.Set("Idempotency-Key", "dns01-trailing-json-"+strings.ReplaceAll(tc.name, " ", "-"))
		authorize(req, token)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_JSON" {
			t.Fatalf("%s trailing JSON status/code=%d/%s body=%s", tc.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
		}
	}
}

func TestACMEDNS01RejectsDuplicateJSONFieldsOnAllRequestBodies(t *testing.T) {
	st := store.NewSeedStore()
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary}})}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	for _, tc := range []struct {
		name string
		path string
		body string
	}{
		{
			name: "present",
			path: "/api/v1/integrations/acme-dns01/present",
			body: `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60,"value":"BbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"}`,
		},
		{
			name: "present case variant",
			path: "/api/v1/integrations/acme-dns01/present",
			body: `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","Value":"BbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}`,
		},
		{
			name: "cleanup",
			path: "/api/v1/integrations/acme-dns01/cleanup",
			body: `{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","challenge_fqdn":"_acme-challenge.other.corp.internal."}`,
		},
		{
			name: "cleanup case variant",
			path: "/api/v1/integrations/acme-dns01/cleanup",
			body: `{"zone":"corp.internal.","Challenge_FQDN":"_acme-challenge.other.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"}`,
		},
		{
			name: "check",
			path: "/api/v1/integrations/acme-dns01/check",
			body: `{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","expected_value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","timeout_seconds":1,"expected_value":"CbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"}`,
		},
		{
			name: "check case variant",
			path: "/api/v1/integrations/acme-dns01/check",
			body: `{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","Expected_Value":"CbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","expected_value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","timeout_seconds":1}`,
		},
		{
			name: "cleanup stale",
			path: "/api/v1/integrations/acme-dns01/cleanup-stale",
			body: `{"zone":"corp.internal.","older_than_seconds":300,"older_than_seconds":3600}`,
		},
		{
			name: "cleanup stale case variant",
			path: "/api/v1/integrations/acme-dns01/cleanup-stale",
			body: `{"zone":"corp.internal.","Older_Than_Seconds":3600,"older_than_seconds":300}`,
		},
	} {
		req := httptest.NewRequest(http.MethodPost, tc.path, bytes.NewBufferString(tc.body))
		req.Header.Set("Idempotency-Key", "dns01-duplicate-json-"+strings.ReplaceAll(tc.name, " ", "-"))
		authorize(req, token)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_JSON" {
			t.Fatalf("%s duplicate JSON status/code=%d/%s body=%s", tc.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
		}
	}
	if upsertCalls, deleteCalls := provider.mutationCalls(); upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("duplicate ACME JSON reached provider mutations: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
	if audits := acmeDNS01AuditEvents(st.AuditEvents()); len(audits) != 0 {
		t.Fatalf("duplicate ACME JSON created audit events: %#v", audits)
	}
}

func TestACMEDNS01RejectsUnknownJSONFieldsOnAllRequestBodies(t *testing.T) {
	st := store.NewSeedStore()
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary}})}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	for _, tc := range []struct {
		name string
		path string
		body string
	}{
		{
			name: "present",
			path: "/api/v1/integrations/acme-dns01/present",
			body: `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60,"extra":"ignored"}`,
		},
		{
			name: "cleanup",
			path: "/api/v1/integrations/acme-dns01/cleanup",
			body: `{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","extra":"ignored"}`,
		},
		{
			name: "check",
			path: "/api/v1/integrations/acme-dns01/check",
			body: `{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","expected_value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","timeout_seconds":1,"extra":"ignored"}`,
		},
		{
			name: "cleanup stale",
			path: "/api/v1/integrations/acme-dns01/cleanup-stale",
			body: `{"zone":"corp.internal.","older_than_seconds":300,"extra":"ignored"}`,
		},
	} {
		req := httptest.NewRequest(http.MethodPost, tc.path, bytes.NewBufferString(tc.body))
		req.Header.Set("Idempotency-Key", "dns01-unknown-json-"+strings.ReplaceAll(tc.name, " ", "-"))
		authorize(req, token)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_JSON" {
			t.Fatalf("%s unknown JSON status/code=%d/%s body=%s", tc.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
		}
	}
	if upsertCalls, deleteCalls := provider.mutationCalls(); upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("unknown ACME JSON reached provider mutations: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
	if audits := acmeDNS01AuditEvents(st.AuditEvents()); len(audits) != 0 {
		t.Fatalf("unknown ACME JSON created audit events: %#v", audits)
	}
}

func TestACMEDNS01RejectsOversizedRequestBody(t *testing.T) {
	st := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary}}), ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	body := `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","ttl":60}` +
		strings.Repeat(" ", acmeDNS01MaxBodySize)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(body))
	req.Header.Set("Idempotency-Key", "dns01-oversized-body")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge || responseErrorCode(t, rec) != "REQUEST_BODY_TOO_LARGE" {
		t.Fatalf("oversized ACME body status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
}

func TestACMEDNS01CheckRejectsUnsafeTimeout(t *testing.T) {
	st := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary}}), ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	for _, tc := range []struct {
		name           string
		timeoutSeconds int
	}{
		{name: "negative", timeoutSeconds: -1},
		{name: "zero", timeoutSeconds: 0},
		{name: "above maximum", timeoutSeconds: 301},
	} {
		body := fmt.Sprintf(`{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","expected_value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","timeout_seconds":%d}`, tc.timeoutSeconds)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/check", bytes.NewBufferString(body))
		req.Header.Set("Idempotency-Key", "dns01-check-timeout-"+strings.ReplaceAll(tc.name, " ", "-"))
		authorize(req, token)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: got %d want %d body=%s", tc.name, rec.Code, http.StatusBadRequest, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), `"code":"ACME_DNS01_TIMEOUT_INVALID"`) {
			t.Fatalf("%s: expected ACME_DNS01_TIMEOUT_INVALID body=%s", tc.name, rec.Body.String())
		}
	}
}

func TestACMEDNS01CheckUsesDefaultTimeoutWhenOmitted(t *testing.T) {
	st := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.",
		Kind: models.ZoneTypePrimary,
		Records: []dns.RecordSet{{
			Name:   "_acme-challenge.api",
			Type:   models.RecordTypeTXT,
			TTL:    60,
			Values: []string{"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"},
		}},
	}}), ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/check", bytes.NewBufferString(`{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","expected_value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"}`))
	req.Header.Set("Idempotency-Key", "dns01-check-timeout-default")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("omitted timeout status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"providerExportObserved":true`) ||
		!strings.Contains(rec.Body.String(), `"propagated":false`) ||
		!strings.Contains(rec.Body.String(), `"failureCode":"ACME_DNS01_PROPAGATION_NOT_VERIFIED"`) {
		t.Fatalf("omitted timeout did not preserve provider evidence without propagation claim body=%s", rec.Body.String())
	}
	var envelope map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode omitted-timeout check response: %v", err)
	}
	data, _ := envelope["data"].(map[string]any)
	evidence, ok := data["evidence"].(map[string]any)
	if !ok {
		t.Fatalf("check evidence = %#v, want object", data["evidence"])
	}
	if evidence["source"] != "manager-dns-provider-export" ||
		evidence["mode"] != "provider-export-only" ||
		evidence["freshness"] != "request-time" ||
		evidence["providerExportObserved"] != true ||
		evidence["authoritativeDNSQueryConfigured"] != false ||
		evidence["authoritativeDNSQueryRequired"] != true ||
		evidence["authoritativeDNSQueryObserved"] != false {
		t.Fatalf("check evidence = %#v, want provider-export-only evidence with authoritative query required for propagation", evidence)
	}
}

func TestACMEDNS01CheckAuditsPropagationFailureCode(t *testing.T) {
	st := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.",
		Kind: models.ZoneTypePrimary,
	}}), ServerConfig{ACMEDNS01RequireAuthoritative: true})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/check", bytes.NewBufferString(`{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","expected_value":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE","timeout_seconds":1}`))
	req.Header.Set("Idempotency-Key", "dns01-check-audit-failure")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("failed check status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"propagated":false`) {
		t.Fatalf("failed check did not return unpropagated body=%s", rec.Body.String())
	}
	if !hasAuditEventWithCode(st.AuditEvents(), "acme_dns01.check", "failure", "ACME_DNS01_PROPAGATION_NOT_VERIFIED") {
		t.Fatalf("missing classified ACME check failure audit: %#v", st.AuditEvents())
	}
}

func TestACMEDNS01CleanupRejectsManualTXTValue(t *testing.T) {
	st := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary}}), ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	if _, err := st.CreateRecord(context.Background(), "z1", store.RecordCreate{
		Name:   "_acme-challenge.manual",
		Type:   models.RecordTypeTXT,
		TTL:    60,
		Value:  "MbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE",
		Status: models.RecordStatusActive,
		Owner:  "manual",
	}, audit.Event{EventType: "test", Action: "record.create", ObjectType: "record", Result: "success"}); err != nil {
		t.Fatalf("CreateRecord returned error: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup", bytes.NewBufferString(`{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.manual.corp.internal.","value":"MbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"}`))
	req.Header.Set("Idempotency-Key", "dns01-manual-cleanup")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("manual TXT cleanup should be rejected, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestACMEDNS01CleanupReconcilesStaleProviderValueWhenManagerIsAlreadyClean(t *testing.T) {
	st := store.NewSeedStore()
	provider := dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary,
		Records: []dns.RecordSet{{
			Name: "_acme-challenge.api", Type: models.RecordTypeTXT, TTL: 60,
			Values: []string{"IbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"},
		}},
	}})
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup", bytes.NewBufferString(`{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"IbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"}`))
	req.Header.Set("Idempotency-Key", "dns01-stale-provider-reconcile")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("stale-provider cleanup status=%d body=%s", rec.Code, rec.Body.String())
	}

	observed, err := provider.ReadZone(context.Background(), "corp.internal.")
	if err != nil {
		t.Fatalf("read provider zone: %v", err)
	}
	for _, recordSet := range observed.Records {
		if dns.RecordSetKey(recordSet.Name, recordSet.Type) == dns.RecordSetKey("_acme-challenge.api", models.RecordTypeTXT) {
			t.Fatalf("stale provider TXT record remained: %#v", recordSet)
		}
	}
}

func TestACMEDNS01ProviderSyncFailureRedactsRawTXTInResponseAuditAndLogs(t *testing.T) {
	st := store.NewSeedStore()
	rawValue := "GbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	var log bytes.Buffer
	provider := failingUpsertProvider{
		MockProvider: dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary}}),
		err:          fmt.Errorf("provider rejected TXT %s with Authorization: Bearer raw-token-value", rawValue),
	}
	srv := NewServer(ServerConfig{
		Version:     "test",
		Store:       st,
		DNSProvider: provider,
		Logger:      slog.New(slog.NewTextHandler(&log, nil)),
	})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	body := `{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"` + rawValue + `","ttl":60}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(body))
	req.Header.Set("Idempotency-Key", "dns01-redaction-failure")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), `"code":"DNS_APPLY_OUTCOME_UNKNOWN"`) {
		t.Fatalf("present failure status=%d body=%s", rec.Code, rec.Body.String())
	}

	auditBytes, err := json.Marshal(st.AuditEvents())
	if err != nil {
		t.Fatalf("marshal audit events: %v", err)
	}
	combined := rec.Body.String() + "\n" + string(auditBytes) + "\n" + log.String()
	for _, forbidden := range []string{rawValue, "raw-token-value", "Authorization: Bearer"} {
		if strings.Contains(combined, forbidden) {
			t.Fatal("ACME provider failure leaked sensitive text")
		}
	}
	if !strings.Contains(combined, "<redacted>") {
		t.Fatal("expected redaction marker in audit/log output")
	}
	records, err := st.SearchRecords(context.Background(), store.RecordSearchFilter{ZoneID: "z1", Type: models.RecordTypeTXT})
	if err != nil {
		t.Fatalf("SearchRecords after provider failure: %v", err)
	}
	var staged *models.DNSRecord
	for i := range records {
		if records[i].Name == "_acme-challenge.api" && records[i].Owner == acmeDNS01Owner {
			staged = &records[i]
			break
		}
	}
	if staged == nil || staged.Status != models.RecordStatusPending {
		t.Fatalf("provider failure did not retain pending ACME intent: %#v", staged)
	}
}

func TestACMEDNS01PresentRetryUpdatesRetainedPendingTTL(t *testing.T) {
	st := store.NewSeedStore()
	provider := dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300}})
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	rawValue := "PbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	if _, err := st.CreateACMEDNS01Record(context.Background(), "z1", store.RecordCreate{
		Name: "_acme-challenge.api", Type: models.RecordTypeTXT, TTL: 300,
		Value: rawValue, Status: models.RecordStatusPending, Owner: acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_pending_acme", ObjectType: "record", Result: "success"}); err != nil {
		t.Fatalf("CreateACMEDNS01Record pending returned error: %v", err)
	}

	retry := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/present", bytes.NewBufferString(`{"zone":"corp.internal.","fqdn":"api.corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"`+rawValue+`","ttl":60}`))
	retry.Header.Set("Idempotency-Key", "dns01-pending-ttl-retry")
	authorize(retry, token)
	retryRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(retryRec, retry)
	if retryRec.Code != http.StatusOK {
		t.Fatalf("retry status=%d body=%s", retryRec.Code, retryRec.Body.String())
	}
	if !strings.Contains(retryRec.Body.String(), `"ttl":60`) {
		t.Fatalf("retry response did not use updated TTL: %s", retryRec.Body.String())
	}

	active := acmeRecordByValue(t, st, rawValue)
	if active.Status != models.RecordStatusActive || active.TTL != 60 {
		t.Fatalf("retained pending record after retry = %#v, want active ttl 60", active)
	}
	observed, err := provider.ReadZone(context.Background(), "corp.internal.")
	if err != nil {
		t.Fatalf("ReadZone returned error: %v", err)
	}
	for _, recordSet := range observed.Records {
		if dns.RecordSetKey(recordSet.Name, recordSet.Type) == dns.RecordSetKey("_acme-challenge.api", models.RecordTypeTXT) {
			if recordSet.TTL != 60 {
				t.Fatalf("provider TXT TTL = %d, want retry ttl 60", recordSet.TTL)
			}
			return
		}
	}
	t.Fatalf("provider did not receive retried ACME RRset: %#v", observed.Records)
}

func TestACMEDNS01CleanupProviderFailureRetainsActiveManagerRecord(t *testing.T) {
	const rawValue = "HbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	base := dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary,
		Records: []dns.RecordSet{{
			Name: "_acme-challenge.api", Type: models.RecordTypeTXT, TTL: 60,
			Values: []string{rawValue},
		}},
	}})
	provider := failingDeleteProvider{
		MockProvider: base,
		err:          fmt.Errorf("provider rejected ACME cleanup value %q", rawValue),
	}
	st := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	if _, err := st.CreateACMEDNS01Record(context.Background(), "z1", store.RecordCreate{
		Name: "_acme-challenge.api", Type: models.RecordTypeTXT, TTL: 60,
		Value: rawValue, Status: models.RecordStatusActive, Owner: acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_cleanup_failure", ObjectType: "record", Result: "success"}); err != nil {
		t.Fatalf("CreateACMEDNS01Record returned error: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup", bytes.NewBufferString(`{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"HbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"}`))
	req.Header.Set("Idempotency-Key", "dns01-cleanup-provider-failure")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), `"code":"DNS_APPLY_OUTCOME_UNKNOWN"`) {
		t.Fatalf("cleanup failure status=%d body=%s", rec.Code, rec.Body.String())
	}

	records, err := st.SearchRecords(context.Background(), store.RecordSearchFilter{ZoneID: "z1", Type: models.RecordTypeTXT})
	if err != nil {
		t.Fatalf("SearchRecords after cleanup failure: %v", err)
	}
	found := false
	for _, record := range records {
		if record.Name == "_acme-challenge.api" && record.Value == rawValue {
			found = true
			if record.Status != models.RecordStatusActive {
				t.Fatalf("provider cleanup failure changed Manager status: %#v", record)
			}
		}
	}
	if !found {
		t.Fatalf("provider cleanup failure hid the active Manager record: %#v", records)
	}
}

func TestACMEDNS01CleanupDisabledRecordIsIdempotentAndReconcilesProvider(t *testing.T) {
	const rawValue = "HcCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	st := store.NewSeedStore()
	base := dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary,
		Records: []dns.RecordSet{{
			Name: "_acme-challenge.api", Type: models.RecordTypeTXT, TTL: 60,
			Values: []string{rawValue},
		}},
	}})
	provider := &acmeCountingProvider{Provider: base}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	record, err := st.CreateACMEDNS01Record(context.Background(), "z1", store.RecordCreate{
		Name: "_acme-challenge.api", Type: models.RecordTypeTXT, TTL: 60,
		Value: rawValue, Status: models.RecordStatusActive, Owner: acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_cleanup_disabled", ObjectType: "record", Result: "success"})
	if err != nil {
		t.Fatalf("CreateACMEDNS01Record returned error: %v", err)
	}
	if _, err := st.SoftDeleteACMEDNS01Record(context.Background(), record.ID, audit.Event{EventType: "test", Action: "test.disable_cleanup_record", ObjectType: "record", Result: "success"}); err != nil {
		t.Fatalf("SoftDeleteACMEDNS01Record returned error: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup", bytes.NewBufferString(`{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"`+rawValue+`"}`))
	req.Header.Set("Idempotency-Key", "dns01-cleanup-disabled-idempotent")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("disabled cleanup status=%d body=%s", rec.Code, rec.Body.String())
	}
	if upsertCalls, deleteCalls := provider.mutationCalls(); upsertCalls != 0 || deleteCalls != 1 {
		t.Fatalf("disabled cleanup provider mutations upsert=%d delete=%d, want 0/1", upsertCalls, deleteCalls)
	}
	assertRecordInactive(t, st, record.ID)
	if got := providerTXTValues(t, base, "corp.internal.", "_acme-challenge.api"); len(got) != 0 {
		t.Fatalf("disabled cleanup left stale provider value: %#v", got)
	}
	if !hasAuditEventWithCode(st.AuditEvents(), "acme_dns01.cleanup.idempotent", "success", "") {
		t.Fatalf("disabled cleanup did not emit idempotent success audit: %#v", st.AuditEvents())
	}
}

func TestACMEDNS01CleanupDisabledManualRecordDoesNotBypassOwnership(t *testing.T) {
	const rawValue = "IcCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	st := store.NewSeedStore()
	base := dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary,
		Records: []dns.RecordSet{{
			Name: "_acme-challenge.api", Type: models.RecordTypeTXT, TTL: 60,
			Values: []string{rawValue},
		}},
	}})
	provider := &acmeCountingProvider{Provider: base}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	record, err := st.CreateRecord(context.Background(), "z1", store.RecordCreate{
		Name: "_acme-challenge.api", Type: models.RecordTypeTXT, TTL: 60,
		Value: rawValue, Status: models.RecordStatusActive, Owner: "manual",
	}, audit.Event{EventType: "test", Action: "test.seed_manual_cleanup_disabled", ObjectType: "record", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRecord returned error: %v", err)
	}
	if _, err := st.SoftDeleteRecord(context.Background(), record.ID, audit.Event{EventType: "test", Action: "test.disable_manual_cleanup_record", ObjectType: "record", Result: "success"}); err != nil {
		t.Fatalf("SoftDeleteRecord returned error: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup", bytes.NewBufferString(`{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","value":"`+rawValue+`"}`))
	req.Header.Set("Idempotency-Key", "dns01-cleanup-disabled-manual")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != "ACME_DNS01_VALUE_NOT_AUTOMATION_OWNED" {
		t.Fatalf("disabled manual cleanup status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if upsertCalls, deleteCalls := provider.mutationCalls(); upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("disabled manual cleanup reached provider mutations upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
	assertRecordInactive(t, st, record.ID)
	if got := providerTXTValues(t, base, "corp.internal.", "_acme-challenge.api"); !reflect.DeepEqual(got, []string{rawValue}) {
		t.Fatalf("disabled manual cleanup changed provider values: %#v", got)
	}
}

func TestExportContainsTXTValueRequiresExactRDATA(t *testing.T) {
	tests := []struct {
		name     string
		content  string
		expected string
		want     bool
	}{
		{
			name:     "exact unquoted mock export",
			content:  "$ORIGIN corp.internal.\n_acme-challenge.api 60 IN TXT dns01-token-123\n",
			expected: "dns01-token-123",
			want:     true,
		},
		{
			name:     "exact quoted PowerDNS export",
			content:  "$ORIGIN corp.internal.\n_acme-challenge.api 60 IN TXT \"dns01-token-123\"\n",
			expected: "dns01-token-123",
			want:     true,
		},
		{
			name:     "case-variant absolute owner",
			content:  "$ORIGIN corp.internal.\n_ACME-CHALLENGE.API.CORP.INTERNAL. 60 IN TXT \"dns01-token-123\"\n",
			expected: "dns01-token-123",
			want:     false,
		},
		{
			name:     "case-variant class",
			content:  "$ORIGIN corp.internal.\n_acme-challenge.api 60 in TXT \"dns01-token-123\"\n",
			expected: "dns01-token-123",
			want:     false,
		},
		{
			name:     "case-variant TXT type",
			content:  "$ORIGIN corp.internal.\n_acme-challenge.api 60 IN txt \"dns01-token-123\"\n",
			expected: "dns01-token-123",
			want:     false,
		},
		{
			name:     "exact TXT export without TTL",
			content:  "$ORIGIN corp.internal.\n_acme-challenge.api IN TXT \"dns01-token-123\"\n",
			expected: "dns01-token-123",
			want:     true,
		},
		{
			name:     "exact TXT export without class",
			content:  "$ORIGIN corp.internal.\n_acme-challenge.api 60 TXT \"dns01-token-123\"\n",
			expected: "dns01-token-123",
			want:     true,
		},
		{
			name:     "exact TXT export with class before TTL",
			content:  "$ORIGIN corp.internal.\n_acme-challenge.api IN 60 TXT \"dns01-token-123\"\n",
			expected: "dns01-token-123",
			want:     true,
		},
		{
			name:     "exact TXT export with owner and type only",
			content:  "$ORIGIN corp.internal.\n_acme-challenge.api TXT \"dns01-token-123\"\n",
			expected: "dns01-token-123",
			want:     true,
		},
		{
			name:     "relative owner under different origin",
			content:  "$ORIGIN other.internal.\n_acme-challenge.api 60 IN TXT \"dns01-token-123\"\n",
			expected: "dns01-token-123",
			want:     false,
		},
		{
			name:     "relative owner after malformed origin directive",
			content:  "$ORIGIN corp.internal. unexpected\n_acme-challenge.api 60 IN TXT \"dns01-token-123\"\n",
			expected: "dns01-token-123",
			want:     false,
		},
		{
			name:     "exact split quoted TXT export",
			content:  "$ORIGIN corp.internal.\n_acme-challenge.api 60 IN TXT \"dns01-\" \"token-123\"\n",
			expected: "dns01-token-123",
			want:     true,
		},
		{
			name:     "exact omitted owner TXT export",
			content:  "$ORIGIN corp.internal.\n_acme-challenge.api 60 IN A 192.0.2.10\n\t60 IN TXT \"dns01-token-123\"\n",
			expected: "dns01-token-123",
			want:     true,
		},
		{
			name:     "omitted owner before any owner",
			content:  "$ORIGIN corp.internal.\n\t60 IN TXT \"dns01-token-123\"\n",
			expected: "dns01-token-123",
			want:     false,
		},
		{
			name:     "omitted owner after different owner",
			content:  "$ORIGIN corp.internal.\n_acme-challenge.other 60 IN A 192.0.2.10\n\t60 IN TXT \"dns01-token-123\"\n",
			expected: "dns01-token-123",
			want:     false,
		},
		{
			name:     "omitted owner does not survive origin reset",
			content:  "$ORIGIN corp.internal.\n_acme-challenge.api 60 IN A 192.0.2.10\n$ORIGIN other.internal.\n\t60 IN TXT \"dns01-token-123\"\n",
			expected: "dns01-token-123",
			want:     false,
		},
		{
			name:     "omitted owner does not survive case-variant origin reset",
			content:  "$ORIGIN corp.internal.\n_acme-challenge.api 60 IN A 192.0.2.10\n$origin other.internal.\n\t60 IN TXT \"dns01-token-123\"\n",
			expected: "dns01-token-123",
			want:     false,
		},
		{
			name:     "served value only has expected prefix",
			content:  "$ORIGIN corp.internal.\n_acme-challenge.api 60 IN TXT \"dns01-token-1234\"\n",
			expected: "dns01-token-123",
			want:     false,
		},
		{
			name:     "served value only has expected suffix",
			content:  "$ORIGIN corp.internal.\n_acme-challenge.api 60 IN TXT \"other-dns01-token-123\"\n",
			expected: "dns01-token-123",
			want:     false,
		},
		{
			name:     "split quoted TXT value only has expected prefix",
			content:  "$ORIGIN corp.internal.\n_acme-challenge.api 60 IN TXT \"dns01-\" \"token-1234\"\n",
			expected: "dns01-token-123",
			want:     false,
		},
		{
			name:     "quoted TXT with trailing junk",
			content:  "$ORIGIN corp.internal.\n_acme-challenge.api 60 IN TXT \"dns01-token-123\" extra\n",
			expected: "dns01-token-123",
			want:     false,
		},
		{
			name:     "unquoted TXT with trailing junk",
			content:  "$ORIGIN corp.internal.\n_acme-challenge.api 60 IN TXT dns01-token-123 extra\n",
			expected: "dns01-token-123",
			want:     false,
		},
		{
			name:     "TXT token in non-TXT RDATA",
			content:  "$ORIGIN corp.internal.\n_acme-challenge.api 60 IN CAA 0 TXT dns01-token-123\n",
			expected: "dns01-token-123",
			want:     false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := exportContainsTXTValue(tt.content, "corp.internal.", "_acme-challenge.api", tt.expected); got != tt.want {
				t.Fatalf("exportContainsTXTValue() = %t, want %t", got, tt.want)
			}
		})
	}
}

func desiredStateHasValue(state models.ZoneDesiredState, value string) bool {
	for _, recordSet := range state.RecordSets {
		for _, candidate := range recordSet.Values {
			if candidate == value {
				return true
			}
		}
	}
	return false
}

func TestWaitForACMEDNS01PropagationHonorsShortTimeout(t *testing.T) {
	provider := dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.",
		Kind: models.ZoneTypePrimary,
	}})
	srv := &Server{dnsProvider: provider}
	zone := models.Zone{ID: "z1", Name: "corp.internal.", Type: models.ZoneTypePrimary}

	started := time.Now()
	result := srv.waitForACMEDNS01Propagation(
		context.Background(),
		zone,
		"_acme-challenge.api",
		"dns01-token-not-present",
		25*time.Millisecond,
	)
	elapsed := time.Since(started)

	if result.Propagated {
		t.Fatal("missing TXT value must not be reported as propagated")
	}
	if result.FailureCode != "ACME_DNS01_PROPAGATION_NOT_VERIFIED" {
		t.Fatalf("timeout propagation failureCode = %q, want ACME_DNS01_PROPAGATION_NOT_VERIFIED", result.FailureCode)
	}
	if !result.Retryable {
		t.Fatalf("timeout propagation response = %#v, want retryable bounded poll result", result)
	}
	if elapsed > time.Second {
		t.Fatalf("25ms propagation timeout overshot deadline: elapsed=%s", elapsed)
	}
}

func TestACMEDNS01CheckRecordsObservedIntentAfterAuthoritativeProof(t *testing.T) {
	const expected = "RbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	ctx := context.Background()
	st := store.NewSeedStore()
	provider := dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.",
		Kind: models.ZoneTypePrimary,
		Records: []dns.RecordSet{{
			Name:   "_acme-challenge.api",
			Type:   models.RecordTypeTXT,
			TTL:    60,
			Values: []string{expected},
		}},
	}})
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	intent := seedACMEDNS01ObservationPendingIntent(t, st, "_acme-challenge.api.corp.internal.", expected)

	providerOnly := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/check", bytes.NewBufferString(`{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","expected_value":"`+expected+`","timeout_seconds":1}`))
	providerOnly.Header.Set("Idempotency-Key", "dns01-observed-provider-only")
	authorize(providerOnly, token)
	providerOnlyRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(providerOnlyRec, providerOnly)
	if providerOnlyRec.Code != http.StatusOK {
		t.Fatalf("provider-only check status=%d body=%s", providerOnlyRec.Code, providerOnlyRec.Body.String())
	}
	var providerOnlyEnvelope struct {
		Data acmeDNS01CheckResponse `json:"data"`
	}
	if err := json.Unmarshal(providerOnlyRec.Body.Bytes(), &providerOnlyEnvelope); err != nil {
		t.Fatalf("decode provider-only check: %v", err)
	}
	if providerOnlyEnvelope.Data.Propagated ||
		providerOnlyEnvelope.Data.AuthoritativeObserved ||
		!providerOnlyEnvelope.Data.Retryable ||
		providerOnlyEnvelope.Data.FailureCode != "ACME_DNS01_PROPAGATION_NOT_VERIFIED" ||
		!providerOnlyEnvelope.Data.Evidence.ProviderExportObserved ||
		providerOnlyEnvelope.Data.Evidence.AuthoritativeDNSQueryConfigured ||
		providerOnlyEnvelope.Data.Evidence.AuthoritativeDNSQueryObserved ||
		providerOnlyEnvelope.Data.Evidence.RetainedAgentIntentObserved {
		t.Fatalf("provider-only check response = %#v, want provider evidence without authoritative propagation", providerOnlyEnvelope.Data)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained.Status != store.ACMEDNS01ChallengeIntentObservationPending || retained.ObservedAt != "" {
		t.Fatalf("provider-only check changed intent = %#v err=%v, want observation_pending", retained, err)
	}

	srv.acmeDNS01AuthoritativeServer = "auth.corp.internal."
	srv.acmeDNS01AuthoritativePort = 5353
	srv.acmeDNS01AuthoritativeProtocol = "tcp"
	srv.acmeDNS01AuthoritativeTimeout = 750 * time.Millisecond
	srv.acmeDNS01Probe = func(_ context.Context, probe dnsprobe.Probe) dnsprobe.Result {
		if probe.QueryName != "_acme-challenge.api.corp.internal." || len(probe.ExpectedAnswers) != 1 || probe.ExpectedAnswers[0] != expected {
			t.Fatalf("authoritative probe = %#v", probe)
		}
		return dnsprobe.Result{Status: "passed", RCode: "NOERROR"}
	}
	authoritative := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/check", bytes.NewBufferString(`{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","expected_value":"`+expected+`","timeout_seconds":1}`))
	authoritative.Header.Set("Idempotency-Key", "dns01-observed-authoritative")
	authorize(authoritative, token)
	authoritativeRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(authoritativeRec, authoritative)
	if authoritativeRec.Code != http.StatusOK {
		t.Fatalf("authoritative check status=%d body=%s", authoritativeRec.Code, authoritativeRec.Body.String())
	}
	var envelope struct {
		Data acmeDNS01CheckResponse `json:"data"`
	}
	if err := json.Unmarshal(authoritativeRec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode authoritative check: %v", err)
	}
	if !envelope.Data.Propagated || !envelope.Data.AuthoritativeObserved || envelope.Data.Retryable ||
		envelope.Data.FailureCode != "" ||
		!envelope.Data.Evidence.AuthoritativeDNSQueryObserved ||
		!envelope.Data.Evidence.RetainedAgentIntentObserved {
		t.Fatalf("authoritative check response = %#v, want propagated independent proof", envelope.Data)
	}
	observed, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || observed.Status != store.ACMEDNS01ChallengeIntentObserved ||
		observed.AgentAcknowledgedAt == "" || observed.ObservationPendingAt == "" || observed.ObservedAt == "" {
		t.Fatalf("observed intent = %#v err=%v, want durable authoritative observation proof", observed, err)
	}
	auditJSON := fmt.Sprintf("%#v", st.AuditEvents())
	if strings.Contains(auditJSON, expected) || strings.Contains(authoritativeRec.Body.String(), expected) {
		t.Fatalf("ACME DNS-01 raw value leaked into check response or audit")
	}
	if !strings.Contains(auditJSON, "acme_dns01.intent.observed") {
		t.Fatalf("observed intent audit missing: %s", auditJSON)
	}

	authoritativeReplay := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/check", bytes.NewBufferString(`{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","expected_value":"`+expected+`","timeout_seconds":1}`))
	authoritativeReplay.Header.Set("Idempotency-Key", "dns01-observed-authoritative-replay")
	authorize(authoritativeReplay, token)
	authoritativeReplayRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(authoritativeReplayRec, authoritativeReplay)
	if authoritativeReplayRec.Code != http.StatusOK {
		t.Fatalf("authoritative replay check status=%d body=%s", authoritativeReplayRec.Code, authoritativeReplayRec.Body.String())
	}
	var replayEnvelope struct {
		Data acmeDNS01CheckResponse `json:"data"`
	}
	if err := json.Unmarshal(authoritativeReplayRec.Body.Bytes(), &replayEnvelope); err != nil {
		t.Fatalf("decode authoritative replay check: %v", err)
	}
	if !replayEnvelope.Data.Propagated || !replayEnvelope.Data.AuthoritativeObserved || replayEnvelope.Data.Retryable ||
		replayEnvelope.Data.FailureCode != "" ||
		!replayEnvelope.Data.Evidence.AuthoritativeDNSQueryObserved ||
		!replayEnvelope.Data.Evidence.RetainedAgentIntentObserved {
		t.Fatalf("authoritative replay check response = %#v, want retained observed Agent proof", replayEnvelope.Data)
	}
	if strings.Contains(authoritativeReplayRec.Body.String(), expected) {
		t.Fatalf("ACME DNS-01 raw value leaked into replay check response")
	}
}

func TestACMEDNS01CheckRequiresRetainedAgentIntentBeforePropagated(t *testing.T) {
	const expected = "QbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	st := store.NewSeedStore()
	provider := dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.",
		Kind: models.ZoneTypePrimary,
		Records: []dns.RecordSet{{
			Name:   "_acme-challenge.api",
			Type:   models.RecordTypeTXT,
			TTL:    60,
			Values: []string{expected},
		}},
	}})
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	manager, err := secrets.New(secrets.Config{
		Mode: secrets.ModeDevAuto, KeyFile: filepath.Join(dir, "secrets.key"),
		KeyID: "acme-dns01-check-intent-key", DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create secrets manager: %v", err)
	}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{
		RequireAgentZoneDeliveryFences: true,
		EnableAgentZoneRecordSets:      true,
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		SecretsManager:                 manager,
		ACMEDNS01AuthoritativeServer:   "auth.corp.internal.",
		ACMEDNS01AuthoritativePort:     5353,
		ACMEDNS01AuthoritativeProtocol: "tcp",
		ACMEDNS01AuthoritativeTimeout:  750 * time.Millisecond,
	})
	srv.acmeDNS01Probe = func(_ context.Context, probe dnsprobe.Probe) dnsprobe.Result {
		if probe.QueryName != "_acme-challenge.api.corp.internal." ||
			probe.QueryType != "TXT" ||
			len(probe.ExpectedAnswers) != 1 ||
			probe.ExpectedAnswers[0] != expected {
			t.Fatalf("authoritative probe = %#v", probe)
		}
		return dnsprobe.Result{Status: "passed", RCode: "NOERROR", Answers: []string{expected}}
	}
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/check", bytes.NewBufferString(`{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","expected_value":"`+expected+`","timeout_seconds":1}`))
	req.Header.Set("Idempotency-Key", "dns01-missing-agent-intent")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("check status=%d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data acmeDNS01CheckResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode check response: %v", err)
	}
	if envelope.Data.Propagated ||
		!envelope.Data.AuthoritativeObserved ||
		envelope.Data.Retryable ||
		envelope.Data.FailureCode != "ACME_DNS01_INTENT_NOT_OBSERVED" ||
		!envelope.Data.Evidence.ProviderExportObserved ||
		!envelope.Data.Evidence.AuthoritativeDNSQueryObserved ||
		envelope.Data.Evidence.RetainedAgentIntentObserved {
		t.Fatalf("check response = %#v, want authoritative evidence without propagated success until Agent intent is retained", envelope.Data)
	}
	auditJSON := fmt.Sprintf("%#v", st.AuditEvents())
	if strings.Contains(auditJSON, expected) || strings.Contains(rec.Body.String(), expected) {
		t.Fatalf("ACME DNS-01 raw value leaked into check response or audit")
	}
	if !strings.Contains(auditJSON, "ACME_DNS01_INTENT_NOT_OBSERVED") {
		t.Fatalf("missing intent audit failure code: %s", auditJSON)
	}
	if strings.Contains(auditJSON, "acme_dns01.intent.observed") {
		t.Fatalf("missing intent check must not record observed transition: %s", auditJSON)
	}
}

func TestACMEDNS01CheckRetryableAuthoritativeMissKeepsIntentObservationPending(t *testing.T) {
	const expected = "SbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	ctx := context.Background()
	st := store.NewSeedStore()
	provider := dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.",
		Kind: models.ZoneTypePrimary,
		Records: []dns.RecordSet{{
			Name:   "_acme-challenge.api",
			Type:   models.RecordTypeTXT,
			TTL:    60,
			Values: []string{expected},
		}},
	}})
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{
		ACMEDNS01AuthoritativeServer:   "auth.corp.internal.",
		ACMEDNS01AuthoritativePort:     5353,
		ACMEDNS01AuthoritativeProtocol: "tcp",
		ACMEDNS01AuthoritativeTimeout:  750 * time.Millisecond,
	})
	srv.acmeDNS01Probe = func(_ context.Context, probe dnsprobe.Probe) dnsprobe.Result {
		if probe.QueryName != "_acme-challenge.api.corp.internal." {
			t.Fatalf("authoritative probe query = %#v", probe)
		}
		return dnsprobe.Result{Status: "failed", RCode: "NOERROR", Message: "missing expected answer"}
	}
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	intent := seedACMEDNS01ObservationPendingIntent(t, st, "_acme-challenge.api.corp.internal.", expected)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/check", bytes.NewBufferString(`{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","expected_value":"`+expected+`","timeout_seconds":1}`))
	req.Header.Set("Idempotency-Key", "dns01-retryable-authoritative-miss")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("retryable check status=%d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data acmeDNS01CheckResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode retryable check: %v", err)
	}
	if envelope.Data.Propagated || envelope.Data.AuthoritativeObserved || !envelope.Data.Retryable ||
		envelope.Data.FailureCode != "ACME_DNS01_PROPAGATION_NOT_VERIFIED" {
		t.Fatalf("retryable check response = %#v, want pending propagation", envelope.Data)
	}
	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || retained.Status != store.ACMEDNS01ChallengeIntentObservationPending ||
		retained.ObservedAt != "" || retained.FailureCode != "" {
		t.Fatalf("retryable authoritative check failure changed retained intent = %#v err=%v, want observation_pending", retained, err)
	}
	if strings.Contains(fmt.Sprintf("%#v", st.AuditEvents()), "acme_dns01.intent.expired") {
		t.Fatalf("retryable authoritative check must not record expired intent audit: %#v", st.AuditEvents())
	}
}

func TestACMEDNS01CheckRecordsExpiredIntentAfterPropagationFailure(t *testing.T) {
	const expected = "TbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	ctx := context.Background()
	st := store.NewSeedStore()
	provider := dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.",
		Kind: models.ZoneTypePrimary,
	}})
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{ACMEDNS01RequireAuthoritative: true})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	intent := seedACMEDNS01ObservationPendingIntent(t, st, "_acme-challenge.api.corp.internal.", expected)
	setSeedACMEDNS01IntentExpiresAt(t, st, intent.ID, time.Now().UTC().Add(-time.Minute))

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/check", bytes.NewBufferString(`{"zone":"corp.internal.","challenge_fqdn":"_acme-challenge.api.corp.internal.","expected_value":"`+expected+`","timeout_seconds":1}`))
	req.Header.Set("Idempotency-Key", "dns01-expired-authoritative-missing")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expired check status=%d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data acmeDNS01CheckResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode expired check: %v", err)
	}
	if envelope.Data.Propagated || envelope.Data.Retryable ||
		envelope.Data.FailureCode != "ACME_DNS01_INTENT_EXPIRED" {
		t.Fatalf("expired check response = %#v, want terminal expired failure", envelope.Data)
	}
	expired, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || expired.Status != store.ACMEDNS01ChallengeIntentExpired ||
		expired.FailureCode != "ACME_DNS01_INTENT_EXPIRED" || expired.FailureReason == "" ||
		expired.AgentAcknowledgedAt == "" || expired.ObservationPendingAt == "" || expired.ObservedAt != "" {
		t.Fatalf("expired intent = %#v err=%v, want failed check to record expired state", expired, err)
	}
	auditJSON := fmt.Sprintf("%#v", st.AuditEvents())
	if strings.Contains(auditJSON, expected) || strings.Contains(rec.Body.String(), expected) {
		t.Fatalf("ACME DNS-01 raw value leaked into expired check response or audit")
	}
	if !strings.Contains(auditJSON, "acme_dns01.intent.expired") ||
		!strings.Contains(auditJSON, "ACME_DNS01_INTENT_EXPIRED") {
		t.Fatalf("expired intent audit missing: %s", auditJSON)
	}
}

func TestWaitForACMEDNS01PropagationRequiresConfiguredAuthoritativeProbe(t *testing.T) {
	const expected = "JbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	provider := dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.",
		Kind: models.ZoneTypePrimary,
		Records: []dns.RecordSet{{
			Name:   "_acme-challenge.api",
			Type:   models.RecordTypeTXT,
			TTL:    60,
			Values: []string{expected},
		}},
	}})
	srv := newTestServerWithSlice7Config(store.NewSeedStore(), provider, ServerConfig{
		ACMEDNS01AuthoritativeServer:   "auth.corp.internal.",
		ACMEDNS01AuthoritativePort:     5353,
		ACMEDNS01AuthoritativeProtocol: "tcp",
		ACMEDNS01AuthoritativeTimeout:  750 * time.Millisecond,
	})
	var observed dnsprobe.Probe
	srv.acmeDNS01Probe = func(_ context.Context, probe dnsprobe.Probe) dnsprobe.Result {
		observed = probe
		return dnsprobe.Result{
			Status:  "failed",
			RCode:   "NOERROR",
			Message: "missing expected answers: " + expected,
		}
	}

	failed := srv.waitForACMEDNS01Propagation(
		context.Background(),
		models.Zone{Name: "corp.internal.", Type: models.ZoneTypePrimary},
		"_acme-challenge.api",
		expected,
		25*time.Millisecond,
	)
	if failed.Propagated {
		t.Fatal("provider export alone must not satisfy a configured authoritative probe")
	}
	if failed.FailureCode != "ACME_DNS01_PROPAGATION_NOT_VERIFIED" {
		t.Fatalf("failed authoritative check failureCode = %q, want ACME_DNS01_PROPAGATION_NOT_VERIFIED", failed.FailureCode)
	}
	if !failed.Retryable {
		t.Fatalf("failed authoritative check response = %#v, want retryable bounded poll result", failed)
	}
	failedEvidence := acmeDNS01CheckEvidenceMap(t, failed)
	if failedEvidence["source"] != "manager-dns-provider-export-and-authoritative-query" ||
		failedEvidence["mode"] != "provider-export-plus-authoritative-query" ||
		failedEvidence["freshness"] != "request-time" ||
		failedEvidence["providerExportObserved"] != true ||
		failedEvidence["authoritativeDNSQueryConfigured"] != true ||
		failedEvidence["authoritativeDNSQueryRequired"] != true ||
		failedEvidence["authoritativeDNSQueryObserved"] != false {
		t.Fatalf("failed authoritative check evidence = %#v, want provider observed but authoritative unverified", failedEvidence)
	}
	if observed.Server != "auth.corp.internal." || observed.Port != 5353 || observed.Protocol != "tcp" || observed.QueryType != "TXT" {
		t.Fatalf("authoritative probe configuration = %#v", observed)
	}
	if observed.QueryName != "_acme-challenge.api.corp.internal." || len(observed.ExpectedAnswers) != 1 || observed.ExpectedAnswers[0] != expected {
		t.Fatalf("authoritative probe query = %#v", observed)
	}
	for _, diagnostic := range failed.Diagnostics {
		if strings.Contains(diagnostic, expected) {
			t.Fatalf("probe diagnostic leaked challenge value: %q", diagnostic)
		}
	}

	srv.acmeDNS01Probe = func(_ context.Context, probe dnsprobe.Probe) dnsprobe.Result {
		if probe.QueryName != "_acme-challenge.api.corp.internal." {
			t.Fatalf("probe query name = %q", probe.QueryName)
		}
		return dnsprobe.Result{Status: "passed", RCode: "NOERROR"}
	}
	passed := srv.waitForACMEDNS01Propagation(
		context.Background(),
		models.Zone{Name: "corp.internal.", Type: models.ZoneTypePrimary},
		"_acme-challenge.api",
		expected,
		25*time.Millisecond,
	)
	if !passed.Propagated {
		t.Fatalf("configured authoritative probe should complete propagation check: %#v", passed)
	}
	if passed.Retryable {
		t.Fatalf("passed authoritative check response = %#v, want non-retryable observed result", passed)
	}
	passedEvidence := acmeDNS01CheckEvidenceMap(t, passed)
	if passedEvidence["providerExportObserved"] != true ||
		passedEvidence["authoritativeDNSQueryConfigured"] != true ||
		passedEvidence["authoritativeDNSQueryRequired"] != true ||
		passedEvidence["authoritativeDNSQueryObserved"] != true ||
		passedEvidence["freshness"] != "request-time" {
		t.Fatalf("passed authoritative check evidence = %#v, want provider and authoritative observations", passedEvidence)
	}
	if !strings.Contains(strings.Join(passed.Diagnostics, " "), "independent authoritative DNS query verified") {
		t.Fatalf("success diagnostics did not record independent verification: %#v", passed.Diagnostics)
	}
}

func TestWaitForACMEDNS01PropagationRejectsInvalidAuthoritativeServer(t *testing.T) {
	const expected = "MdCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	tests := []struct {
		name   string
		server string
	}{
		{name: "uri", server: "udp://auth.corp.internal."},
		{name: "padded", server: " auth.corp.internal."},
		{name: "unspecified ipv4", server: "0.0.0.0"},
		{name: "unspecified ipv6", server: "::"},
		{name: "mapped unspecified ipv4", server: "::ffff:0.0.0.0"},
		{name: "multicast ipv4", server: "224.0.0.1"},
		{name: "multicast ipv6", server: "ff02::1"},
		{name: "mapped multicast ipv4", server: "::ffff:224.0.0.1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider := dns.NewMockProvider([]dns.Zone{{
				Name: "corp.internal.",
				Kind: models.ZoneTypePrimary,
				Records: []dns.RecordSet{{
					Name:   "_acme-challenge.api",
					Type:   models.RecordTypeTXT,
					TTL:    60,
					Values: []string{expected},
				}},
			}})
			srv := newTestServerWithSlice7Config(store.NewSeedStore(), provider, ServerConfig{
				ACMEDNS01AuthoritativeServer:   tt.server,
				ACMEDNS01AuthoritativePort:     53,
				ACMEDNS01AuthoritativeProtocol: "udp",
				ACMEDNS01AuthoritativeTimeout:  25 * time.Millisecond,
			})
			srv.acmeDNS01Probe = func(_ context.Context, probe dnsprobe.Probe) dnsprobe.Result {
				t.Fatalf("invalid authoritative server should fail before DNS probe execution: %#v", probe)
				return dnsprobe.Result{}
			}

			result := srv.waitForACMEDNS01Propagation(
				context.Background(),
				models.Zone{Name: "corp.internal.", Type: models.ZoneTypePrimary},
				"_acme-challenge.api",
				expected,
				25*time.Millisecond,
			)
			if result.Propagated {
				t.Fatalf("invalid authoritative server was accepted: %#v", result)
			}
			if result.Attempts != 0 {
				t.Fatalf("invalid authoritative server attempted provider/probe work: %#v", result)
			}
			evidence := acmeDNS01CheckEvidenceMap(t, result)
			if evidence["source"] != "manager-runtime-configuration" ||
				evidence["mode"] != "authoritative-query-invalid-configuration" ||
				evidence["freshness"] != "request-time" ||
				evidence["providerExportObserved"] != false ||
				evidence["authoritativeDNSQueryConfigured"] != true ||
				evidence["authoritativeDNSQueryRequired"] != true ||
				evidence["authoritativeDNSQueryObserved"] != false {
				t.Fatalf("invalid authoritative config evidence = %#v", evidence)
			}
			if !strings.Contains(strings.Join(result.Diagnostics, " "), "unsupported authoritative DNS-01 query server") {
				t.Fatalf("invalid server did not produce authoritative-probe failure: %#v", result.Diagnostics)
			}
		})
	}
}

func TestWaitForACMEDNS01PropagationRejectsInvalidAuthoritativeProtocol(t *testing.T) {
	const expected = "LbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	for _, protocol := range []string{"tls", "UDP", " udp "} {
		t.Run(protocol, func(t *testing.T) {
			provider := dns.NewMockProvider([]dns.Zone{{
				Name: "corp.internal.",
				Kind: models.ZoneTypePrimary,
				Records: []dns.RecordSet{{
					Name:   "_acme-challenge.api",
					Type:   models.RecordTypeTXT,
					TTL:    60,
					Values: []string{expected},
				}},
			}})
			srv := newTestServerWithSlice7Config(store.NewSeedStore(), provider, ServerConfig{
				ACMEDNS01AuthoritativeServer:   "127.0.0.1",
				ACMEDNS01AuthoritativePort:     53,
				ACMEDNS01AuthoritativeProtocol: protocol,
				ACMEDNS01AuthoritativeTimeout:  25 * time.Millisecond,
			})
			srv.acmeDNS01Probe = func(_ context.Context, probe dnsprobe.Probe) dnsprobe.Result {
				t.Fatalf("invalid authoritative protocol should fail before DNS probe execution: %#v", probe)
				return dnsprobe.Result{}
			}

			result := srv.waitForACMEDNS01Propagation(
				context.Background(),
				models.Zone{Name: "corp.internal.", Type: models.ZoneTypePrimary},
				"_acme-challenge.api",
				expected,
				25*time.Millisecond,
			)
			if result.Propagated {
				t.Fatalf("invalid authoritative probe protocol was accepted: %#v", result)
			}
			if result.Attempts != 0 {
				t.Fatalf("invalid authoritative probe protocol attempted provider/probe work: %#v", result)
			}
			evidence := acmeDNS01CheckEvidenceMap(t, result)
			if evidence["source"] != "manager-runtime-configuration" ||
				evidence["mode"] != "authoritative-query-invalid-configuration" ||
				evidence["freshness"] != "request-time" ||
				evidence["providerExportObserved"] != false ||
				evidence["authoritativeDNSQueryConfigured"] != true ||
				evidence["authoritativeDNSQueryRequired"] != true ||
				evidence["authoritativeDNSQueryObserved"] != false {
				t.Fatalf("invalid authoritative config evidence = %#v", evidence)
			}
			if !strings.Contains(strings.Join(result.Diagnostics, " "), "unsupported authoritative DNS-01 query protocol") {
				t.Fatalf("invalid protocol did not produce authoritative-probe failure: %#v", result.Diagnostics)
			}
		})
	}
}

func TestWaitForACMEDNS01PropagationRejectsInvalidAuthoritativeTransportBounds(t *testing.T) {
	const expected = "MbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	for _, tc := range []struct {
		name    string
		port    int
		timeout time.Duration
		want    string
	}{
		{name: "negative-port", port: -53, timeout: 25 * time.Millisecond, want: "unsupported authoritative DNS-01 query port"},
		{name: "negative-timeout", port: 53, timeout: -25 * time.Millisecond, want: "unsupported authoritative DNS-01 query timeout"},
		{name: "oversized-timeout", port: 53, timeout: 61 * time.Second, want: "unsupported authoritative DNS-01 query timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := dns.NewMockProvider([]dns.Zone{{
				Name: "corp.internal.",
				Kind: models.ZoneTypePrimary,
				Records: []dns.RecordSet{{
					Name:   "_acme-challenge.api",
					Type:   models.RecordTypeTXT,
					TTL:    60,
					Values: []string{expected},
				}},
			}})
			srv := newTestServerWithSlice7Config(store.NewSeedStore(), provider, ServerConfig{
				ACMEDNS01AuthoritativeServer:   "127.0.0.1",
				ACMEDNS01AuthoritativePort:     tc.port,
				ACMEDNS01AuthoritativeProtocol: "udp",
				ACMEDNS01AuthoritativeTimeout:  tc.timeout,
			})
			srv.acmeDNS01Probe = func(_ context.Context, probe dnsprobe.Probe) dnsprobe.Result {
				t.Fatalf("invalid authoritative transport should fail before DNS probe execution: %#v", probe)
				return dnsprobe.Result{}
			}

			result := srv.waitForACMEDNS01Propagation(
				context.Background(),
				models.Zone{Name: "corp.internal.", Type: models.ZoneTypePrimary},
				"_acme-challenge.api",
				expected,
				25*time.Millisecond,
			)
			if result.Propagated || result.Attempts != 0 {
				t.Fatalf("invalid authoritative transport was accepted: %#v", result)
			}
			evidence := acmeDNS01CheckEvidenceMap(t, result)
			if evidence["source"] != "manager-runtime-configuration" ||
				evidence["mode"] != "authoritative-query-invalid-configuration" ||
				evidence["freshness"] != "request-time" ||
				evidence["providerExportObserved"] != false ||
				evidence["authoritativeDNSQueryConfigured"] != true ||
				evidence["authoritativeDNSQueryRequired"] != true ||
				evidence["authoritativeDNSQueryObserved"] != false {
				t.Fatalf("invalid authoritative transport evidence = %#v", evidence)
			}
			if !strings.Contains(strings.Join(result.Diagnostics, " "), tc.want) {
				t.Fatalf("invalid transport diagnostics = %#v, want %q", result.Diagnostics, tc.want)
			}
		})
	}
}

func TestWaitForACMEDNS01PropagationFailsClosedWhenAuthoritativeObservationIsRequired(t *testing.T) {
	srv := newTestServerWithSlice7Config(store.NewSeedStore(), dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary,
	}}), ServerConfig{ACMEDNS01RequireAuthoritative: true})
	result := srv.waitForACMEDNS01Propagation(
		context.Background(),
		models.Zone{Name: "corp.internal.", Type: models.ZoneTypePrimary},
		"_acme-challenge.api",
		"KbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE",
		25*time.Millisecond,
	)
	if result.Propagated || result.Attempts != 0 {
		t.Fatalf("required authoritative observation was bypassed: %#v", result)
	}
	evidence := acmeDNS01CheckEvidenceMap(t, result)
	if evidence["source"] != "manager-runtime-configuration" ||
		evidence["mode"] != "authoritative-query-required-unconfigured" ||
		evidence["freshness"] != "request-time" ||
		evidence["providerExportObserved"] != false ||
		evidence["authoritativeDNSQueryConfigured"] != false ||
		evidence["authoritativeDNSQueryRequired"] != true ||
		evidence["authoritativeDNSQueryObserved"] != false {
		t.Fatalf("required authoritative check evidence = %#v, want fail-closed configuration evidence", evidence)
	}
	if !strings.Contains(strings.Join(result.Diagnostics, " "), "required but not configured") {
		t.Fatalf("missing fail-closed diagnostic: %#v", result.Diagnostics)
	}
}

func TestWaitForACMEDNS01PropagationTreatsWhitespaceAuthoritativeServerAsUnconfigured(t *testing.T) {
	srv := newTestServerWithSlice7Config(store.NewSeedStore(), dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary,
	}}), ServerConfig{
		ACMEDNS01RequireAuthoritative: true,
		ACMEDNS01AuthoritativeServer:  "   ",
	})
	srv.acmeDNS01Probe = func(_ context.Context, probe dnsprobe.Probe) dnsprobe.Result {
		t.Fatalf("whitespace authoritative server should fail as unconfigured before DNS probe execution: %#v", probe)
		return dnsprobe.Result{}
	}
	result := srv.waitForACMEDNS01Propagation(
		context.Background(),
		models.Zone{Name: "corp.internal.", Type: models.ZoneTypePrimary},
		"_acme-challenge.api",
		"NbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE",
		25*time.Millisecond,
	)
	if result.Propagated || result.Attempts != 0 {
		t.Fatalf("required whitespace authoritative observation was bypassed: %#v", result)
	}
	evidence := acmeDNS01CheckEvidenceMap(t, result)
	if evidence["source"] != "manager-runtime-configuration" ||
		evidence["mode"] != "authoritative-query-required-unconfigured" ||
		evidence["freshness"] != "request-time" ||
		evidence["providerExportObserved"] != false ||
		evidence["authoritativeDNSQueryConfigured"] != false ||
		evidence["authoritativeDNSQueryRequired"] != true ||
		evidence["authoritativeDNSQueryObserved"] != false {
		t.Fatalf("whitespace authoritative check evidence = %#v, want unconfigured configuration evidence", evidence)
	}
	diagnostics := strings.Join(result.Diagnostics, " ")
	if !strings.Contains(diagnostics, "required but not configured") || strings.Contains(diagnostics, "unsupported") {
		t.Fatalf("whitespace authoritative diagnostic = %#v, want required-but-unconfigured", result.Diagnostics)
	}
}

func acmeDNS01CheckEvidenceMap(t *testing.T, response acmeDNS01CheckResponse) map[string]any {
	t.Helper()
	data, err := json.Marshal(response)
	if err != nil {
		t.Fatalf("marshal check response: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("decode check response: %v", err)
	}
	evidence, ok := decoded["evidence"].(map[string]any)
	if !ok {
		t.Fatalf("check response evidence = %#v, want object", decoded["evidence"])
	}
	return evidence
}

func TestACMEDNS01CleanupStaleRemovesOnlyStaleAutomationOwnedChallenges(t *testing.T) {
	st := store.NewSeedStore()
	provider := dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.",
		Kind: models.ZoneTypePrimary,
		Records: []dns.RecordSet{{
			Name:   "_acme-challenge.stale",
			Type:   models.RecordTypeTXT,
			TTL:    60,
			Values: []string{"DbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"},
		}},
	}})
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	ctx := context.Background()
	old := time.Now().UTC().Add(-2 * time.Hour)

	stale, err := st.CreateACMEDNS01Record(ctx, "z1", store.RecordCreate{
		Name:   "_acme-challenge.stale",
		Type:   models.RecordTypeTXT,
		TTL:    60,
		Value:  "DbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE",
		Status: models.RecordStatusActive,
		Owner:  acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_acme_stale", ObjectType: "record", Result: "success"})
	if err != nil {
		t.Fatalf("CreateACMEDNS01Record stale returned error: %v", err)
	}
	setSeedRecordLastChanged(t, st, stale.ID, old)

	fresh, err := st.CreateACMEDNS01Record(ctx, "z1", store.RecordCreate{
		Name:   "_acme-challenge.fresh",
		Type:   models.RecordTypeTXT,
		TTL:    60,
		Value:  "RbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE",
		Status: models.RecordStatusActive,
		Owner:  acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_acme_fresh", ObjectType: "record", Result: "success"})
	if err != nil {
		t.Fatalf("CreateACMEDNS01Record fresh returned error: %v", err)
	}

	manual, err := st.CreateRecord(ctx, "z1", store.RecordCreate{
		Name:   "_acme-challenge.manual",
		Type:   models.RecordTypeTXT,
		TTL:    60,
		Value:  "manual-preserved-value",
		Status: models.RecordStatusActive,
		Owner:  "manual",
	}, audit.Event{EventType: "test", Action: "test.seed_manual_acme", ObjectType: "record", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRecord manual returned error: %v", err)
	}
	setSeedRecordLastChanged(t, st, manual.ID, old)

	paddedOwner, err := st.CreateRecord(ctx, "z1", store.RecordCreate{
		Name:   "_acme-challenge.padded-owner",
		Type:   models.RecordTypeTXT,
		TTL:    60,
		Value:  "TbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE",
		Status: models.RecordStatusActive,
		Owner:  " " + acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_padded_owner_acme", ObjectType: "record", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRecord padded owner returned error: %v", err)
	}
	setSeedRecordLastChanged(t, st, paddedOwner.ID, old)

	caseFoldedOwner, err := st.CreateRecord(ctx, "z1", store.RecordCreate{
		Name:   "_acme-challenge.case-owner",
		Type:   models.RecordTypeTXT,
		TTL:    60,
		Value:  "UbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE",
		Status: models.RecordStatusActive,
		Owner:  strings.ToUpper(acmeDNS01Owner),
	}, audit.Event{EventType: "test", Action: "test.seed_case_owner_acme", ObjectType: "record", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRecord case owner returned error: %v", err)
	}
	setSeedRecordLastChanged(t, st, caseFoldedOwner.ID, old)

	normal, err := st.CreateRecord(ctx, "z1", store.RecordCreate{
		Name:   "normal-txt",
		Type:   models.RecordTypeTXT,
		TTL:    60,
		Value:  "normal-txt-value",
		Status: models.RecordStatusActive,
		Owner:  acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_normal_txt", ObjectType: "record", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRecord normal TXT returned error: %v", err)
	}
	setSeedRecordLastChanged(t, st, normal.ID, old)

	nonTXT, err := st.CreateRecord(ctx, "z1", store.RecordCreate{
		Name:   "_acme-challenge.non-txt",
		Type:   models.RecordTypeA,
		TTL:    60,
		Value:  "10.20.30.40",
		Status: models.RecordStatusActive,
		Owner:  acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_non_txt", ObjectType: "record", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRecord non-TXT returned error: %v", err)
	}
	setSeedRecordLastChanged(t, st, nonTXT.ID, old)

	multiStale, err := st.CreateACMEDNS01Record(ctx, "z1", store.RecordCreate{
		Name:   "_acme-challenge.multi",
		Type:   models.RecordTypeTXT,
		TTL:    60,
		Value:  "NbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE",
		Status: models.RecordStatusActive,
		Owner:  acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_multi_stale", ObjectType: "record", Result: "success"})
	if err != nil {
		t.Fatalf("CreateACMEDNS01Record multi stale returned error: %v", err)
	}
	setSeedRecordLastChanged(t, st, multiStale.ID, old)

	multiFresh, err := st.CreateACMEDNS01Record(ctx, "z1", store.RecordCreate{
		Name:   "_acme-challenge.multi",
		Type:   models.RecordTypeTXT,
		TTL:    60,
		Value:  "SbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE",
		Status: models.RecordStatusActive,
		Owner:  acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_multi_fresh", ObjectType: "record", Result: "success"})
	if err != nil {
		t.Fatalf("CreateACMEDNS01Record multi fresh returned error: %v", err)
	}

	multiManual, err := st.CreateRecord(ctx, "z1", store.RecordCreate{
		Name:   "_acme-challenge.multi",
		Type:   models.RecordTypeTXT,
		TTL:    60,
		Value:  "multi-manual-value",
		Status: models.RecordStatusActive,
		Owner:  "manual",
	}, audit.Event{EventType: "test", Action: "test.seed_multi_manual", ObjectType: "record", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRecord multi manual returned error: %v", err)
	}
	setSeedRecordLastChanged(t, st, multiManual.ID, old)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup-stale", bytes.NewBufferString(`{"zone":"corp.internal.","older_than_seconds":300}`))
	req.Header.Set("Idempotency-Key", "dns01-stale-cleanup")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("cleanup-stale status=%d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data acmeDNS01CleanupStaleResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode cleanup-stale: %v", err)
	}
	if envelope.Data.CleanedRecords != 2 {
		t.Fatalf("expected 2 stale records cleaned, got %#v", envelope.Data)
	}
	if envelope.Data.Retryable {
		t.Fatalf("cleanup-stale response = %#v, want non-retryable direct cleanup result", envelope.Data)
	}
	if envelope.Data.Evidence.Source != "manager-store-and-provider-readback" ||
		envelope.Data.Evidence.Mode != "manager-provider-compatibility" ||
		envelope.Data.Evidence.Freshness != "request-time" ||
		!envelope.Data.Evidence.ProviderReadbackObserved ||
		envelope.Data.Evidence.IndependentAuthoritativeObserved ||
		envelope.Data.Evidence.HexDNSCertificateRole != "acme-dns01-txt-proof-only" ||
		envelope.Data.Evidence.CertificateLifecycleOwner != "hexshield-or-site-pki" ||
		envelope.Data.Evidence.ObservedSOASerial <= 0 {
		t.Fatalf("cleanup-stale evidence = %#v, want request-time provider-readback evidence without independent authoritative proof", envelope.Data.Evidence)
	}

	assertRecordInactive(t, st, stale.ID)
	assertRecordInactive(t, st, multiStale.ID)
	for _, id := range []string{fresh.ID, manual.ID, paddedOwner.ID, caseFoldedOwner.ID, normal.ID, nonTXT.ID, multiFresh.ID, multiManual.ID} {
		assertRecordActive(t, st, id)
	}

	for _, challenge := range []string{"_acme-challenge.stale.corp.internal.", "_acme-challenge.multi.corp.internal."} {
		assertACMEDNS01AuditMetadata(t, st.AuditEvents(), "acme_dns01.cleanup_stale", challenge)
	}
	auditBytes, err := json.Marshal(acmeDNS01AuditEvents(st.AuditEvents()))
	if err != nil {
		t.Fatalf("marshal ACME audit events: %v", err)
	}
	auditJSON := string(auditBytes)
	for _, raw := range []string{"DbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE", "NbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"} {
		if strings.Contains(auditJSON, raw) {
			t.Fatal("cleanup-stale ACME audit leaked raw value")
		}
	}
	if strings.Contains(auditJSON, "Authorization") || strings.Contains(auditJSON, token) {
		t.Fatal("cleanup-stale ACME audit leaked authorization metadata or raw token")
	}
}

func TestACMEDNS01CleanupStaleNoopReportsStoreOnlyEvidence(t *testing.T) {
	st := store.NewSeedStore()
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary}})}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup-stale", bytes.NewBufferString(`{"zone":"corp.internal.","older_than_seconds":300}`))
	req.Header.Set("Idempotency-Key", "dns01-stale-cleanup-noop")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("cleanup-stale noop status=%d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data acmeDNS01CleanupStaleResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode cleanup-stale noop: %v", err)
	}
	if envelope.Data.CleanedRecords != 0 || len(envelope.Data.RecordIDs) != 0 {
		t.Fatalf("cleanup-stale noop cleaned records unexpectedly: %#v", envelope.Data)
	}
	if envelope.Data.Retryable {
		t.Fatalf("cleanup-stale noop response = %#v, want non-retryable no-op result", envelope.Data)
	}
	if envelope.Data.Evidence.Source != "manager-store" ||
		envelope.Data.Evidence.Mode != "manager-retained-state" ||
		envelope.Data.Evidence.Freshness != "request-time" ||
		envelope.Data.Evidence.ProviderReadbackObserved ||
		envelope.Data.Evidence.ObservedSOASerial != 0 ||
		envelope.Data.Evidence.IndependentAuthoritativeObserved ||
		envelope.Data.Evidence.HexDNSCertificateRole != "acme-dns01-txt-proof-only" ||
		envelope.Data.Evidence.CertificateLifecycleOwner != "hexshield-or-site-pki" {
		t.Fatalf("cleanup-stale noop evidence = %#v, want request-time store-only evidence", envelope.Data.Evidence)
	}
	if upsertCalls, deleteCalls := provider.mutationCalls(); upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("cleanup-stale noop reached provider mutation: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
}

func TestACMEDNS01CleanupStaleDisabledRecordReconcilesProvider(t *testing.T) {
	const rawValue = "WbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	st := store.NewSeedStore()
	base := dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.",
		Kind: models.ZoneTypePrimary,
		Records: []dns.RecordSet{{
			Name:   "_acme-challenge.disabled",
			Type:   models.RecordTypeTXT,
			TTL:    60,
			Values: []string{rawValue},
		}},
	}})
	provider := &acmeCountingProvider{Provider: base}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	record, err := st.CreateACMEDNS01Record(context.Background(), "z1", store.RecordCreate{
		Name:   "_acme-challenge.disabled",
		Type:   models.RecordTypeTXT,
		TTL:    60,
		Value:  rawValue,
		Status: models.RecordStatusActive,
		Owner:  acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_stale_disabled_acme", ObjectType: "record", Result: "success"})
	if err != nil {
		t.Fatalf("CreateACMEDNS01Record returned error: %v", err)
	}
	if _, err := st.SoftDeleteACMEDNS01Record(context.Background(), record.ID, audit.Event{EventType: "test", Action: "test.disable_stale_acme", ObjectType: "record", Result: "success"}); err != nil {
		t.Fatalf("SoftDeleteACMEDNS01Record returned error: %v", err)
	}
	setSeedRecordLastChanged(t, st, record.ID, time.Now().UTC().Add(-2*time.Hour))

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup-stale", bytes.NewBufferString(`{"zone":"corp.internal.","older_than_seconds":300}`))
	req.Header.Set("Idempotency-Key", "dns01-stale-disabled")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("cleanup-stale disabled status=%d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data acmeDNS01CleanupStaleResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode cleanup-stale disabled: %v", err)
	}
	if envelope.Data.CleanedRecords != 1 || !reflect.DeepEqual(envelope.Data.RecordIDs, []string{record.ID}) {
		t.Fatalf("cleanup-stale disabled response = %#v, want one reconciled record", envelope.Data)
	}
	if envelope.Data.Evidence.Source != "manager-store-and-provider-readback" ||
		!envelope.Data.Evidence.ProviderReadbackObserved ||
		envelope.Data.Evidence.ObservedSOASerial <= 0 {
		t.Fatalf("cleanup-stale disabled evidence = %#v, want provider readback evidence", envelope.Data.Evidence)
	}
	if upsertCalls, deleteCalls := provider.mutationCalls(); upsertCalls != 0 || deleteCalls != 1 {
		t.Fatalf("cleanup-stale disabled provider mutations upsert=%d delete=%d, want 0/1", upsertCalls, deleteCalls)
	}
	assertRecordInactive(t, st, record.ID)
	if got := providerTXTValues(t, base, "corp.internal.", "_acme-challenge.disabled"); len(got) != 0 {
		t.Fatalf("cleanup-stale disabled left stale provider value: %#v", got)
	}
	if !hasAuditEventWithCode(st.AuditEvents(), "acme_dns01.cleanup_stale.idempotent", "success", "") {
		t.Fatalf("cleanup-stale disabled did not emit idempotent success audit: %#v", st.AuditEvents())
	}
}

func TestACMEDNS01CleanupStaleRejectsMalformedAutomationStateBeforeProviderMutation(t *testing.T) {
	st := store.NewSeedStore()
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.",
		Kind: models.ZoneTypePrimary,
		Records: []dns.RecordSet{{
			Name:   "_acme-challenge.stale",
			Type:   models.RecordTypeTXT,
			TTL:    60,
			Values: []string{"VbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"},
		}},
	}})}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	ctx := context.Background()
	old := time.Now().UTC().Add(-2 * time.Hour)

	validStale, err := st.CreateACMEDNS01Record(ctx, "z1", store.RecordCreate{
		Name:   "_acme-challenge.stale",
		Type:   models.RecordTypeTXT,
		TTL:    60,
		Value:  "VbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE",
		Status: models.RecordStatusActive,
		Owner:  acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_valid_stale_acme", ObjectType: "record", Result: "success"})
	if err != nil {
		t.Fatalf("CreateACMEDNS01Record valid stale returned error: %v", err)
	}
	setSeedRecordLastChanged(t, st, validStale.ID, old)

	malformed, err := st.CreateRecord(ctx, "z1", store.RecordCreate{
		Name:   "_acme-challenge.malformed",
		Type:   models.RecordTypeTXT,
		TTL:    60,
		Value:  "not-an-acme-dns01-digest",
		Status: models.RecordStatusActive,
		Owner:  acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_malformed_acme", ObjectType: "record", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRecord malformed returned error: %v", err)
	}
	setSeedRecordLastChanged(t, st, malformed.ID, old)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup-stale", bytes.NewBufferString(`{"zone":"corp.internal.","older_than_seconds":300}`))
	req.Header.Set("Idempotency-Key", "dns01-stale-malformed")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != "ACME_DNS01_MALFORMED_AUTOMATION_RECORD" {
		t.Fatalf("cleanup-stale malformed status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	assertRecordActive(t, st, validStale.ID)
	assertRecordActive(t, st, malformed.ID)
	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("malformed retained ACME state reached provider: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
	assertACMEDNS01AuditMetadata(t, st.AuditEvents(), "acme_dns01.cleanup_stale.failed", "_acme-challenge.malformed.corp.internal.")
}

func TestACMEDNS01CleanupStaleRejectsPendingAutomationStateBeforeProviderMutation(t *testing.T) {
	st := store.NewSeedStore()
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.",
		Kind: models.ZoneTypePrimary,
		Records: []dns.RecordSet{{
			Name:   "_acme-challenge.pending",
			Type:   models.RecordTypeTXT,
			TTL:    60,
			Values: []string{"PbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"},
		}},
	}})}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	ctx := context.Background()
	old := time.Now().UTC().Add(-2 * time.Hour)

	pending, err := st.CreateACMEDNS01Record(ctx, "z1", store.RecordCreate{
		Name:   "_acme-challenge.pending",
		Type:   models.RecordTypeTXT,
		TTL:    60,
		Value:  "PbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE",
		Status: models.RecordStatusPending,
		Owner:  acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_pending_acme", ObjectType: "record", Result: "success"})
	if err != nil {
		t.Fatalf("CreateACMEDNS01Record pending returned error: %v", err)
	}
	setSeedRecordLastChanged(t, st, pending.ID, old)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup-stale", bytes.NewBufferString(`{"zone":"corp.internal.","older_than_seconds":300}`))
	req.Header.Set("Idempotency-Key", "dns01-stale-pending")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != "ACME_DNS01_MALFORMED_AUTOMATION_RECORD" {
		t.Fatalf("cleanup-stale pending status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	retained, err := st.GetRecord(ctx, pending.ID)
	if err != nil || retained.Status != models.RecordStatusPending {
		t.Fatalf("pending ACME state changed: record=%#v err=%v", retained, err)
	}
	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("pending retained ACME state reached provider: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
	assertACMEDNS01AuditMetadata(t, st.AuditEvents(), "acme_dns01.cleanup_stale.failed", "_acme-challenge.pending.corp.internal.")
}

func TestACMEDNS01CleanupStaleIgnoresDisabledAutomationRecord(t *testing.T) {
	st := store.NewSeedStore()
	const rawValue = "VbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	base := dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary,
		Records: []dns.RecordSet{{
			Name: "_acme-challenge.disabled", Type: models.RecordTypeTXT, TTL: 60,
			Values: []string{rawValue},
		}},
	}})
	provider := &acmeCountingProvider{Provider: base}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")
	ctx := context.Background()
	old := time.Now().UTC().Add(-2 * time.Hour)

	record, err := st.CreateACMEDNS01Record(ctx, "z1", store.RecordCreate{
		Name:   "_acme-challenge.disabled",
		Type:   models.RecordTypeTXT,
		TTL:    60,
		Value:  rawValue,
		Status: models.RecordStatusActive,
		Owner:  acmeDNS01Owner,
	}, audit.Event{EventType: "test", Action: "test.seed_disabled_acme", ObjectType: "record", Result: "success"})
	if err != nil {
		t.Fatalf("CreateACMEDNS01Record active returned error: %v", err)
	}
	if _, err := st.SoftDeleteACMEDNS01Record(ctx, record.ID, audit.Event{EventType: "test", Action: "test.disable_acme", ObjectType: "record", Result: "success"}); err != nil {
		t.Fatalf("SoftDeleteACMEDNS01Record returned error: %v", err)
	}
	setSeedRecordLastChanged(t, st, record.ID, old)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup-stale", bytes.NewBufferString(`{"zone":"corp.internal.","older_than_seconds":300}`))
	req.Header.Set("Idempotency-Key", "dns01-stale-disabled")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("cleanup-stale disabled status=%d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data acmeDNS01CleanupStaleResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode cleanup-stale disabled response: %v", err)
	}
	if envelope.Data.CleanedRecords != 1 || !reflect.DeepEqual(envelope.Data.RecordIDs, []string{record.ID}) ||
		!envelope.Data.Evidence.ProviderReadbackObserved || envelope.Data.Evidence.ObservedSOASerial <= 0 {
		t.Fatalf("cleanup-stale disabled response = %#v, want provider-readback cleanup evidence", envelope.Data)
	}
	assertRecordInactive(t, st, record.ID)
	if upsertCalls, deleteCalls := provider.mutationCalls(); upsertCalls != 0 || deleteCalls != 1 {
		t.Fatalf("disabled retained ACME state provider mutations upsert=%d delete=%d, want 0/1", upsertCalls, deleteCalls)
	}
	if got := providerTXTValues(t, base, "corp.internal.", "_acme-challenge.disabled"); len(got) != 0 {
		t.Fatalf("cleanup-stale disabled left stale provider value: %#v", got)
	}
	if hasAuditEventWithCode(st.AuditEvents(), "acme_dns01.cleanup_stale.failed", "failure", "ACME_DNS01_MALFORMED_AUTOMATION_RECORD") {
		t.Fatalf("disabled cleanup-stale emitted malformed-state audit: %#v", st.AuditEvents())
	}
}

func TestACMEDNS01CleanupStaleRejectsUnauthorizedZoneAndUnsafeThreshold(t *testing.T) {
	st := store.NewSeedStore()
	if _, err := st.CreateZone(context.Background(), store.ZoneCreate{
		Name:       "services.internal.",
		Type:       models.ZoneTypePrimary,
		Status:     models.ZoneStatusActive,
		DefaultTTL: 300,
		Owner:      "test",
	}, audit.Event{EventType: "test", Action: "zone.create", ObjectType: "zone", Result: "success"}); err != nil {
		t.Fatalf("CreateZone services.internal returned error: %v", err)
	}
	provider := &acmeCountingProvider{Provider: dns.NewMockProvider([]dns.Zone{
		{Name: "corp.internal.", Kind: models.ZoneTypePrimary},
		{Name: "services.internal.", Kind: models.ZoneTypePrimary},
	})}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
	token := addScopedACMEDNS01Token(t, st, "corp.internal.")

	unauthorized := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup-stale", bytes.NewBufferString(`{"zone":"services.internal.","older_than_seconds":300}`))
	unauthorized.Header.Set("Idempotency-Key", "dns01-stale-unauthorized")
	authorize(unauthorized, token)
	unauthorizedRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unauthorizedRec, unauthorized)
	if unauthorizedRec.Code != http.StatusForbidden {
		t.Fatalf("unauthorized cleanup-stale got %d body=%s", unauthorizedRec.Code, unauthorizedRec.Body.String())
	}
	paddedZone := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup-stale", bytes.NewBufferString(`{"zone":" corp.internal.","older_than_seconds":300}`))
	paddedZone.Header.Set("Idempotency-Key", "dns01-stale-padded-zone")
	authorize(paddedZone, token)
	paddedZoneRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(paddedZoneRec, paddedZone)
	if paddedZoneRec.Code != http.StatusBadRequest {
		t.Fatalf("padded-zone cleanup-stale got %d body=%s", paddedZoneRec.Code, paddedZoneRec.Body.String())
	}

	for _, tc := range []struct {
		name             string
		olderThanSeconds int
	}{
		{name: "negative", olderThanSeconds: -1},
		{name: "zero", olderThanSeconds: 0},
		{name: "below minimum", olderThanSeconds: 299},
		{name: "above maximum", olderThanSeconds: acmeDNS01MaxStaleAge + 1},
	} {
		body := fmt.Sprintf(`{"zone":"corp.internal.","older_than_seconds":%d}`, tc.olderThanSeconds)
		unsafeThreshold := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/acme-dns01/cleanup-stale", bytes.NewBufferString(body))
		unsafeThreshold.Header.Set("Idempotency-Key", "dns01-stale-unsafe-threshold-"+strings.ReplaceAll(tc.name, " ", "-"))
		authorize(unsafeThreshold, token)
		unsafeRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(unsafeRec, unsafeThreshold)
		if unsafeRec.Code != http.StatusBadRequest {
			t.Fatalf("%s: unsafe cleanup-stale threshold got %d body=%s", tc.name, unsafeRec.Code, unsafeRec.Body.String())
		}
		if !strings.Contains(unsafeRec.Body.String(), `"code":"ACME_DNS01_STALE_THRESHOLD_INVALID"`) {
			t.Fatalf("%s: expected ACME_DNS01_STALE_THRESHOLD_INVALID body=%s", tc.name, unsafeRec.Body.String())
		}
	}
	upsertCalls, deleteCalls := provider.mutationCalls()
	if upsertCalls != 0 || deleteCalls != 0 {
		t.Fatalf("unsafe cleanup-stale thresholds reached provider: upsert=%d delete=%d", upsertCalls, deleteCalls)
	}
}

func addScopedACMEDNS01Token(t *testing.T, st *store.SeedStore, zoneName string) string {
	t.Helper()
	hash, algorithm, err := auth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("HashPassword returned error: %v", err)
	}
	user, err := st.CreateUser(context.Background(), store.UserCreate{
		Username:          "securecomm-acme",
		DisplayName:       "SecureComm ACME",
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
	zone, err := validation.NormalizeZoneName(zoneName)
	if err != nil {
		t.Fatalf("NormalizeZoneName returned error: %v", err)
	}
	_, err = st.CreateAPIToken(context.Background(), store.APITokenCreate{
		TokenHash:   tokenHash,
		TokenPrefix: prefix,
		DisplayName: "securecomm_acme_dns01_writer",
		OwnerUserID: user.ID,
		Scopes: []string{
			string(rbac.PermissionDNS01Read),
			string(rbac.PermissionDNS01Present),
			string(rbac.PermissionDNS01Cleanup),
			string(rbac.PermissionDNS01Check),
			"dns01:zone:" + zone.Name,
		},
		ExpiresAt: ptrTime(time.Now().UTC().Add(time.Hour)),
	}, audit.Event{EventType: "test", Action: "test.token", ObjectType: "api_token", Result: "success"})
	if err != nil {
		t.Fatalf("CreateAPIToken returned error: %v", err)
	}
	return rawToken
}

func stringSliceContainsAny(values []any, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func stringSliceHas(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

type failingUpsertProvider struct {
	*dns.MockProvider
	err error
}

func (p failingUpsertProvider) UpsertRecordSet(ctx context.Context, zoneName string, recordSet dns.RecordSet, opts dns.ApplyOptions) (dns.ApplyResult, error) {
	return dns.ApplyResult{}, p.err
}

type failingDeleteProvider struct {
	*dns.MockProvider
	err error
}

func (p failingDeleteProvider) DeleteRecordSet(ctx context.Context, zoneName string, name string, recordType models.RecordType, opts dns.ApplyOptions) (dns.ApplyResult, error) {
	return dns.ApplyResult{}, p.err
}

func assertACMEDNS01AuditMetadata(t *testing.T, events []audit.Event, action string, challengeFQDN string) {
	t.Helper()
	for _, event := range events {
		if event.Action != action || event.EventType != "acme_dns01.action" {
			continue
		}
		metadata, ok := event.AfterValue.(map[string]any)
		if !ok {
			t.Fatalf("ACME audit %s AfterValue type = %T", action, event.AfterValue)
		}
		if got := metadata["challenge_fqdn"]; got != challengeFQDN {
			continue
		}
		if got := metadata["integration"]; got != "acme-dns01" {
			t.Fatalf("ACME audit %s integration=%v", action, got)
		}
		if got := metadata["value"]; got != "[redacted:dns01-challenge]" {
			t.Fatalf("ACME audit %s value field was not redacted: %#v", action, got)
		}
		if _, ok := metadata["actorType"]; !ok {
			t.Fatalf("ACME audit %s missing actorType metadata: %#v", action, metadata)
		}
		return
	}
	t.Fatalf("missing ACME DNS-01 audit action %s for %s; events=%#v", action, challengeFQDN, events)
}

func assertACMEDNS01AuditAutomationOwned(t *testing.T, events []audit.Event, action string, challengeFQDN string, want bool) {
	t.Helper()
	for _, event := range events {
		if event.Action != action || event.EventType != "acme_dns01.action" {
			continue
		}
		metadata, ok := event.AfterValue.(map[string]any)
		if !ok {
			t.Fatalf("ACME audit %s AfterValue type = %T", action, event.AfterValue)
		}
		if got := metadata["challenge_fqdn"]; got != challengeFQDN {
			continue
		}
		if got, _ := metadata["automationOwned"].(bool); got != want {
			t.Fatalf("ACME audit %s automationOwned=%t, want %t metadata=%#v", action, got, want, metadata)
		}
		return
	}
	t.Fatalf("missing ACME DNS-01 audit action %s for %s; events=%#v", action, challengeFQDN, events)
}

func acmeDNS01AuditEvents(events []audit.Event) []audit.Event {
	out := []audit.Event{}
	for _, event := range events {
		if event.EventType == "acme_dns01.action" {
			out = append(out, event)
		}
	}
	return out
}

func providerTXTValues(t *testing.T, provider dns.Provider, zoneName string, recordName string) []string {
	t.Helper()
	zone, err := provider.ReadZone(context.Background(), zoneName)
	if err != nil {
		t.Fatalf("provider ReadZone returned error: %v", err)
	}
	values := []string{}
	for _, recordSet := range zone.Records {
		if dns.RecordSetKey(recordSet.Name, recordSet.Type) == dns.RecordSetKey(recordName, models.RecordTypeTXT) {
			values = append(values, recordSet.Values...)
		}
	}
	return values
}

func providerTXTTTL(t *testing.T, provider dns.Provider, zoneName string, recordName string) int {
	t.Helper()
	zone, err := provider.ReadZone(context.Background(), zoneName)
	if err != nil {
		t.Fatalf("provider ReadZone returned error: %v", err)
	}
	for _, recordSet := range zone.Records {
		if dns.RecordSetKey(recordSet.Name, recordSet.Type) == dns.RecordSetKey(recordName, models.RecordTypeTXT) {
			return recordSet.TTL
		}
	}
	t.Fatalf("provider TXT record %s not found in %#v", recordName, zone.Records)
	return 0
}

func acmeRecordByValue(t *testing.T, st *store.SeedStore, value string) models.DNSRecord {
	t.Helper()
	records, err := st.SearchRecords(context.Background(), store.RecordSearchFilter{ZoneID: "z1", Type: models.RecordTypeTXT})
	if err != nil {
		t.Fatalf("SearchRecords returned error: %v", err)
	}
	for _, record := range records {
		if record.Name == "_acme-challenge.api" && record.Value == value {
			return record
		}
	}
	t.Fatalf("ACME record value %q not found in %#v", value, records)
	return models.DNSRecord{}
}

func assertRecordActive(t *testing.T, st *store.SeedStore, id string) {
	t.Helper()
	record, err := st.GetRecord(context.Background(), id)
	if err != nil {
		t.Fatalf("expected record %s active: %v", id, err)
	}
	if record.Status == models.RecordStatusDisabled {
		t.Fatalf("expected record %s active, got status %s", id, record.Status)
	}
}

func assertRecordInactive(t *testing.T, st *store.SeedStore, id string) {
	t.Helper()
	record, err := st.GetRecord(context.Background(), id)
	if errors.Is(err, store.ErrNotFound) {
		return
	}
	if err != nil {
		t.Fatalf("expected record %s inactive: %v", id, err)
	}
	if record.Status != models.RecordStatusDisabled {
		t.Fatalf("expected record %s disabled, got status %s", id, record.Status)
	}
}

func desiredNodeZoneRecordSet(t *testing.T, zone models.NodeDesiredStateZone, name string, recordType models.RecordType) models.ZoneDesiredRecordSet {
	t.Helper()
	for _, recordSet := range zone.RecordSets {
		if recordSet.Name == name && recordSet.Type == recordType {
			return recordSet
		}
	}
	t.Fatalf("node desired-state zone record set %s|%s not found in %#v", name, recordType, zone.RecordSets)
	return models.ZoneDesiredRecordSet{}
}

func desiredNodeZoneSOASerialNumber(t *testing.T, zone models.NodeDesiredStateZone) json.Number {
	t.Helper()
	for _, recordSet := range zone.RecordSets {
		if recordSet.Type != models.RecordTypeSOA {
			continue
		}
		if len(recordSet.Values) != 1 {
			t.Fatalf("desired-state SOA RRset = %#v, want one value", recordSet)
		}
		fields := strings.Fields(recordSet.Values[0])
		if len(fields) < 3 || fields[2] == "" {
			t.Fatalf("desired-state SOA value %q does not expose a serial", recordSet.Values[0])
		}
		return json.Number(fields[2])
	}
	t.Fatalf("desired-state zone %s has no SOA RRset: %#v", zone.ZoneName, zone.RecordSets)
	return json.Number("0")
}

func setSeedACMEDNS01IntentObserved(t *testing.T, st *store.SeedStore, id string, deliveryID string, generation int64) {
	t.Helper()
	now := time.Now().UTC()
	intents := reflect.ValueOf(st).Elem().FieldByName("acmeDNS01ChallengeIntents")
	for index := 0; index < intents.Len(); index++ {
		intent := intents.Index(index)
		if intent.FieldByName("ID").String() != id {
			continue
		}
		base := now.Add(-4 * time.Millisecond)
		if presentRequestedAt := intent.FieldByName("PresentRequestedAt").String(); presentRequestedAt != "" {
			parsed, err := time.Parse(time.RFC3339Nano, presentRequestedAt)
			if err == nil && !base.After(parsed) {
				base = parsed.Add(time.Millisecond)
			}
		}
		agentAcknowledgedAt := base.Format(time.RFC3339Nano)
		observationPendingAt := base.Add(time.Millisecond).Format(time.RFC3339Nano)
		observedAt := base.Add(2 * time.Millisecond).Format(time.RFC3339Nano)
		updatedAt := base.Add(3 * time.Millisecond)
		if updatedAt.Before(now) {
			updatedAt = now
		}
		setReflectField(t, intent.FieldByName("Status"), store.ACMEDNS01ChallengeIntentObserved)
		setReflectField(t, intent.FieldByName("DesiredGeneration"), generation)
		setReflectField(t, intent.FieldByName("DeliveryID"), deliveryID)
		setReflectField(t, intent.FieldByName("AgentAcknowledgedAt"), agentAcknowledgedAt)
		setReflectField(t, intent.FieldByName("ObservationPendingAt"), observationPendingAt)
		setReflectField(t, intent.FieldByName("ObservedAt"), observedAt)
		setReflectField(t, intent.FieldByName("UpdatedAt"), updatedAt.Format(time.RFC3339Nano))
		return
	}
	t.Fatalf("ACME DNS-01 intent %s not found", id)
}

func setSeedACMEDNS01IntentID(t *testing.T, st *store.SeedStore, id string, retainedID string) {
	t.Helper()
	intents := reflect.ValueOf(st).Elem().FieldByName("acmeDNS01ChallengeIntents")
	for index := 0; index < intents.Len(); index++ {
		intent := intents.Index(index)
		if intent.FieldByName("ID").String() != id {
			continue
		}
		setReflectField(t, intent.FieldByName("ID"), retainedID)
		setReflectField(t, intent.FieldByName("UpdatedAt"), time.Now().UTC().Format(time.RFC3339Nano))
		return
	}
	t.Fatalf("ACME DNS-01 intent %s not found", id)
}

func setSeedACMEDNS01IntentPublicationState(t *testing.T, st *store.SeedStore, id string, status store.ACMEDNS01ChallengeIntentStatus, deliveryID string, generation int64) {
	t.Helper()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	intents := reflect.ValueOf(st).Elem().FieldByName("acmeDNS01ChallengeIntents")
	for index := 0; index < intents.Len(); index++ {
		intent := intents.Index(index)
		if intent.FieldByName("ID").String() != id {
			continue
		}
		setReflectField(t, intent.FieldByName("Status"), status)
		setReflectField(t, intent.FieldByName("DesiredGeneration"), generation)
		setReflectField(t, intent.FieldByName("DeliveryID"), deliveryID)
		if status == store.ACMEDNS01ChallengeIntentAgentAcknowledged {
			setReflectField(t, intent.FieldByName("AgentAcknowledgedAt"), now)
		}
		setReflectField(t, intent.FieldByName("UpdatedAt"), now)
		return
	}
	t.Fatalf("ACME DNS-01 intent %s not found", id)
}

func setSeedACMEDNS01IntentRequestedFutureProof(t *testing.T, st *store.SeedStore, id string, deliveryID string, generation int64) {
	t.Helper()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	intents := reflect.ValueOf(st).Elem().FieldByName("acmeDNS01ChallengeIntents")
	for index := 0; index < intents.Len(); index++ {
		intent := intents.Index(index)
		if intent.FieldByName("ID").String() != id {
			continue
		}
		setReflectField(t, intent.FieldByName("Status"), store.ACMEDNS01ChallengeIntentRequested)
		setReflectField(t, intent.FieldByName("DesiredGeneration"), generation)
		setReflectField(t, intent.FieldByName("DeliveryID"), deliveryID)
		setReflectField(t, intent.FieldByName("AgentAcknowledgedAt"), now)
		setReflectField(t, intent.FieldByName("UpdatedAt"), now)
		return
	}
	t.Fatalf("ACME DNS-01 intent %s not found", id)
}

func setSeedACMEDNS01IntentPresentRequestedAt(t *testing.T, st *store.SeedStore, id string, presentRequestedAt time.Time) {
	t.Helper()
	setSeedACMEDNS01IntentPresentRequestedAtRaw(t, st, id, presentRequestedAt.UTC().Format(time.RFC3339Nano))
}

func setSeedACMEDNS01IntentPresentRequestedAtRaw(t *testing.T, st *store.SeedStore, id string, presentRequestedAt string) {
	t.Helper()
	intents := reflect.ValueOf(st).Elem().FieldByName("acmeDNS01ChallengeIntents")
	for index := 0; index < intents.Len(); index++ {
		intent := intents.Index(index)
		if intent.FieldByName("ID").String() != id {
			continue
		}
		if parsedPresent, err := time.Parse(time.RFC3339Nano, presentRequestedAt); err == nil {
			if parsedCreated, err := time.Parse(time.RFC3339Nano, intent.FieldByName("CreatedAt").String()); err != nil || parsedCreated.After(parsedPresent) {
				setReflectField(t, intent.FieldByName("CreatedAt"), parsedPresent.UTC().Format(time.RFC3339Nano))
			}
		}
		setReflectField(t, intent.FieldByName("PresentRequestedAt"), presentRequestedAt)
		setReflectField(t, intent.FieldByName("UpdatedAt"), time.Now().UTC().Format(time.RFC3339Nano))
		return
	}
	t.Fatalf("ACME DNS-01 intent %s not found", id)
}

func setSeedACMEDNS01IntentCleanupDesired(t *testing.T, st *store.SeedStore, id string, deliveryID string, cleanupGeneration int64) {
	t.Helper()
	now := time.Now().UTC()
	intents := reflect.ValueOf(st).Elem().FieldByName("acmeDNS01ChallengeIntents")
	for index := 0; index < intents.Len(); index++ {
		intent := intents.Index(index)
		if intent.FieldByName("ID").String() != id {
			continue
		}
		desiredGeneration := intent.FieldByName("DesiredGeneration").Int()
		if desiredGeneration <= 0 {
			desiredGeneration = 1
		}
		cleanupRequestedAt := now
		if retainedCleanupRequestedAt := intent.FieldByName("CleanupRequestedAt").String(); retainedCleanupRequestedAt != "" {
			parsed, err := time.Parse(time.RFC3339Nano, retainedCleanupRequestedAt)
			if err == nil {
				cleanupRequestedAt = parsed
			}
		}
		presentRequestedAt := now
		if retainedPresentRequestedAt := intent.FieldByName("PresentRequestedAt").String(); retainedPresentRequestedAt != "" {
			parsed, err := time.Parse(time.RFC3339Nano, retainedPresentRequestedAt)
			if err == nil {
				presentRequestedAt = parsed
			}
		}
		agentAcknowledgedAt := cleanupRequestedAt.Add(-3 * time.Millisecond)
		if !agentAcknowledgedAt.After(presentRequestedAt) {
			agentAcknowledgedAt = presentRequestedAt.Add(time.Millisecond)
		}
		observationPendingAt := agentAcknowledgedAt.Add(time.Millisecond)
		observedAt := observationPendingAt.Add(time.Millisecond)
		if cleanupRequestedAt.Before(observedAt) {
			cleanupRequestedAt = observedAt.Add(time.Millisecond)
		}
		updatedAt := now
		if !updatedAt.After(cleanupRequestedAt) {
			updatedAt = cleanupRequestedAt.Add(time.Millisecond)
		}
		setReflectField(t, intent.FieldByName("Status"), store.ACMEDNS01ChallengeIntentCleanupDesired)
		setReflectField(t, intent.FieldByName("DesiredGeneration"), desiredGeneration)
		setReflectField(t, intent.FieldByName("DeliveryID"), deliveryID)
		setReflectField(t, intent.FieldByName("AgentAcknowledgedAt"), agentAcknowledgedAt.UTC().Format(time.RFC3339Nano))
		setReflectField(t, intent.FieldByName("ObservationPendingAt"), observationPendingAt.UTC().Format(time.RFC3339Nano))
		setReflectField(t, intent.FieldByName("ObservedAt"), observedAt.UTC().Format(time.RFC3339Nano))
		setReflectField(t, intent.FieldByName("CleanupRequestedAt"), cleanupRequestedAt.UTC().Format(time.RFC3339Nano))
		setReflectField(t, intent.FieldByName("CleanupGeneration"), cleanupGeneration)
		setReflectField(t, intent.FieldByName("UpdatedAt"), updatedAt.UTC().Format(time.RFC3339Nano))
		return
	}
	t.Fatalf("ACME DNS-01 intent %s not found", id)
}

func setSeedACMEDNS01IntentCleanupRequestedFutureProof(t *testing.T, st *store.SeedStore, id string, cleanupGeneration int64) {
	t.Helper()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	intents := reflect.ValueOf(st).Elem().FieldByName("acmeDNS01ChallengeIntents")
	for index := 0; index < intents.Len(); index++ {
		intent := intents.Index(index)
		if intent.FieldByName("ID").String() != id {
			continue
		}
		setReflectField(t, intent.FieldByName("Status"), store.ACMEDNS01ChallengeIntentCleanupRequested)
		setReflectField(t, intent.FieldByName("CleanupGeneration"), cleanupGeneration)
		setReflectField(t, intent.FieldByName("UpdatedAt"), now)
		return
	}
	t.Fatalf("ACME DNS-01 intent %s not found", id)
}

func setSeedACMEDNS01IntentCleanupDelivered(t *testing.T, st *store.SeedStore, id string, deliveryID string, cleanupGeneration int64) {
	t.Helper()
	now := time.Now().UTC()
	intents := reflect.ValueOf(st).Elem().FieldByName("acmeDNS01ChallengeIntents")
	for index := 0; index < intents.Len(); index++ {
		intent := intents.Index(index)
		if intent.FieldByName("ID").String() != id {
			continue
		}
		desiredGeneration := intent.FieldByName("DesiredGeneration").Int()
		if desiredGeneration <= 0 {
			desiredGeneration = 1
		}
		createdAt := now.Add(-7 * time.Millisecond)
		presentRequestedAt := now.Add(-6 * time.Millisecond)
		agentAcknowledgedAt := now.Add(-5 * time.Millisecond)
		observationPendingAt := now.Add(-4 * time.Millisecond)
		observedAt := now.Add(-3 * time.Millisecond)
		cleanupRequestedAt := now.Add(-2 * time.Millisecond)
		updatedAt := now.Add(-time.Millisecond)
		setReflectField(t, intent.FieldByName("Status"), store.ACMEDNS01ChallengeIntentCleanupDelivered)
		setReflectField(t, intent.FieldByName("CreatedAt"), createdAt.UTC().Format(time.RFC3339Nano))
		setReflectField(t, intent.FieldByName("PresentRequestedAt"), presentRequestedAt.UTC().Format(time.RFC3339Nano))
		setReflectField(t, intent.FieldByName("DesiredGeneration"), desiredGeneration)
		setReflectField(t, intent.FieldByName("DeliveryID"), deliveryID)
		setReflectField(t, intent.FieldByName("AgentAcknowledgedAt"), agentAcknowledgedAt.UTC().Format(time.RFC3339Nano))
		setReflectField(t, intent.FieldByName("ObservationPendingAt"), observationPendingAt.UTC().Format(time.RFC3339Nano))
		setReflectField(t, intent.FieldByName("ObservedAt"), observedAt.UTC().Format(time.RFC3339Nano))
		setReflectField(t, intent.FieldByName("CleanupRequestedAt"), cleanupRequestedAt.UTC().Format(time.RFC3339Nano))
		setReflectField(t, intent.FieldByName("CleanupGeneration"), cleanupGeneration)
		setReflectField(t, intent.FieldByName("CleanupDeliveredAt"), updatedAt.UTC().Format(time.RFC3339Nano))
		setReflectField(t, intent.FieldByName("UpdatedAt"), updatedAt.UTC().Format(time.RFC3339Nano))
		seeded, err := st.GetACMEDNS01ChallengeIntent(context.Background(), id)
		if err != nil || !acmeDNS01IntentHasCleanupDeliveryProof(seeded) {
			t.Fatalf("seeded cleanup-delivered intent lacks proof: intent=%#v err=%v", seeded, err)
		}
		return
	}
	t.Fatalf("ACME DNS-01 intent %s not found", id)
}

func setSeedACMEDNS01IntentExpiresAt(t *testing.T, st *store.SeedStore, id string, expiresAt time.Time) {
	t.Helper()
	expiresAt = expiresAt.UTC()
	formatted := expiresAt.Format(time.RFC3339Nano)
	intents := reflect.ValueOf(st).Elem().FieldByName("acmeDNS01ChallengeIntents")
	for index := 0; index < intents.Len(); index++ {
		intent := intents.Index(index)
		if intent.FieldByName("ID").String() != id {
			continue
		}
		presentRequestedAt, err := time.Parse(time.RFC3339Nano, intent.FieldByName("PresentRequestedAt").String())
		if err == nil && !expiresAt.After(presentRequestedAt) {
			presentRequestedAt = expiresAt.Add(-time.Minute)
			setReflectField(t, intent.FieldByName("PresentRequestedAt"), presentRequestedAt.Format(time.RFC3339Nano))
			setReflectField(t, intent.FieldByName("CreatedAt"), presentRequestedAt.Format(time.RFC3339Nano))
		}
		setReflectField(t, intent.FieldByName("ExpiresAt"), formatted)
		setReflectField(t, intent.FieldByName("UpdatedAt"), time.Now().UTC().Format(time.RFC3339Nano))
		return
	}
	t.Fatalf("ACME DNS-01 intent %s not found", id)
}

func setSeedACMEDNS01IntentLifecycleTimestampRaw(t *testing.T, st *store.SeedStore, id string, fieldName string, value string) {
	t.Helper()
	intents := reflect.ValueOf(st).Elem().FieldByName("acmeDNS01ChallengeIntents")
	for index := 0; index < intents.Len(); index++ {
		intent := intents.Index(index)
		if intent.FieldByName("ID").String() != id {
			continue
		}
		field := intent.FieldByName(fieldName)
		if !field.IsValid() || field.Kind() != reflect.String {
			t.Fatalf("ACME DNS-01 intent lifecycle field %s is not a string field", fieldName)
		}
		setReflectField(t, field, value)
		return
	}
	t.Fatalf("ACME DNS-01 intent %s not found", id)
}

func setSeedACMEDNS01IntentValueFingerprint(t *testing.T, st *store.SeedStore, id string, valueFingerprint string) {
	t.Helper()
	intents := reflect.ValueOf(st).Elem().FieldByName("acmeDNS01ChallengeIntents")
	for index := 0; index < intents.Len(); index++ {
		intent := intents.Index(index)
		if intent.FieldByName("ID").String() != id {
			continue
		}
		setReflectField(t, intent.FieldByName("ValueFingerprint"), valueFingerprint)
		setReflectField(t, intent.FieldByName("UpdatedAt"), time.Now().UTC().Format(time.RFC3339Nano))
		return
	}
	t.Fatalf("ACME DNS-01 intent %s not found", id)
}

func setSeedACMEDNS01IntentOwner(t *testing.T, st *store.SeedStore, id string, owner string) {
	t.Helper()
	intents := reflect.ValueOf(st).Elem().FieldByName("acmeDNS01ChallengeIntents")
	for index := 0; index < intents.Len(); index++ {
		intent := intents.Index(index)
		if intent.FieldByName("ID").String() != id {
			continue
		}
		setReflectField(t, intent.FieldByName("Owner"), owner)
		setReflectField(t, intent.FieldByName("UpdatedAt"), time.Now().UTC().Format(time.RFC3339Nano))
		return
	}
	t.Fatalf("ACME DNS-01 intent %s not found", id)
}

func setSeedACMEDNS01IntentRequesterIdentity(t *testing.T, st *store.SeedStore, id string, requesterIdentity string) {
	t.Helper()
	intents := reflect.ValueOf(st).Elem().FieldByName("acmeDNS01ChallengeIntents")
	for index := 0; index < intents.Len(); index++ {
		intent := intents.Index(index)
		if intent.FieldByName("ID").String() != id {
			continue
		}
		setReflectField(t, intent.FieldByName("RequesterIdentity"), requesterIdentity)
		setReflectField(t, intent.FieldByName("UpdatedAt"), time.Now().UTC().Format(time.RFC3339Nano))
		return
	}
	t.Fatalf("ACME DNS-01 intent %s not found", id)
}

func setSeedACMEDNS01IntentIdempotencyKey(t *testing.T, st *store.SeedStore, id string, idempotencyKey string) {
	t.Helper()
	intents := reflect.ValueOf(st).Elem().FieldByName("acmeDNS01ChallengeIntents")
	for index := 0; index < intents.Len(); index++ {
		intent := intents.Index(index)
		if intent.FieldByName("ID").String() != id {
			continue
		}
		setReflectField(t, intent.FieldByName("IdempotencyKey"), idempotencyKey)
		setReflectField(t, intent.FieldByName("UpdatedAt"), time.Now().UTC().Format(time.RFC3339Nano))
		return
	}
	t.Fatalf("ACME DNS-01 intent %s not found", id)
}

func setReflectField(t *testing.T, field reflect.Value, value any) {
	t.Helper()
	reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem().Set(reflect.ValueOf(value))
}

func setSeedRecordLastChanged(t *testing.T, st *store.SeedStore, id string, changedAt time.Time) {
	t.Helper()
	setSeedRecordLastChangedRaw(t, st, id, changedAt.UTC().Format(time.RFC3339Nano))
}

func setSeedRecordLastChangedRaw(t *testing.T, st *store.SeedStore, id string, changedAt string) {
	t.Helper()
	records := reflect.ValueOf(st).Elem().FieldByName("records")
	for i := 0; i < records.Len(); i++ {
		record := records.Index(i)
		if record.FieldByName("ID").String() != id {
			continue
		}
		field := record.FieldByName("LastChanged")
		reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem().SetString(changedAt)
		return
	}
	t.Fatalf("record %s not found", id)
}

func seedACMEDNS01ObservationPendingIntent(t *testing.T, st *store.SeedStore, challengeFQDN string, rawValue string) store.ACMEDNS01ChallengeIntent {
	t.Helper()
	ctx := context.Background()
	nodes, err := st.ListNodes(ctx)
	if err != nil || len(nodes) == 0 {
		t.Fatalf("list seed nodes: nodes=%d error=%v", len(nodes), err)
	}
	nodeID := nodes[0].ID
	deliveryID := "acme-dns01-observed-delivery"
	generation, err := st.AllocateNodeDesiredStateGeneration(ctx, nodeID)
	if err != nil {
		t.Fatalf("allocate desired-state generation: %v", err)
	}
	state, err := st.SetNodeDesiredState(ctx, nodeID, store.NodeDesiredStateSet{
		ConfigVersion:  "acme-dns01-observed-v1",
		Generation:     generation,
		Nonce:          deliveryID,
		IssuedAt:       time.Now().UTC().Format(time.RFC3339Nano),
		ZoneRecordSets: acmeDNS01ObservedTestNodeDesiredStateZone(t, "z1", "corp.internal."),
	}, audit.Event{ActorID: "system", ActorType: "system", Action: "node.desired_state.set", Result: "success"})
	if err != nil {
		t.Fatalf("set desired state: %v", err)
	}
	fingerprint := sha256.Sum256([]byte(rawValue))
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, store.ACMEDNS01ChallengeIntentCreate{
		ZoneID:               "z1",
		ChallengeFQDN:        challengeFQDN,
		ValueFingerprint:     hex.EncodeToString(fingerprint[:]),
		ProtectedValue:       `{"algorithm":"AES-256-GCM","keyId":"acme-key","nonce":"nonce-for-acme-key","ciphertext":"ciphertext-for-acme-key"}`,
		ProtectedValueKeyID:  "acme-key",
		Owner:                acmeDNS01Owner,
		RequesterIdentity:    "securecomm-acme",
		CertificateRequestID: "certreq-20260724-observed",
		TTL:                  60,
		ExpiresAt:            time.Now().UTC().Add(15 * time.Minute),
		IdempotencyKey:       "acme-dns01-observed-intent",
		CorrelationID:        "acme-dns01-observed-correlation",
	}, audit.Event{ActorID: "securecomm-acme", ActorType: "service", Action: "acme_dns01.intent.created", Result: "success"})
	if err != nil {
		t.Fatalf("create ACME intent: %v", err)
	}
	if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, store.ACMEDNS01ChallengeIntentDesiredInput{
		DesiredGeneration: state.Generation,
		DeliveryID:        deliveryID,
	}, audit.Event{ActorID: "securecomm-acme", ActorType: "service", Action: "acme_dns01.intent.desired", Result: "success"}); err != nil {
		t.Fatalf("mark ACME intent desired: %v", err)
	}
	claim, err := st.ClaimNodeDesiredStateDelivery(ctx, nodeID, time.Now().UTC(), time.Second, audit.Event{ActorID: "node-agent-1", ActorType: "node", Action: "node.desired_state.claimed", Result: "success"})
	if err != nil {
		t.Fatalf("claim desired-state delivery: %v", err)
	}
	hash := claim.DesiredState.ZoneRecordSets[0].DesiredZoneHash
	if _, err := st.RecordNodeConfigApply(ctx, nodeID, store.NodeConfigApplyResult{
		DeliveryID: deliveryID, DeliveryClaimToken: claim.ClaimToken,
		ConfigVersion: "acme-dns01-observed-v1", Status: "succeeded",
		Result: map[string]any{"zoneWriter": map[string]any{
			"status": "succeeded",
			"results": []any{map[string]any{
				"zoneId": "z1", "zoneName": "corp.internal.",
				"applied": true, "desiredStateHash": hash, "observedStateHash": hash, "observedSoaSerial": 17,
			}},
		}},
	}, audit.Event{ActorID: "node-agent-1", ActorType: "node", Action: "node.config_apply_result", Result: "success"}); err != nil {
		t.Fatalf("record successful apply: %v", err)
	}
	pending, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || pending.Status != store.ACMEDNS01ChallengeIntentObservationPending {
		t.Fatalf("seeded intent = %#v err=%v, want observation_pending", pending, err)
	}
	return pending
}

func acmeDNS01ObservedTestNodeDesiredStateZone(t *testing.T, zoneID string, zoneName string) []models.NodeDesiredStateZone {
	t.Helper()
	recordSets := []dns.RecordSet{{
		Name: zoneName, Type: models.RecordTypeSOA, TTL: 300,
		Values: []string{"ns1.example.com. hostmaster.example.com. 17 3600 600 86400 300"},
	}}
	desiredRecordSets := make([]models.ZoneDesiredRecordSet, 0, len(recordSets))
	for _, recordSet := range recordSets {
		canonical, err := dns.CanonicalizeRecordSet(recordSet)
		if err != nil {
			t.Fatalf("canonicalize desired record set: %v", err)
		}
		hash, err := dns.CanonicalRecordSetHash(canonical)
		if err != nil {
			t.Fatalf("hash desired record set: %v", err)
		}
		desiredRecordSets = append(desiredRecordSets, models.ZoneDesiredRecordSet{
			Name: recordSet.Name, Type: canonical.Type, TTL: canonical.TTL,
			Values: append([]string(nil), canonical.Values...), RecordSetHash: hash,
		})
	}
	zoneHash, err := dns.CanonicalZoneHash(dns.Zone{Name: zoneName, Records: recordSets})
	if err != nil {
		t.Fatalf("hash desired zone: %v", err)
	}
	return []models.NodeDesiredStateZone{{
		ZoneID: zoneID, ZoneName: dns.CanonicalZoneName(zoneName), ZoneGeneration: 7,
		DesiredZoneHash: zoneHash, RecordSets: desiredRecordSets,
	}}
}

func ptrTime(t time.Time) *time.Time {
	return &t
}
