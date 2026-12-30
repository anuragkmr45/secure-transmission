package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/store"
)

func TestDNSSECEnableUsesZoneFenceAndPersistsOnlyExactReadback(t *testing.T) {
	provider := newDNSSECFenceProvider()
	srv, token, seed := newDNSSECFenceTestServer(t, provider, nil)

	rec := executeDNSSECAction(t, srv, token, "enable", "dnssec-fence-enable-exact")
	if rec.Code != http.StatusOK {
		t.Fatalf("enable status=%d body=%s", rec.Code, rec.Body.String())
	}
	if provider.enableCallCount() != 1 || provider.statusCallCount() != 1 || provider.readZoneCallCount() != 1 {
		t.Fatalf("provider calls enable/status/read=%d/%d/%d, want 1/1/1", provider.enableCallCount(), provider.statusCallCount(), provider.readZoneCallCount())
	}
	policy, err := seed.GetDNSSECPolicy(context.Background(), "z1")
	if err != nil || !policy.Enabled || policy.Status != "enabled" {
		t.Fatalf("persisted policy/error=%#v/%v", policy, err)
	}
	status, err := seed.GetDNSSECZoneStatus(context.Background(), "z1")
	if err != nil || !status.Enabled || !status.Signed || !status.ProviderSupported {
		t.Fatalf("persisted status/error=%#v/%v", status, err)
	}
	if unresolved, err := seed.ListUnresolvedZoneProviderMutations(context.Background(), "z1"); err != nil || len(unresolved) != 0 {
		t.Fatalf("unresolved attempts/error=%#v/%v, want empty", unresolved, err)
	}
	if !hasDNSSECProviderAudit(seed.AuditEvents(), "zone.provider_mutation.started", "success") ||
		!hasDNSSECProviderAudit(seed.AuditEvents(), "zone.provider_mutation.succeeded", "success") {
		t.Fatalf("missing DNSSEC provider-fence audit events: %#v", seed.AuditEvents())
	}
}

func TestDNSSECDisableUsesZoneFenceAndPersistsVerifiedDisabledState(t *testing.T) {
	provider := newDNSSECFenceProvider()
	provider.status.Enabled = false
	provider.status.Signed = false
	srv, token, seed := newDNSSECFenceTestServer(t, provider, nil)
	persistMatchingDNSSECProjection(t, seed, true)

	rec := executeDNSSECAction(t, srv, token, "disable", "dnssec-fence-disable-exact")
	if rec.Code != http.StatusOK {
		t.Fatalf("disable status=%d body=%s", rec.Code, rec.Body.String())
	}
	policy, err := seed.GetDNSSECPolicy(context.Background(), "z1")
	if err != nil || policy.Enabled || policy.Status != "disabled" || policy.ProviderStatus != "disabled" {
		t.Fatalf("persisted disabled policy/error=%#v/%v", policy, err)
	}
	status, err := seed.GetDNSSECZoneStatus(context.Background(), "z1")
	if err != nil || status.Enabled || status.Signed || !status.ProviderSupported || status.ProviderStatus != "disabled" {
		t.Fatalf("persisted disabled status/error=%#v/%v", status, err)
	}
	if unresolved, err := seed.ListUnresolvedZoneProviderMutations(context.Background(), "z1"); err != nil || len(unresolved) != 0 {
		t.Fatalf("unresolved attempts/error=%#v/%v, want empty", unresolved, err)
	}
	if !hasDNSSECProviderAudit(seed.AuditEvents(), "zone.provider_mutation.succeeded", "success") {
		t.Fatalf("missing DNSSEC disable provider-fence success audit: %#v", seed.AuditEvents())
	}
}

func TestDNSSECSuccessfulIdempotencyReplayDoesNotReachProvider(t *testing.T) {
	provider := newDNSSECFenceProvider()
	srv, token, seed := newDNSSECFenceTestServer(t, provider, nil)
	const key = "dnssec-fence-enable-replay"

	first := executeDNSSECAction(t, srv, token, "enable", key)
	if first.Code != http.StatusOK {
		t.Fatalf("first enable status=%d body=%s", first.Code, first.Body.String())
	}
	auditsAfterFirst := len(seed.AuditEvents())
	second := executeDNSSECAction(t, srv, token, "enable", key)
	if second.Code != http.StatusOK {
		t.Fatalf("replayed enable status=%d body=%s", second.Code, second.Body.String())
	}
	if provider.enableCallCount() != 1 || provider.statusCallCount() != 1 || provider.readZoneCallCount() != 1 {
		t.Fatalf("idempotency replay called provider: enable/status/read=%d/%d/%d, want 1/1/1",
			provider.enableCallCount(), provider.statusCallCount(), provider.readZoneCallCount())
	}
	if len(seed.AuditEvents()) != auditsAfterFirst {
		t.Fatalf("read-only replay appended audit events: before=%d after=%d", auditsAfterFirst, len(seed.AuditEvents()))
	}
	firstData := dnssecResponseData(t, first)
	secondData := dnssecResponseData(t, second)
	if !bytes.Equal(firstData, secondData) {
		t.Fatalf("idempotency replay data changed:\nfirst=%s\nsecond=%s", firstData, secondData)
	}
}

func TestDNSSECIdempotencyKeyCannotBeReusedForDifferentOperation(t *testing.T) {
	provider := newDNSSECFenceProvider()
	srv, token, _ := newDNSSECFenceTestServer(t, provider, nil)
	const key = "dnssec-fence-operation-conflict"

	first := executeDNSSECAction(t, srv, token, "enable", key)
	if first.Code != http.StatusOK {
		t.Fatalf("first enable status=%d body=%s", first.Code, first.Body.String())
	}
	second := executeDNSSECAction(t, srv, token, "disable", key)
	if second.Code != http.StatusConflict || !strings.Contains(second.Body.String(), "DNS_MUTATION_CONFLICT") {
		t.Fatalf("changed-operation replay status/body=%d/%s", second.Code, second.Body.String())
	}
	if provider.enableCallCount() != 1 || provider.disableCallCount() != 0 {
		t.Fatalf("changed-operation replay reached provider: enable/disable=%d/%d, want 1/0", provider.enableCallCount(), provider.disableCallCount())
	}
}

func TestDNSSECIdempotencyKeyValidationRejectsUnsafeValuesBeforeProvider(t *testing.T) {
	for _, testCase := range []struct {
		name string
		key  string
	}{
		{name: "surrounding whitespace", key: " dnssec-fence-valid-length "},
		{name: "too long", key: strings.Repeat("k", 513)},
		{name: "control character", key: "dnssec-fence-\u007f-invalid"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			provider := newDNSSECFenceProvider()
			srv, token, _ := newDNSSECFenceTestServer(t, provider, nil)
			rec := executeDNSSECAction(t, srv, token, "enable", testCase.key)
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "IDEMPOTENCY_KEY_REQUIRED") {
				t.Fatalf("invalid key status/body=%d/%s", rec.Code, rec.Body.String())
			}
			if provider.enableCallCount() != 0 || provider.statusCallCount() != 0 || provider.readZoneCallCount() != 0 {
				t.Fatalf("invalid key reached provider: enable/status/read=%d/%d/%d",
					provider.enableCallCount(), provider.statusCallCount(), provider.readZoneCallCount())
			}
		})
	}
}

func TestDNSSECConcurrentSameIdempotencyKeyDispatchesProviderOnce(t *testing.T) {
	provider := newDNSSECFenceProvider()
	provider.enableStarted = make(chan struct{})
	provider.enableRelease = make(chan struct{})
	srv, token, _ := newDNSSECFenceTestServer(t, provider, nil)
	const key = "dnssec-fence-concurrent-replay"
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z1/dnssec/enable", nil)
		req.Header.Set("Idempotency-Key", key)
		authorize(req, token)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		done <- rec
	}()
	select {
	case <-provider.enableStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("first DNSSEC provider call did not start")
	}

	concurrent := executeDNSSECAction(t, srv, token, "enable", key)
	if concurrent.Code != http.StatusConflict || !strings.Contains(concurrent.Body.String(), "ZONE_PROVIDER_MUTATION_UNRESOLVED") {
		close(provider.enableRelease)
		t.Fatalf("concurrent replay status/body=%d/%s", concurrent.Code, concurrent.Body.String())
	}
	if provider.enableCallCount() != 1 {
		close(provider.enableRelease)
		t.Fatalf("concurrent replay provider calls=%d, want 1", provider.enableCallCount())
	}
	close(provider.enableRelease)
	select {
	case first := <-done:
		if first.Code != http.StatusOK {
			t.Fatalf("first enable status=%d body=%s", first.Code, first.Body.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first DNSSEC enable did not finish")
	}
}

func TestDNSSECReadbackMismatchQuarantinesAndBlocksRetry(t *testing.T) {
	provider := newDNSSECFenceProvider()
	provider.status.Signed = false
	srv, token, seed := newDNSSECFenceTestServer(t, provider, nil)

	first := executeDNSSECAction(t, srv, token, "enable", "dnssec-fence-enable-mismatch")
	if first.Code != http.StatusBadGateway || !strings.Contains(first.Body.String(), "DNS_APPLY_OUTCOME_UNKNOWN") {
		t.Fatalf("mismatch status/body=%d/%s", first.Code, first.Body.String())
	}
	policy, err := seed.GetDNSSECPolicy(context.Background(), "z1")
	if err != nil || policy.Enabled {
		t.Fatalf("mismatched read-back persisted enabled policy/error=%#v/%v", policy, err)
	}
	attempts, err := seed.ListUnresolvedZoneProviderMutations(context.Background(), "z1")
	if err != nil || len(attempts) != 1 || attempts[0].Status != store.ZoneProviderMutationAmbiguous || attempts[0].Operation != string(dns.OperationEnableDNSSEC) {
		t.Fatalf("unresolved attempts/error=%#v/%v", attempts, err)
	}

	second := executeDNSSECAction(t, srv, token, "enable", "dnssec-fence-enable-retry")
	if second.Code != http.StatusConflict || !strings.Contains(second.Body.String(), "ZONE_PROVIDER_MUTATION_UNRESOLVED") {
		t.Fatalf("retry status/body=%d/%s", second.Code, second.Body.String())
	}
	if provider.enableCallCount() != 1 {
		t.Fatalf("quarantined retry reached provider: enable calls=%d, want 1", provider.enableCallCount())
	}
}

func TestDNSSECManagerPersistenceFailureRetainsQuarantine(t *testing.T) {
	provider := newDNSSECFenceProvider()
	srv, token, seed := newDNSSECFenceTestServer(t, provider, errors.New("injected DNSSEC policy persistence failure"))

	rec := executeDNSSECAction(t, srv, token, "enable", "dnssec-fence-persist-failure")
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "DNS_APPLY_OUTCOME_UNKNOWN") {
		t.Fatalf("persistence failure status/body=%d/%s", rec.Code, rec.Body.String())
	}
	attempts, err := seed.ListUnresolvedZoneProviderMutations(context.Background(), "z1")
	if err != nil || len(attempts) != 1 || attempts[0].Status != store.ZoneProviderMutationAmbiguous {
		t.Fatalf("unresolved attempts/error=%#v/%v", attempts, err)
	}
	policy, err := seed.GetDNSSECPolicy(context.Background(), "z1")
	if err != nil || policy.Enabled {
		t.Fatalf("failed persistence changed DNSSEC policy/error=%#v/%v", policy, err)
	}
}

func TestDNSSECProviderFenceBlocksConcurrentFirstChangeSetOptIn(t *testing.T) {
	provider := newDNSSECFenceProvider()
	provider.enableStarted = make(chan struct{})
	provider.enableRelease = make(chan struct{})
	srv, token, seed := newDNSSECFenceTestServer(t, provider, nil)
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z1/dnssec/enable", nil)
		req.Header.Set("Idempotency-Key", "dnssec-fence-concurrent-enable")
		authorize(req, token)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		done <- rec
	}()
	select {
	case <-provider.enableStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("DNSSEC provider call did not start")
	}

	baseline, err := seed.GetZoneDesiredState(context.Background(), "z1")
	if err != nil {
		t.Fatalf("GetZoneDesiredState: %v", err)
	}
	_, err = seed.ApplyZoneChangeSet(context.Background(), "z1", store.ZoneChangeSetApply{
		SchemaVersion: models.ZoneChangeSetSchemaVersion, CanonicalizerVersion: dns.CanonicalizerVersion,
		ExpectedZoneGeneration: baseline.ZoneGeneration, ExpectedDesiredZoneHash: baseline.DesiredZoneHash,
		Operations: []models.ZoneChangeSetOperation{{
			Action: models.ZoneChangeSetReplace, Name: "dnssec-fence", Type: models.RecordTypeA,
			TTL: 300, Values: []string{"10.20.30.40"},
		}},
		IdempotencyKey: "dnssec-fence-concurrent-change-set", RequestHash: strings.Repeat("d", 64),
	}, audit.Event{})
	if !errors.Is(err, store.ErrZoneProviderMutationUnresolved) {
		close(provider.enableRelease)
		t.Fatalf("concurrent first change-set error=%v, want ErrZoneProviderMutationUnresolved", err)
	}
	close(provider.enableRelease)
	select {
	case rec := <-done:
		if rec.Code != http.StatusOK {
			t.Fatalf("enable status=%d body=%s", rec.Code, rec.Body.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("DNSSEC enable did not finish")
	}
}

func TestDNSSECReconciliationRequiresMatchingManagerProjection(t *testing.T) {
	for _, testCase := range []struct {
		name              string
		persistProjection bool
		wantStatus        int
	}{
		{name: "manager projection matches", persistProjection: true, wantStatus: http.StatusOK},
		{name: "manager projection missing", persistProjection: false, wantStatus: http.StatusConflict},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			provider := newDNSSECFenceProvider()
			srv, token, seed := newDNSSECFenceTestServer(t, provider, nil)
			attempt := createAmbiguousDNSSECAttempt(t, seed, true)
			if testCase.persistProjection {
				persistMatchingDNSSECProjection(t, seed, true)
			}

			req := httptest.NewRequest(http.MethodPost,
				"/api/v1/zones/z1/provider-mutations/"+attempt.ID+"/reconcile",
				bytes.NewBufferString(`{"reason":"verified DNSSEC provider state"}`))
			req.Header.Set("Idempotency-Key", "dnssec-reconcile-"+strings.ReplaceAll(testCase.name, " ", "-"))
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != testCase.wantStatus {
				t.Fatalf("reconcile status=%d body=%s, want %d", rec.Code, rec.Body.String(), testCase.wantStatus)
			}
			persisted, err := seed.GetZoneProviderMutation(context.Background(), attempt.ID)
			if err != nil {
				t.Fatalf("GetZoneProviderMutation: %v", err)
			}
			if testCase.persistProjection && persisted.Status != store.ZoneProviderMutationSucceeded {
				t.Fatalf("matching projection retained status=%s, want succeeded", persisted.Status)
			}
			if !testCase.persistProjection && persisted.Status != store.ZoneProviderMutationAmbiguous {
				t.Fatalf("missing projection released status=%s, want ambiguous", persisted.Status)
			}
		})
	}
}

type dnssecFenceProvider struct {
	dns.Provider
	mu            sync.Mutex
	status        dns.DNSSECProviderStatus
	statusErr     error
	readZone      dns.Zone
	readZoneErr   error
	enableCalls   int
	disableCalls  int
	statusCalls   int
	readZoneCalls int
	enableStarted chan struct{}
	enableRelease chan struct{}
}

func newDNSSECFenceProvider() *dnssecFenceProvider {
	return &dnssecFenceProvider{
		Provider: dns.NewMockProvider(nil),
		status: dns.DNSSECProviderStatus{
			Provider: "mock", ZoneName: "corp.internal.", Supported: true, Enabled: true, Signed: true,
			Status: "enabled", At: time.Now().UTC().Format(time.RFC3339Nano),
		},
		readZone: dns.Zone{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300, Serial: 42},
	}
}

func (p *dnssecFenceProvider) EnableDNSSEC(ctx context.Context, zoneName string, opts dns.ApplyOptions) (dns.DNSSECProviderActionResult, error) {
	p.mu.Lock()
	p.enableCalls++
	started := p.enableStarted
	release := p.enableRelease
	p.mu.Unlock()
	if started != nil {
		select {
		case <-started:
		default:
			close(started)
		}
	}
	if release != nil {
		select {
		case <-release:
		case <-ctx.Done():
			return dns.DNSSECProviderActionResult{}, ctx.Err()
		}
	}
	return dns.DNSSECProviderActionResult{
		Provider: p.Name(), ZoneName: dns.CanonicalZoneName(zoneName), Operation: string(dns.OperationEnableDNSSEC),
		Applied: true, Supported: true, Status: "applied", Message: "DNSSEC enabled", At: time.Now().UTC().Format(time.RFC3339Nano),
	}, nil
}

func (p *dnssecFenceProvider) DisableDNSSEC(_ context.Context, zoneName string, _ dns.ApplyOptions) (dns.DNSSECProviderActionResult, error) {
	p.mu.Lock()
	p.disableCalls++
	p.mu.Unlock()
	return dns.DNSSECProviderActionResult{
		Provider: p.Name(), ZoneName: dns.CanonicalZoneName(zoneName), Operation: string(dns.OperationDisableDNSSEC),
		Applied: true, Supported: true, Status: "applied", Message: "DNSSEC disabled", At: time.Now().UTC().Format(time.RFC3339Nano),
	}, nil
}

func (p *dnssecFenceProvider) DNSSECStatus(_ context.Context, _ string) (dns.DNSSECProviderStatus, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.statusCalls++
	return p.status, p.statusErr
}

func (p *dnssecFenceProvider) ReadZone(_ context.Context, _ string) (dns.Zone, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.readZoneCalls++
	return dns.CloneZone(p.readZone), p.readZoneErr
}

func (p *dnssecFenceProvider) enableCallCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.enableCalls
}

func (p *dnssecFenceProvider) disableCallCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.disableCalls
}

func (p *dnssecFenceProvider) statusCallCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.statusCalls
}

func (p *dnssecFenceProvider) readZoneCallCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.readZoneCalls
}

type failingDNSSECPolicyStore struct {
	store.Store
	err error
}

func (s *failingDNSSECPolicyStore) SaveDNSSECPolicy(context.Context, store.DNSSECPolicySet, audit.Event) (models.DNSSECPolicy, error) {
	return models.DNSSECPolicy{}, s.err
}

func newDNSSECFenceTestServer(t *testing.T, provider dns.Provider, policyErr error) (*Server, string, *store.SeedStore) {
	t.Helper()
	seed := store.NewSeedStore()
	token := addAuthenticatedUser(t, seed, "dnssec-fence-admin", []string{rbac.RoleDNSAdmin})
	var st store.Store = seed
	if policyErr != nil {
		st = &failingDNSSECPolicyStore{Store: seed, err: policyErr}
	}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{DNSSECEnabled: true, EnableZoneChangeSets: true})
	return srv, token, seed
}

func executeDNSSECAction(t *testing.T, srv *Server, token string, action string, key string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z1/dnssec/"+action, nil)
	req.Header.Set("Idempotency-Key", key)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func dnssecResponseData(t *testing.T, rec *httptest.ResponseRecorder) json.RawMessage {
	t.Helper()
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode DNSSEC response: %v", err)
	}
	if len(envelope.Data) == 0 {
		t.Fatalf("DNSSEC response has no data: %s", rec.Body.String())
	}
	return envelope.Data
}

func createAmbiguousDNSSECAttempt(t *testing.T, seed *store.SeedStore, enabled bool) store.ZoneProviderMutationAttempt {
	t.Helper()
	ctx := context.Background()
	zone, err := seed.GetZone(ctx, "z1")
	if err != nil {
		t.Fatalf("GetZone: %v", err)
	}
	desired, err := seed.GetZoneDesiredState(ctx, zone.ID)
	if err != nil {
		t.Fatalf("GetZoneDesiredState: %v", err)
	}
	metadataHash, err := dns.CanonicalZoneMetadataHash(dns.Zone{Name: zone.Name, Kind: zone.Type})
	if err != nil {
		t.Fatalf("CanonicalZoneMetadataHash: %v", err)
	}
	expectedHash, err := dns.CanonicalDNSSECStateHash(zone.Name, enabled, enabled)
	if err != nil {
		t.Fatalf("CanonicalDNSSECStateHash: %v", err)
	}
	operation := dns.OperationDisableDNSSEC
	if enabled {
		operation = dns.OperationEnableDNSSEC
	}
	attempt, err := seed.BeginZoneProviderMutation(ctx, store.ZoneProviderMutationStart{
		ZoneID: zone.ID, ZoneName: zone.Name, Provider: "mock", Operation: string(operation), Scope: store.ZoneProviderMutationScopeZone,
		ManagerStateHash: desired.DesiredZoneHash, ManagerZoneMetadataHash: metadataHash, ExpectedStateHash: expectedHash,
	}, audit.Event{EventType: "test", Action: "zone.provider_mutation.started", ActorID: "test", ActorType: "test", Result: "success"})
	if err != nil {
		t.Fatalf("BeginZoneProviderMutation: %v", err)
	}
	attempt, err = seed.FinishZoneProviderMutation(ctx, attempt.ID, store.ZoneProviderMutationFinish{
		Status: store.ZoneProviderMutationAmbiguous, ErrorCode: "DNS_APPLY_OUTCOME_UNKNOWN",
	}, audit.Event{EventType: "test", Action: "zone.provider_mutation.ambiguous", ActorID: "test", ActorType: "test", Result: "failure"})
	if err != nil {
		t.Fatalf("FinishZoneProviderMutation: %v", err)
	}
	return attempt
}

func persistMatchingDNSSECProjection(t *testing.T, seed *store.SeedStore, enabled bool) {
	t.Helper()
	ctx := context.Background()
	event := audit.Event{EventType: "test", Action: "dnssec.test.persist", ActorID: "test", ActorType: "test", Result: "success"}
	if _, err := seed.SaveDNSSECPolicy(ctx, store.DNSSECPolicySet{
		ZoneID: "z1", ZoneName: "corp.internal", Enabled: enabled, Mode: "provider-managed", Algorithm: "provider-managed",
		NSECMode: "unknown", Status: map[bool]string{true: "enabled", false: "disabled"}[enabled],
		ProviderStatus: map[bool]string{true: "enabled", false: "disabled"}[enabled],
	}, event); err != nil {
		t.Fatalf("SaveDNSSECPolicy: %v", err)
	}
	if _, err := seed.SaveDNSSECZoneStatus(ctx, models.DNSSECZoneStatus{
		ZoneID: "z1", ZoneName: "corp.internal", Enabled: enabled, Signed: enabled,
		ProviderSupported: true, ProviderStatus: map[bool]string{true: "enabled", false: "disabled"}[enabled],
		ValidationStatus: map[bool]string{true: "valid", false: "not_signed"}[enabled],
	}, event); err != nil {
		t.Fatalf("SaveDNSSECZoneStatus: %v", err)
	}
}

func hasDNSSECProviderAudit(events []audit.Event, action string, result string) bool {
	for _, event := range events {
		if event.Action == action && event.Result == result && event.ActorID != "" && event.EventType == "dns_provider_mutation" {
			return true
		}
	}
	return false
}
