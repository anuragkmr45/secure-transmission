package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/store"
)

func TestDNSSECPlanIsNonMutatingAndDisabledByDefault(t *testing.T) {
	srv, token := newAuthenticatedTestServerWithRoles(t, false, []string{rbac.RoleDNSAdmin})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z1/dnssec/plan", bytes.NewBufferString(`{"algorithm":"ecdsa256"}`))
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected plan status: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.DNSSECPlan `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode plan: %v", err)
	}
	if envelope.Data.ConfigEnabled {
		t.Fatalf("DNSSEC should be disabled by default: %#v", envelope.Data)
	}
	if envelope.Data.Risk != models.RiskHigh {
		t.Fatalf("expected high-risk DNSSEC plan, got %q", envelope.Data.Risk)
	}
	if strings.Contains(rec.Body.String(), "PRIVATE KEY") {
		t.Fatalf("DNSSEC plan leaked private key material: %s", rec.Body.String())
	}
}

func TestTrustAnchorNameIsCanonical(t *testing.T) {
	for _, testCase := range []struct {
		name       string
		zoneName   string
		anchorName string
		want       string
	}{
		{name: "fallback preserves fully qualified zone", zoneName: "corp.internal.", want: "corp.internal."},
		{name: "provider name is canonicalized", zoneName: "corp.internal.", anchorName: " Corp.Internal ", want: "corp.internal."},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			anchor := trustAnchorFromProvider(models.Zone{ID: "z1", Name: testCase.zoneName}, dns.DNSSECTrustAnchor{
				Name: testCase.anchorName,
				Type: "DS",
				DS:   "60485 13 2 8f95b3f9d6b7fb7e5cbd1234567890abcdef1234567890abcdef1234567890abcd",
			})

			if anchor.Name != testCase.want {
				t.Fatalf("trust anchor name = %q, want %q", anchor.Name, testCase.want)
			}
		})
	}
}

func TestDNSSECPlanRejectsDuplicateJSONBeforeProviderValidation(t *testing.T) {
	provider := newDNSSECFenceProvider()
	srv, token, seed := newDNSSECFenceTestServer(t, provider, nil)
	auditsBefore := len(seed.AuditEvents())
	req := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z1/dnssec/plan", bytes.NewBufferString(`{"algorithm":"ecdsa256","algorithm":"ambiguous-last"}`))
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_JSON" {
		t.Fatalf("duplicate DNSSEC plan JSON status/code=%d/%s body=%s, want invalid JSON", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "ambiguous-last") {
		t.Fatalf("duplicate DNSSEC plan response reflected submitted value: %s", rec.Body.String())
	}
	if provider.statusCallCount() != 0 {
		t.Fatalf("duplicate DNSSEC plan reached provider status %d time(s)", provider.statusCallCount())
	}
	if len(seed.AuditEvents()) != auditsBefore {
		t.Fatalf("duplicate DNSSEC plan appended audit events: before=%d after=%d events=%#v", auditsBefore, len(seed.AuditEvents()), seed.AuditEvents())
	}

	valid := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z1/dnssec/plan", bytes.NewBufferString(`{"algorithm":"ecdsa256"}`))
	authorize(valid, token)
	validRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validRec, valid)
	if validRec.Code != http.StatusOK {
		t.Fatalf("valid DNSSEC plan after duplicate JSON status=%d body=%s", validRec.Code, validRec.Body.String())
	}
	if provider.statusCallCount() != 1 {
		t.Fatalf("valid DNSSEC plan provider status calls=%d, want 1", provider.statusCallCount())
	}
}

func TestDNSSECPlanRejectsUnsupportedQueryBeforeProviderValidation(t *testing.T) {
	provider := newDNSSECFenceProvider()
	srv, token, seed := newDNSSECFenceTestServer(t, provider, nil)
	auditsBefore := len(seed.AuditEvents())
	req := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z1/dnssec/plan?mode=force", bytes.NewBufferString(`{"algorithm":"ecdsa256"}`))
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("DNSSEC plan with query status/code=%d/%s body=%s, want query rejection",
			rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if provider.statusCallCount() != 0 {
		t.Fatalf("DNSSEC plan with query reached provider status %d time(s)", provider.statusCallCount())
	}
	if len(seed.AuditEvents()) != auditsBefore {
		t.Fatalf("DNSSEC plan with query appended audit events: before=%d after=%d events=%#v", auditsBefore, len(seed.AuditEvents()), seed.AuditEvents())
	}
}

func TestDNSSECNoBodyActionsRejectUnexpectedBodyBeforeProviderOrStatusMutation(t *testing.T) {
	for _, testCase := range []struct {
		name string
		path string
		key  string
	}{
		{name: "enable", path: "/api/v1/zones/z1/dnssec/enable", key: "dnssec-body-enable"},
		{name: "disable", path: "/api/v1/zones/z1/dnssec/disable", key: "dnssec-body-disable"},
		{name: "validate", path: "/api/v1/zones/z1/dnssec/validate", key: "dnssec-body-validate"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			provider := newDNSSECFenceProvider()
			if testCase.name == "disable" {
				provider.status.Enabled = false
				provider.status.Signed = false
			}
			srv, token, seed := newDNSSECFenceTestServer(t, provider, nil)
			if testCase.name == "disable" {
				persistMatchingDNSSECProjection(t, seed, true)
			}
			auditsBefore := len(seed.AuditEvents())
			req := httptest.NewRequest(http.MethodPost, testCase.path, bytes.NewBufferString(`{"unexpected":"body"}`))
			req.Header.Set("Idempotency-Key", testCase.key)
			authorize(req, token)
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "REQUEST_BODY_NOT_ALLOWED" {
				t.Fatalf("DNSSEC %s with request body status/code=%d/%s body=%s, want request body rejection",
					testCase.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if provider.enableCallCount() != 0 || provider.disableCallCount() != 0 ||
				provider.statusCallCount() != 0 || provider.readZoneCallCount() != 0 {
				t.Fatalf("DNSSEC %s with request body reached provider: enable/disable/status/read=%d/%d/%d/%d",
					testCase.name, provider.enableCallCount(), provider.disableCallCount(), provider.statusCallCount(), provider.readZoneCallCount())
			}
			if len(seed.AuditEvents()) != auditsBefore {
				t.Fatalf("DNSSEC %s with request body appended audit events: before=%d after=%d events=%#v",
					testCase.name, auditsBefore, len(seed.AuditEvents()), seed.AuditEvents())
			}
		})
	}
}

func TestDNSSECNoBodyActionsRejectUnsupportedQueryBeforeProviderOrStatusMutation(t *testing.T) {
	for _, testCase := range []struct {
		name        string
		path        string
		key         string
		idempotency bool
	}{
		{name: "enable with idempotency", path: "/api/v1/zones/z1/dnssec/enable?force=true", key: "dnssec-query-enable", idempotency: true},
		{name: "enable without idempotency", path: "/api/v1/zones/z1/dnssec/enable?force=true"},
		{name: "disable with idempotency", path: "/api/v1/zones/z1/dnssec/disable?force=true", key: "dnssec-query-disable", idempotency: true},
		{name: "disable without idempotency", path: "/api/v1/zones/z1/dnssec/disable?force=true"},
		{name: "validate with idempotency", path: "/api/v1/zones/z1/dnssec/validate?refresh=true", key: "dnssec-query-validate", idempotency: true},
		{name: "validate without idempotency", path: "/api/v1/zones/z1/dnssec/validate?refresh=true"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			provider := newDNSSECFenceProvider()
			if strings.HasPrefix(testCase.name, "disable") {
				provider.status.Enabled = false
				provider.status.Signed = false
			}
			srv, token, seed := newDNSSECFenceTestServer(t, provider, nil)
			if strings.HasPrefix(testCase.name, "disable") {
				persistMatchingDNSSECProjection(t, seed, true)
			}
			auditsBefore := len(seed.AuditEvents())
			req := httptest.NewRequest(http.MethodPost, testCase.path, nil)
			if testCase.idempotency {
				req.Header.Set("Idempotency-Key", testCase.key)
			}
			authorize(req, token)
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
				t.Fatalf("DNSSEC %s with query status/code=%d/%s body=%s, want query rejection",
					testCase.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "IDEMPOTENCY_KEY_REQUIRED") {
				t.Fatalf("DNSSEC %s with query returned idempotency error before query rejection: %s", testCase.name, rec.Body.String())
			}
			if provider.enableCallCount() != 0 || provider.disableCallCount() != 0 ||
				provider.statusCallCount() != 0 || provider.readZoneCallCount() != 0 {
				t.Fatalf("DNSSEC %s with query reached provider: enable/disable/status/read=%d/%d/%d/%d",
					testCase.name, provider.enableCallCount(), provider.disableCallCount(), provider.statusCallCount(), provider.readZoneCallCount())
			}
			if len(seed.AuditEvents()) != auditsBefore {
				t.Fatalf("DNSSEC %s with query appended audit events: before=%d after=%d events=%#v",
					testCase.name, auditsBefore, len(seed.AuditEvents()), seed.AuditEvents())
			}
		})
	}
}

func TestDNSSECReadEndpointsRejectUnexpectedBodyBeforeProjection(t *testing.T) {
	for _, testCase := range []struct {
		name      string
		path      string
		forbidden string
	}{
		{name: "status", path: "/api/v1/zones/z1/dnssec", forbidden: "configEnabled"},
		{name: "trust anchor", path: "/api/v1/zones/z1/dnssec/trust-anchor", forbidden: "DNSSEC_TRUST_ANCHOR_UNAVAILABLE"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			provider := newDNSSECFenceProvider()
			srv, token, seed := newDNSSECFenceTestServer(t, provider, nil)
			auditsBefore := len(seed.AuditEvents())
			req := httptest.NewRequest(http.MethodGet, testCase.path, bytes.NewBufferString(`{"unexpected":"body"}`))
			authorize(req, token)
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "REQUEST_BODY_NOT_ALLOWED" {
				t.Fatalf("DNSSEC %s read with request body status/code=%d/%s body=%s, want request body rejection",
					testCase.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), testCase.forbidden) {
				t.Fatalf("DNSSEC %s body-bearing read exposed %q: %s", testCase.name, testCase.forbidden, rec.Body.String())
			}
			if provider.statusCallCount() != 0 || provider.readZoneCallCount() != 0 {
				t.Fatalf("DNSSEC %s body-bearing read reached provider: status/read=%d/%d",
					testCase.name, provider.statusCallCount(), provider.readZoneCallCount())
			}
			if len(seed.AuditEvents()) != auditsBefore {
				t.Fatalf("DNSSEC %s body-bearing read appended audit events: before=%d after=%d events=%#v",
					testCase.name, auditsBefore, len(seed.AuditEvents()), seed.AuditEvents())
			}
		})
	}
}

func TestDNSSECReadEndpointsRejectUnsupportedQueryBeforeProjection(t *testing.T) {
	for _, testCase := range []struct {
		name      string
		path      string
		forbidden string
	}{
		{name: "status", path: "/api/v1/zones/z1/dnssec?include=keys", forbidden: "configEnabled"},
		{name: "trust anchor", path: "/api/v1/zones/z1/dnssec/trust-anchor?format=ds", forbidden: "DNSSEC_TRUST_ANCHOR_UNAVAILABLE"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			provider := newDNSSECFenceProvider()
			srv, token, seed := newDNSSECFenceTestServer(t, provider, nil)
			auditsBefore := len(seed.AuditEvents())
			req := httptest.NewRequest(http.MethodGet, testCase.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
				t.Fatalf("DNSSEC %s read with query status/code=%d/%s body=%s, want query rejection",
					testCase.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), testCase.forbidden) {
				t.Fatalf("DNSSEC %s query-bearing read exposed %q: %s", testCase.name, testCase.forbidden, rec.Body.String())
			}
			if provider.statusCallCount() != 0 || provider.readZoneCallCount() != 0 {
				t.Fatalf("DNSSEC %s query-bearing read reached provider: status/read=%d/%d",
					testCase.name, provider.statusCallCount(), provider.readZoneCallCount())
			}
			if len(seed.AuditEvents()) != auditsBefore {
				t.Fatalf("DNSSEC %s query-bearing read appended audit events: before=%d after=%d events=%#v",
					testCase.name, auditsBefore, len(seed.AuditEvents()), seed.AuditEvents())
			}
		})
	}
}

func TestDNSSECEnableBlockedWhenDisabledByDefault(t *testing.T) {
	srv, token := newAuthenticatedTestServerWithRoles(t, false, []string{rbac.RoleDNSAdmin})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z1/dnssec/enable", nil)
	req.Header.Set("Idempotency-Key", "test-dnssec-enable-disabled")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusConflict {
		t.Fatalf("expected conflict while DNSSEC is disabled, got %d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "DNSSEC_DISABLED") {
		t.Fatalf("expected DNSSEC_DISABLED error, got %s", rec.Body.String())
	}
}

func TestDNSSECProviderMutationFailsClosedWhenAgentDeliveryFenceIsRequired(t *testing.T) {
	provider := newDNSSECFenceProvider()
	seed := store.NewSeedStore()
	token := addAuthenticatedUser(t, seed, "dnssec-fence-admin", []string{rbac.RoleDNSAdmin})
	srv := newTestServerWithSlice7Config(seed, provider, ServerConfig{
		DNSSECEnabled:                  true,
		RequireAgentZoneDeliveryFences: true,
	})

	for _, action := range []string{"enable", "disable"} {
		rec := executeDNSSECAction(t, srv, token, action, "dnssec-agent-fence-"+action)
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"code":"DNSSEC_AGENT_REQUIRED"`) {
			t.Fatalf("DNSSEC %s should be fenced, got %d body=%s", action, rec.Code, rec.Body.String())
		}
	}
	if provider.enableCallCount() != 0 || provider.disableCallCount() != 0 {
		t.Fatalf("fenced DNSSEC actions reached provider: enable=%d disable=%d", provider.enableCallCount(), provider.disableCallCount())
	}
	if !hasAuditEventWithCode(seed.AuditEvents(), "dnssec.enable.denied", "denied", "DNSSEC_AGENT_REQUIRED") ||
		!hasAuditEventWithCode(seed.AuditEvents(), "dnssec.disable.denied", "denied", "DNSSEC_AGENT_REQUIRED") {
		t.Fatalf("missing fenced DNSSEC denial audits: %#v", seed.AuditEvents())
	}
	if unresolved, err := seed.ListUnresolvedZoneProviderMutations(context.Background(), "z1"); err != nil || len(unresolved) != 0 {
		t.Fatalf("fenced DNSSEC actions created provider attempts: attempts=%#v err=%v", unresolved, err)
	}
}

func TestDNSSECProviderMutationsRejectMachinePrincipalBeforeProviderOrStatusMutation(t *testing.T) {
	for _, action := range []string{"enable", "disable"} {
		t.Run(action, func(t *testing.T) {
			provider := newDNSSECFenceProvider()
			srv, _, seed := newDNSSECFenceTestServer(t, provider, nil)
			_ = addAuthenticatedUser(t, seed, "dnssec-machine-owner-"+action, []string{rbac.RoleDNSAdmin})
			owner, err := seed.GetUserByUsername(context.Background(), "dnssec-machine-owner-"+action)
			if err != nil {
				t.Fatalf("GetUserByUsername: %v", err)
			}
			rawToken, tokenHash, tokenPrefix, err := auth.NewAPIToken()
			if err != nil {
				t.Fatalf("NewAPIToken: %v", err)
			}
			machine, err := seed.CreateAPIToken(context.Background(), store.APITokenCreate{
				TokenHash:   tokenHash,
				TokenPrefix: tokenPrefix,
				DisplayName: "machine dnssec administrator",
				OwnerUserID: owner.ID,
				Scopes:      []string{string(rbac.PermissionDNSApply)},
			}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"})
			if err != nil {
				t.Fatalf("CreateAPIToken: %v", err)
			}
			auditsBefore := len(seed.AuditEvents())
			req := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z1/dnssec/"+action, nil)
			req.Header.Set("Idempotency-Key", "dnssec-machine-denial-"+action)
			authorize(req, rawToken)
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden || responseErrorCode(t, rec) != "FORBIDDEN" {
				t.Fatalf("machine DNSSEC %s status/code=%d/%s body=%s, want generic forbidden", action, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Pragma") != "no-cache" {
				t.Fatalf("denial cache headers = Cache-Control %q Pragma %q, want no-store and no-cache",
					rec.Header().Get("Cache-Control"), rec.Header().Get("Pragma"))
			}
			for _, forbidden := range []string{rawToken, tokenHash, "machine dnssec", "corp.internal"} {
				if strings.Contains(rec.Body.String(), forbidden) {
					t.Fatalf("machine DNSSEC denial exposed forbidden marker %q: %s", forbidden, rec.Body.String())
				}
			}
			if provider.enableCallCount() != 0 || provider.disableCallCount() != 0 ||
				provider.statusCallCount() != 0 || provider.readZoneCallCount() != 0 {
				t.Fatalf("machine DNSSEC %s reached provider: enable/disable/status/read=%d/%d/%d/%d",
					action, provider.enableCallCount(), provider.disableCallCount(), provider.statusCallCount(), provider.readZoneCallCount())
			}
			if unresolved, err := seed.ListUnresolvedZoneProviderMutations(context.Background(), "z1"); err != nil || len(unresolved) != 0 {
				t.Fatalf("machine DNSSEC %s created provider attempts: attempts=%#v err=%v", action, unresolved, err)
			}
			newEvents := seed.AuditEvents()[auditsBefore:]
			if len(newEvents) != 1 || newEvents[0].Action != "authz.human_principal_required" ||
				newEvents[0].Result != "denied" || newEvents[0].ActorType != auth.ActorTypeAPIToken ||
				newEvents[0].ActorID != machine.ID {
				t.Fatalf("denial audit = %#v, want one machine-principal denial", newEvents)
			}
		})
	}
}

func TestDNSSECValidateStoresUnsupportedProviderStatus(t *testing.T) {
	srv, token, st := newAuthenticatedSeedServer(t, false, []string{rbac.RoleDNSAdmin})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z1/dnssec/validate", nil)
	req.Header.Set("Idempotency-Key", "test-dnssec-validate")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected validate status: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data struct {
			Validation models.DNSSECValidationResult `json:"validation"`
			Status     models.DNSSECZoneStatus       `json:"status"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode validation: %v", err)
	}
	if envelope.Data.Validation.Supported {
		t.Fatalf("mock provider should report DNSSEC unsupported: %#v", envelope.Data.Validation)
	}
	status, err := st.GetDNSSECZoneStatus(req.Context(), "z1")
	if err != nil {
		t.Fatalf("expected saved DNSSEC zone status: %v", err)
	}
	if status.ProviderStatus != "unsupported" || status.ValidationStatus != "unsupported" {
		t.Fatalf("unexpected saved status: %#v", status)
	}
}
