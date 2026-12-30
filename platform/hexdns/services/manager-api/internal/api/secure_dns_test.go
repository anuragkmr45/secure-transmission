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
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/store"
)

func TestSecureDNSStatusDisabledByDefault(t *testing.T) {
	srv, token := newAuthenticatedTestServerWithRoles(t, false, []string{rbac.RoleDNSAdmin})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/secure-dns/status", nil)
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected status code: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.SecureDNSStatus `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if envelope.Data.Enabled {
		t.Fatalf("secure DNS should be disabled by default")
	}
	if !containsTestString(envelope.Data.UnsupportedProtocols, "doq") {
		t.Fatalf("expected DoQ to be reported as unsupported: %#v", envelope.Data)
	}
	lifecycle := envelope.Data.CertificateLifecycle
	if lifecycle.Owner != "approved-site-pki-or-securecommkit-hexshield" ||
		lifecycle.HexDNSRole != "certificate-metadata-and-temporary-acme-dns01-proof-only" {
		t.Fatalf("unexpected certificate lifecycle ownership: %#v", lifecycle)
	}
	if lifecycle.SupportsIssue || lifecycle.SupportsRenewal || lifecycle.SupportsRevocation || !lifecycle.ACMEDNS01TXTOnly {
		t.Fatalf("certificate lifecycle must keep issuance/renewal/revocation external and ACME TXT-only: %#v", lifecycle)
	}
}

func TestSecureDNSReadEndpointsRejectRequestBodiesBeforeDisclosure(t *testing.T) {
	srv, token := newAuthenticatedTestServerWithRoles(t, false, []string{rbac.RoleDNSAdmin})
	createPolicy := httptest.NewRequest(http.MethodPost, "/api/v1/secure-dns/policies", bytes.NewBufferString(`{"name":"body-read-policy","enabled":false,"protocols":["dot"]}`))
	createPolicy.Header.Set("Idempotency-Key", "secure-dns-body-read-policy")
	authorize(createPolicy, token)
	createPolicyRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createPolicyRec, createPolicy)
	if createPolicyRec.Code != http.StatusCreated {
		t.Fatalf("create policy failed: %d body=%s", createPolicyRec.Code, createPolicyRec.Body.String())
	}
	createListener := httptest.NewRequest(http.MethodPost, "/api/v1/secure-dns/listeners", bytes.NewBufferString(`{"name":"body-read-listener","policyId":"secure-dns-policy-1","protocol":"dot","keyFile":"/etc/hexdns/private/dnsdist.key","enabled":false}`))
	createListener.Header.Set("Idempotency-Key", "secure-dns-body-read-listener")
	authorize(createListener, token)
	createListenerRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createListenerRec, createListener)
	if createListenerRec.Code != http.StatusCreated {
		t.Fatalf("create listener failed: %d body=%s", createListenerRec.Code, createListenerRec.Body.String())
	}

	for _, test := range []struct {
		name      string
		path      string
		forbidden string
	}{
		{name: "policies", path: "/api/v1/secure-dns/policies", forbidden: "body-read-policy"},
		{name: "listeners", path: "/api/v1/secure-dns/listeners", forbidden: "body-read-listener"},
		{name: "status", path: "/api/v1/secure-dns/status", forbidden: "certificate-metadata-and-temporary-acme-dns01-proof-only"},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, test.path, bytes.NewBufferString(`{"unexpected":true}`))
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "REQUEST_BODY_NOT_ALLOWED" {
				t.Fatalf("body-bearing %s status/code=%d/%s body=%s, want body rejection", test.path, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), test.forbidden) {
				t.Fatalf("body-bearing %s exposed %q: %s", test.path, test.forbidden, rec.Body.String())
			}
		})
	}
}

func TestSecureDNSReadEndpointsRejectUnsupportedQueryBeforeDisclosure(t *testing.T) {
	srv, token := newAuthenticatedTestServerWithRoles(t, false, []string{rbac.RoleDNSAdmin})
	createPolicy := httptest.NewRequest(http.MethodPost, "/api/v1/secure-dns/policies", bytes.NewBufferString(`{"name":"query-read-policy","enabled":false,"protocols":["dot"]}`))
	createPolicy.Header.Set("Idempotency-Key", "secure-dns-query-read-policy")
	authorize(createPolicy, token)
	createPolicyRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createPolicyRec, createPolicy)
	if createPolicyRec.Code != http.StatusCreated {
		t.Fatalf("create policy failed: %d body=%s", createPolicyRec.Code, createPolicyRec.Body.String())
	}
	createListener := httptest.NewRequest(http.MethodPost, "/api/v1/secure-dns/listeners", bytes.NewBufferString(`{"name":"query-read-listener","policyId":"secure-dns-policy-1","protocol":"dot","keyFile":"/etc/hexdns/private/dnsdist.key","enabled":false}`))
	createListener.Header.Set("Idempotency-Key", "secure-dns-query-read-listener")
	authorize(createListener, token)
	createListenerRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createListenerRec, createListener)
	if createListenerRec.Code != http.StatusCreated {
		t.Fatalf("create listener failed: %d body=%s", createListenerRec.Code, createListenerRec.Body.String())
	}

	for _, test := range []struct {
		name      string
		path      string
		forbidden []string
	}{
		{name: "policies", path: "/api/v1/secure-dns/policies?name=query-secure-dns-secret", forbidden: []string{"query-read-policy", "query-secure-dns-secret"}},
		{name: "listeners", path: "/api/v1/secure-dns/listeners?listener=query-secure-dns-secret", forbidden: []string{"query-read-listener", "query-secure-dns-secret"}},
		{name: "status", path: "/api/v1/secure-dns/status?include=query-secure-dns-secret", forbidden: []string{"certificate-metadata-and-temporary-acme-dns01-proof-only", "query-secure-dns-secret"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, test.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
				t.Fatalf("query-bearing %s status/code=%d/%s body=%s, want query rejection", test.path, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			for _, forbidden := range test.forbidden {
				if strings.Contains(rec.Body.String(), forbidden) {
					t.Fatalf("query-bearing %s exposed %q: %s", test.path, forbidden, rec.Body.String())
				}
			}
		})
	}
}

func TestSecureDNSEnabledListenerBlockedByDefault(t *testing.T) {
	srv, token := newAuthenticatedTestServerWithRoles(t, false, []string{rbac.RoleDNSAdmin})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/secure-dns/listeners", bytes.NewBufferString(`{
		"name":"dot-edge",
		"protocol":"dot",
		"service":"dnsdist",
		"enabled":true,
		"certFile":"/etc/hexdns/certs/dnsdist.pem",
		"keyFile":"/etc/hexdns/private/dnsdist.key"
	}`))
	req.Header.Set("Idempotency-Key", "secure-dns-enabled-default")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusConflict {
		t.Fatalf("expected conflict while secure DNS is disabled, got %d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "SECURE_DNS_DISABLED") {
		t.Fatalf("expected SECURE_DNS_DISABLED, got %s", rec.Body.String())
	}
}

func TestSecureDNSDoQValidationIsUnsupportedAndRedacted(t *testing.T) {
	srv, token := newAuthenticatedTestServerWithRoles(t, false, []string{rbac.RoleDNSAdmin})
	create := httptest.NewRequest(http.MethodPost, "/api/v1/secure-dns/listeners", bytes.NewBufferString(`{
		"name":"doq-edge",
		"protocol":"doq",
		"service":"dnsdist",
		"enabled":false,
		"certFile":"/etc/hexdns/certs/dnsdist.pem",
		"keyFile":"/etc/hexdns/private/dnsdist.key"
	}`))
	create.Header.Set("Idempotency-Key", "secure-dns-doq-create")
	authorize(create, token)
	createRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createRec, create)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create listener failed: %d body=%s", createRec.Code, createRec.Body.String())
	}
	var createEnvelope struct {
		Data models.SecureDNSListener `json:"data"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &createEnvelope); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	validate := httptest.NewRequest(http.MethodPost, "/api/v1/secure-dns/listeners/"+createEnvelope.Data.ID+"/validate", nil)
	validate.Header.Set("Idempotency-Key", "secure-dns-doq-validate")
	authorize(validate, token)
	validateRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validateRec, validate)
	if validateRec.Code != http.StatusOK {
		t.Fatalf("validate failed: %d body=%s", validateRec.Code, validateRec.Body.String())
	}
	if strings.Contains(validateRec.Body.String(), "BEGIN PRIVATE KEY") || strings.Contains(validateRec.Body.String(), "private_key") {
		t.Fatalf("secure DNS response leaked private key material: %s", validateRec.Body.String())
	}
	if !strings.Contains(validateRec.Body.String(), `"status":"unsupported"`) && !strings.Contains(validateRec.Body.String(), `"status":"disabled"`) {
		t.Fatalf("expected unsupported/disabled validation, got %s", validateRec.Body.String())
	}
}

func TestSecureDNSRejectsPrivateKeyMaterialInPathFields(t *testing.T) {
	srv, token := newAuthenticatedTestServerWithRoles(t, false, []string{rbac.RoleDNSAdmin})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/secure-dns/listeners", bytes.NewBufferString(`{
		"name":"bad-key",
		"protocol":"dot",
		"keyFile":"inline_private_key_material"
	}`))
	req.Header.Set("Idempotency-Key", "secure-dns-private-key-reject")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected private key material rejection, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestSecureDNSAdministrationMutationsRejectMachinePrincipalBeforeStorage(t *testing.T) {
	tests := []struct {
		name string
		path string
		body string
	}{
		{
			name: "policy create",
			path: "/api/v1/secure-dns/policies",
			body: `{"name":"machine-policy","enabled":false,"protocols":["dot"]}`,
		},
		{
			name: "listener create",
			path: "/api/v1/secure-dns/listeners",
			body: `{"name":"machine-listener","protocol":"dot","keyFile":"/etc/hexdns/private/dnsdist.key","enabled":false}`,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			srv, _, st := newAuthenticatedSeedServer(t, false, []string{rbac.RoleDNSAdmin})
			_ = addAuthenticatedUser(t, st, "secure-dns-machine-owner-"+strings.ReplaceAll(test.name, " ", "-"), []string{rbac.RoleDNSAdmin})
			owner, err := st.GetUserByUsername(context.Background(), "secure-dns-machine-owner-"+strings.ReplaceAll(test.name, " ", "-"))
			if err != nil {
				t.Fatalf("GetUserByUsername: %v", err)
			}
			rawToken, tokenHash, tokenPrefix, err := auth.NewAPIToken()
			if err != nil {
				t.Fatalf("NewAPIToken: %v", err)
			}
			machine, err := st.CreateAPIToken(context.Background(), store.APITokenCreate{
				TokenHash:   tokenHash,
				TokenPrefix: tokenPrefix,
				DisplayName: "machine secure dns administrator",
				OwnerUserID: owner.ID,
				Scopes:      []string{string(rbac.PermissionDNSApply)},
			}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"})
			if err != nil {
				t.Fatalf("CreateAPIToken: %v", err)
			}
			policiesBefore, err := st.ListSecureDNSPolicies(context.Background())
			if err != nil {
				t.Fatalf("ListSecureDNSPolicies before machine denial: %v", err)
			}
			listenersBefore, err := st.ListSecureDNSListeners(context.Background())
			if err != nil {
				t.Fatalf("ListSecureDNSListeners before machine denial: %v", err)
			}
			auditsBefore := len(st.AuditEvents())
			req := httptest.NewRequest(http.MethodPost, test.path, bytes.NewBufferString(test.body))
			req.Header.Set("Idempotency-Key", "secure-dns-machine-denial-"+strings.ReplaceAll(test.name, " ", "-"))
			authorize(req, rawToken)
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden || responseErrorCode(t, rec) != "FORBIDDEN" {
				t.Fatalf("machine secure DNS %s status/code=%d/%s body=%s, want generic forbidden", test.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Pragma") != "no-cache" {
				t.Fatalf("denial cache headers = Cache-Control %q Pragma %q, want no-store and no-cache",
					rec.Header().Get("Cache-Control"), rec.Header().Get("Pragma"))
			}
			for _, forbidden := range []string{rawToken, tokenHash, "machine secure", "machine-policy", "machine-listener", "dnsdist.key"} {
				if strings.Contains(rec.Body.String(), forbidden) {
					t.Fatalf("machine secure DNS denial exposed forbidden marker %q: %s", forbidden, rec.Body.String())
				}
			}
			policiesAfter, err := st.ListSecureDNSPolicies(context.Background())
			if err != nil {
				t.Fatalf("ListSecureDNSPolicies after machine denial: %v", err)
			}
			if len(policiesAfter) != len(policiesBefore) {
				t.Fatalf("machine secure DNS %s changed policy count from %d to %d: %#v", test.name, len(policiesBefore), len(policiesAfter), policiesAfter)
			}
			listenersAfter, err := st.ListSecureDNSListeners(context.Background())
			if err != nil {
				t.Fatalf("ListSecureDNSListeners after machine denial: %v", err)
			}
			if len(listenersAfter) != len(listenersBefore) {
				t.Fatalf("machine secure DNS %s changed listener count from %d to %d: %#v", test.name, len(listenersBefore), len(listenersAfter), listenersAfter)
			}
			newEvents := st.AuditEvents()[auditsBefore:]
			if len(newEvents) != 1 || newEvents[0].Action != "authz.human_principal_required" ||
				newEvents[0].Result != "denied" || newEvents[0].ActorType != auth.ActorTypeAPIToken ||
				newEvents[0].ActorID != machine.ID {
				t.Fatalf("denial audit = %#v, want one machine-principal denial", newEvents)
			}
		})
	}
}

func TestSecureDNSPolicyRejectsDuplicateJSONBeforeStorage(t *testing.T) {
	srv, token, st := newAuthenticatedSeedServer(t, false, []string{rbac.RoleDNSAdmin})
	before, err := st.ListSecureDNSPolicies(context.Background())
	if err != nil {
		t.Fatalf("ListSecureDNSPolicies before duplicate create: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/secure-dns/policies", bytes.NewBufferString(`{"name":"ambiguous-first","name":"ambiguous-last","enabled":true,"enabled":false,"protocols":["dot"]}`))
	req.Header.Set("Idempotency-Key", "secure-dns-policy-duplicate-json")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_JSON" {
		t.Fatalf("duplicate secure DNS policy JSON status/code=%d/%s body=%s, want invalid JSON", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "ambiguous-first") || strings.Contains(rec.Body.String(), "ambiguous-last") {
		t.Fatalf("duplicate secure DNS policy response reflected submitted names: %s", rec.Body.String())
	}
	after, err := st.ListSecureDNSPolicies(context.Background())
	if err != nil {
		t.Fatalf("ListSecureDNSPolicies after duplicate create: %v", err)
	}
	if len(after) != len(before) {
		t.Fatalf("duplicate secure DNS policy create changed count from %d to %d: %#v", len(before), len(after), after)
	}

	valid := httptest.NewRequest(http.MethodPost, "/api/v1/secure-dns/policies", bytes.NewBufferString(`{"name":"valid-after-duplicate","enabled":false,"protocols":["dot"]}`))
	valid.Header.Set("Idempotency-Key", "secure-dns-policy-valid-after-duplicate-json")
	authorize(valid, token)
	validRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validRec, valid)
	if validRec.Code != http.StatusCreated {
		t.Fatalf("valid secure DNS policy after duplicate JSON status=%d body=%s", validRec.Code, validRec.Body.String())
	}
}

func TestSecureDNSListenerRejectsDuplicateJSONBeforePathStorage(t *testing.T) {
	srv, token, st := newAuthenticatedSeedServer(t, false, []string{rbac.RoleDNSAdmin})
	before, err := st.ListSecureDNSListeners(context.Background())
	if err != nil {
		t.Fatalf("ListSecureDNSListeners before duplicate create: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/secure-dns/listeners", bytes.NewBufferString(`{"name":"ambiguous-listener","protocol":"dot","keyFile":"inline_private_key_material","keyFile":"/etc/hexdns/private/dnsdist.key","enabled":false}`))
	req.Header.Set("Idempotency-Key", "secure-dns-listener-duplicate-json")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_JSON" {
		t.Fatalf("duplicate secure DNS listener JSON status/code=%d/%s body=%s, want invalid JSON", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "inline_private_key_material") || strings.Contains(rec.Body.String(), "dnsdist.key") {
		t.Fatalf("duplicate secure DNS listener response reflected submitted path material: %s", rec.Body.String())
	}
	after, err := st.ListSecureDNSListeners(context.Background())
	if err != nil {
		t.Fatalf("ListSecureDNSListeners after duplicate create: %v", err)
	}
	if len(after) != len(before) {
		t.Fatalf("duplicate secure DNS listener create changed count from %d to %d: %#v", len(before), len(after), after)
	}

	valid := httptest.NewRequest(http.MethodPost, "/api/v1/secure-dns/listeners", bytes.NewBufferString(`{"name":"valid-listener-after-duplicate","protocol":"dot","keyFile":"/etc/hexdns/private/dnsdist.key","enabled":false}`))
	valid.Header.Set("Idempotency-Key", "secure-dns-listener-valid-after-duplicate-json")
	authorize(valid, token)
	validRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validRec, valid)
	if validRec.Code != http.StatusCreated {
		t.Fatalf("valid secure DNS listener after duplicate JSON status=%d body=%s", validRec.Code, validRec.Body.String())
	}
}

func TestSecureDNSMutationsRejectUnsupportedQueryBeforeMutation(t *testing.T) {
	for _, withIDKey := range []bool{true, false} {
		name := "without idempotency"
		if withIDKey {
			name = "with idempotency"
		}

		t.Run("policy create "+name, func(t *testing.T) {
			srv, token, st := newAuthenticatedSeedServer(t, false, []string{rbac.RoleDNSAdmin})
			policiesBefore, err := st.ListSecureDNSPolicies(context.Background())
			if err != nil {
				t.Fatalf("ListSecureDNSPolicies before query create: %v", err)
			}
			auditsBefore := len(st.AuditEvents())
			req := httptest.NewRequest(http.MethodPost, "/api/v1/secure-dns/policies?name=query-secure-dns-secret", bytes.NewBufferString(`{`))
			if withIDKey {
				req.Header.Set("Idempotency-Key", "secure-dns-policy-query-reject")
			}
			authorize(req, token)
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
				t.Fatalf("query secure DNS policy create status/code=%d/%s body=%s, want query rejection", rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "query-secure-dns-secret") || strings.Contains(rec.Body.String(), "IDEMPOTENCY_KEY_REQUIRED") {
				t.Fatalf("query secure DNS policy create reflected query material or returned idempotency error first: %s", rec.Body.String())
			}
			policiesAfter, err := st.ListSecureDNSPolicies(context.Background())
			if err != nil {
				t.Fatalf("ListSecureDNSPolicies after query create: %v", err)
			}
			if len(policiesAfter) != len(policiesBefore) {
				t.Fatalf("query secure DNS policy create changed count from %d to %d: %#v", len(policiesBefore), len(policiesAfter), policiesAfter)
			}
			if len(st.AuditEvents()) != auditsBefore {
				t.Fatalf("query secure DNS policy create appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
			}
		})

		t.Run("listener create "+name, func(t *testing.T) {
			srv, token, st := newAuthenticatedSeedServer(t, false, []string{rbac.RoleDNSAdmin})
			listenersBefore, err := st.ListSecureDNSListeners(context.Background())
			if err != nil {
				t.Fatalf("ListSecureDNSListeners before query create: %v", err)
			}
			auditsBefore := len(st.AuditEvents())
			req := httptest.NewRequest(http.MethodPost, "/api/v1/secure-dns/listeners?protocol=query-secure-dns-secret", bytes.NewBufferString(`{`))
			if withIDKey {
				req.Header.Set("Idempotency-Key", "secure-dns-listener-query-reject")
			}
			authorize(req, token)
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
				t.Fatalf("query secure DNS listener create status/code=%d/%s body=%s, want query rejection", rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "query-secure-dns-secret") || strings.Contains(rec.Body.String(), "IDEMPOTENCY_KEY_REQUIRED") {
				t.Fatalf("query secure DNS listener create reflected query material or returned idempotency error first: %s", rec.Body.String())
			}
			listenersAfter, err := st.ListSecureDNSListeners(context.Background())
			if err != nil {
				t.Fatalf("ListSecureDNSListeners after query create: %v", err)
			}
			if len(listenersAfter) != len(listenersBefore) {
				t.Fatalf("query secure DNS listener create changed count from %d to %d: %#v", len(listenersBefore), len(listenersAfter), listenersAfter)
			}
			if len(st.AuditEvents()) != auditsBefore {
				t.Fatalf("query secure DNS listener create appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
			}
		})

		t.Run("listener validation "+name, func(t *testing.T) {
			srv, token, st := newAuthenticatedSeedServer(t, false, []string{rbac.RoleDNSAdmin})
			create := httptest.NewRequest(http.MethodPost, "/api/v1/secure-dns/listeners", bytes.NewBufferString(`{"name":"query-validation-listener","protocol":"dot","keyFile":"/etc/hexdns/private/dnsdist.key","enabled":false}`))
			create.Header.Set("Idempotency-Key", "secure-dns-validation-query-create")
			authorize(create, token)
			createRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(createRec, create)
			if createRec.Code != http.StatusCreated {
				t.Fatalf("create listener for query validation failed: %d body=%s", createRec.Code, createRec.Body.String())
			}
			var createEnvelope struct {
				Data models.SecureDNSListener `json:"data"`
			}
			if err := json.Unmarshal(createRec.Body.Bytes(), &createEnvelope); err != nil {
				t.Fatalf("decode create listener response: %v", err)
			}
			probesBefore, err := st.ListSecureDNSProbeResults(context.Background(), "", 25)
			if err != nil {
				t.Fatalf("ListSecureDNSProbeResults before query validation: %v", err)
			}
			auditsBefore := len(st.AuditEvents())
			validate := httptest.NewRequest(http.MethodPost, "/api/v1/secure-dns/listeners/"+createEnvelope.Data.ID+"/validate?probe=query-secure-dns-secret", nil)
			if withIDKey {
				validate.Header.Set("Idempotency-Key", "secure-dns-validation-query-reject")
			}
			authorize(validate, token)
			validateRec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(validateRec, validate)

			if validateRec.Code != http.StatusBadRequest || responseErrorCode(t, validateRec) != "INVALID_QUERY_PARAMETER" {
				t.Fatalf("query secure DNS validation status/code=%d/%s body=%s, want query rejection", validateRec.Code, responseErrorCode(t, validateRec), validateRec.Body.String())
			}
			if strings.Contains(validateRec.Body.String(), "query-secure-dns-secret") || strings.Contains(validateRec.Body.String(), createEnvelope.Data.ID) ||
				strings.Contains(validateRec.Body.String(), "IDEMPOTENCY_KEY_REQUIRED") {
				t.Fatalf("query secure DNS validation reflected query/listener material or returned idempotency error first: %s", validateRec.Body.String())
			}
			probesAfter, err := st.ListSecureDNSProbeResults(context.Background(), "", 25)
			if err != nil {
				t.Fatalf("ListSecureDNSProbeResults after query validation: %v", err)
			}
			if len(probesAfter) != len(probesBefore) {
				t.Fatalf("query secure DNS validation changed probe count from %d to %d: %#v", len(probesBefore), len(probesAfter), probesAfter)
			}
			if len(st.AuditEvents()) != auditsBefore {
				t.Fatalf("query secure DNS validation appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
			}
		})
	}
}

func containsTestString(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}
