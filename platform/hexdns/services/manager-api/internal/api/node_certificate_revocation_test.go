package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/store"
)

func TestNodeCertificateOverlapRevocationRequiresHumanAndRetiresOnlyPreviousIdentity(t *testing.T) {
	const oldFingerprint = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	const nextFingerprint = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	seed := store.NewSeedStore()
	adminToken := addAuthenticatedUser(t, seed, "certificate-retirement-admin", []string{rbac.RolePlatformAdmin})
	_, enrollmentHash, enrollmentPrefix, err := auth.NewEnrollmentToken()
	if err != nil {
		t.Fatalf("NewEnrollmentToken: %v", err)
	}
	if _, err := seed.CreateNodeEnrollmentToken(context.Background(), store.NodeEnrollmentTokenCreate{
		TokenHash: enrollmentHash, TokenPrefix: enrollmentPrefix, AllowedRoles: []models.NodeRole{models.NodeRoleResolver}, AllowedSite: "DC1",
	}, audit.Event{EventType: "test", Action: "test.enrollment", ObjectType: "node_enrollment_token", Result: "success"}); err != nil {
		t.Fatalf("CreateNodeEnrollmentToken: %v", err)
	}
	_, credentialHash, credentialPrefix, err := auth.NewNodeCredential()
	if err != nil {
		t.Fatalf("NewNodeCredential: %v", err)
	}
	node, _, err := seed.EnrollNode(context.Background(), store.NodeEnroll{
		TokenHash: enrollmentHash, CredentialHash: credentialHash, CredentialPrefix: credentialPrefix,
		Hostname: "agent-1", Site: "DC1", Roles: []models.NodeRole{models.NodeRoleResolver}, CertFingerprint: oldFingerprint,
	}, audit.Event{EventType: "test", Action: "test.node", ObjectType: "node", Result: "success"})
	if err != nil {
		t.Fatalf("EnrollNode: %v", err)
	}
	overlapUntil := time.Now().UTC().Add(time.Hour)
	if _, err := seed.UpdateNodeCertificate(context.Background(), node.ID, store.NodeCertificateUpdate{
		Fingerprint: nextFingerprint, Subject: "CN=agent-1", ExpiresAt: &overlapUntil, OverlapUntil: &overlapUntil,
	}, audit.Event{EventType: "test", Action: "test.node.renew", ObjectType: "node", Result: "success"}); err != nil {
		t.Fatalf("seed renewal: %v", err)
	}

	machineRaw, machineHash, machinePrefix, err := auth.NewAPIToken()
	if err != nil {
		t.Fatalf("NewAPIToken: %v", err)
	}
	owner, err := seed.GetUserByUsername(context.Background(), "certificate-retirement-admin")
	if err != nil {
		t.Fatalf("get owner: %v", err)
	}
	if _, err := seed.CreateAPIToken(context.Background(), store.APITokenCreate{
		TokenHash: machineHash, TokenPrefix: machinePrefix, DisplayName: "certificate retirement machine",
		OwnerUserID: owner.ID, Scopes: []string{string(rbac.PermissionNodesWrite)},
	}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"}); err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}
	srv := newTestServerWithStore(seed, false)
	list := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/nodes/"+node.ID+"/certificates/overlaps", nil)
		authorize(req, adminToken)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	listBefore := list()
	if listBefore.Code != http.StatusOK {
		t.Fatalf("overlap list status=%d body=%s, want 200", listBefore.Code, listBefore.Body.String())
	}
	if !strings.Contains(listBefore.Body.String(), oldFingerprint) || strings.Contains(listBefore.Body.String(), nextFingerprint) || strings.Contains(listBefore.Body.String(), "CN=agent-1") {
		t.Fatalf("overlap list did not expose only previous fingerprint metadata: %s", listBefore.Body.String())
	}
	request := func(token, fingerprint, key string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/certificates/revoke", bytes.NewBufferString(`{"fingerprint":"`+fingerprint+`"}`))
		req.Header.Set("Idempotency-Key", key)
		authorize(req, token)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	if response := request(machineRaw, oldFingerprint, "machine-retirement"); response.Code != http.StatusForbidden {
		t.Fatalf("machine revocation status=%d body=%s, want 403", response.Code, response.Body.String())
	}
	if _, err := seed.GetNodeByCertificateFingerprint(context.Background(), oldFingerprint); err != nil {
		t.Fatalf("old identity lookup after machine denial: %v", err)
	}

	if response := request(adminToken, nextFingerprint, "human-retirement-active"); response.Code != http.StatusConflict {
		t.Fatalf("active fingerprint status=%d body=%s, want 409", response.Code, response.Body.String())
	}
	response := request(adminToken, oldFingerprint, "human-retirement-valid")
	if response.Code != http.StatusOK {
		t.Fatalf("human revocation status=%d body=%s, want 200", response.Code, response.Body.String())
	}
	if _, err := seed.GetNodeByCertificateFingerprint(context.Background(), oldFingerprint); err != store.ErrNotFound {
		t.Fatalf("revoked old identity lookup error=%v, want ErrNotFound", err)
	}
	if _, err := seed.GetNodeByCertificateFingerprint(context.Background(), nextFingerprint); err != nil {
		t.Fatalf("active identity lookup after revocation: %v", err)
	}
	listAfter := list()
	if listAfter.Code != http.StatusOK {
		t.Fatalf("overlap list after revoke status=%d body=%s, want 200", listAfter.Code, listAfter.Body.String())
	}
	if strings.Contains(listAfter.Body.String(), oldFingerprint) || strings.Contains(listAfter.Body.String(), nextFingerprint) {
		t.Fatalf("overlap list after revoke exposed active or retired fingerprint: %s", listAfter.Body.String())
	}
	if response := request(adminToken, oldFingerprint, "human-retirement-repeat"); response.Code != http.StatusNotFound {
		t.Fatalf("repeat revocation status=%d body=%s, want 404", response.Code, response.Body.String())
	}
	for _, event := range seed.AuditEvents() {
		if event.Action == "node.certificate.overlap_revoked" {
			if strings.Contains(event.ErrorMessage, oldFingerprint) {
				t.Fatal("revocation audit error exposed certificate fingerprint")
			}
			auditBytes, err := json.Marshal(event)
			if err != nil {
				t.Fatalf("marshal revocation audit: %v", err)
			}
			auditJSON := string(auditBytes)
			if strings.Contains(auditJSON, oldFingerprint) {
				t.Fatalf("revocation audit exposed full certificate fingerprint: %s", auditJSON)
			}
			if !strings.Contains(auditJSON, oldFingerprint[:12]) {
				t.Fatalf("revocation audit omitted bounded fingerprint prefix: %s", auditJSON)
			}
			return
		}
	}
	t.Fatal("revocation audit event was not recorded")
}

func TestNodeCertificateOverlapRevocationRejectsMalformedFingerprintAliases(t *testing.T) {
	const oldFingerprint = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	const nextFingerprint = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	seed := store.NewSeedStore()
	adminToken := addAuthenticatedUser(t, seed, "certificate-retirement-strict-admin", []string{rbac.RolePlatformAdmin})
	_, enrollmentHash, enrollmentPrefix, err := auth.NewEnrollmentToken()
	if err != nil {
		t.Fatalf("NewEnrollmentToken: %v", err)
	}
	if _, err := seed.CreateNodeEnrollmentToken(context.Background(), store.NodeEnrollmentTokenCreate{
		TokenHash: enrollmentHash, TokenPrefix: enrollmentPrefix, AllowedRoles: []models.NodeRole{models.NodeRoleResolver}, AllowedSite: "DC1",
	}, audit.Event{EventType: "test", Action: "test.enrollment", ObjectType: "node_enrollment_token", Result: "success"}); err != nil {
		t.Fatalf("CreateNodeEnrollmentToken: %v", err)
	}
	_, credentialHash, credentialPrefix, err := auth.NewNodeCredential()
	if err != nil {
		t.Fatalf("NewNodeCredential: %v", err)
	}
	node, _, err := seed.EnrollNode(context.Background(), store.NodeEnroll{
		TokenHash: enrollmentHash, CredentialHash: credentialHash, CredentialPrefix: credentialPrefix,
		Hostname: "agent-strict", Site: "DC1", Roles: []models.NodeRole{models.NodeRoleResolver}, CertFingerprint: oldFingerprint,
	}, audit.Event{EventType: "test", Action: "test.node", ObjectType: "node", Result: "success"})
	if err != nil {
		t.Fatalf("EnrollNode: %v", err)
	}
	overlapUntil := time.Now().UTC().Add(time.Hour)
	if _, err := seed.UpdateNodeCertificate(context.Background(), node.ID, store.NodeCertificateUpdate{
		Fingerprint: nextFingerprint, Subject: "CN=agent-strict", ExpiresAt: &overlapUntil, OverlapUntil: &overlapUntil,
	}, audit.Event{EventType: "test", Action: "test.node.renew", ObjectType: "node", Result: "success"}); err != nil {
		t.Fatalf("seed renewal: %v", err)
	}
	srv := newTestServerWithStore(seed, false)

	auditsBeforeQuery := len(seed.AuditEvents())
	query := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/certificates/revoke?fingerprint=query-fingerprint-secret", bytes.NewBufferString(`{"fingerprint":`))
	query.Header.Set("Idempotency-Key", "malformed-certificate-revoke-query")
	authorize(query, adminToken)
	queryRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(queryRecorder, query)
	if queryRecorder.Code != http.StatusBadRequest || responseErrorCode(t, queryRecorder) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("query fingerprint revocation status/code=%d/%s body=%s", queryRecorder.Code, responseErrorCode(t, queryRecorder), queryRecorder.Body.String())
	}
	if strings.Contains(queryRecorder.Body.String(), "query-fingerprint-secret") || strings.Contains(queryRecorder.Body.String(), oldFingerprint) || strings.Contains(queryRecorder.Body.String(), nextFingerprint) {
		t.Fatalf("query fingerprint response exposed fingerprint material: %s", queryRecorder.Body.String())
	}
	if _, err := seed.GetNodeByCertificateFingerprint(context.Background(), oldFingerprint); err != nil {
		t.Fatalf("old identity lookup after query revocation denial: %v", err)
	}
	for _, event := range seed.AuditEvents()[auditsBeforeQuery:] {
		if event.Action == "node.certificate.overlap_revoked" {
			t.Fatalf("query fingerprint denial recorded revocation audit: %#v", event)
		}
	}

	queryWithoutIdempotency := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/certificates/revoke?fingerprint=query-fingerprint-secret", bytes.NewBufferString(`{"fingerprint":`))
	authorize(queryWithoutIdempotency, adminToken)
	queryWithoutIdempotencyRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(queryWithoutIdempotencyRecorder, queryWithoutIdempotency)
	if queryWithoutIdempotencyRecorder.Code != http.StatusBadRequest || responseErrorCode(t, queryWithoutIdempotencyRecorder) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("query fingerprint without idempotency status/code=%d/%s body=%s", queryWithoutIdempotencyRecorder.Code, responseErrorCode(t, queryWithoutIdempotencyRecorder), queryWithoutIdempotencyRecorder.Body.String())
	}
	if strings.Contains(queryWithoutIdempotencyRecorder.Body.String(), "IDEMPOTENCY_KEY_REQUIRED") || strings.Contains(queryWithoutIdempotencyRecorder.Body.String(), "query-fingerprint-secret") || strings.Contains(queryWithoutIdempotencyRecorder.Body.String(), oldFingerprint) || strings.Contains(queryWithoutIdempotencyRecorder.Body.String(), nextFingerprint) {
		t.Fatalf("query fingerprint without idempotency response exposed wrong boundary or fingerprint material: %s", queryWithoutIdempotencyRecorder.Body.String())
	}
	if _, err := seed.GetNodeByCertificateFingerprint(context.Background(), oldFingerprint); err != nil {
		t.Fatalf("old identity lookup after query-without-idempotency revocation denial: %v", err)
	}
	for _, event := range seed.AuditEvents()[auditsBeforeQuery:] {
		if event.Action == "node.certificate.overlap_revoked" {
			t.Fatalf("query-without-idempotency denial recorded revocation audit: %#v", event)
		}
	}

	for _, tc := range []struct {
		name        string
		fingerprint string
	}{
		{name: "padded", fingerprint: oldFingerprint + " "},
		{name: "lowercase", fingerprint: strings.ToLower(oldFingerprint)},
		{name: "replacement rune", fingerprint: oldFingerprint[:63] + "\ufffd"},
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/certificates/revoke", bytes.NewBufferString(`{"fingerprint":"`+tc.fingerprint+`"}`))
		req.Header.Set("Idempotency-Key", "malformed-certificate-revoke-"+strings.ReplaceAll(tc.name, " ", "-"))
		authorize(req, adminToken)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "CERTIFICATE_FINGERPRINT_INVALID" {
			t.Fatalf("%s malformed fingerprint status/code=%d/%s body=%s", tc.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), oldFingerprint) || strings.Contains(rec.Body.String(), strings.ToLower(oldFingerprint)) {
			t.Fatalf("%s malformed fingerprint response exposed fingerprint material: %s", tc.name, rec.Body.String())
		}
	}

	duplicate := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/certificates/revoke", bytes.NewBufferString(`{"fingerprint":"`+nextFingerprint+`","fingerprint":"`+oldFingerprint+`"}`))
	duplicate.Header.Set("Idempotency-Key", "malformed-certificate-revoke-duplicate")
	authorize(duplicate, adminToken)
	duplicateRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(duplicateRecorder, duplicate)
	if duplicateRecorder.Code != http.StatusBadRequest || responseErrorCode(t, duplicateRecorder) != "INVALID_JSON" {
		t.Fatalf("duplicate fingerprint revocation status/code=%d/%s body=%s", duplicateRecorder.Code, responseErrorCode(t, duplicateRecorder), duplicateRecorder.Body.String())
	}
	if strings.Contains(duplicateRecorder.Body.String(), oldFingerprint) || strings.Contains(duplicateRecorder.Body.String(), nextFingerprint) {
		t.Fatalf("duplicate fingerprint response exposed fingerprint material: %s", duplicateRecorder.Body.String())
	}
	if _, err := seed.GetNodeByCertificateFingerprint(context.Background(), oldFingerprint); err != nil {
		t.Fatalf("old identity lookup after malformed revocation denial: %v", err)
	}
	for _, event := range seed.AuditEvents() {
		if event.Action == "node.certificate.overlap_revoked" {
			t.Fatalf("malformed fingerprint denial recorded revocation audit: %#v", event)
		}
	}
}

func TestNodeCertificateOverlapListRejectsBodyAndQueryBeforeExposure(t *testing.T) {
	const oldFingerprint = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	const nextFingerprint = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	seed := store.NewSeedStore()
	adminToken := addAuthenticatedUser(t, seed, "certificate-list-admin", []string{rbac.RolePlatformAdmin})
	_, enrollmentHash, enrollmentPrefix, err := auth.NewEnrollmentToken()
	if err != nil {
		t.Fatalf("NewEnrollmentToken: %v", err)
	}
	if _, err := seed.CreateNodeEnrollmentToken(context.Background(), store.NodeEnrollmentTokenCreate{
		TokenHash: enrollmentHash, TokenPrefix: enrollmentPrefix, AllowedRoles: []models.NodeRole{models.NodeRoleResolver}, AllowedSite: "DC1",
	}, audit.Event{EventType: "test", Action: "test.enrollment", ObjectType: "node_enrollment_token", Result: "success"}); err != nil {
		t.Fatalf("CreateNodeEnrollmentToken: %v", err)
	}
	_, credentialHash, credentialPrefix, err := auth.NewNodeCredential()
	if err != nil {
		t.Fatalf("NewNodeCredential: %v", err)
	}
	node, _, err := seed.EnrollNode(context.Background(), store.NodeEnroll{
		TokenHash: enrollmentHash, CredentialHash: credentialHash, CredentialPrefix: credentialPrefix,
		Hostname: "agent-list", Site: "DC1", Roles: []models.NodeRole{models.NodeRoleResolver}, CertFingerprint: oldFingerprint,
	}, audit.Event{EventType: "test", Action: "test.node", ObjectType: "node", Result: "success"})
	if err != nil {
		t.Fatalf("EnrollNode: %v", err)
	}
	overlapUntil := time.Now().UTC().Add(time.Hour)
	if _, err := seed.UpdateNodeCertificate(context.Background(), node.ID, store.NodeCertificateUpdate{
		Fingerprint: nextFingerprint, Subject: "CN=agent-list", ExpiresAt: &overlapUntil, OverlapUntil: &overlapUntil,
	}, audit.Event{EventType: "test", Action: "test.node.renew", ObjectType: "node", Result: "success"}); err != nil {
		t.Fatalf("seed renewal: %v", err)
	}
	srv := newTestServerWithStore(seed, false)

	body := httptest.NewRequest(http.MethodGet, "/api/v1/nodes/"+node.ID+"/certificates/overlaps", bytes.NewBufferString(`{"fingerprint":"`+oldFingerprint+`"}`))
	authorize(body, adminToken)
	bodyRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(bodyRec, body)
	if bodyRec.Code != http.StatusBadRequest || responseErrorCode(t, bodyRec) != "REQUEST_BODY_NOT_ALLOWED" {
		t.Fatalf("overlap list with body status/code=%d/%s body=%s", bodyRec.Code, responseErrorCode(t, bodyRec), bodyRec.Body.String())
	}
	if strings.Contains(bodyRec.Body.String(), oldFingerprint) || strings.Contains(bodyRec.Body.String(), nextFingerprint) {
		t.Fatalf("overlap list with body exposed fingerprint material: %s", bodyRec.Body.String())
	}

	query := httptest.NewRequest(http.MethodGet, "/api/v1/nodes/"+node.ID+"/certificates/overlaps?fingerprint=query-fingerprint-secret", nil)
	authorize(query, adminToken)
	queryRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(queryRec, query)
	if queryRec.Code != http.StatusBadRequest || responseErrorCode(t, queryRec) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("overlap list with query status/code=%d/%s body=%s", queryRec.Code, responseErrorCode(t, queryRec), queryRec.Body.String())
	}
	if strings.Contains(queryRec.Body.String(), "query-fingerprint-secret") || strings.Contains(queryRec.Body.String(), oldFingerprint) || strings.Contains(queryRec.Body.String(), nextFingerprint) {
		t.Fatalf("overlap list with query exposed fingerprint material: %s", queryRec.Body.String())
	}
}
