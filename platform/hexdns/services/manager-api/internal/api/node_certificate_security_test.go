package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/pki"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/store"
)

func TestNodeCertificateEnrollmentAndRenewalBindCSRToNodeHostname(t *testing.T) {
	dir := t.TempDir()
	pkiManager, err := pki.New(pki.Config{
		Mode:          pki.ModeDevLocalCA,
		CACertFile:    filepath.Join(dir, "ca.pem"),
		CAKeyFile:     filepath.Join(dir, "ca-key.pem"),
		DevAutoCreate: true,
		NodeCertTTL:   time.Hour,
	})
	if err != nil {
		t.Fatalf("create test PKI: %v", err)
	}
	st := store.NewSeedStore()
	adminToken := addAuthenticatedUser(t, st, "certificate-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
		PKIManager:                   pkiManager,
		TLSRequireClientCertForAgent: true,
		NodeCertificateOverlap:       15 * time.Minute,
	})

	tokenRequest := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/enrollment-tokens", bytes.NewBufferString(`{"allowedRoles":["resolver"],"allowedSite":"DC1"}`))
	tokenRequest.Header.Set("Idempotency-Key", "certificate-scope-token")
	authorize(tokenRequest, adminToken)
	tokenResponse := httptest.NewRecorder()
	srv.Handler().ServeHTTP(tokenResponse, tokenRequest)
	if tokenResponse.Code != http.StatusCreated {
		t.Fatalf("create enrollment token status=%d body=%s", tokenResponse.Code, tokenResponse.Body.String())
	}
	var tokenEnvelope struct {
		Data nodeEnrollmentTokenResponse `json:"data"`
	}
	if err := json.Unmarshal(tokenResponse.Body.Bytes(), &tokenEnvelope); err != nil {
		t.Fatalf("decode enrollment token: %v", err)
	}

	maliciousEnrollment := agentEnrollRequest{
		Token:    tokenEnvelope.Data.Token,
		Hostname: "node-1",
		Site:     "DC1",
		Roles:    []models.NodeRole{models.NodeRoleResolver},
		CSRPem:   testNodeCSR(t, "node-other", []string{"manager.internal"}),
	}
	maliciousResponse := serveJSONRequest(t, srv, http.MethodPost, "/api/v1/agent/enroll", maliciousEnrollment, "")
	if maliciousResponse.Code != http.StatusBadRequest {
		t.Fatalf("caller-selected enrollment identity status=%d body=%s", maliciousResponse.Code, maliciousResponse.Body.String())
	}

	validEnrollment := maliciousEnrollment
	validEnrollment.CSRPem = testNodeCSR(t, "node-1", []string{"node-1"})
	validResponse := serveJSONRequest(t, srv, http.MethodPost, "/api/v1/agent/enroll", validEnrollment, "")
	if validResponse.Code != http.StatusCreated {
		t.Fatalf("valid enrollment status=%d body=%s", validResponse.Code, validResponse.Body.String())
	}
	var enrollmentEnvelope struct {
		Data agentEnrollResponse `json:"data"`
	}
	if err := json.Unmarshal(validResponse.Body.Bytes(), &enrollmentEnvelope); err != nil {
		t.Fatalf("decode valid enrollment: %v", err)
	}
	if enrollmentEnvelope.Data.NodeCredential == "" || enrollmentEnvelope.Data.Node.ID == "" {
		t.Fatalf("valid enrollment omitted identity: %#v", enrollmentEnvelope.Data)
	}
	oldCertificate := parseTestCertificate(t, enrollmentEnvelope.Data.NodeCertificate)

	queryRenewal := httptest.NewRequest(http.MethodPost, "/api/v1/agent/certificates/renew?csrPem=query-csr-secret", bytes.NewBufferString(`{"csrPem":`))
	authorize(queryRenewal, enrollmentEnvelope.Data.NodeCredential)
	queryRenewal.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{oldCertificate}}
	queryRenewalResponse := httptest.NewRecorder()
	srv.Handler().ServeHTTP(queryRenewalResponse, queryRenewal)
	if queryRenewalResponse.Code != http.StatusBadRequest || responseErrorCode(t, queryRenewalResponse) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("query renewal status/code=%d/%s body=%s, want invalid query", queryRenewalResponse.Code, responseErrorCode(t, queryRenewalResponse), queryRenewalResponse.Body.String())
	}
	if bytes.Contains(queryRenewalResponse.Body.Bytes(), []byte("query-csr-secret")) || bytes.Contains(queryRenewalResponse.Body.Bytes(), []byte("CERTIFICATE REQUEST")) {
		t.Fatalf("query renewal response exposed CSR material: %s", queryRenewalResponse.Body.String())
	}
	afterQuery, err := st.GetNode(context.Background(), enrollmentEnvelope.Data.Node.ID)
	if err != nil {
		t.Fatalf("read node after query renewal: %v", err)
	}
	if afterQuery.CertFingerprint != pki.FingerprintCertificate(oldCertificate) {
		t.Fatalf("query renewal mutated active fingerprint=%q, want %q", afterQuery.CertFingerprint, pki.FingerprintCertificate(oldCertificate))
	}

	validRenewalCSR := testNodeCSR(t, "node-1", []string{"node-1"})
	duplicateRenewalBody := fmt.Sprintf(`{"csrPem":%q,"csrPem":%q}`, testNodeCSR(t, "node-1", []string{"node-1", "manager.internal"}), validRenewalCSR)
	duplicateRenewal := httptest.NewRequest(http.MethodPost, "/api/v1/agent/certificates/renew", bytes.NewBufferString(duplicateRenewalBody))
	authorize(duplicateRenewal, enrollmentEnvelope.Data.NodeCredential)
	duplicateRenewal.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{oldCertificate}}
	duplicateRenewalResponse := httptest.NewRecorder()
	srv.Handler().ServeHTTP(duplicateRenewalResponse, duplicateRenewal)
	if duplicateRenewalResponse.Code != http.StatusBadRequest || responseErrorCode(t, duplicateRenewalResponse) != "INVALID_JSON" {
		t.Fatalf("duplicate renewal csrPem status/code=%d/%s body=%s, want invalid JSON", duplicateRenewalResponse.Code, responseErrorCode(t, duplicateRenewalResponse), duplicateRenewalResponse.Body.String())
	}
	if bytes.Contains(duplicateRenewalResponse.Body.Bytes(), []byte("CERTIFICATE REQUEST")) {
		t.Fatalf("duplicate renewal response exposed CSR material: %s", duplicateRenewalResponse.Body.String())
	}
	afterDuplicate, err := st.GetNode(context.Background(), enrollmentEnvelope.Data.Node.ID)
	if err != nil {
		t.Fatalf("read node after duplicate renewal: %v", err)
	}
	if afterDuplicate.CertFingerprint != pki.FingerprintCertificate(oldCertificate) {
		t.Fatalf("duplicate renewal mutated active fingerprint=%q, want %q", afterDuplicate.CertFingerprint, pki.FingerprintCertificate(oldCertificate))
	}

	trailingRenewal := agentCertificateRenewRequest{CSRPem: validRenewalCSR + validRenewalCSR}
	trailingRenewalResponse := serveJSONTLSRequest(t, srv, http.MethodPost, "/api/v1/agent/certificates/renew", trailingRenewal, enrollmentEnvelope.Data.NodeCredential, oldCertificate)
	if trailingRenewalResponse.Code != http.StatusBadRequest || responseErrorCode(t, trailingRenewalResponse) != "CSR_INVALID" {
		t.Fatalf("trailing renewal CSR status/code=%d/%s body=%s, want CSR_INVALID", trailingRenewalResponse.Code, responseErrorCode(t, trailingRenewalResponse), trailingRenewalResponse.Body.String())
	}
	if bytes.Contains(trailingRenewalResponse.Body.Bytes(), []byte("CERTIFICATE REQUEST")) {
		t.Fatalf("trailing renewal response exposed CSR material: %s", trailingRenewalResponse.Body.String())
	}
	afterTrailing, err := st.GetNode(context.Background(), enrollmentEnvelope.Data.Node.ID)
	if err != nil {
		t.Fatalf("read node after trailing renewal: %v", err)
	}
	if afterTrailing.CertFingerprint != pki.FingerprintCertificate(oldCertificate) {
		t.Fatalf("trailing renewal mutated active fingerprint=%q, want %q", afterTrailing.CertFingerprint, pki.FingerprintCertificate(oldCertificate))
	}

	maliciousRenewal := agentCertificateRenewRequest{CSRPem: testNodeCSR(t, "node-1", []string{"node-1", "manager.internal"})}
	maliciousRenewalResponse := serveJSONTLSRequest(t, srv, http.MethodPost, "/api/v1/agent/certificates/renew", maliciousRenewal, enrollmentEnvelope.Data.NodeCredential, oldCertificate)
	if maliciousRenewalResponse.Code != http.StatusBadRequest {
		t.Fatalf("caller-selected renewal SAN status=%d body=%s", maliciousRenewalResponse.Code, maliciousRenewalResponse.Body.String())
	}

	validRenewal := agentCertificateRenewRequest{CSRPem: validRenewalCSR}
	validRenewalResponse := serveJSONTLSRequest(t, srv, http.MethodPost, "/api/v1/agent/certificates/renew", validRenewal, enrollmentEnvelope.Data.NodeCredential, oldCertificate)
	if validRenewalResponse.Code != http.StatusOK {
		t.Fatalf("valid renewal status=%d body=%s", validRenewalResponse.Code, validRenewalResponse.Body.String())
	}
	newCertificate := parseTestCertificate(t, decodeEnvelopeString(t, validRenewalResponse.Body.Bytes(), "nodeCertificate"))
	renewedNode, err := st.GetNode(context.Background(), enrollmentEnvelope.Data.Node.ID)
	if err != nil {
		t.Fatalf("read renewed node metadata: %v", err)
	}
	if renewedNode.CertFingerprint != pki.FingerprintCertificate(newCertificate) {
		t.Fatalf("renewed active fingerprint=%q, want %q", renewedNode.CertFingerprint, pki.FingerprintCertificate(newCertificate))
	}
	oldIdentityRetry := httptest.NewRequest(http.MethodGet, "/api/v1/agent/desired-state", nil)
	authorize(oldIdentityRetry, enrollmentEnvelope.Data.NodeCredential)
	oldIdentityRetry.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{oldCertificate}}
	oldIdentityResponse := httptest.NewRecorder()
	srv.Handler().ServeHTTP(oldIdentityResponse, oldIdentityRetry)
	if oldIdentityResponse.Code == http.StatusUnauthorized {
		t.Fatalf("old certificate was rejected immediately after renewal: body=%s", oldIdentityResponse.Body.String())
	}

	oldHeartbeat := agentHeartbeatPayload{CertFingerprint: pki.FingerprintCertificate(oldCertificate), AgentVersion: "old-identity"}
	oldHeartbeatResponse := serveJSONTLSRequest(t, srv, http.MethodPost, "/api/v1/agent/heartbeat", oldHeartbeat, enrollmentEnvelope.Data.NodeCredential, oldCertificate)
	if oldHeartbeatResponse.Code != http.StatusOK {
		t.Fatalf("old identity heartbeat status=%d body=%s", oldHeartbeatResponse.Code, oldHeartbeatResponse.Body.String())
	}
	afterOldHeartbeat, err := st.GetNode(context.Background(), enrollmentEnvelope.Data.Node.ID)
	if err != nil {
		t.Fatalf("read node after old identity heartbeat: %v", err)
	}
	if afterOldHeartbeat.CertFingerprint != renewedNode.CertFingerprint {
		t.Fatalf("old identity heartbeat rewrote active fingerprint=%q, want %q", afterOldHeartbeat.CertFingerprint, renewedNode.CertFingerprint)
	}

	oldIdentityCredentialRotation := serveEmptyTLSRequest(t, srv, http.MethodPost, "/api/v1/agent/credentials/rotate", enrollmentEnvelope.Data.NodeCredential, oldCertificate)
	if oldIdentityCredentialRotation.Code != http.StatusUnauthorized || responseErrorCode(t, oldIdentityCredentialRotation) != "NODE_CERTIFICATE_CURRENT_IDENTITY_REQUIRED" {
		t.Fatalf("old identity credential rotation status/code=%d/%s body=%s, want active identity required", oldIdentityCredentialRotation.Code, responseErrorCode(t, oldIdentityCredentialRotation), oldIdentityCredentialRotation.Body.String())
	}

	oldIdentityRenewal := serveJSONTLSRequest(t, srv, http.MethodPost, "/api/v1/agent/certificates/renew", validRenewal, enrollmentEnvelope.Data.NodeCredential, oldCertificate)
	if oldIdentityRenewal.Code != http.StatusUnauthorized || responseErrorCode(t, oldIdentityRenewal) != "NODE_CERTIFICATE_CURRENT_IDENTITY_REQUIRED" {
		t.Fatalf("old identity renewal status/code=%d/%s body=%s, want active identity required", oldIdentityRenewal.Code, responseErrorCode(t, oldIdentityRenewal), oldIdentityRenewal.Body.String())
	}
	afterOldRenewal, err := st.GetNode(context.Background(), enrollmentEnvelope.Data.Node.ID)
	if err != nil {
		t.Fatalf("read node after old identity renewal: %v", err)
	}
	if afterOldRenewal.CertFingerprint != renewedNode.CertFingerprint {
		t.Fatalf("old identity renewal rewrote active fingerprint=%q, want %q", afterOldRenewal.CertFingerprint, renewedNode.CertFingerprint)
	}
}

func TestAgentCertificateRenewRejectsQueryBeforePKIDisclosure(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "renew-query-disabled-pki")
	auditsBefore := len(st.AuditEvents())

	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/certificates/renew?csrPem=query-csr-secret", bytes.NewBufferString(`{"csrPem":`))
	authorize(req, credential)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("query renewal with disabled PKI status/code=%d/%s body=%s, want invalid query",
			rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("query-csr-secret")) || bytes.Contains(rec.Body.Bytes(), []byte("PKI_DISABLED")) {
		t.Fatalf("query renewal with disabled PKI exposed query material or PKI state: %s", rec.Body.String())
	}
	after, err := st.GetNode(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("read node after query renewal: %v", err)
	}
	if after.CertFingerprint != node.CertFingerprint {
		t.Fatalf("query renewal with disabled PKI mutated node fingerprint=%q, want %q", after.CertFingerprint, node.CertFingerprint)
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("query renewal with disabled PKI appended audits: before=%d after=%d", auditsBefore, len(st.AuditEvents()))
	}
}

func TestBearerHeartbeatCannotClaimNodeCertificateFingerprint(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "heartbeat-fingerprint")
	response := serveJSONRequest(t, srv, http.MethodPost, "/api/v1/agent/heartbeat", agentHeartbeatPayload{
		CertFingerprint: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		AgentVersion:    "bearer-telemetry",
	}, credential)
	if response.Code != http.StatusOK {
		t.Fatalf("bearer heartbeat status=%d body=%s", response.Code, response.Body.String())
	}
	after, err := st.GetNode(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("read node after bearer heartbeat: %v", err)
	}
	if after.CertFingerprint != "" {
		t.Fatalf("bearer heartbeat claimed active certificate fingerprint %q", after.CertFingerprint)
	}
}

type agentHeartbeatPayload struct {
	CertFingerprint string `json:"certFingerprint,omitempty"`
	AgentVersion    string `json:"agentVersion,omitempty"`
}

func decodeEnvelopeString(t *testing.T, body []byte, field string) string {
	t.Helper()
	var envelope struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		t.Fatalf("decode response envelope: %v", err)
	}
	value := envelope.Data[field]
	if value == "" {
		t.Fatalf("response envelope missing %q", field)
	}
	return value
}

func serveJSONRequest(t *testing.T, srv *Server, method string, path string, payload any, token string) *httptest.ResponseRecorder {
	return serveJSONTLSRequest(t, srv, method, path, payload, token, nil)
}

func serveJSONTLSRequest(t *testing.T, srv *Server, method string, path string, payload any, token string, certificate *x509.Certificate) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	request := httptest.NewRequest(method, path, bytes.NewReader(body))
	if token != "" {
		authorize(request, token)
	}
	if certificate != nil {
		request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate}}
	}
	response := httptest.NewRecorder()
	srv.Handler().ServeHTTP(response, request)
	return response
}

func serveEmptyTLSRequest(t *testing.T, srv *Server, method string, path string, token string, certificate *x509.Certificate) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(method, path, nil)
	if token != "" {
		authorize(request, token)
	}
	if certificate != nil {
		request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate}}
	}
	response := httptest.NewRecorder()
	srv.Handler().ServeHTTP(response, request)
	return response
}

func parseTestCertificate(t *testing.T, value string) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode([]byte(value))
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatal("response did not contain a certificate")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse response certificate: %v", err)
	}
	return certificate
}

func testNodeCSR(t *testing.T, commonName string, dnsNames []string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CSR key: %v", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: commonName},
		DNSNames: dnsNames,
	}, key)
	if err != nil {
		t.Fatalf("create CSR: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}
