package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"hexdns.local/agent/internal/config"
	"hexdns.local/agent/internal/enrollment"
	"hexdns.local/agent/internal/mtls"
	"hexdns.local/agent/internal/state"
)

func TestVerifyRenewedIdentityUsesTheNewHTTPSClientCertificate(t *testing.T) {
	caCert, caKey, caPEM := reconnectTestCA(t)
	serverCertPEM, serverKey := reconnectTestCertificate(t, caCert, caKey, x509.ExtKeyUsageServerAuth, "manager", true)
	serverCert, err := tls.X509KeyPair(serverCertPEM, pemEncodeECKey(t, serverKey))
	if err != nil {
		t.Fatalf("build Manager TLS certificate: %v", err)
	}
	clientCertPEM, clientKey := reconnectTestCertificate(t, caCert, caKey, x509.ExtKeyUsageClientAuth, "node-1", false)

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agent/heartbeat" {
			t.Errorf("unexpected Manager path: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.TLS == nil || len(r.TLS.PeerCertificates) != 1 {
			t.Fatalf("Manager did not receive exactly one client certificate: %#v", r.TLS)
		}
		if got := r.TLS.PeerCertificates[0].Subject.CommonName; got != "node-1" {
			t.Errorf("client certificate common name = %q, want node-1", got)
		}
		var heartbeat struct {
			CertFingerprint string `json:"certFingerprint"`
		}
		if err := json.NewDecoder(r.Body).Decode(&heartbeat); err != nil {
			t.Errorf("decode reconnect heartbeat: %v", err)
		} else if heartbeat.CertFingerprint == "" {
			t.Error("reconnect heartbeat omitted the active certificate fingerprint")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{}}`))
	}))
	server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    reconnectCertPool(t, caCert),
	}
	server.StartTLS()
	defer server.Close()

	dir := t.TempDir()
	paths := mtls.DefaultCertPaths(dir)
	if err := os.MkdirAll(filepath.Dir(paths.KeyFile), 0o700); err != nil {
		t.Fatalf("create node certificate directory: %v", err)
	}
	if err := os.WriteFile(paths.KeyFile, pemEncodeECKey(t, clientKey), 0o600); err != nil {
		t.Fatalf("write node private key: %v", err)
	}
	if err := mtls.StoreCertificates(paths, string(clientCertPEM), string(caPEM)); err != nil {
		t.Fatalf("store node identity: %v", err)
	}

	cfg := config.Default()
	cfg.StateDir = dir
	cfg.ManagerURL = server.URL
	cfg.AuthMode = "mtls"
	cfg.RequireMTLS = true
	cfg.Hostname = "node-1"
	cfg.NodeID = "node-1"
	cfg.Roles = []string{"resolver"}
	st := state.State{NodeID: "node-1", NodeCredential: "node-secret"}
	if err := verifyRenewedIdentity(context.Background(), cfg, st); err != nil {
		t.Fatalf("renewed identity reconnect verification failed: %v", err)
	}
}

func TestVerifyRenewedIdentitySkipsBearerAndHTTPCompatibility(t *testing.T) {
	cfg := config.Default()
	cfg.ManagerURL = "http://manager.invalid"
	cfg.AuthMode = "bearer"
	if err := verifyRenewedIdentity(context.Background(), cfg, state.State{}); err != nil {
		t.Fatalf("bearer HTTP compatibility unexpectedly probed: %v", err)
	}
}

func TestRenewAgentCertificateRestoresPreviousIdentityWhenReconnectFails(t *testing.T) {
	caCert, caKey, caPEM := reconnectTestCA(t)
	serverCertPEM, serverKey := reconnectTestCertificate(t, caCert, caKey, x509.ExtKeyUsageServerAuth, "manager", true)
	serverCert, err := tls.X509KeyPair(serverCertPEM, pemEncodeECKey(t, serverKey))
	if err != nil {
		t.Fatalf("build Manager TLS certificate: %v", err)
	}
	oldCertPEM, oldKey := reconnectTestCertificate(t, caCert, caKey, x509.ExtKeyUsageClientAuth, "node-1", false)

	dir := t.TempDir()
	paths := mtls.DefaultCertPaths(dir)
	if err := mtls.StoreCertificatesWithKey(paths, string(oldCertPEM), string(caPEM), pemEncodeECKey(t, oldKey)); err != nil {
		t.Fatalf("store old node identity: %v", err)
	}
	certPath, err := mtls.CertificatePath(paths)
	if err != nil {
		t.Fatalf("resolve old identity path: %v", err)
	}
	oldInfo, err := mtls.Info(certPath)
	if err != nil {
		t.Fatalf("read old identity: %v", err)
	}
	if err := state.Save(dir, state.State{
		NodeID:          "node-1",
		NodeCredential:  "node-secret",
		CertFingerprint: oldInfo.Fingerprint,
		CertExpiresAt:   oldInfo.NotAfter,
	}); err != nil {
		t.Fatalf("save previous certificate metadata: %v", err)
	}

	var renewalRequests atomic.Int32
	var reconnectHeartbeats atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agent/certificates/renew":
			renewalRequests.Add(1)
			if r.TLS == nil || len(r.TLS.PeerCertificates) != 1 || r.TLS.PeerCertificates[0].Subject.CommonName != "node-1" {
				t.Fatalf("renewal did not authenticate with the current node identity: %#v", r.TLS)
			}
			var request enrollment.CertificateRenewRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Errorf("decode renewal request: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"errors":[{"code":"BAD_REQUEST","message":"bad request"}]}`))
				return
			}
			renewedCert := issueRenewalTestCertificate(t, caCert, caKey, csrPublicKey(t, request.CSRPem), 2)
			renewedLeaf := parseReconnectCertificate(t, []byte(renewedCert))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": enrollment.CertificateRenewResult{
					NodeCertificate:        renewedCert,
					CACertificate:          string(caPEM),
					CertificateFingerprint: reconnectCertificateFingerprint(renewedLeaf),
					CertificateExpiresAt:   renewedLeaf.NotAfter.UTC().Format(time.RFC3339Nano),
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agent/heartbeat":
			reconnectHeartbeats.Add(1)
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":[{"code":"FORBIDDEN","message":"renewed identity rejected"}]}`))
		default:
			t.Errorf("unexpected Manager request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errors":[{"code":"NOT_FOUND","message":"not found"}]}`))
		}
	}))
	server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    reconnectCertPool(t, caCert),
	}
	server.StartTLS()
	defer server.Close()

	cfg := config.Default()
	cfg.StateDir = dir
	cfg.ManagerURL = server.URL
	cfg.AuthMode = "mtls"
	cfg.RequireMTLS = true
	cfg.CertificateKeyRotationEnabled = true
	cfg.Hostname = "node-1"
	cfg.NodeID = "node-1"

	_, err = renewAgentCertificate(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "restored previous node identity") {
		t.Fatalf("renewAgentCertificate error = %v, want reconnect failure with restored identity", err)
	}
	if renewalRequests.Load() != 1 || reconnectHeartbeats.Load() != 1 {
		t.Fatalf("renewal/heartbeat requests = %d/%d, want 1/1", renewalRequests.Load(), reconnectHeartbeats.Load())
	}
	gotInfo, err := mtls.Info(certPath)
	if err != nil {
		t.Fatalf("read restored identity: %v", err)
	}
	if gotInfo.Fingerprint != oldInfo.Fingerprint {
		t.Fatalf("active fingerprint changed to %q after failed reconnect, want %q", gotInfo.Fingerprint, oldInfo.Fingerprint)
	}
	if _, err := mtls.ClientTLSConfigRequired(paths); err != nil {
		t.Fatalf("restored certificate/key pair is unusable: %v", err)
	}
	st, err := state.Load(dir)
	if err != nil {
		t.Fatalf("load state after failed renewal: %v", err)
	}
	if st.CertFingerprint != oldInfo.Fingerprint || st.CertExpiresAt != oldInfo.NotAfter {
		t.Fatalf("certificate metadata changed after failed renewal: %#v, want %s/%s", st, oldInfo.Fingerprint, oldInfo.NotAfter)
	}
}

func TestRenewAgentCertificateKeepsRenewedIdentityWhenStatePersistenceFailsAfterReconnect(t *testing.T) {
	caCert, caKey, caPEM := reconnectTestCA(t)
	serverCertPEM, serverKey := reconnectTestCertificate(t, caCert, caKey, x509.ExtKeyUsageServerAuth, "manager", true)
	serverCert, err := tls.X509KeyPair(serverCertPEM, pemEncodeECKey(t, serverKey))
	if err != nil {
		t.Fatalf("build Manager TLS certificate: %v", err)
	}
	oldCertPEM, oldKey := reconnectTestCertificate(t, caCert, caKey, x509.ExtKeyUsageClientAuth, "node-1", false)
	oldCert := parseReconnectCertificate(t, oldCertPEM)
	oldFingerprint := reconnectCertificateFingerprint(oldCert)

	stateDir := t.TempDir()
	certDir := t.TempDir()
	cfg := config.Default()
	cfg.StateDir = stateDir
	cfg.CACertPath = filepath.Join(certDir, "manager-ca.pem")
	cfg.ClientCertPath = filepath.Join(certDir, "node.pem")
	cfg.ClientKeyPath = filepath.Join(certDir, "node-key.pem")
	cfg.AuthMode = "mtls"
	cfg.RequireMTLS = true
	cfg.CertificateKeyRotationEnabled = true
	cfg.Hostname = "node-1"
	cfg.NodeID = "node-1"
	paths := certPathsForConfig(cfg)
	if err := mtls.StoreCertificatesWithKey(paths, string(oldCertPEM), string(caPEM), pemEncodeECKey(t, oldKey)); err != nil {
		t.Fatalf("store old node identity: %v", err)
	}
	if err := state.Save(stateDir, state.State{
		NodeID:          "node-1",
		NodeCredential:  "node-secret",
		CertFingerprint: oldFingerprint,
		CertExpiresAt:   oldCert.NotAfter.UTC().Format(time.RFC3339Nano),
	}); err != nil {
		t.Fatalf("save previous certificate metadata: %v", err)
	}

	var renewedFingerprint string
	var renewalRequests atomic.Int32
	var reconnectHeartbeats atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agent/certificates/renew":
			renewalRequests.Add(1)
			if r.TLS == nil || len(r.TLS.PeerCertificates) != 1 || reconnectCertificateFingerprint(r.TLS.PeerCertificates[0]) != oldFingerprint {
				t.Fatalf("renewal did not authenticate with the old node identity: %#v", r.TLS)
			}
			var request enrollment.CertificateRenewRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Errorf("decode renewal request: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"errors":[{"code":"BAD_REQUEST","message":"bad request"}]}`))
				return
			}
			renewedCert := issueRenewalTestCertificate(t, caCert, caKey, csrPublicKey(t, request.CSRPem), 2)
			renewedLeaf := parseReconnectCertificate(t, []byte(renewedCert))
			renewedFingerprint = reconnectCertificateFingerprint(renewedLeaf)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": enrollment.CertificateRenewResult{
					NodeCertificate:        renewedCert,
					CACertificate:          string(caPEM),
					CertificateFingerprint: renewedFingerprint,
					CertificateExpiresAt:   renewedLeaf.NotAfter.UTC().Format(time.RFC3339Nano),
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agent/heartbeat":
			reconnectHeartbeats.Add(1)
			if r.TLS == nil || len(r.TLS.PeerCertificates) != 1 {
				t.Fatalf("reconnect did not authenticate with a client certificate: %#v", r.TLS)
			}
			if got := reconnectCertificateFingerprint(r.TLS.PeerCertificates[0]); got != renewedFingerprint {
				t.Fatalf("reconnect client fingerprint=%q, want renewed %q", got, renewedFingerprint)
			}
			if err := os.Remove(state.Path(stateDir)); err != nil {
				t.Fatalf("remove state file before persistence failure: %v", err)
			}
			if err := os.Mkdir(state.Path(stateDir), 0o700); err != nil {
				t.Fatalf("replace state path with directory: %v", err)
			}
			_, _ = w.Write([]byte(`{"data":{}}`))
		default:
			t.Errorf("unexpected Manager request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errors":[{"code":"NOT_FOUND","message":"not found"}]}`))
		}
	}))
	server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    reconnectCertPool(t, caCert),
	}
	server.StartTLS()
	defer server.Close()
	cfg.ManagerURL = server.URL

	_, err = renewAgentCertificate(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "persist renewed certificate metadata") {
		t.Fatalf("renewAgentCertificate error = %v, want state persistence failure", err)
	}
	if strings.Contains(err.Error(), "restored previous node identity") {
		t.Fatalf("renewAgentCertificate restored old identity after successful reconnect: %v", err)
	}
	if renewalRequests.Load() != 1 || reconnectHeartbeats.Load() != 1 {
		t.Fatalf("renewal/heartbeat requests = %d/%d, want 1/1", renewalRequests.Load(), reconnectHeartbeats.Load())
	}
	certPath, err := mtls.CertificatePath(paths)
	if err != nil {
		t.Fatalf("resolve active identity path: %v", err)
	}
	gotInfo, err := mtls.Info(certPath)
	if err != nil {
		t.Fatalf("read active identity: %v", err)
	}
	if gotInfo.Fingerprint != renewedFingerprint || gotInfo.Fingerprint == oldFingerprint {
		t.Fatalf("active fingerprint=%q old=%q want renewed %q", gotInfo.Fingerprint, oldFingerprint, renewedFingerprint)
	}
}

func TestRenewAgentCertificateRejectsSymlinkedCurrentPrivateKeyBeforeRequest(t *testing.T) {
	caCert, caKey, caPEM := reconnectTestCA(t)
	oldCertPEM, oldKey := reconnectTestCertificate(t, caCert, caKey, x509.ExtKeyUsageClientAuth, "node-1", false)

	dir := t.TempDir()
	paths := mtls.DefaultCertPaths(dir)
	if err := mtls.StoreCertificatesWithKey(paths, string(oldCertPEM), string(caPEM), pemEncodeECKey(t, oldKey)); err != nil {
		t.Fatalf("store old node identity: %v", err)
	}
	certPath, err := mtls.CertificatePath(paths)
	if err != nil {
		t.Fatalf("resolve old identity path: %v", err)
	}
	oldInfo, err := mtls.Info(certPath)
	if err != nil {
		t.Fatalf("read old identity: %v", err)
	}
	realKeyPath := filepath.Join(t.TempDir(), "real-node-key.pem")
	if err := os.WriteFile(realKeyPath, pemEncodeECKey(t, oldKey), 0o600); err != nil {
		t.Fatalf("write real node private key: %v", err)
	}
	if err := os.Remove(paths.KeyFile); err != nil {
		t.Fatalf("remove direct node private key: %v", err)
	}
	if err := os.Symlink(realKeyPath, paths.KeyFile); err != nil {
		t.Fatalf("symlink node private key: %v", err)
	}
	if err := state.Save(dir, state.State{
		NodeID:          "node-1",
		NodeCredential:  "node-secret",
		CertFingerprint: oldInfo.Fingerprint,
		CertExpiresAt:   oldInfo.NotAfter,
	}); err != nil {
		t.Fatalf("save previous certificate metadata: %v", err)
	}

	var renewalRequests atomic.Int32
	manager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		renewalRequests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"errors":[{"code":"UNEXPECTED","message":"renewal should not start"}]}`))
	}))
	defer manager.Close()

	cfg := config.Default()
	cfg.StateDir = dir
	cfg.ManagerURL = manager.URL
	cfg.AuthMode = "bearer"
	cfg.CertificateKeyRotationEnabled = true
	cfg.Hostname = "node-1"
	cfg.NodeID = "node-1"

	_, err = renewAgentCertificate(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "read current private key before renewal") {
		t.Fatalf("renewAgentCertificate error = %v, want local private-key custody rejection", err)
	}
	if got := renewalRequests.Load(); got != 0 {
		t.Fatalf("renewal requests = %d, want none before private-key custody passes", got)
	}
}

func TestRenewAgentCertificateRejectsMismatchedManagerMetadataBeforeActivation(t *testing.T) {
	caCert, caKey, caPEM := reconnectTestCA(t)
	oldCertPEM, oldKey := reconnectTestCertificate(t, caCert, caKey, x509.ExtKeyUsageClientAuth, "node-1", false)

	dir := t.TempDir()
	paths := mtls.DefaultCertPaths(dir)
	if err := mtls.StoreCertificatesWithKey(paths, string(oldCertPEM), string(caPEM), pemEncodeECKey(t, oldKey)); err != nil {
		t.Fatalf("store old node identity: %v", err)
	}
	certPath, err := mtls.CertificatePath(paths)
	if err != nil {
		t.Fatalf("resolve old identity path: %v", err)
	}
	oldInfo, err := mtls.Info(certPath)
	if err != nil {
		t.Fatalf("read old identity: %v", err)
	}
	if err := state.Save(dir, state.State{
		NodeID:          "node-1",
		NodeCredential:  "node-secret",
		CertFingerprint: oldInfo.Fingerprint,
		CertExpiresAt:   oldInfo.NotAfter,
	}); err != nil {
		t.Fatalf("save previous certificate metadata: %v", err)
	}

	for _, test := range []struct {
		name string
		edit func(enrollment.CertificateRenewResult) enrollment.CertificateRenewResult
		want string
	}{
		{name: "missing fingerprint", edit: func(result enrollment.CertificateRenewResult) enrollment.CertificateRenewResult {
			result.CertificateFingerprint = ""
			return result
		}, want: "response is incomplete"},
		{name: "missing expiry", edit: func(result enrollment.CertificateRenewResult) enrollment.CertificateRenewResult {
			result.CertificateExpiresAt = ""
			return result
		}, want: "response is incomplete"},
		{name: "fingerprint", edit: func(result enrollment.CertificateRenewResult) enrollment.CertificateRenewResult {
			result.CertificateFingerprint = strings.Repeat("A", 64)
			return result
		}, want: "fingerprint"},
		{name: "expiry", edit: func(result enrollment.CertificateRenewResult) enrollment.CertificateRenewResult {
			result.CertificateExpiresAt = time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339Nano)
			return result
		}, want: "expiry"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var reconnectHeartbeats atomic.Int32
			manager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agent/certificates/renew":
					if got := r.Header.Get("Authorization"); got != "Bearer node-secret" {
						t.Errorf("authorization header = %q, want bearer credential", got)
					}
					var request enrollment.CertificateRenewRequest
					if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
						t.Errorf("decode renewal request: %v", err)
						w.WriteHeader(http.StatusBadRequest)
						_, _ = w.Write([]byte(`{"errors":[{"code":"BAD_REQUEST","message":"bad request"}]}`))
						return
					}
					renewedCert := issueRenewalTestCertificate(t, caCert, caKey, csrPublicKey(t, request.CSRPem), 2)
					renewedLeaf := parseReconnectCertificate(t, []byte(renewedCert))
					result := test.edit(enrollment.CertificateRenewResult{
						NodeCertificate:        renewedCert,
						CACertificate:          string(caPEM),
						CertificateFingerprint: reconnectCertificateFingerprint(renewedLeaf),
						CertificateExpiresAt:   renewedLeaf.NotAfter.UTC().Format(time.RFC3339Nano),
					})
					_ = json.NewEncoder(w).Encode(map[string]any{"data": result})
				case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agent/heartbeat":
					reconnectHeartbeats.Add(1)
					_, _ = w.Write([]byte(`{"data":{}}`))
				default:
					t.Errorf("unexpected Manager request: %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
					_, _ = w.Write([]byte(`{"errors":[{"code":"NOT_FOUND","message":"not found"}]}`))
				}
			}))
			defer manager.Close()

			cfg := config.Default()
			cfg.StateDir = dir
			cfg.ManagerURL = manager.URL
			cfg.AuthMode = "bearer"
			cfg.Hostname = "node-1"
			cfg.NodeID = "node-1"

			_, err := renewAgentCertificate(context.Background(), cfg)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("renewAgentCertificate error = %v, want %s", err, test.want)
			}
			if reconnectHeartbeats.Load() != 0 {
				t.Fatalf("reconnect heartbeats = %d, want no activation probe after metadata mismatch", reconnectHeartbeats.Load())
			}
			gotInfo, err := mtls.Info(certPath)
			if err != nil {
				t.Fatalf("read active identity after rejected renewal: %v", err)
			}
			if gotInfo.Fingerprint != oldInfo.Fingerprint {
				t.Fatalf("active fingerprint changed to %q after metadata rejection, want %q", gotInfo.Fingerprint, oldInfo.Fingerprint)
			}
			st, err := state.Load(dir)
			if err != nil {
				t.Fatalf("load state after rejected renewal: %v", err)
			}
			if st.CertFingerprint != oldInfo.Fingerprint || st.CertExpiresAt != oldInfo.NotAfter {
				t.Fatalf("certificate metadata changed after rejected renewal: %#v, want %s/%s", st, oldInfo.Fingerprint, oldInfo.NotAfter)
			}
		})
	}
}

func TestEnrollRejectsMismatchedCertificateMetadataBeforeActivation(t *testing.T) {
	caCert, caKey, caPEM := reconnectTestCA(t)

	for _, test := range []struct {
		name string
		edit func(enrollment.Result) enrollment.Result
		want string
	}{
		{name: "missing fingerprint", edit: func(result enrollment.Result) enrollment.Result {
			result.CertificateFingerprint = ""
			return result
		}, want: "certificate metadata"},
		{name: "missing expiry", edit: func(result enrollment.Result) enrollment.Result {
			result.CertificateExpiresAt = ""
			return result
		}, want: "certificate metadata"},
		{name: "fingerprint", edit: func(result enrollment.Result) enrollment.Result {
			result.CertificateFingerprint = strings.Repeat("B", 64)
			return result
		}, want: "fingerprint"},
		{name: "expiry", edit: func(result enrollment.Result) enrollment.Result {
			result.CertificateExpiresAt = time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339Nano)
			return result
		}, want: "expiry"},
	} {
		t.Run(test.name, func(t *testing.T) {
			manager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/enroll" {
					t.Errorf("unexpected Manager request: %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
					_, _ = w.Write([]byte(`{"errors":[{"code":"NOT_FOUND","message":"not found"}]}`))
					return
				}
				var request enrollment.Request
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					t.Errorf("decode enrollment request: %v", err)
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"errors":[{"code":"BAD_REQUEST","message":"bad request"}]}`))
					return
				}
				if request.Token != "enroll-token" || request.Hostname != "node-1" || strings.TrimSpace(request.CSRPem) == "" {
					t.Errorf("enrollment request = %#v", request)
				}
				cert := issueRenewalTestCertificate(t, caCert, caKey, csrPublicKey(t, request.CSRPem), 2)
				leaf := parseReconnectCertificate(t, []byte(cert))
				result := test.edit(enrollment.Result{
					Node: enrollment.Node{
						ID: "node-1", Hostname: "node-1", Roles: []string{"resolver"}, Status: "active",
					},
					NodeCredential:         "node-secret",
					CredentialPrefix:       "node",
					CredentialExpiresAt:    "2026-07-25T10:00:00Z",
					NodeCertificate:        cert,
					CACertificate:          string(caPEM),
					CertificateFingerprint: reconnectCertificateFingerprint(leaf),
					CertificateExpiresAt:   leaf.NotAfter.UTC().Format(time.RFC3339Nano),
				})
				_ = json.NewEncoder(w).Encode(map[string]any{"data": result})
			}))
			defer manager.Close()

			cfg := config.Default()
			cfg.StateDir = t.TempDir()
			cfg.ManagerURL = manager.URL
			cfg.AuthMode = "auto"
			cfg.Hostname = "node-1"
			cfg.NodeID = "node-1"
			cfg.Roles = []string{"resolver"}
			cfg.EnrollmentToken = "enroll-token"

			err := cmdEnroll(cfg)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("cmdEnroll error = %v, want %s rejection", err, test.want)
			}
			st, loadErr := state.Load(cfg.StateDir)
			if loadErr != nil {
				t.Fatalf("load state after rejected enrollment: %v", loadErr)
			}
			if st.NodeID != "" || st.NodeCredential != "" || st.CertFingerprint != "" || st.CertExpiresAt != "" {
				t.Fatalf("rejected enrollment persisted state: %#v", st)
			}
			if _, err := os.Stat(certPathsForConfig(cfg).CertFile); err == nil || !os.IsNotExist(err) {
				t.Fatal("rejected enrollment activated certificate material")
			}
		})
	}
}

func TestEnrollRejectsMalformedNodeCredentialBeforeStatePersistence(t *testing.T) {
	for _, test := range []struct {
		name       string
		credential string
	}{
		{name: "padded", credential: " node-secret"},
		{name: "control", credential: "node-secret\ninjected"},
		{name: "overlong", credential: strings.Repeat("n", 513)},
	} {
		t.Run(test.name, func(t *testing.T) {
			manager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/enroll" {
					t.Errorf("unexpected Manager request: %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
					_, _ = w.Write([]byte(`{"errors":[{"code":"NOT_FOUND","message":"not found"}]}`))
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"data": enrollment.Result{
					Node: enrollment.Node{
						ID: "node-1", Hostname: "node-1", Roles: []string{"resolver"}, Status: "active",
					},
					NodeCredential:      test.credential,
					CredentialPrefix:    "node",
					CredentialExpiresAt: "2026-07-25T10:00:00Z",
				}})
			}))
			defer manager.Close()

			cfg := config.Default()
			cfg.StateDir = t.TempDir()
			cfg.ManagerURL = manager.URL
			cfg.AuthMode = "bearer"
			cfg.Hostname = "node-1"
			cfg.NodeID = "node-1"
			cfg.Roles = []string{"resolver"}
			cfg.EnrollmentToken = "enroll-token"

			err := cmdEnroll(cfg)
			if err == nil || !strings.Contains(err.Error(), "node credential") {
				t.Fatalf("cmdEnroll error = %v, want node credential rejection", err)
			}
			st, loadErr := state.Load(cfg.StateDir)
			if loadErr != nil {
				t.Fatalf("load state after rejected credential: %v", loadErr)
			}
			if st.NodeID != "" || st.NodeCredential != "" {
				t.Fatalf("rejected credential persisted state: %#v", st)
			}
		})
	}
}

func TestEnrollRejectsMalformedEnrollmentTokenBeforeManagerRequest(t *testing.T) {
	for _, test := range []struct {
		name  string
		token string
	}{
		{name: "empty", token: ""},
		{name: "padded", token: " enroll-token"},
		{name: "control", token: "enroll-token\ninjected"},
		{name: "overlong", token: strings.Repeat("t", 513)},
	} {
		t.Run(test.name, func(t *testing.T) {
			var requests int32
			manager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				atomic.AddInt32(&requests, 1)
				w.WriteHeader(http.StatusInternalServerError)
			}))
			defer manager.Close()

			cfg := config.Default()
			cfg.StateDir = t.TempDir()
			cfg.ManagerURL = manager.URL
			cfg.AuthMode = "bearer"
			cfg.Hostname = "node-1"
			cfg.NodeID = "node-1"
			cfg.Roles = []string{"resolver"}
			cfg.EnrollmentToken = test.token

			err := cmdEnroll(cfg)
			if err == nil || !strings.Contains(err.Error(), "enrollment token") {
				t.Fatalf("cmdEnroll error = %v, want enrollment token rejection", err)
			}
			if got := atomic.LoadInt32(&requests); got != 0 {
				t.Fatalf("cmdEnroll sent %d Manager requests with malformed enrollment token", got)
			}
			st, loadErr := state.Load(cfg.StateDir)
			if loadErr != nil {
				t.Fatalf("load state after rejected enrollment token: %v", loadErr)
			}
			if st.NodeID != "" || st.NodeCredential != "" {
				t.Fatalf("rejected enrollment token persisted state: %#v", st)
			}
		})
	}
}

func TestEnrollRejectsDirectProductionPostureBeforeManagerRequest(t *testing.T) {
	var requests int32
	manager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{}})
	}))
	defer manager.Close()

	cfg := config.Default()
	cfg.StateDir = t.TempDir()
	cfg.ManagerURL = manager.URL
	cfg.RuntimeProfile = "production"
	cfg.ExpectedEnvironment = "production"
	cfg.AuthMode = "bearer"
	cfg.Hostname = "node-1"
	cfg.NodeID = "node-1"
	cfg.Roles = []string{"resolver"}
	cfg.EnrollmentToken = "enroll-token"

	err := cmdEnroll(cfg)
	if err == nil || (!strings.Contains(err.Error(), "managerUrl") && !strings.Contains(err.Error(), "production runtime profile")) {
		t.Fatalf("cmdEnroll error = %v, want command config posture rejection", err)
	}
	if got := atomic.LoadInt32(&requests); got != 0 {
		t.Fatalf("cmdEnroll sent %d Manager requests before production posture validation", got)
	}
	st, loadErr := state.Load(cfg.StateDir)
	if loadErr != nil {
		t.Fatalf("load state after rejected enrollment: %v", loadErr)
	}
	if st.NodeID != "" || st.NodeCredential != "" {
		t.Fatalf("rejected enrollment persisted state: %#v", st)
	}
}

func TestEnrollRejectsMalformedNodeIDBeforeStatePersistence(t *testing.T) {
	for _, test := range []struct {
		name   string
		nodeID string
	}{
		{name: "padded", nodeID: " node-1"},
		{name: "control", nodeID: "node-1\n"},
		{name: "slash", nodeID: "node/1"},
		{name: "overlong", nodeID: strings.Repeat("n", maxDesiredStateNodeIDBytes+1)},
	} {
		t.Run(test.name, func(t *testing.T) {
			manager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/enroll" {
					t.Errorf("unexpected Manager request: %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
					_, _ = w.Write([]byte(`{"errors":[{"code":"NOT_FOUND","message":"not found"}]}`))
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"data": enrollment.Result{
					Node: enrollment.Node{
						ID: test.nodeID, Hostname: "node-1", Roles: []string{"resolver"}, Status: "active",
					},
					NodeCredential:      "node-secret",
					CredentialPrefix:    "node",
					CredentialExpiresAt: "2026-07-25T10:00:00Z",
				}})
			}))
			defer manager.Close()

			cfg := config.Default()
			cfg.StateDir = t.TempDir()
			cfg.ManagerURL = manager.URL
			cfg.AuthMode = "bearer"
			cfg.Hostname = "node-1"
			cfg.NodeID = "unregistered"
			cfg.Roles = []string{"resolver"}
			cfg.EnrollmentToken = "enroll-token"

			err := cmdEnroll(cfg)
			if err == nil || !strings.Contains(err.Error(), "node identity") {
				t.Fatalf("cmdEnroll error = %v, want node identity rejection", err)
			}
			st, loadErr := state.Load(cfg.StateDir)
			if loadErr != nil {
				t.Fatalf("load state after rejected node identity: %v", loadErr)
			}
			if st.NodeID != "" || st.NodeCredential != "" {
				t.Fatalf("rejected node identity persisted state: %#v", st)
			}
		})
	}
}

func TestEnrollRejectsMalformedCredentialPrefixBeforeStatePersistence(t *testing.T) {
	for _, test := range []struct {
		name   string
		prefix string
	}{
		{name: "padded", prefix: " hexdns_node_abc"},
		{name: "control", prefix: "hexdns_node_abc\ninjected"},
		{name: "slash", prefix: "hexdns/node/abc"},
		{name: "overlong", prefix: strings.Repeat("n", maxEnrollmentCredentialPrefixBytes+1)},
	} {
		t.Run(test.name, func(t *testing.T) {
			manager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/enroll" {
					t.Errorf("unexpected Manager request: %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
					_, _ = w.Write([]byte(`{"errors":[{"code":"NOT_FOUND","message":"not found"}]}`))
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"data": enrollment.Result{
					Node: enrollment.Node{
						ID: "node-1", Hostname: "node-1", Roles: []string{"resolver"}, Status: "active",
					},
					NodeCredential:      "node-secret",
					CredentialPrefix:    test.prefix,
					CredentialExpiresAt: "2026-07-25T10:00:00Z",
				}})
			}))
			defer manager.Close()

			cfg := config.Default()
			cfg.StateDir = t.TempDir()
			cfg.ManagerURL = manager.URL
			cfg.AuthMode = "bearer"
			cfg.Hostname = "node-1"
			cfg.NodeID = "node-1"
			cfg.Roles = []string{"resolver"}
			cfg.EnrollmentToken = "enroll-token"

			err := cmdEnroll(cfg)
			if err == nil || !strings.Contains(err.Error(), "credential prefix") {
				t.Fatalf("cmdEnroll error = %v, want credential prefix rejection", err)
			}
			st, loadErr := state.Load(cfg.StateDir)
			if loadErr != nil {
				t.Fatalf("load state after rejected credential prefix: %v", loadErr)
			}
			if st.NodeID != "" || st.NodeCredential != "" || st.CredentialPrefix != "" {
				t.Fatalf("rejected credential prefix persisted state: %#v", st)
			}
		})
	}
}

func TestRenewAgentCertificateAcceptsNewNodeCAWithCurrentManagerTrust(t *testing.T) {
	oldCA, oldCAKey, oldCAPEM := reconnectTestCA(t)
	newCA, newCAKey, newCAPEM := reconnectTestCA(t)
	serverCertPEM, serverKey := reconnectTestCertificate(t, oldCA, oldCAKey, x509.ExtKeyUsageServerAuth, "manager", true)
	serverCert, err := tls.X509KeyPair(serverCertPEM, pemEncodeECKey(t, serverKey))
	if err != nil {
		t.Fatalf("build Manager TLS certificate: %v", err)
	}
	oldCertPEM, oldKey := reconnectTestCertificate(t, oldCA, oldCAKey, x509.ExtKeyUsageClientAuth, "node-1", false)
	oldCert := parseReconnectCertificate(t, oldCertPEM)
	oldFingerprint := reconnectCertificateFingerprint(oldCert)

	dir := t.TempDir()
	paths := mtls.DefaultCertPaths(dir)
	if err := mtls.StoreCertificatesWithKey(paths, string(oldCertPEM), string(oldCAPEM), pemEncodeECKey(t, oldKey)); err != nil {
		t.Fatalf("store old node identity: %v", err)
	}
	if err := state.Save(dir, state.State{NodeID: "node-1", NodeCredential: "node-secret"}); err != nil {
		t.Fatalf("save initial state: %v", err)
	}

	var renewedFingerprint string
	var renewalRequests atomic.Int32
	var reconnectHeartbeats atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agent/certificates/renew":
			renewalRequests.Add(1)
			if r.TLS == nil || len(r.TLS.PeerCertificates) != 1 || reconnectCertificateFingerprint(r.TLS.PeerCertificates[0]) != oldFingerprint {
				t.Fatalf("renewal did not authenticate with the old node identity: %#v", r.TLS)
			}
			var request enrollment.CertificateRenewRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Errorf("decode renewal request: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"errors":[{"code":"BAD_REQUEST","message":"bad request"}]}`))
				return
			}
			renewedCert := issueRenewalTestCertificate(t, newCA, newCAKey, csrPublicKey(t, request.CSRPem), 2)
			renewedLeaf := parseReconnectCertificate(t, []byte(renewedCert))
			renewedFingerprint = reconnectCertificateFingerprint(renewedLeaf)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": enrollment.CertificateRenewResult{
					NodeCertificate:        renewedCert,
					CACertificate:          string(newCAPEM) + string(oldCAPEM),
					CertificateFingerprint: renewedFingerprint,
					CertificateExpiresAt:   renewedLeaf.NotAfter.UTC().Format(time.RFC3339Nano),
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agent/heartbeat":
			reconnectHeartbeats.Add(1)
			if r.TLS == nil || len(r.TLS.PeerCertificates) != 1 {
				t.Fatalf("reconnect did not authenticate with a client certificate: %#v", r.TLS)
			}
			if got := reconnectCertificateFingerprint(r.TLS.PeerCertificates[0]); got != renewedFingerprint {
				t.Fatalf("reconnect client fingerprint=%q, want renewed %q", got, renewedFingerprint)
			}
			var heartbeat struct {
				CertFingerprint string `json:"certFingerprint"`
			}
			if err := json.NewDecoder(r.Body).Decode(&heartbeat); err != nil {
				t.Errorf("decode reconnect heartbeat: %v", err)
			} else if heartbeat.CertFingerprint != renewedFingerprint {
				t.Errorf("heartbeat fingerprint=%q, want renewed %q", heartbeat.CertFingerprint, renewedFingerprint)
			}
			_, _ = w.Write([]byte(`{"data":{}}`))
		default:
			t.Errorf("unexpected Manager request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errors":[{"code":"NOT_FOUND","message":"not found"}]}`))
		}
	}))
	server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    reconnectCertPool(t, oldCA, newCA),
	}
	server.StartTLS()
	defer server.Close()

	cfg := config.Default()
	cfg.StateDir = dir
	cfg.ManagerURL = server.URL
	cfg.AuthMode = "mtls"
	cfg.RequireMTLS = true
	cfg.CertificateKeyRotationEnabled = true
	cfg.Hostname = "node-1"
	cfg.NodeID = "node-1"

	info, err := renewAgentCertificate(context.Background(), cfg)
	if err != nil {
		t.Fatalf("renewAgentCertificate with CA rollover bundle returned error: %v", err)
	}
	if renewalRequests.Load() != 1 || reconnectHeartbeats.Load() != 1 {
		t.Fatalf("renewal/heartbeat requests = %d/%d, want 1/1", renewalRequests.Load(), reconnectHeartbeats.Load())
	}
	if info.Fingerprint != renewedFingerprint || info.Fingerprint == oldFingerprint {
		t.Fatalf("renewed info fingerprint=%q old=%q want renewed %q", info.Fingerprint, oldFingerprint, renewedFingerprint)
	}
	st, err := state.Load(dir)
	if err != nil {
		t.Fatalf("load state after successful rollover renewal: %v", err)
	}
	if st.CertFingerprint != renewedFingerprint || st.CertExpiresAt != info.NotAfter {
		t.Fatalf("certificate metadata=%s/%s, want %s/%s", st.CertFingerprint, st.CertExpiresAt, renewedFingerprint, info.NotAfter)
	}
	if _, err := mtls.ClientTLSConfigRequired(paths); err != nil {
		t.Fatalf("renewed certificate/key/CA bundle is unusable: %v", err)
	}
}

func reconnectTestCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "HexDNS reconnect test CA"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA certificate: %v", err)
	}
	return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func reconnectTestCertificate(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, usage x509.ExtKeyUsage, name string, server bool) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate %s key: %v", name, err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
	}
	if server {
		template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	} else {
		template.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create %s certificate: %v", name, err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), key
}

func reconnectCertPool(t *testing.T, certs ...*x509.Certificate) *x509.CertPool {
	t.Helper()
	pool := x509.NewCertPool()
	for _, cert := range certs {
		pool.AddCert(cert)
	}
	return pool
}

func pemEncodeECKey(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal EC private key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}

func parseReconnectCertificate(t *testing.T, certPEM []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatal("certificate PEM did not contain a certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return cert
}

func reconnectCertificateFingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}
