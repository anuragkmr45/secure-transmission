package enrollment

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDesiredStateUsesLeasedClaimContract(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/desired-state/claim" {
			t.Errorf("desired-state request = %s %s, want POST claim", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer node-secret" {
			t.Errorf("Authorization = %q", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"taskId": "task-1", "claimToken": "claim-secret", "serverTime": "2000-01-01T00:00:00Z", "claimExpiresAt": "2000-01-01T00:05:00Z", "attempt": 1,
			"desiredState": map[string]any{"nodeId": "node-1", "configVersion": "v1", "generation": 1, "nonce": "delivery-1"},
		}})
	}))
	defer server.Close()

	desired, err := NewClient(server.URL).DesiredState(context.Background(), "node-secret")
	if err != nil {
		t.Fatalf("DesiredState: %v", err)
	}
	if desired.NodeID != "node-1" || desired.Nonce != "delivery-1" || desired.DeliveryTaskID != "task-1" || desired.DeliveryClaimToken != "claim-secret" || desired.DeliveryClaimExpiresAt == "" || desired.DeliveryAttempt != 1 {
		t.Fatalf("desired-state claim metadata was not retained: %#v", desired)
	}
	if remaining := time.Until(desired.DeliveryClaimDeadline); remaining < 4*time.Minute+50*time.Second || remaining > 5*time.Minute {
		t.Fatalf("local lease deadline remaining = %s, want a conservative Manager-derived five-minute window", remaining)
	}
	encoded, err := json.Marshal(desired)
	if err != nil {
		t.Fatalf("marshal desired state: %v", err)
	}
	if string(encoded) == "" || strings.Contains(string(encoded), "claim-secret") || strings.Contains(string(encoded), "task-1") || strings.Contains(string(encoded), "claimExpiresAt") || strings.Contains(string(encoded), "deliveryAttempt") {
		t.Fatalf("transport claim metadata leaked into signed desired state JSON: %s", encoded)
	}
}

func TestRotateCredentialUsesBodylessBearerContract(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/credentials/rotate" {
			t.Errorf("credential rotation request = %s %s, want POST rotate", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer old-node-secret" {
			t.Errorf("Authorization = %q", got)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		if len(body) != 0 {
			t.Errorf("rotation body = %q, want empty", string(body))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"node": map[string]any{
				"id":       "node-1",
				"hostname": "node-1",
				"roles":    []string{"resolver"},
				"status":   "healthy",
			},
			"nodeCredential":              "new-node-secret",
			"credentialPrefix":            "new-node-prefix",
			"credentialExpiresAt":         "2026-07-25T10:00:00Z",
			"previousCredentialExpiresAt": "2026-07-25T09:15:00Z",
		}})
	}))
	defer server.Close()

	result, err := NewClient(server.URL).RotateCredential(context.Background(), "old-node-secret")
	if err != nil {
		t.Fatalf("RotateCredential: %v", err)
	}
	if result.NodeCredential != "new-node-secret" || result.CredentialPrefix != "new-node-prefix" || result.Node.ID != "node-1" {
		t.Fatalf("unexpected rotation result: %#v", result)
	}
}

func TestRotateCredentialRequiresReplacementExpiry(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/credentials/rotate" {
			t.Errorf("credential rotation request = %s %s, want POST rotate", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"node": map[string]any{
				"id":       "node-1",
				"hostname": "node-1",
				"roles":    []string{"resolver"},
				"status":   "healthy",
			},
			"nodeCredential":              "new-node-secret",
			"credentialPrefix":            "new-node-prefix",
			"previousCredentialExpiresAt": "2026-07-25T09:15:00Z",
		}})
	}))
	defer server.Close()

	_, err := NewClient(server.URL).RotateCredential(context.Background(), "old-node-secret")
	if err == nil || !strings.Contains(err.Error(), "response is incomplete") {
		t.Fatalf("RotateCredential missing replacement expiry error = %v", err)
	}
}

func TestRotateCredentialRejectsNonAdvancingManagerExpiry(t *testing.T) {
	for _, test := range []struct {
		name        string
		nextExpiry  string
		priorExpiry string
	}{
		{
			name:        "same instant",
			nextExpiry:  "2026-07-25T09:15:00Z",
			priorExpiry: "2026-07-25T09:15:00Z",
		},
		{
			name:        "earlier",
			nextExpiry:  "2026-07-25T09:14:59Z",
			priorExpiry: "2026-07-25T09:15:00Z",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/credentials/rotate" {
					t.Errorf("credential rotation request = %s %s, want POST rotate", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
					"node": map[string]any{
						"id":       "node-1",
						"hostname": "node-1",
						"roles":    []string{"resolver"},
						"status":   "healthy",
					},
					"nodeCredential":              "new-node-secret",
					"credentialPrefix":            "new-node-prefix",
					"credentialExpiresAt":         test.nextExpiry,
					"previousCredentialExpiresAt": test.priorExpiry,
				}})
			}))
			defer server.Close()

			_, err := NewClient(server.URL).RotateCredential(context.Background(), "old-node-secret")
			if err == nil || !strings.Contains(err.Error(), "expiry") {
				t.Fatalf("RotateCredential non-advancing expiry error = %v, want expiry rejection", err)
			}
		})
	}
}

func TestEnrollRejectsMalformedEnrollmentTokenBeforeRequest(t *testing.T) {
	for _, test := range []struct {
		name  string
		token string
	}{
		{name: "missing", token: ""},
		{name: "padded", token: " enroll-token"},
		{name: "control", token: "enroll-token\ninjected"},
		{name: "replacement rune", token: "enroll-token\ufffd"},
		{name: "invalid utf8", token: "enroll-token" + string([]byte{0xff})},
		{name: "overlong", token: strings.Repeat("n", 513)},
	} {
		t.Run(test.name, func(t *testing.T) {
			called := false
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				called = true
				w.WriteHeader(http.StatusInternalServerError)
			}))
			defer server.Close()

			_, err := NewClient(server.URL).Enroll(context.Background(), Request{
				Token:        test.token,
				Hostname:     "node-1",
				Roles:        []string{"resolver"},
				Site:         "site-a",
				AgentVersion: "test",
			})
			if !errors.Is(err, ErrInvalidEnrollmentToken) {
				t.Fatalf("Enroll malformed enrollment token error = %v, want ErrInvalidEnrollmentToken", err)
			}
			if called {
				t.Fatalf("Enroll sent malformed enrollment token %q to Manager", test.token)
			}
		})
	}
}

func TestEnrollRejectsMalformedRequestMetadataBeforeRequest(t *testing.T) {
	valid := Request{
		Token:        "enroll-token",
		Hostname:     "node-1",
		Roles:        []string{"resolver"},
		Site:         "site-a",
		ManagementIP: "192.0.2.10",
		AgentVersion: "test",
		CSRPem:       validRenewalCSR(t),
	}
	for _, test := range []struct {
		name string
		edit func(*Request)
	}{
		{name: "missing hostname", edit: func(request *Request) { request.Hostname = "" }},
		{name: "padded hostname", edit: func(request *Request) { request.Hostname = " node-1" }},
		{name: "uppercase hostname", edit: func(request *Request) { request.Hostname = "Node-1" }},
		{name: "wildcard hostname", edit: func(request *Request) { request.Hostname = "*.node-1" }},
		{name: "missing role", edit: func(request *Request) { request.Roles = []string{""} }},
		{name: "unsupported role", edit: func(request *Request) { request.Roles = []string{"database"} }},
		{name: "duplicate role", edit: func(request *Request) { request.Roles = []string{"resolver", "resolver"} }},
		{name: "padded site", edit: func(request *Request) { request.Site = " site-a" }},
		{name: "control site", edit: func(request *Request) { request.Site = "site-a\n" }},
		{name: "padded management IP", edit: func(request *Request) { request.ManagementIP = " 192.0.2.10" }},
		{name: "unsafe management IP", edit: func(request *Request) { request.ManagementIP = "0.0.0.0" }},
		{name: "padded agent version", edit: func(request *Request) { request.AgentVersion = " test" }},
		{name: "overlong agent version", edit: func(request *Request) { request.AgentVersion = strings.Repeat("v", 129) }},
		{name: "malformed CSR", edit: func(request *Request) { request.CSRPem = "not-a-csr" }},
		{name: "trailing CSR block", edit: func(request *Request) {
			request.CSRPem += "\n-----BEGIN CERTIFICATE REQUEST-----\nnot-base64\n-----END CERTIFICATE REQUEST-----\n"
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := valid
			test.edit(&request)
			called := false
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				called = true
				w.WriteHeader(http.StatusInternalServerError)
			}))
			defer server.Close()

			_, err := NewClient(server.URL).Enroll(context.Background(), request)
			if !errors.Is(err, ErrInvalidEnrollmentRequest) {
				t.Fatalf("Enroll malformed request metadata error = %v, want ErrInvalidEnrollmentRequest", err)
			}
			if called {
				t.Fatalf("Enroll sent malformed request metadata for %s to Manager", test.name)
			}
		})
	}
}

func TestEnrollRejectsMalformedManagerNodeCredential(t *testing.T) {
	for _, test := range []struct {
		name       string
		credential string
	}{
		{name: "padded", credential: " new-node-secret"},
		{name: "control", credential: "new-node-secret\ninjected"},
		{name: "overlong", credential: strings.Repeat("n", 513)},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/enroll" {
					t.Errorf("enrollment request = %s %s, want POST enroll", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
					"node": map[string]any{
						"id":       "node-1",
						"hostname": "node-1",
						"roles":    []string{"resolver"},
						"status":   "healthy",
					},
					"nodeCredential":      test.credential,
					"credentialPrefix":    "new-node-prefix",
					"credentialExpiresAt": "2026-07-25T10:00:00Z",
				}})
			}))
			defer server.Close()

			_, err := NewClient(server.URL).Enroll(context.Background(), Request{
				Token:        "enroll-token",
				Hostname:     "node-1",
				Roles:        []string{"resolver"},
				Site:         "site-a",
				AgentVersion: "test",
			})
			if !errors.Is(err, ErrInvalidNodeCredential) {
				t.Fatalf("Enroll malformed node credential error = %v, want ErrInvalidNodeCredential", err)
			}
		})
	}
}

func TestEnrollRejectsMalformedManagerNodeIdentity(t *testing.T) {
	for _, test := range []struct {
		name   string
		nodeID string
	}{
		{name: "missing", nodeID: ""},
		{name: "padded", nodeID: " node-1"},
		{name: "control", nodeID: "node-1\ninjected"},
		{name: "slash", nodeID: "node/1"},
		{name: "overlong", nodeID: strings.Repeat("n", 129)},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/enroll" {
					t.Errorf("enrollment request = %s %s, want POST enroll", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
					"node": map[string]any{
						"id":       test.nodeID,
						"hostname": "node-1",
						"roles":    []string{"resolver"},
						"status":   "healthy",
					},
					"nodeCredential":      "new-node-secret",
					"credentialPrefix":    "new-node-prefix",
					"credentialExpiresAt": "2026-07-25T10:00:00Z",
				}})
			}))
			defer server.Close()

			_, err := NewClient(server.URL).Enroll(context.Background(), Request{
				Token:        "enroll-token",
				Hostname:     "node-1",
				Roles:        []string{"resolver"},
				Site:         "site-a",
				AgentVersion: "test",
			})
			if err == nil || !strings.Contains(err.Error(), "node identity") {
				t.Fatalf("Enroll malformed node identity error = %v, want node identity rejection", err)
			}
		})
	}
}

func TestEnrollRejectsMalformedManagerCredentialPrefix(t *testing.T) {
	for _, test := range []struct {
		name   string
		prefix string
	}{
		{name: "missing", prefix: ""},
		{name: "padded", prefix: " new-node-prefix"},
		{name: "control", prefix: "new-node-prefix\ninjected"},
		{name: "slash", prefix: "new/node/prefix"},
		{name: "overlong", prefix: strings.Repeat("n", 129)},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/enroll" {
					t.Errorf("enrollment request = %s %s, want POST enroll", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
					"node": map[string]any{
						"id":       "node-1",
						"hostname": "node-1",
						"roles":    []string{"resolver"},
						"status":   "healthy",
					},
					"nodeCredential":      "new-node-secret",
					"credentialPrefix":    test.prefix,
					"credentialExpiresAt": "2026-07-25T10:00:00Z",
				}})
			}))
			defer server.Close()

			_, err := NewClient(server.URL).Enroll(context.Background(), Request{
				Token:        "enroll-token",
				Hostname:     "node-1",
				Roles:        []string{"resolver"},
				Site:         "site-a",
				AgentVersion: "test",
			})
			if err == nil || !strings.Contains(err.Error(), "credential prefix") {
				t.Fatalf("Enroll malformed credential prefix error = %v, want credential prefix rejection", err)
			}
		})
	}
}

func TestEnrollRejectsMalformedOptionalManagerCertificateMetadata(t *testing.T) {
	for _, test := range []struct {
		name string
		data map[string]any
		want string
	}{
		{
			name: "partial certificate metadata",
			data: map[string]any{
				"nodeCertificate":      "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
				"caCertificate":        "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
				"certificateExpiresAt": "2026-07-25T10:00:00Z",
			},
			want: "certificate metadata is incomplete",
		},
		{
			name: "malformed fingerprint",
			data: map[string]any{
				"nodeCertificate":        "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
				"caCertificate":          "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
				"certificateFingerprint": strings.Repeat("a", 64),
				"certificateExpiresAt":   "2026-07-25T10:00:00Z",
			},
			want: "certificate fingerprint is invalid",
		},
		{
			name: "non-canonical expiry",
			data: map[string]any{
				"nodeCertificate":        "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
				"caCertificate":          "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
				"certificateFingerprint": strings.Repeat("A", 64),
				"certificateExpiresAt":   "2026-07-25 10:00:00Z",
			},
			want: "certificate expiry is invalid",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/enroll" {
					t.Errorf("enrollment request = %s %s, want POST enroll", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				data := map[string]any{
					"node": map[string]any{
						"id":       "node-1",
						"hostname": "node-1",
						"roles":    []string{"resolver"},
						"status":   "healthy",
					},
					"nodeCredential":      "new-node-secret",
					"credentialPrefix":    "new-node-prefix",
					"credentialExpiresAt": "2026-07-25T10:00:00Z",
				}
				for key, value := range test.data {
					data[key] = value
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
			}))
			defer server.Close()

			_, err := NewClient(server.URL).Enroll(context.Background(), Request{
				Token:        "enroll-token",
				Hostname:     "node-1",
				Roles:        []string{"resolver"},
				Site:         "site-a",
				AgentVersion: "test",
			})
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Enroll malformed certificate metadata error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestEnrollRejectsMalformedManagerCertificateMaterial(t *testing.T) {
	valid := validRenewalCertificateMaterial(t)
	for _, test := range []struct {
		name string
		edit func(*CertificateRenewResult)
		want string
	}{
		{
			name: "invalid node certificate PEM",
			edit: func(result *CertificateRenewResult) {
				result.NodeCertificate = "-----BEGIN CERTIFICATE-----\nnot-base64\n-----END CERTIFICATE-----\n"
			},
			want: "node certificate",
		},
		{
			name: "invalid CA certificate PEM",
			edit: func(result *CertificateRenewResult) {
				result.CACertificate = "-----BEGIN CERTIFICATE-----\nnot-base64\n-----END CERTIFICATE-----\n"
			},
			want: "CA certificate",
		},
		{
			name: "non-CA certificate in CA field",
			edit: func(result *CertificateRenewResult) {
				result.CACertificate = result.NodeCertificate
			},
			want: "CA certificate",
		},
		{
			name: "fingerprint mismatch",
			edit: func(result *CertificateRenewResult) {
				result.CertificateFingerprint = strings.Repeat("B", 64)
			},
			want: "fingerprint",
		},
		{
			name: "expiry mismatch",
			edit: func(result *CertificateRenewResult) {
				result.CertificateExpiresAt = "2026-07-26T10:00:00Z"
			},
			want: "expiry",
		},
		{
			name: "trailing certificate block",
			edit: func(result *CertificateRenewResult) {
				result.NodeCertificate += "\n" + result.CACertificate
			},
			want: "node certificate",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/enroll" {
					t.Errorf("enrollment request = %s %s, want POST enroll", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				certificate := valid
				test.edit(&certificate)
				_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
					"node": map[string]any{
						"id":       "node-1",
						"hostname": "node-1",
						"roles":    []string{"resolver"},
						"status":   "healthy",
					},
					"nodeCredential":         "new-node-secret",
					"credentialPrefix":       "new-node-prefix",
					"credentialExpiresAt":    "2026-07-25T10:00:00Z",
					"nodeCertificate":        certificate.NodeCertificate,
					"caCertificate":          certificate.CACertificate,
					"certificateFingerprint": certificate.CertificateFingerprint,
					"certificateExpiresAt":   certificate.CertificateExpiresAt,
				}})
			}))
			defer server.Close()

			_, err := NewClient(server.URL).Enroll(context.Background(), Request{
				Token:        "enroll-token",
				Hostname:     "node-1",
				Roles:        []string{"resolver"},
				Site:         "site-a",
				AgentVersion: "test",
			})
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Enroll malformed certificate material error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestEnrollAcceptsBoundManagerCertificateMaterial(t *testing.T) {
	valid := validRenewalCertificateMaterial(t)
	valid.CACertificate += valid.CACertificate
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/enroll" {
			t.Errorf("enrollment request = %s %s, want POST enroll", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"node": map[string]any{
				"id":       "node-1",
				"hostname": "node-1",
				"roles":    []string{"resolver"},
				"status":   "healthy",
			},
			"nodeCredential":         "new-node-secret",
			"credentialPrefix":       "new-node-prefix",
			"credentialExpiresAt":    "2026-07-25T10:00:00Z",
			"nodeCertificate":        valid.NodeCertificate,
			"caCertificate":          valid.CACertificate,
			"certificateFingerprint": valid.CertificateFingerprint,
			"certificateExpiresAt":   valid.CertificateExpiresAt,
		}})
	}))
	defer server.Close()

	got, err := NewClient(server.URL).Enroll(context.Background(), Request{
		Token:        "enroll-token",
		Hostname:     "node-1",
		Roles:        []string{"resolver"},
		Site:         "site-a",
		AgentVersion: "test",
	})
	if err != nil {
		t.Fatalf("Enroll accepted certificate material error = %v", err)
	}
	if got.CertificateFingerprint != valid.CertificateFingerprint || got.CertificateExpiresAt != valid.CertificateExpiresAt {
		t.Fatalf("Enroll certificate metadata = %s/%s, want %s/%s", got.CertificateFingerprint, got.CertificateExpiresAt, valid.CertificateFingerprint, valid.CertificateExpiresAt)
	}
}

func TestRotateCredentialRejectsMalformedManagerNodeIdentity(t *testing.T) {
	for _, test := range []struct {
		name   string
		nodeID string
	}{
		{name: "missing", nodeID: ""},
		{name: "padded", nodeID: " node-1"},
		{name: "control", nodeID: "node-1\ninjected"},
		{name: "slash", nodeID: "node/1"},
		{name: "overlong", nodeID: strings.Repeat("n", 129)},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/credentials/rotate" {
					t.Errorf("credential rotation request = %s %s, want POST rotate", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
					"node": map[string]any{
						"id":       test.nodeID,
						"hostname": "node-1",
						"roles":    []string{"resolver"},
						"status":   "healthy",
					},
					"nodeCredential":              "new-node-secret",
					"credentialPrefix":            "new-node-prefix",
					"credentialExpiresAt":         "2026-07-25T10:00:00Z",
					"previousCredentialExpiresAt": "2026-07-25T09:15:00Z",
				}})
			}))
			defer server.Close()

			_, err := NewClient(server.URL).RotateCredential(context.Background(), "old-node-secret")
			if err == nil || !strings.Contains(err.Error(), "node identity") {
				t.Fatalf("RotateCredential malformed node identity error = %v, want node identity rejection", err)
			}
		})
	}
}

func TestRotateCredentialRejectsMalformedManagerCredentialPrefix(t *testing.T) {
	for _, test := range []struct {
		name   string
		prefix string
	}{
		{name: "padded", prefix: " new-node-prefix"},
		{name: "control", prefix: "new-node-prefix\ninjected"},
		{name: "slash", prefix: "new/node/prefix"},
		{name: "overlong", prefix: strings.Repeat("n", 129)},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/credentials/rotate" {
					t.Errorf("credential rotation request = %s %s, want POST rotate", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
					"node": map[string]any{
						"id":       "node-1",
						"hostname": "node-1",
						"roles":    []string{"resolver"},
						"status":   "healthy",
					},
					"nodeCredential":              "new-node-secret",
					"credentialPrefix":            test.prefix,
					"credentialExpiresAt":         "2026-07-25T10:00:00Z",
					"previousCredentialExpiresAt": "2026-07-25T09:15:00Z",
				}})
			}))
			defer server.Close()

			_, err := NewClient(server.URL).RotateCredential(context.Background(), "old-node-secret")
			if err == nil || !strings.Contains(err.Error(), "credential prefix") {
				t.Fatalf("RotateCredential malformed credential prefix error = %v, want credential prefix rejection", err)
			}
		})
	}
}

func TestRenewCertificateRequiresCompleteManagerMetadata(t *testing.T) {
	csrPEM := validRenewalCSR(t)
	for _, test := range []struct {
		name string
		data map[string]any
		want string
	}{
		{
			name: "missing fingerprint",
			data: map[string]any{
				"nodeCertificate":      "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
				"caCertificate":        "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
				"certificateExpiresAt": "2026-07-25T10:00:00Z",
			},
			want: "response is incomplete",
		},
		{
			name: "missing expiry",
			data: map[string]any{
				"nodeCertificate":        "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
				"caCertificate":          "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
				"certificateFingerprint": strings.Repeat("a", 64),
			},
			want: "response is incomplete",
		},
		{
			name: "non-canonical expiry",
			data: map[string]any{
				"nodeCertificate":        "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
				"caCertificate":          "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
				"certificateFingerprint": strings.Repeat("A", 64),
				"certificateExpiresAt":   "2026-07-25 10:00:00Z",
			},
			want: "expiry is invalid",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/certificates/renew" {
					t.Errorf("certificate renewal request = %s %s, want POST renew", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"data": test.data})
			}))
			defer server.Close()

			_, err := NewClient(server.URL).RenewCertificate(context.Background(), "node-secret", CertificateRenewRequest{CSRPem: csrPEM})
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("RenewCertificate error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestRenewCertificateRejectsMalformedManagerCertificateMaterial(t *testing.T) {
	csrPEM := validRenewalCSR(t)
	valid := validRenewalCertificateMaterial(t)
	for _, test := range []struct {
		name string
		edit func(*CertificateRenewResult)
		want string
	}{
		{
			name: "invalid node certificate PEM",
			edit: func(result *CertificateRenewResult) {
				result.NodeCertificate = "-----BEGIN CERTIFICATE-----\nnot-base64\n-----END CERTIFICATE-----\n"
			},
			want: "node certificate",
		},
		{
			name: "invalid CA certificate PEM",
			edit: func(result *CertificateRenewResult) {
				result.CACertificate = "-----BEGIN CERTIFICATE-----\nnot-base64\n-----END CERTIFICATE-----\n"
			},
			want: "CA certificate",
		},
		{
			name: "non-CA certificate in CA field",
			edit: func(result *CertificateRenewResult) {
				result.CACertificate = result.NodeCertificate
			},
			want: "CA certificate",
		},
		{
			name: "fingerprint mismatch",
			edit: func(result *CertificateRenewResult) {
				result.CertificateFingerprint = strings.Repeat("B", 64)
			},
			want: "fingerprint",
		},
		{
			name: "expiry mismatch",
			edit: func(result *CertificateRenewResult) {
				result.CertificateExpiresAt = "2026-07-26T10:00:00Z"
			},
			want: "expiry",
		},
		{
			name: "trailing certificate block",
			edit: func(result *CertificateRenewResult) {
				result.NodeCertificate += "\n" + result.CACertificate
			},
			want: "node certificate",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/certificates/renew" {
					t.Errorf("certificate renewal request = %s %s, want POST renew", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				result := valid
				test.edit(&result)
				_ = json.NewEncoder(w).Encode(map[string]any{"data": result})
			}))
			defer server.Close()

			_, err := NewClient(server.URL).RenewCertificate(context.Background(), "node-secret", CertificateRenewRequest{CSRPem: csrPEM})
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("RenewCertificate malformed certificate material error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestRenewCertificateAcceptsBoundManagerCertificateMaterial(t *testing.T) {
	csrPEM := validRenewalCSR(t)
	valid := validRenewalCertificateMaterial(t)
	valid.CACertificate += valid.CACertificate
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/certificates/renew" {
			t.Errorf("certificate renewal request = %s %s, want POST renew", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": valid})
	}))
	defer server.Close()

	got, err := NewClient(server.URL).RenewCertificate(context.Background(), "node-secret", CertificateRenewRequest{CSRPem: csrPEM})
	if err != nil {
		t.Fatalf("RenewCertificate accepted certificate material error = %v", err)
	}
	if got.CertificateFingerprint != valid.CertificateFingerprint || got.CertificateExpiresAt != valid.CertificateExpiresAt {
		t.Fatalf("RenewCertificate metadata = %s/%s, want %s/%s", got.CertificateFingerprint, got.CertificateExpiresAt, valid.CertificateFingerprint, valid.CertificateExpiresAt)
	}
}

func TestRenewCertificateRejectsMalformedManagerFingerprint(t *testing.T) {
	csrPEM := validRenewalCSR(t)
	for _, test := range []struct {
		name        string
		fingerprint string
	}{
		{name: "padded", fingerprint: " " + strings.Repeat("A", 64)},
		{name: "lowercase", fingerprint: strings.Repeat("a", 64)},
		{name: "non-hex", fingerprint: strings.Repeat("G", 64)},
		{name: "short", fingerprint: strings.Repeat("A", 63)},
		{name: "long", fingerprint: strings.Repeat("A", 65)},
		{name: "control", fingerprint: strings.Repeat("A", 32) + "\n" + strings.Repeat("A", 31)},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/certificates/renew" {
					t.Errorf("certificate renewal request = %s %s, want POST renew", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
					"nodeCertificate":        "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
					"caCertificate":          "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
					"certificateFingerprint": test.fingerprint,
					"certificateExpiresAt":   "2026-07-25T10:00:00Z",
				}})
			}))
			defer server.Close()

			_, err := NewClient(server.URL).RenewCertificate(context.Background(), "node-secret", CertificateRenewRequest{CSRPem: csrPEM})
			if err == nil || !strings.Contains(err.Error(), "fingerprint") {
				t.Fatalf("RenewCertificate malformed fingerprint error = %v, want fingerprint rejection", err)
			}
		})
	}
}

func TestRenewCertificateRejectsMalformedCSRBeforeRequest(t *testing.T) {
	validCSR := validRenewalCSR(t)
	for _, test := range []struct {
		name string
		csr  string
	}{
		{name: "plain text", csr: "not-a-csr"},
		{name: "wrong pem type", csr: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"},
		{name: "invalid pem bytes", csr: "-----BEGIN CERTIFICATE REQUEST-----\nnot-base64\n-----END CERTIFICATE REQUEST-----\n"},
		{name: "trailing block", csr: validCSR + "\n-----BEGIN CERTIFICATE REQUEST-----\nnot-base64\n-----END CERTIFICATE REQUEST-----\n"},
		{name: "overlong", csr: "-----BEGIN CERTIFICATE REQUEST-----\n" + strings.Repeat("A", 16*1024) + "\n-----END CERTIFICATE REQUEST-----\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			called := false
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				called = true
				w.WriteHeader(http.StatusInternalServerError)
			}))
			defer server.Close()

			_, err := NewClient(server.URL).RenewCertificate(context.Background(), "node-secret", CertificateRenewRequest{CSRPem: test.csr})
			if !errors.Is(err, ErrInvalidCertificateRenewRequest) {
				t.Fatalf("RenewCertificate malformed CSR error = %v, want ErrInvalidCertificateRenewRequest", err)
			}
			if called {
				t.Fatalf("RenewCertificate sent malformed CSR %q to Manager", test.name)
			}
		})
	}
}

func TestRenewCertificateRejectsMissingCSRBeforeRequest(t *testing.T) {
	for _, test := range []struct {
		name string
		csr  string
	}{
		{name: "missing", csr: ""},
		{name: "spaces", csr: "   "},
		{name: "tabs and newlines", csr: "\t\r\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			called := false
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				called = true
				w.WriteHeader(http.StatusInternalServerError)
			}))
			defer server.Close()

			_, err := NewClient(server.URL).RenewCertificate(context.Background(), "node-secret", CertificateRenewRequest{CSRPem: test.csr})
			if !errors.Is(err, ErrInvalidCertificateRenewRequest) {
				t.Fatalf("RenewCertificate missing CSR error = %v, want ErrInvalidCertificateRenewRequest", err)
			}
			if called {
				t.Fatalf("RenewCertificate sent missing CSR %q to Manager", test.csr)
			}
		})
	}
}

func validRenewalCSR(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "node-1"},
		DNSNames: []string{"node-1"},
	}, key)
	if err != nil {
		t.Fatalf("CreateCertificateRequest: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func validRenewalCertificateMaterial(t *testing.T) CertificateRenewResult {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey CA: %v", err)
	}
	now := time.Date(2026, 7, 25, 9, 0, 0, 0, time.UTC)
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "HexDNS Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate CA: %v", err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey leaf: %v", err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "node-1"},
		DNSNames:              []string{"node-1"},
		NotBefore:             now,
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caTemplate, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate leaf: %v", err)
	}
	sum := sha256.Sum256(leafDER)
	return CertificateRenewResult{
		NodeCertificate:        string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})),
		CACertificate:          string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})),
		CertificateFingerprint: strings.ToUpper(hex.EncodeToString(sum[:])),
		CertificateExpiresAt:   leafTemplate.NotAfter.UTC().Format(time.RFC3339Nano),
	}
}

func TestEnrollRejectsMalformedCredentialExpiry(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/enroll" {
			t.Errorf("enrollment request = %s %s, want POST enroll", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"node": map[string]any{
				"id":       "node-1",
				"hostname": "node-1",
				"roles":    []string{"resolver"},
				"status":   "healthy",
			},
			"nodeCredential":      "node-secret",
			"credentialPrefix":    "node-prefix",
			"credentialExpiresAt": "2026-07-25 10:00:00Z",
		}})
	}))
	defer server.Close()

	_, err := NewClient(server.URL).Enroll(context.Background(), Request{Token: "enroll-token", Hostname: "node-1"})
	if err == nil || !strings.Contains(err.Error(), "credential expiry") {
		t.Fatalf("Enroll malformed credential expiry error = %v", err)
	}
}

func TestEnrollRequiresCredentialExpiry(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/enroll" {
			t.Errorf("enrollment request = %s %s, want POST enroll", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"node": map[string]any{
				"id":       "node-1",
				"hostname": "node-1",
				"roles":    []string{"resolver"},
				"status":   "healthy",
			},
			"nodeCredential":   "node-secret",
			"credentialPrefix": "node-prefix",
		}})
	}))
	defer server.Close()

	_, err := NewClient(server.URL).Enroll(context.Background(), Request{Token: "enroll-token", Hostname: "node-1"})
	if err == nil || !strings.Contains(err.Error(), "credential expiry is missing") {
		t.Fatalf("Enroll missing credential expiry error = %v", err)
	}
}

func TestDesiredStateReportsNoAvailableWork(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	_, err := NewClient(server.URL).DesiredState(context.Background(), "node-secret")
	if !errors.Is(err, ErrNoDesiredState) {
		t.Fatalf("DesiredState error = %v, want ErrNoDesiredState", err)
	}
}

func TestClientRejectsMalformedNodeCredentialBeforeRequest(t *testing.T) {
	for _, test := range []struct {
		name       string
		credential string
	}{
		{name: "padded", credential: " node-secret"},
		{name: "control", credential: "node-secret\n"},
		{name: "replacement rune", credential: "node-secret\ufffd"},
		{name: "invalid utf8", credential: "node-secret" + string([]byte{0xff})},
	} {
		t.Run(test.name, func(t *testing.T) {
			called := false
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				called = true
				w.WriteHeader(http.StatusInternalServerError)
			}))
			defer server.Close()

			_, err := NewClient(server.URL).DesiredState(context.Background(), test.credential)
			if !errors.Is(err, ErrInvalidNodeCredential) {
				t.Fatalf("DesiredState malformed credential error = %v, want ErrInvalidNodeCredential", err)
			}
			if called {
				t.Fatal("DesiredState sent request with malformed node credential")
			}
		})
	}
}

func TestClientRejectsMissingNodeCredentialBeforeAuthenticatedRequest(t *testing.T) {
	for _, test := range []struct {
		name string
		call func(Client) error
	}{
		{
			name: "rotate credential",
			call: func(client Client) error {
				_, err := client.RotateCredential(context.Background(), "")
				return err
			},
		},
		{
			name: "desired state",
			call: func(client Client) error {
				_, err := client.DesiredState(context.Background(), "")
				return err
			},
		},
		{
			name: "renew desired state claim",
			call: func(client Client) error {
				_, err := client.RenewDesiredStateClaim(context.Background(), "", DesiredStateClaimRenewalRequest{
					TaskID:     "task-1",
					ClaimToken: "claim-secret",
				})
				return err
			},
		},
		{
			name: "heartbeat",
			call: func(client Client) error {
				return client.Heartbeat(context.Background(), "", Heartbeat{NodeID: "node-1"})
			},
		},
		{
			name: "preflight",
			call: func(client Client) error {
				return client.Preflight(context.Background(), "", PreflightResult{NodeID: "node-1"})
			},
		},
		{
			name: "config apply result",
			call: func(client Client) error {
				return client.ConfigApplyResult(context.Background(), "", ConfigApplyResult{ConfigVersion: "v1", Status: "succeeded"})
			},
		},
		{
			name: "service health",
			call: func(client Client) error {
				return client.ServiceHealth(context.Background(), "", []ServiceHealth{{Service: "agent", Status: "healthy"}})
			},
		},
		{
			name: "renew certificate",
			call: func(client Client) error {
				_, err := client.RenewCertificate(context.Background(), "", CertificateRenewRequest{CSRPem: "csr"})
				return err
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			called := false
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				called = true
				w.WriteHeader(http.StatusInternalServerError)
			}))
			defer server.Close()

			err := test.call(NewClient(server.URL))
			if !errors.Is(err, ErrInvalidNodeCredential) {
				t.Fatalf("%s missing credential error = %v, want ErrInvalidNodeCredential", test.name, err)
			}
			if called {
				t.Fatalf("%s sent request with missing node credential", test.name)
			}
		})
	}
}

func TestRenewDesiredStateClaimRejectsMissingCredentialBeforeMalformedRequest(t *testing.T) {
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	_, err := NewClient(server.URL).RenewDesiredStateClaim(context.Background(), "", DesiredStateClaimRenewalRequest{})
	if !errors.Is(err, ErrInvalidNodeCredential) {
		t.Fatalf("RenewDesiredStateClaim missing credential error = %v, want ErrInvalidNodeCredential", err)
	}
	if called {
		t.Fatal("RenewDesiredStateClaim sent missing credential request with malformed claim identity")
	}
}

func TestHeartbeatRejectsMalformedNodeIdentityBeforeRequest(t *testing.T) {
	for _, test := range []struct {
		name   string
		nodeID string
	}{
		{name: "missing", nodeID: ""},
		{name: "padded", nodeID: " node-1"},
		{name: "control", nodeID: "node-1\ninjected"},
		{name: "slash", nodeID: "node/1"},
		{name: "replacement rune", nodeID: "node-1\ufffd"},
		{name: "overlong", nodeID: strings.Repeat("n", 129)},
	} {
		t.Run(test.name, func(t *testing.T) {
			called := false
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				called = true
				w.WriteHeader(http.StatusInternalServerError)
			}))
			defer server.Close()

			err := NewClient(server.URL).Heartbeat(context.Background(), "node-secret", Heartbeat{NodeID: test.nodeID})
			if !errors.Is(err, ErrInvalidHeartbeat) {
				t.Fatalf("Heartbeat malformed node identity error = %v, want ErrInvalidHeartbeat", err)
			}
			if called {
				t.Fatalf("Heartbeat sent malformed node identity %q to Manager", test.nodeID)
			}
		})
	}
}

func TestPreflightRejectsMalformedNodeIdentityBeforeRequest(t *testing.T) {
	for _, test := range []struct {
		name   string
		nodeID string
	}{
		{name: "missing", nodeID: ""},
		{name: "padded", nodeID: " node-1"},
		{name: "control", nodeID: "node-1\ninjected"},
		{name: "slash", nodeID: "node/1"},
		{name: "replacement rune", nodeID: "node-1\ufffd"},
		{name: "overlong", nodeID: strings.Repeat("n", 129)},
	} {
		t.Run(test.name, func(t *testing.T) {
			called := false
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				called = true
				w.WriteHeader(http.StatusInternalServerError)
			}))
			defer server.Close()

			err := NewClient(server.URL).Preflight(context.Background(), "node-secret", PreflightResult{NodeID: test.nodeID})
			if !errors.Is(err, ErrInvalidPreflight) {
				t.Fatalf("Preflight malformed node identity error = %v, want ErrInvalidPreflight", err)
			}
			if called {
				t.Fatalf("Preflight sent malformed node identity %q to Manager", test.nodeID)
			}
		})
	}
}

func TestPreflightRejectsMalformedChecksBeforeRequest(t *testing.T) {
	valid := func() PreflightResult {
		return PreflightResult{
			NodeID: "node-1",
			Checks: []PreflightCheck{
				{Name: "manager_url", Severity: "pass", Status: "pass", Detail: "manager URL is configured"},
			},
		}
	}
	tests := []struct {
		name string
		edit func(*PreflightResult)
	}{
		{name: "missing checks", edit: func(result *PreflightResult) { result.Checks = nil }},
		{name: "too many checks", edit: func(result *PreflightResult) {
			result.Checks = make([]PreflightCheck, 129)
			for i := range result.Checks {
				result.Checks[i] = PreflightCheck{Name: fmt.Sprintf("check-%d", i), Severity: "pass", Status: "pass"}
			}
		}},
		{name: "missing name", edit: func(result *PreflightResult) { result.Checks[0].Name = "" }},
		{name: "padded name", edit: func(result *PreflightResult) { result.Checks[0].Name = " manager_url" }},
		{name: "control name", edit: func(result *PreflightResult) { result.Checks[0].Name = "manager\nurl" }},
		{name: "replacement rune name", edit: func(result *PreflightResult) { result.Checks[0].Name = "manager\ufffd" }},
		{name: "overlong name", edit: func(result *PreflightResult) { result.Checks[0].Name = strings.Repeat("n", 129) }},
		{name: "missing severity", edit: func(result *PreflightResult) { result.Checks[0].Severity = "" }},
		{name: "unsupported severity", edit: func(result *PreflightResult) { result.Checks[0].Severity = "info" }},
		{name: "padded status", edit: func(result *PreflightResult) { result.Checks[0].Status = " pass" }},
		{name: "unsupported status", edit: func(result *PreflightResult) { result.Checks[0].Status = "skipped" }},
		{name: "control detail", edit: func(result *PreflightResult) { result.Checks[0].Detail = "line\nbreak" }},
		{name: "overlong detail", edit: func(result *PreflightResult) { result.Checks[0].Detail = strings.Repeat("d", 4097) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := valid()
			test.edit(&result)
			called := false
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				called = true
				w.WriteHeader(http.StatusInternalServerError)
			}))
			defer server.Close()

			err := NewClient(server.URL).Preflight(context.Background(), "node-secret", result)
			if !errors.Is(err, ErrInvalidPreflight) {
				t.Fatalf("Preflight malformed checks error = %v, want ErrInvalidPreflight", err)
			}
			if called {
				t.Fatal("Preflight sent malformed checks to Manager")
			}
		})
	}
}

func TestConfigApplyResultRejectsMalformedReportBeforeRequest(t *testing.T) {
	valid := ConfigApplyResult{
		DeliveryID:          "delivery-1",
		DeliveryClaimToken:  "claim-secret",
		ConfigVersion:       "config-v1",
		Status:              "succeeded",
		SignatureStatus:     "verified",
		HealthGateStatus:    "passed",
		ServiceReloadStatus: "succeeded",
		ValidationStatus:    "passed",
		DNSProbeStatus:      "passed",
		CertFingerprint:     strings.Repeat("A", 64),
		StartedAt:           "2026-07-21T12:00:00Z",
		FinishedAt:          "2026-07-21T12:00:01Z",
		Result: map[string]any{
			"message": "applied",
			"dryRun":  false,
		},
	}
	for _, test := range []struct {
		name string
		edit func(*ConfigApplyResult)
	}{
		{name: "padded status", edit: func(result *ConfigApplyResult) { result.Status = " succeeded " }},
		{name: "unsupported status", edit: func(result *ConfigApplyResult) { result.Status = "dry_run" }},
		{name: "padded delivery identity", edit: func(result *ConfigApplyResult) { result.DeliveryID = " " + result.DeliveryID }},
		{name: "control delivery identity", edit: func(result *ConfigApplyResult) { result.DeliveryID = "delivery-1\ninjected" }},
		{name: "overlong delivery identity", edit: func(result *ConfigApplyResult) { result.DeliveryID = strings.Repeat("d", 129) }},
		{name: "claim without delivery identity", edit: func(result *ConfigApplyResult) { result.DeliveryID = "" }},
		{name: "padded config version", edit: func(result *ConfigApplyResult) { result.ConfigVersion = " " + result.ConfigVersion }},
		{name: "slash config version", edit: func(result *ConfigApplyResult) { result.ConfigVersion = "versions/current" }},
		{name: "replacement rune config version", edit: func(result *ConfigApplyResult) { result.ConfigVersion = "config-\ufffd" }},
		{name: "invalid utf8 config version", edit: func(result *ConfigApplyResult) { result.ConfigVersion = "config-" + string([]byte{0xff}) }},
		{name: "overlong config version", edit: func(result *ConfigApplyResult) { result.ConfigVersion = strings.Repeat("v", 257) }},
		{name: "padded signature status", edit: func(result *ConfigApplyResult) { result.SignatureStatus = " verified " }},
		{name: "unsupported health gate status", edit: func(result *ConfigApplyResult) { result.HealthGateStatus = "blocked" }},
		{name: "unsupported service reload status", edit: func(result *ConfigApplyResult) { result.ServiceReloadStatus = "recovered" }},
		{name: "unsupported validation status", edit: func(result *ConfigApplyResult) { result.ValidationStatus = "warning" }},
		{name: "unsupported DNS probe status", edit: func(result *ConfigApplyResult) { result.DNSProbeStatus = "warning" }},
		{name: "lowercase certificate fingerprint", edit: func(result *ConfigApplyResult) { result.CertFingerprint = strings.Repeat("a", 64) }},
		{name: "padded started timestamp", edit: func(result *ConfigApplyResult) { result.StartedAt = " " + result.StartedAt }},
		{name: "offset finished timestamp", edit: func(result *ConfigApplyResult) { result.FinishedAt = "2026-07-21T17:30:01+05:30" }},
		{name: "finished before started", edit: func(result *ConfigApplyResult) { result.FinishedAt = "2026-07-21T11:59:59Z" }},
		{name: "unsupported result key", edit: func(result *ConfigApplyResult) { result.Result["unsupported"] = "value" }},
		{name: "dry run string", edit: func(result *ConfigApplyResult) { result.Result["dryRun"] = "false" }},
		{name: "dry run failed status", edit: func(result *ConfigApplyResult) {
			result.Status = "failed"
			result.Result["dryRun"] = true
		}},
		{name: "service actions scalar", edit: func(result *ConfigApplyResult) { result.Result["serviceActions"] = "reload" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := valid
			result.Result = map[string]any{}
			for key, value := range valid.Result {
				result.Result[key] = value
			}
			test.edit(&result)
			called := false
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				called = true
				w.WriteHeader(http.StatusInternalServerError)
			}))
			defer server.Close()

			err := NewClient(server.URL).ConfigApplyResult(context.Background(), "node-secret", result)
			if !errors.Is(err, ErrInvalidConfigApplyResult) {
				t.Fatalf("ConfigApplyResult malformed report error = %v, want ErrInvalidConfigApplyResult", err)
			}
			if called {
				t.Fatalf("ConfigApplyResult sent malformed report for %s to Manager", test.name)
			}
		})
	}
}

func TestServiceHealthRejectsMalformedEntriesBeforeRequest(t *testing.T) {
	valid := []ServiceHealth{{
		Service:   "unbound",
		Status:    "healthy",
		Detail:    "reload passed",
		CheckedAt: "2026-07-21T12:00:00Z",
	}}
	for _, test := range []struct {
		name string
		edit func([]ServiceHealth) []ServiceHealth
	}{
		{name: "too many entries", edit: func(services []ServiceHealth) []ServiceHealth {
			services = make([]ServiceHealth, 129)
			for index := range services {
				services[index] = valid[0]
			}
			return services
		}},
		{name: "missing service", edit: func(services []ServiceHealth) []ServiceHealth {
			services[0].Service = ""
			return services
		}},
		{name: "padded service", edit: func(services []ServiceHealth) []ServiceHealth {
			services[0].Service = " unbound"
			return services
		}},
		{name: "control service", edit: func(services []ServiceHealth) []ServiceHealth {
			services[0].Service = "unbound\ninjected"
			return services
		}},
		{name: "replacement rune service", edit: func(services []ServiceHealth) []ServiceHealth {
			services[0].Service = "unbound\ufffd"
			return services
		}},
		{name: "overlong service", edit: func(services []ServiceHealth) []ServiceHealth {
			services[0].Service = strings.Repeat("s", 129)
			return services
		}},
		{name: "missing status", edit: func(services []ServiceHealth) []ServiceHealth {
			services[0].Status = ""
			return services
		}},
		{name: "padded status", edit: func(services []ServiceHealth) []ServiceHealth {
			services[0].Status = " healthy "
			return services
		}},
		{name: "unsupported status", edit: func(services []ServiceHealth) []ServiceHealth {
			services[0].Status = "degraded"
			return services
		}},
		{name: "padded detail", edit: func(services []ServiceHealth) []ServiceHealth {
			services[0].Detail = " reload passed"
			return services
		}},
		{name: "control detail", edit: func(services []ServiceHealth) []ServiceHealth {
			services[0].Detail = "reload\npassed"
			return services
		}},
		{name: "overlong detail", edit: func(services []ServiceHealth) []ServiceHealth {
			services[0].Detail = strings.Repeat("d", 4097)
			return services
		}},
		{name: "padded checkedAt", edit: func(services []ServiceHealth) []ServiceHealth {
			services[0].CheckedAt = " " + services[0].CheckedAt
			return services
		}},
		{name: "offset checkedAt", edit: func(services []ServiceHealth) []ServiceHealth {
			services[0].CheckedAt = "2026-07-21T17:30:00+05:30"
			return services
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			services := append([]ServiceHealth(nil), valid...)
			services = test.edit(services)
			called := false
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				called = true
				w.WriteHeader(http.StatusInternalServerError)
			}))
			defer server.Close()

			err := NewClient(server.URL).ServiceHealth(context.Background(), "node-secret", services)
			if !errors.Is(err, ErrInvalidServiceHealth) {
				t.Fatalf("ServiceHealth malformed entries error = %v, want ErrInvalidServiceHealth", err)
			}
			if called {
				t.Fatalf("ServiceHealth sent malformed entries for %s to Manager", test.name)
			}
		})
	}
}

func TestHeartbeatRejectsMalformedServiceHealthBeforeRequest(t *testing.T) {
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	err := NewClient(server.URL).Heartbeat(context.Background(), "node-secret", Heartbeat{
		NodeID:        "node-1",
		ServiceHealth: []ServiceHealth{{Service: "unbound", Status: "degraded"}},
	})
	if !errors.Is(err, ErrInvalidHeartbeat) {
		t.Fatalf("Heartbeat malformed service health error = %v, want ErrInvalidHeartbeat", err)
	}
	if called {
		t.Fatal("Heartbeat sent malformed service health to Manager")
	}
}

func TestHeartbeatRejectsMalformedTelemetryBeforeRequest(t *testing.T) {
	valid := func() Heartbeat {
		return Heartbeat{
			NodeID:               "node-1",
			Hostname:             "agent-1",
			Roles:                []string{"resolver"},
			AgentVersion:         "v1",
			ActiveConfigVersion:  "active-v1",
			LastKnownGoodVersion: "lkg-v1",
			ServiceHealth: []ServiceHealth{
				{Service: "unbound", Status: "healthy", CheckedAt: "2026-07-21T12:00:00Z"},
			},
			CurrentTime:         "2026-07-21T12:00:00Z",
			Warnings:            []string{"reload deferred"},
			Errors:              []string{"probe failed"},
			CertFingerprint:     strings.Repeat("A", 64),
			CertExpiresAt:       "2026-08-21T12:00:00Z",
			SignatureStatus:     "skipped",
			HealthGateStatus:    "blocked",
			ServiceReloadStatus: "recovered",
			RollbackStatus:      "skipped",
			Metadata: map[string]any{
				"serviceController":            "systemd",
				"runtimeProfile":               "lab",
				"expectedEnvironment":          "lab",
				"authMode":                     "bearer",
				"dnsProbesEnabled":             true,
				"nodeCredentialFileConfigured": false,
			},
		}
	}
	tests := []struct {
		name string
		edit func(*Heartbeat)
	}{
		{name: "padded hostname", edit: func(heartbeat *Heartbeat) { heartbeat.Hostname = " agent-1" }},
		{name: "control role", edit: func(heartbeat *Heartbeat) { heartbeat.Roles = []string{"resolver\n"} }},
		{name: "slash active config version", edit: func(heartbeat *Heartbeat) { heartbeat.ActiveConfigVersion = "../v1" }},
		{name: "padded current time", edit: func(heartbeat *Heartbeat) { heartbeat.CurrentTime = "2026-07-21T12:00:00Z " }},
		{name: "overlong warning", edit: func(heartbeat *Heartbeat) { heartbeat.Warnings = []string{strings.Repeat("w", 4097)} }},
		{name: "control error", edit: func(heartbeat *Heartbeat) { heartbeat.Errors = []string{"failed\n"} }},
		{name: "lowercase certificate fingerprint", edit: func(heartbeat *Heartbeat) { heartbeat.CertFingerprint = strings.Repeat("a", 64) }},
		{name: "offset certificate expiry", edit: func(heartbeat *Heartbeat) { heartbeat.CertExpiresAt = "2026-08-21T17:30:00+05:30" }},
		{name: "unsupported signature status", edit: func(heartbeat *Heartbeat) { heartbeat.SignatureStatus = "forged" }},
		{name: "padded health gate status", edit: func(heartbeat *Heartbeat) { heartbeat.HealthGateStatus = " blocked " }},
		{name: "unsupported service reload status", edit: func(heartbeat *Heartbeat) { heartbeat.ServiceReloadStatus = "partial" }},
		{name: "padded rollback status", edit: func(heartbeat *Heartbeat) { heartbeat.RollbackStatus = " skipped " }},
		{name: "unsupported metadata key", edit: func(heartbeat *Heartbeat) { heartbeat.Metadata["unsupported"] = true }},
		{name: "padded metadata mode", edit: func(heartbeat *Heartbeat) { heartbeat.Metadata["authMode"] = " bearer " }},
		{name: "string metadata bool", edit: func(heartbeat *Heartbeat) { heartbeat.Metadata["dnsProbesEnabled"] = "true" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			heartbeat := valid()
			test.edit(&heartbeat)
			called := false
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				called = true
				w.WriteHeader(http.StatusInternalServerError)
			}))
			defer server.Close()

			err := NewClient(server.URL).Heartbeat(context.Background(), "node-secret", heartbeat)
			if !errors.Is(err, ErrInvalidHeartbeat) {
				t.Fatalf("Heartbeat malformed telemetry error = %v, want ErrInvalidHeartbeat", err)
			}
			if called {
				t.Fatal("Heartbeat sent malformed telemetry to Manager")
			}
		})
	}
}

func TestClientRejectsManagerRedirectBeforeReplayingRequest(t *testing.T) {
	redirected := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirected = true
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	manager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/capture?token=secret-node-token", http.StatusTemporaryRedirect)
	}))
	defer manager.Close()

	err := NewClient(manager.URL).Heartbeat(context.Background(), "node-secret", Heartbeat{NodeID: "node-1"})
	if err == nil || err.Error() != "manager redirect rejected" {
		t.Fatalf("Heartbeat redirect error = %v, want generic redirect rejection", err)
	}
	if strings.Contains(err.Error(), "secret-node-token") || strings.Contains(err.Error(), target.URL) {
		t.Fatalf("Heartbeat redirect error exposed redirect target: %v", err)
	}
	if redirected {
		t.Fatal("client followed Manager redirect and replayed Agent request")
	}
}

func TestClientRejectsAmbiguousManagerURLBeforeRequest(t *testing.T) {
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	for _, managerURL := range []string{
		" " + server.URL,
		strings.Replace(server.URL, "http://", "http://agent:secret@", 1),
		server.URL + "/hexdns",
		server.URL + "?mode=mtls",
		server.URL + "?",
		server.URL + "#fragment",
		server.URL + "/\napi",
		server.URL + "/\ufffd",
		server.URL + "/" + string([]byte{0xff}),
		"http://0.0.0.0:18080",
		"http://[::]:18080",
		"http://[::ffff:0.0.0.0]:18080",
		"http://224.0.0.1:18080",
		"http://[ff02::1]:18080",
		"http://[::ffff:224.0.0.1]:18080",
	} {
		t.Run(managerURL, func(t *testing.T) {
			if err := NewClient(managerURL).Heartbeat(context.Background(), "node-secret", Heartbeat{NodeID: "node-1"}); err == nil {
				t.Fatal("Heartbeat accepted an ambiguous Manager URL")
			}
		})
	}
	if called {
		t.Fatal("client sent a request before rejecting an ambiguous Manager URL")
	}
}

func TestClientAcceptsRootManagerURLPathCompatibility(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agent/heartbeat" {
			t.Fatalf("request path = %q, want heartbeat API path", r.URL.Path)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	if err := NewClient(server.URL+"/").Heartbeat(context.Background(), "node-secret", Heartbeat{NodeID: "node-1"}); err != nil {
		t.Fatalf("Heartbeat rejected root-path Manager URL compatibility: %v", err)
	}
}

func TestDesiredStateRejectsIncompleteClaimMetadata(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"taskId": "task-1", "claimExpiresAt": "2026-07-16T00:05:00Z", "attempt": 1,
			"desiredState": map[string]any{"nodeId": "node-1", "configVersion": "v1", "generation": 1, "nonce": "delivery-1"},
		}})
	}))
	defer server.Close()

	if _, err := NewClient(server.URL).DesiredState(context.Background(), "node-secret"); err == nil || !strings.Contains(err.Error(), "invalid claim token") {
		t.Fatalf("DesiredState error = %v, want invalid claim token", err)
	}
}

func TestDesiredStateRejectsMalformedClaimMetadata(t *testing.T) {
	tests := []struct {
		name       string
		field      string
		rawValue   string
		wantReason string
	}{
		{name: "task control", field: "taskId", rawValue: `"task-1\n"`, wantReason: "invalid task identity"},
		{name: "task invalid utf8", field: "taskId", rawValue: "\"" + string([]byte{'t', 'a', 's', 'k', '-', 0xff}) + "\"", wantReason: "invalid task identity"},
		{name: "task replacement rune", field: "taskId", rawValue: `"task-\ufffd"`, wantReason: "invalid task identity"},
		{name: "claim control", field: "claimToken", rawValue: `"claim-secret\n"`, wantReason: "invalid claim token"},
		{name: "claim invalid utf8", field: "claimToken", rawValue: "\"" + string([]byte{'c', 'l', 'a', 'i', 'm', '-', 0xff}) + "\"", wantReason: "invalid claim token"},
		{name: "claim replacement rune", field: "claimToken", rawValue: `"claim-\ufffd"`, wantReason: "invalid claim token"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			body := `{"data":{"taskId":"task-1","claimToken":"claim-secret","serverTime":"2000-01-01T00:00:00Z","claimExpiresAt":"2000-01-01T00:05:00Z","attempt":1,"desiredState":{"nodeId":"node-1","configVersion":"v1","generation":1,"nonce":"delivery-1"}}}`
			body = strings.Replace(body, fmt.Sprintf(`"%s":"%s"`, test.field, map[string]string{"taskId": "task-1", "claimToken": "claim-secret"}[test.field]), fmt.Sprintf(`"%s":%s`, test.field, test.rawValue), 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(body))
			}))
			defer server.Close()

			if _, err := NewClient(server.URL).DesiredState(context.Background(), "node-secret"); err == nil || !strings.Contains(err.Error(), test.wantReason) {
				t.Fatalf("DesiredState malformed claim metadata error = %v, want %s", err, test.wantReason)
			}
		})
	}
}

func TestDesiredStateRejectsMalformedDeliveryIdentity(t *testing.T) {
	for _, test := range []struct {
		name     string
		rawNonce string
	}{
		{name: "padded", rawNonce: `" delivery-1"`},
		{name: "control", rawNonce: `"delivery-1\n"`},
		{name: "replacement rune", rawNonce: `"delivery-\ufffd"`},
		{name: "invalid utf8", rawNonce: "\"" + string([]byte{'d', 'e', 'l', 'i', 'v', 'e', 'r', 'y', '-', 0xff}) + "\""},
		{name: "overlong", rawNonce: `"` + strings.Repeat("n", 129) + `"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"data":{"taskId":"task-1","claimToken":"claim-secret","serverTime":"2000-01-01T00:00:00Z","claimExpiresAt":"2000-01-01T00:05:00Z","attempt":1,"desiredState":{"nodeId":"node-1","configVersion":"v1","generation":1,"nonce":` + test.rawNonce + `}}}`))
			}))
			defer server.Close()

			if _, err := NewClient(server.URL).DesiredState(context.Background(), "node-secret"); err == nil || !strings.Contains(err.Error(), "invalid delivery identity") {
				t.Fatalf("DesiredState malformed delivery identity error = %v, want invalid delivery identity", err)
			}
		})
	}
}

func TestDesiredStateRejectsMalformedConfigVersion(t *testing.T) {
	for _, test := range []struct {
		name             string
		rawConfigVersion string
	}{
		{name: "padded", rawConfigVersion: `" v1"`},
		{name: "slash", rawConfigVersion: `"../v1"`},
		{name: "backslash", rawConfigVersion: `"v1\\escape"`},
		{name: "dot", rawConfigVersion: `"."`},
		{name: "dotdot", rawConfigVersion: `".."`},
		{name: "control", rawConfigVersion: `"v1\n"`},
		{name: "replacement rune", rawConfigVersion: `"v1\ufffd"`},
		{name: "invalid utf8", rawConfigVersion: "\"" + string([]byte{'v', '1', 0xff}) + "\""},
		{name: "overlong", rawConfigVersion: `"` + strings.Repeat("v", 129) + `"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"data":{"taskId":"task-1","claimToken":"claim-secret","serverTime":"2000-01-01T00:00:00Z","claimExpiresAt":"2000-01-01T00:05:00Z","attempt":1,"desiredState":{"nodeId":"node-1","configVersion":` + test.rawConfigVersion + `,"generation":1,"nonce":"delivery-1"}}}`))
			}))
			defer server.Close()

			if _, err := NewClient(server.URL).DesiredState(context.Background(), "node-secret"); err == nil || !strings.Contains(err.Error(), "invalid config version") {
				t.Fatalf("DesiredState malformed config version error = %v, want invalid config version", err)
			}
		})
	}
}

func TestDesiredStateRejectsMalformedNodeIdentity(t *testing.T) {
	for _, test := range []struct {
		name      string
		rawNodeID string
	}{
		{name: "blank", rawNodeID: `""`},
		{name: "padded", rawNodeID: `" node-1"`},
		{name: "slash", rawNodeID: `"node/1"`},
		{name: "control", rawNodeID: `"node\n1"`},
		{name: "replacement rune", rawNodeID: `"node-\ufffd"`},
		{name: "invalid utf8", rawNodeID: "\"" + string([]byte{'n', 'o', 'd', 'e', '-', 0xff}) + "\""},
		{name: "overlong", rawNodeID: `"` + strings.Repeat("n", 129) + `"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"data":{"taskId":"task-1","claimToken":"claim-secret","serverTime":"2000-01-01T00:00:00Z","claimExpiresAt":"2000-01-01T00:05:00Z","attempt":1,"desiredState":{"nodeId":` + test.rawNodeID + `,"configVersion":"v1","generation":1,"nonce":"delivery-1"}}}`))
			}))
			defer server.Close()

			if _, err := NewClient(server.URL).DesiredState(context.Background(), "node-secret"); err == nil || !strings.Contains(err.Error(), "invalid node identity") {
				t.Fatalf("DesiredState malformed node identity error = %v, want invalid node identity", err)
			}
		})
	}
}

func TestClientRejectsDuplicateManagerResponseFields(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
		body   string
	}{
		{
			name:   "duplicate envelope data",
			status: http.StatusOK,
			body: `{
				"data": null,
				"data": {
					"taskId": "task-1",
					"claimToken": "claim-secret",
					"serverTime": "2000-01-01T00:00:00Z",
					"claimExpiresAt": "2000-01-01T00:05:00Z",
					"attempt": 1,
					"desiredState": {"nodeId": "node-1", "configVersion": "v1", "generation": 1, "nonce": "delivery-1"}
				}
			}`,
		},
		{
			name:   "case-variant envelope data",
			status: http.StatusOK,
			body: `{
				"Data": null,
				"data": {
					"taskId": "task-1",
					"claimToken": "claim-secret",
					"serverTime": "2000-01-01T00:00:00Z",
					"claimExpiresAt": "2000-01-01T00:05:00Z",
					"attempt": 1,
					"desiredState": {"nodeId": "node-1", "configVersion": "v1", "generation": 1, "nonce": "delivery-1"}
				}
			}`,
		},
		{
			name:   "duplicate nested desired state field",
			status: http.StatusOK,
			body: `{
				"data": {
					"taskId": "task-1",
					"claimToken": "claim-secret",
					"serverTime": "2000-01-01T00:00:00Z",
					"claimExpiresAt": "2000-01-01T00:05:00Z",
					"attempt": 1,
					"desiredState": {
						"nodeId": "node-1",
						"configVersion": "v1",
						"generation": 0,
						"generation": 1,
						"nonce": "delivery-1"
					}
				}
			}`,
		},
		{
			name:   "case-variant nested desired state field",
			status: http.StatusOK,
			body: `{
				"data": {
					"taskId": "task-1",
					"claimToken": "claim-secret",
					"serverTime": "2000-01-01T00:00:00Z",
					"claimExpiresAt": "2000-01-01T00:05:00Z",
					"attempt": 1,
					"desiredState": {
						"nodeId": "node-1",
						"configVersion": "v1",
						"Generation": 0,
						"generation": 1,
						"nonce": "delivery-1"
					}
				}
			}`,
		},
		{
			name:   "duplicate error field",
			status: http.StatusInternalServerError,
			body: `{
				"errors": [{
					"code": "transient",
					"code": "ambiguous",
					"message": "try later"
				}]
			}`,
		},
		{
			name:   "case-variant error field",
			status: http.StatusInternalServerError,
			body: `{
				"errors": [{
					"Code": "transient",
					"code": "ambiguous",
					"message": "try later"
				}]
			}`,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()

			_, err := NewClient(server.URL).DesiredState(context.Background(), "node-secret")
			if err == nil || !strings.Contains(err.Error(), "duplicate") {
				t.Fatalf("DesiredState duplicate response error = %v, want duplicate-field rejection", err)
			}
		})
	}
}

func TestClientRejectsOversizedManagerResponseEnvelope(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
	}{
		{name: "success", status: http.StatusOK},
		{name: "error", status: http.StatusInternalServerError},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(`{"data":"`))
				_, _ = w.Write([]byte(strings.Repeat("x", maxManagerResponseEnvelopeBytes+1)))
				_, _ = w.Write([]byte(`"}`))
			}))
			defer server.Close()

			_, err := NewClient(server.URL).DesiredState(context.Background(), "node-secret")
			if err == nil || !strings.Contains(err.Error(), "exceeds size limit") {
				t.Fatalf("DesiredState oversized response error = %v, want size-limit rejection", err)
			}
		})
	}
}

func TestRenewDesiredStateClaimUsesOpaqueNodeAuthenticatedContract(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/desired-state/claim/renew" {
			t.Errorf("renew request = %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer node-secret" {
			t.Errorf("Authorization = %q", got)
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode renewal body: %v", err)
		}
		if body["taskId"] != "task-1" || body["claimToken"] != "claim-secret" || len(body) != 2 {
			t.Errorf("renewal body = %#v", body)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"taskId": "task-1", "serverTime": "2000-01-01T00:05:00Z", "claimExpiresAt": "2000-01-01T00:10:00Z",
		}})
	}))
	defer server.Close()

	renewed, err := NewClient(server.URL).RenewDesiredStateClaim(context.Background(), "node-secret", DesiredStateClaimRenewalRequest{
		TaskID: "task-1", ClaimToken: "claim-secret",
	})
	if err != nil {
		t.Fatalf("RenewDesiredStateClaim: %v", err)
	}
	if renewed.TaskID != "task-1" || renewed.ClaimExpiresAt != "2000-01-01T00:10:00Z" || renewed.ServerTime != "2000-01-01T00:05:00Z" {
		t.Fatalf("renewal response = %#v", renewed)
	}
	if remaining := time.Until(renewed.LeaseDeadline); remaining < 4*time.Minute+50*time.Second || remaining > 5*time.Minute {
		t.Fatalf("renewal local deadline remaining = %s, want a conservative Manager-derived five-minute window", remaining)
	}
}

func TestRenewDesiredStateClaimTagsInvalidManagerRenewal(t *testing.T) {
	for _, test := range []struct {
		name string
		data map[string]any
	}{
		{
			name: "mismatched task",
			data: map[string]any{
				"taskId": "task-2", "serverTime": "2000-01-01T00:05:00Z", "claimExpiresAt": "2000-01-01T00:10:00Z",
			},
		},
		{
			name: "invalid lease",
			data: map[string]any{
				"taskId": "task-1", "serverTime": "2000-01-01T00:05:00Z", "claimExpiresAt": "2000-01-01T00:04:00Z",
			},
		},
		{
			name: "offset lease timestamp",
			data: map[string]any{
				"taskId": "task-1", "serverTime": "2000-01-01T05:35:00+05:30", "claimExpiresAt": "2000-01-01T05:40:00+05:30",
			},
		},
		{
			name: "padded lease timestamp",
			data: map[string]any{
				"taskId": "task-1", "serverTime": "2000-01-01T00:05:00.000Z", "claimExpiresAt": "2000-01-01T00:10:00.000Z",
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"data": test.data})
			}))
			defer server.Close()

			_, err := NewClient(server.URL).RenewDesiredStateClaim(context.Background(), "node-secret", DesiredStateClaimRenewalRequest{
				TaskID: "task-1", ClaimToken: "claim-secret",
			})
			if !errors.Is(err, ErrInvalidDesiredStateRenewal) {
				t.Fatalf("RenewDesiredStateClaim error = %v, want ErrInvalidDesiredStateRenewal", err)
			}
		})
	}
}

func TestRenewDesiredStateClaimRejectsMalformedClaimIdentity(t *testing.T) {
	for _, request := range []DesiredStateClaimRenewalRequest{
		{TaskID: "task-1\n", ClaimToken: "claim-secret"},
		{TaskID: "task-\ufffd", ClaimToken: "claim-secret"},
		{TaskID: "task-" + string([]byte{0xff}), ClaimToken: "claim-secret"},
		{TaskID: "task-1", ClaimToken: "claim-secret\n"},
		{TaskID: "task-1", ClaimToken: "claim-\ufffd"},
		{TaskID: "task-1", ClaimToken: "claim-" + string([]byte{0xff})},
	} {
		called := false
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			called = true
			w.WriteHeader(http.StatusInternalServerError)
		}))
		_, err := NewClient(server.URL).RenewDesiredStateClaim(context.Background(), "node-secret", request)
		server.Close()

		if !errors.Is(err, ErrInvalidDesiredStateRenewal) {
			t.Fatalf("RenewDesiredStateClaim request %#v error = %v, want ErrInvalidDesiredStateRenewal", request, err)
		}
		if called {
			t.Fatalf("RenewDesiredStateClaim sent malformed claim identity request %#v", request)
		}
	}

	for _, rawTaskID := range []string{`"task-1\n"`, `"task-\ufffd"`, "\"" + string([]byte{'t', 'a', 's', 'k', '-', 0xff}) + "\""} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"data":{"taskId":` + rawTaskID + `,"serverTime":"2000-01-01T00:05:00Z","claimExpiresAt":"2000-01-01T00:10:00Z"}}`))
		}))
		_, err := NewClient(server.URL).RenewDesiredStateClaim(context.Background(), "node-secret", DesiredStateClaimRenewalRequest{
			TaskID: "task-1", ClaimToken: "claim-secret",
		})
		server.Close()

		if !errors.Is(err, ErrInvalidDesiredStateRenewal) {
			t.Fatalf("RenewDesiredStateClaim malformed response task %q error = %v, want ErrInvalidDesiredStateRenewal", rawTaskID, err)
		}
	}
}

func TestDesiredStateRejectsMissingManagerLeaseTime(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"taskId": "task-1", "claimToken": "claim-secret", "claimExpiresAt": "2000-01-01T00:05:00Z", "attempt": 1,
			"desiredState": map[string]any{"nodeId": "node-1", "configVersion": "v1", "generation": 1, "nonce": "delivery-1"},
		}})
	}))
	defer server.Close()

	if _, err := NewClient(server.URL).DesiredState(context.Background(), "node-secret"); err == nil || !strings.Contains(err.Error(), "Manager time") {
		t.Fatalf("DesiredState error = %v, want invalid Manager time", err)
	}
}

func TestManagerLeaseDeadlineConsumesTransitTimeAndRejectsUnboundedWindows(t *testing.T) {
	if _, err := managerLeaseDeadline(
		time.Now().Add(-2*time.Second),
		"2000-01-01T00:00:00Z",
		"2000-01-01T00:00:01Z",
	); err == nil || !strings.Contains(err.Error(), "elapsed") {
		t.Fatalf("elapsed response error = %v, want elapsed lease", err)
	}
	if _, err := managerLeaseDeadline(
		time.Now(),
		"2000-01-01T00:00:00Z",
		"2000-01-01T00:11:00Z",
	); err == nil || !strings.Contains(err.Error(), "accepted bound") {
		t.Fatalf("unbounded response error = %v, want accepted-bound rejection", err)
	}
	for _, test := range []struct {
		name           string
		serverTime     string
		claimExpiresAt string
	}{
		{
			name:           "offset timestamp",
			serverTime:     "2000-01-01T05:30:00+05:30",
			claimExpiresAt: "2000-01-01T05:35:00+05:30",
		},
		{
			name:           "padded fractional timestamp",
			serverTime:     "2000-01-01T00:00:00.000Z",
			claimExpiresAt: "2000-01-01T00:05:00.000Z",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := managerLeaseDeadline(time.Now(), test.serverTime, test.claimExpiresAt); err == nil {
				t.Fatal("managerLeaseDeadline accepted non-canonical Manager lease timestamps")
			}
		})
	}
}
