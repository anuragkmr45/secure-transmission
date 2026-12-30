package dns

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/models"
)

func TestPowerDNSProviderTLSConfiguration(t *testing.T) {
	t.Run("rejects TLS settings for HTTP", func(t *testing.T) {
		_, err := NewPowerDNSProvider(PowerDNSConfig{
			APIURL: "http://powerdns.internal:8081",
			APIKey: "secret",
			CAFile: "/tmp/ca.pem",
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "require an https API URL") {
			t.Fatalf("NewPowerDNSProvider error = %v, want HTTP/TLS configuration rejection", err)
		}
	})

	t.Run("rejects incomplete client identity", func(t *testing.T) {
		_, err := NewPowerDNSProvider(PowerDNSConfig{
			APIURL:         "https://powerdns.internal:8443",
			APIKey:         "secret",
			ClientCertFile: "/tmp/client.crt",
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "certificate and key must be configured together") {
			t.Fatalf("NewPowerDNSProvider error = %v, want incomplete client identity rejection", err)
		}
	})

	t.Run("rejects injected client for HTTPS", func(t *testing.T) {
		_, err := NewPowerDNSProvider(PowerDNSConfig{
			APIURL:  "https://powerdns.internal:8443",
			APIKey:  "secret",
			Timeout: time.Second,
		}, &http.Client{})
		if err == nil || !strings.Contains(err.Error(), "custom PowerDNS clients are not permitted") {
			t.Fatalf("NewPowerDNSProvider error = %v, want HTTPS client injection rejection", err)
		}
	})

	t.Run("rejects injected client when HTTP has TLS settings", func(t *testing.T) {
		_, err := NewPowerDNSProvider(PowerDNSConfig{
			APIURL: "http://powerdns.internal:8081",
			APIKey: "secret",
			CAFile: "/tmp/ca.pem",
		}, &http.Client{})
		if err == nil || !strings.Contains(err.Error(), "custom PowerDNS clients are not permitted when TLS settings are configured") {
			t.Fatalf("NewPowerDNSProvider error = %v, want HTTP/TLS client injection rejection", err)
		}
	})

	t.Run("uses configured CA and server name", func(t *testing.T) {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-API-Key") != "secret" {
				t.Fatalf("X-API-Key = %q, want secret", r.Header.Get("X-API-Key"))
			}
			_, _ = w.Write([]byte(`{"id":"localhost"}`))
		}))
		defer server.Close()

		tempDir := t.TempDir()
		caPath := filepath.Join(tempDir, "powerdns-ca.pem")
		if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
			t.Fatalf("write CA file: %v", err)
		}
		serverName := "127.0.0.1"
		if len(server.Certificate().DNSNames) > 0 {
			serverName = server.Certificate().DNSNames[0]
		}
		provider, err := NewPowerDNSProvider(PowerDNSConfig{
			APIURL:        server.URL,
			APIKey:        "secret",
			CAFile:        caPath,
			TLSServerName: serverName,
		}, nil)
		if err != nil {
			t.Fatalf("NewPowerDNSProvider returned error: %v", err)
		}
		if result := provider.HealthCheck(context.Background()); result.Status != "healthy" {
			t.Fatalf("TLS health status = %s, message=%s", result.Status, result.Message)
		}
	})

	t.Run("loads bounded client auth material", func(t *testing.T) {
		certFile, keyFile := writePowerDNSTestClientCert(t)
		provider, err := NewPowerDNSProvider(PowerDNSConfig{
			APIURL:         "https://powerdns.internal:8443",
			APIKey:         "secret",
			ClientCertFile: certFile,
			ClientKeyFile:  keyFile,
		}, nil)
		if err != nil {
			t.Fatalf("NewPowerDNSProvider rejected client auth material: %v", err)
		}
		transport, ok := provider.client.Load().Transport.(*http.Transport)
		if !ok || transport.TLSClientConfig == nil {
			t.Fatalf("PowerDNS transport TLS config is unavailable: %#v", provider.client.Load().Transport)
		}
		if got := len(transport.TLSClientConfig.Certificates); got != 1 {
			t.Fatalf("loaded client certificate count = %d, want 1", got)
		}
	})

	t.Run("rejects unsafe TLS material custody", func(t *testing.T) {
		t.Run("relative CA path", func(t *testing.T) {
			_, err := NewPowerDNSProvider(PowerDNSConfig{
				APIURL: "https://powerdns.internal:8443",
				APIKey: "secret",
				CAFile: "ca.pem",
			}, nil)
			if err == nil || !strings.Contains(err.Error(), "PowerDNS TLS material path must be absolute") {
				t.Fatalf("NewPowerDNSProvider error = %v, want absolute path rejection", err)
			}
		})

		t.Run("symlink CA file", func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "ca-target.pem")
			link := filepath.Join(dir, "ca.pem")
			if err := os.WriteFile(target, []byte("not-a-ca"), 0o600); err != nil {
				t.Fatalf("write CA target: %v", err)
			}
			if err := os.Symlink(target, link); err != nil {
				t.Fatalf("create CA symlink: %v", err)
			}
			_, err := NewPowerDNSProvider(PowerDNSConfig{
				APIURL: "https://powerdns.internal:8443",
				APIKey: "secret",
				CAFile: link,
			}, nil)
			if err == nil || !strings.Contains(err.Error(), "PowerDNS TLS material is unavailable") {
				t.Fatalf("NewPowerDNSProvider error = %v, want symlink material rejection", err)
			}
		})

		t.Run("oversized CA file", func(t *testing.T) {
			caFile := filepath.Join(t.TempDir(), "ca.pem")
			if err := os.WriteFile(caFile, []byte(strings.Repeat("x", maxPowerDNSTLSMaterialBytes+1)), 0o600); err != nil {
				t.Fatalf("write oversized CA file: %v", err)
			}
			_, err := NewPowerDNSProvider(PowerDNSConfig{
				APIURL: "https://powerdns.internal:8443",
				APIKey: "secret",
				CAFile: caFile,
			}, nil)
			if err == nil || !strings.Contains(err.Error(), "PowerDNS TLS material is unavailable") {
				t.Fatalf("NewPowerDNSProvider error = %v, want oversized material rejection", err)
			}
		})

		t.Run("world readable private key", func(t *testing.T) {
			certFile, keyFile := writePowerDNSTestClientCert(t)
			if err := os.Chmod(keyFile, 0o644); err != nil {
				t.Fatalf("make key world-readable: %v", err)
			}
			_, err := NewPowerDNSProvider(PowerDNSConfig{
				APIURL:         "https://powerdns.internal:8443",
				APIKey:         "secret",
				ClientCertFile: certFile,
				ClientKeyFile:  keyFile,
			}, nil)
			if err == nil || !strings.Contains(err.Error(), "load PowerDNS client certificate and key") {
				t.Fatalf("NewPowerDNSProvider error = %v, want private key custody rejection", err)
			}
		})

		t.Run("writable material parent", func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"id":"localhost"}`))
			}))
			defer server.Close()
			parent := filepath.Join(t.TempDir(), "material")
			if err := os.Mkdir(parent, 0o700); err != nil {
				t.Fatalf("create material parent: %v", err)
			}
			if err := os.Chmod(parent, 0o777); err != nil {
				t.Fatalf("make material parent writable: %v", err)
			}
			t.Cleanup(func() {
				_ = os.Chmod(parent, 0o700)
			})
			caFile := filepath.Join(parent, "ca.pem")
			caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
			if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
				t.Fatalf("write CA file: %v", err)
			}
			_, err := NewPowerDNSProvider(PowerDNSConfig{
				APIURL:        server.URL,
				APIKey:        "secret",
				CAFile:        caFile,
				TLSServerName: "127.0.0.1",
			}, nil)
			if err == nil || !strings.Contains(err.Error(), "PowerDNS TLS material parent must not be group/world writable") {
				t.Fatalf("NewPowerDNSProvider error = %v, want parent custody rejection", err)
			}
		})
	})

	t.Run("rejects unsafe client certificate purpose", func(t *testing.T) {
		for _, testCase := range []struct {
			name   string
			mutate func(*x509.Certificate)
		}{
			{
				name: "ca marked leaf",
				mutate: func(template *x509.Certificate) {
					template.IsCA = true
					template.BasicConstraintsValid = true
					template.KeyUsage |= x509.KeyUsageCertSign
				},
			},
			{
				name: "server auth only",
				mutate: func(template *x509.Certificate) {
					template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
				},
			},
			{
				name: "missing explicit eku",
				mutate: func(template *x509.Certificate) {
					template.ExtKeyUsage = nil
				},
			},
			{
				name: "expired",
				mutate: func(template *x509.Certificate) {
					template.NotBefore = time.Now().Add(-2 * time.Hour)
					template.NotAfter = time.Now().Add(-time.Hour)
				},
			},
			{
				name: "not yet valid",
				mutate: func(template *x509.Certificate) {
					template.NotBefore = time.Now().Add(time.Hour)
					template.NotAfter = time.Now().Add(2 * time.Hour)
				},
			},
		} {
			t.Run(testCase.name, func(t *testing.T) {
				certFile, keyFile := writePowerDNSTestClientCertWithTemplate(t, testCase.mutate)
				_, err := NewPowerDNSProvider(PowerDNSConfig{
					APIURL:         "https://powerdns.internal:8443",
					APIKey:         "secret",
					ClientCertFile: certFile,
					ClientKeyFile:  keyFile,
				}, nil)
				if err == nil {
					t.Fatal("NewPowerDNSProvider accepted an unsafe PowerDNS client certificate")
				}
			})
		}
	})

	t.Run("normalizes TLS server name", func(t *testing.T) {
		provider, err := NewPowerDNSProvider(PowerDNSConfig{
			APIURL:        "https://powerdns.internal:8443",
			APIKey:        "secret",
			TLSServerName: "PowerDNS.EXAMPLE.TEST",
		}, nil)
		if err != nil {
			t.Fatalf("NewPowerDNSProvider rejected TLS server name: %v", err)
		}
		transport, ok := provider.client.Load().Transport.(*http.Transport)
		if !ok || transport.TLSClientConfig == nil {
			t.Fatalf("PowerDNS transport TLS config is unavailable: %#v", provider.client.Load().Transport)
		}
		if transport.TLSClientConfig.ServerName != "powerdns.example.test" {
			t.Fatalf("TLS ServerName = %q, want powerdns.example.test", transport.TLSClientConfig.ServerName)
		}

		provider, err = NewPowerDNSProvider(PowerDNSConfig{
			APIURL:        "https://[2001:db8::1]:8443",
			APIKey:        "secret",
			TLSServerName: "2001:0db8::1",
		}, nil)
		if err != nil {
			t.Fatalf("NewPowerDNSProvider rejected TLS IP server name: %v", err)
		}
		transport = provider.client.Load().Transport.(*http.Transport)
		if transport.TLSClientConfig.ServerName != "2001:db8::1" {
			t.Fatalf("TLS IP ServerName = %q, want 2001:db8::1", transport.TLSClientConfig.ServerName)
		}
	})

	t.Run("rejects unsafe TLS server name", func(t *testing.T) {
		for _, testCase := range []struct {
			name       string
			serverName string
		}{
			{name: "blank", serverName: " "},
			{name: "leading space", serverName: " powerdns.example.test"},
			{name: "trailing space", serverName: "powerdns.example.test "},
			{name: "port", serverName: "powerdns.example.test:8443"},
			{name: "underscore", serverName: "powerdns_example.test"},
			{name: "leading dash", serverName: "-powerdns.example.test"},
			{name: "trailing dot", serverName: "powerdns.example.test."},
			{name: "oversized label", serverName: strings.Repeat("a", 64) + ".example.test"},
			{name: "unspecified ipv4", serverName: "0.0.0.0"},
			{name: "unspecified ipv6", serverName: "::"},
			{name: "mapped unspecified ipv4", serverName: "::ffff:0.0.0.0"},
			{name: "multicast ipv4", serverName: "224.0.0.1"},
			{name: "multicast ipv6", serverName: "ff02::1"},
			{name: "mapped multicast ipv4", serverName: "::ffff:224.0.0.1"},
		} {
			t.Run(testCase.name, func(t *testing.T) {
				_, err := NewPowerDNSProvider(PowerDNSConfig{
					APIURL:        "https://powerdns.internal:8443",
					APIKey:        "secret",
					TLSServerName: testCase.serverName,
				}, nil)
				if err == nil || !strings.Contains(err.Error(), "TLS server name is invalid") {
					t.Fatalf("NewPowerDNSProvider error = %v, want TLS server name rejection", err)
				}
			})
		}
	})
}

func TestPowerDNSProviderRejectsUnsafeTLSMaterialPaths(t *testing.T) {
	dir := t.TempDir()
	relativeCA := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(relativeCA, []byte("not-empty"), 0o600); err != nil {
		t.Fatalf("write relative CA fixture: %v", err)
	}
	previousDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("get cwd: %v", err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	defer func() {
		if err := os.Chdir(previousDir); err != nil {
			t.Fatalf("restore cwd: %v", err)
		}
	}()
	if _, err := readPowerDNSTLSMaterial("ca.pem", false); err == nil {
		t.Fatal("readPowerDNSTLSMaterial accepted an existing relative path")
	}
	if _, err := readPowerDNSTLSMaterial(" "+relativeCA, false); err == nil {
		t.Fatal("readPowerDNSTLSMaterial accepted a whitespace-mutated absolute path")
	}
	unclean := dir + string(filepath.Separator) + "." + string(filepath.Separator) + "ca.pem"
	if _, err := readPowerDNSTLSMaterial(unclean, false); err == nil {
		t.Fatal("readPowerDNSTLSMaterial accepted an unclean absolute path")
	}
	if _, err := NewPowerDNSProvider(PowerDNSConfig{
		APIURL:        "https://powerdns.internal:8443",
		APIKey:        "secret",
		CAFile:        " " + relativeCA,
		TLSServerName: "powerdns.internal",
	}, nil); err == nil {
		t.Fatal("NewPowerDNSProvider accepted a whitespace-mutated CA path")
	}
	if _, err := NewPowerDNSProvider(PowerDNSConfig{
		APIURL: "http://powerdns.internal:8081",
		APIKey: "secret",
		CAFile: " ",
	}, &http.Client{}); err == nil || !strings.Contains(err.Error(), "custom PowerDNS clients are not permitted when TLS settings are configured") {
		t.Fatalf("NewPowerDNSProvider error = %v, want custom-client TLS setting rejection", err)
	}

	certFile, keyFile := writePowerDNSTestClientCert(t)
	if err := os.Chmod(keyFile, 0o640); err != nil {
		t.Fatalf("chmod key file: %v", err)
	}
	if _, err := NewPowerDNSProvider(PowerDNSConfig{
		APIURL:         "https://powerdns.internal:8443",
		APIKey:         "secret",
		ClientCertFile: certFile,
		ClientKeyFile:  keyFile,
	}, nil); err == nil {
		t.Fatal("NewPowerDNSProvider accepted a group-readable PowerDNS TLS private key")
	}
	if err := os.Chmod(keyFile, 0o600); err != nil {
		t.Fatalf("restore key file mode: %v", err)
	}
	if _, err := NewPowerDNSProvider(PowerDNSConfig{
		APIURL:         "https://powerdns.internal:8443",
		APIKey:         "secret",
		ClientCertFile: certFile + " ",
		ClientKeyFile:  keyFile,
	}, nil); err == nil {
		t.Fatal("NewPowerDNSProvider accepted a whitespace-mutated client certificate path")
	}
	if _, err := NewPowerDNSProvider(PowerDNSConfig{
		APIURL:         "https://powerdns.internal:8443",
		APIKey:         "secret",
		ClientCertFile: certFile,
		ClientKeyFile:  "\t" + keyFile,
	}, nil); err == nil {
		t.Fatal("NewPowerDNSProvider accepted a whitespace-mutated client key path")
	}

	certFile, keyFile = writePowerDNSTestClientCert(t)
	symlinkKey := filepath.Join(t.TempDir(), "client-key-link.pem")
	if err := os.Symlink(keyFile, symlinkKey); err != nil {
		t.Fatalf("create key symlink: %v", err)
	}
	if _, err := NewPowerDNSProvider(PowerDNSConfig{
		APIURL:         "https://powerdns.internal:8443",
		APIKey:         "secret",
		ClientCertFile: certFile,
		ClientKeyFile:  symlinkKey,
	}, nil); err == nil {
		t.Fatal("NewPowerDNSProvider accepted a symlinked PowerDNS TLS private key")
	}

	certFile, keyFile = writePowerDNSTestClientCert(t)
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatalf("read generated client cert: %v", err)
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatalf("read generated client key: %v", err)
	}
	writableAncestor := filepath.Join(t.TempDir(), "writable-ancestor")
	protectedTLSDir := filepath.Join(writableAncestor, "tls")
	if err := os.MkdirAll(protectedTLSDir, 0o700); err != nil {
		t.Fatalf("create protected TLS dir below writable ancestor: %v", err)
	}
	if err := os.Chmod(writableAncestor, 0o777); err != nil {
		t.Fatalf("chmod writable TLS ancestor: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(writableAncestor, 0o700)
	})
	certBelowWritableAncestor := filepath.Join(protectedTLSDir, "client.crt")
	keyBelowWritableAncestor := filepath.Join(protectedTLSDir, "client.key")
	if err := os.WriteFile(certBelowWritableAncestor, certPEM, 0o644); err != nil {
		t.Fatalf("write client cert below writable ancestor: %v", err)
	}
	if err := os.WriteFile(keyBelowWritableAncestor, keyPEM, 0o600); err != nil {
		t.Fatalf("write client key below writable ancestor: %v", err)
	}
	if _, err := NewPowerDNSProvider(PowerDNSConfig{
		APIURL:         "https://powerdns.internal:8443",
		APIKey:         "secret",
		ClientCertFile: certBelowWritableAncestor,
		ClientKeyFile:  keyBelowWritableAncestor,
	}, nil); err == nil {
		t.Fatal("NewPowerDNSProvider accepted TLS material below a non-sticky group/world-writable ancestor")
	}
}

func TestPowerDNSProviderReloadTLSSwapsValidBundleAndRetainsPreviousOnInvalid(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"id":"localhost"}`))
	}))
	defer server.Close()

	tempDir := t.TempDir()
	caPath := filepath.Join(tempDir, "powerdns-ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatalf("write CA file: %v", err)
	}
	provider, err := NewPowerDNSProvider(PowerDNSConfig{
		APIURL:        server.URL,
		APIKey:        "secret",
		CAFile:        caPath,
		TLSServerName: "127.0.0.1",
	}, nil)
	if err != nil {
		t.Fatalf("NewPowerDNSProvider returned error: %v", err)
	}
	initial := provider.client.Load()
	if initial == nil {
		t.Fatal("provider did not retain initial HTTP client")
	}
	if err := provider.ReloadTLS(); err != nil {
		t.Fatalf("reload valid TLS bundle: %v", err)
	}
	replacement := provider.client.Load()
	if replacement == nil || replacement == initial {
		t.Fatal("valid TLS replacement did not swap the HTTP client")
	}
	if err := os.WriteFile(caPath, []byte("not a certificate"), 0o600); err != nil {
		t.Fatalf("write invalid CA file: %v", err)
	}
	if err := provider.ReloadTLS(); err == nil {
		t.Fatal("invalid TLS replacement unexpectedly succeeded")
	}
	retained := provider.client.Load()
	if retained != replacement {
		t.Fatal("invalid TLS replacement displaced the last valid HTTP client")
	}
}

func TestPowerDNSProviderRejectsPaddedAPIKeyHeaderMaterial(t *testing.T) {
	for _, testCase := range []struct {
		name   string
		apiKey string
	}{
		{name: "leading whitespace", apiKey: " secret"},
		{name: "trailing whitespace", apiKey: "secret "},
		{name: "surrounding whitespace", apiKey: "  secret  "},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := NewPowerDNSProvider(PowerDNSConfig{
				APIURL:   "http://powerdns.internal:8081",
				APIKey:   testCase.apiKey,
				ServerID: "localhost",
			}, nil)
			if err == nil || !strings.Contains(err.Error(), "surrounding whitespace") {
				t.Fatalf("NewPowerDNSProvider error = %v, want padded API key rejection", err)
			}
		})
	}
}

func TestPowerDNSProviderRejectsControlCharacterAPIKey(t *testing.T) {
	for _, testCase := range []struct {
		name   string
		apiKey string
	}{
		{name: "newline", apiKey: "sec\nret"},
		{name: "carriage return", apiKey: "sec\rret"},
		{name: "nul", apiKey: "sec\x00ret"},
		{name: "tab", apiKey: "sec\tret"},
		{name: "invalid utf8", apiKey: "secret" + string([]byte{0xff})},
		{name: "replacement rune", apiKey: "secret\ufffdnext"},
		{name: "oversized", apiKey: strings.Repeat("a", maxPowerDNSAPIKeyBytes+1)},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := NewPowerDNSProvider(PowerDNSConfig{
				APIURL:   "http://powerdns.internal:8081",
				APIKey:   testCase.apiKey,
				ServerID: "localhost",
			}, nil)
			if err == nil || !strings.Contains(err.Error(), "invalid header characters") {
				t.Fatalf("NewPowerDNSProvider error = %v, want control character rejection", err)
			}
		})
	}
}

func TestPowerDNSProviderRejectsAmbiguousAPIURLComponents(t *testing.T) {
	for _, testCase := range []struct {
		name   string
		apiURL string
	}{
		{name: "leading whitespace", apiURL: " http://powerdns.internal:8081"},
		{name: "trailing whitespace", apiURL: "http://powerdns.internal:8081 "},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := NewPowerDNSProvider(PowerDNSConfig{
				APIURL:   testCase.apiURL,
				APIKey:   "secret",
				ServerID: "localhost",
			}, nil)
			if err == nil || !strings.Contains(err.Error(), "surrounding whitespace") {
				t.Fatalf("NewPowerDNSProvider error = %v, want padded URL rejection", err)
			}
		})
	}

	for _, testCase := range []struct {
		name   string
		apiURL string
	}{
		{name: "control character", apiURL: "http://powerdns.internal:8081/\napi"},
		{name: "invalid utf8", apiURL: "http://powerdns.internal:8081/" + string([]byte{0xff})},
		{name: "replacement rune", apiURL: "http://powerdns.internal:8081/\ufffd"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := NewPowerDNSProvider(PowerDNSConfig{
				APIURL:   testCase.apiURL,
				APIKey:   "secret",
				ServerID: "localhost",
			}, nil)
			if err == nil || !strings.Contains(err.Error(), "PowerDNS API URL is invalid") {
				t.Fatalf("NewPowerDNSProvider error = %v, want malformed URL rejection", err)
			}
		})
	}

	for _, testCase := range []struct {
		name    string
		apiURL  string
		wantErr string
	}{
		{name: "userinfo", apiURL: "http://user:pass@powerdns.internal:8081", wantErr: "must not include user info, query, or fragment"},
		{name: "query", apiURL: "http://powerdns.internal:8081?server=other", wantErr: "must not include user info, query, or fragment"},
		{name: "empty query", apiURL: "http://powerdns.internal:8081?", wantErr: "must not include user info, query, or fragment"},
		{name: "fragment", apiURL: "http://powerdns.internal:8081/#/api", wantErr: "must not include user info, query, or fragment"},
		{name: "dot segment", apiURL: "http://powerdns.internal:8081/pdns/../api", wantErr: "path must be canonical"},
		{name: "current segment", apiURL: "http://powerdns.internal:8081/pdns/./api", wantErr: "path must be canonical"},
		{name: "duplicate slash", apiURL: "http://powerdns.internal:8081/pdns//api", wantErr: "path must be canonical"},
		{name: "encoded dot segment", apiURL: "http://powerdns.internal:8081/pdns/%2e%2e/api", wantErr: "path must be canonical"},
		{name: "escaped path", apiURL: "http://powerdns.internal:8081/%70dns", wantErr: "path must be canonical"},
		{name: "path whitespace", apiURL: "http://powerdns.internal:8081/pdns%20", wantErr: "path is invalid"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := NewPowerDNSProvider(PowerDNSConfig{
				APIURL:   testCase.apiURL,
				APIKey:   "secret",
				ServerID: "localhost",
			}, nil)
			if err == nil || !strings.Contains(err.Error(), testCase.wantErr) {
				t.Fatalf("NewPowerDNSProvider error = %v, want ambiguous URL rejection", err)
			}
		})
	}
}

func TestPowerDNSProviderRejectsUnsafeAPIURLHosts(t *testing.T) {
	for _, testCase := range []struct {
		name   string
		apiURL string
	}{
		{name: "unspecified ipv4", apiURL: "http://0.0.0.0:8081"},
		{name: "unspecified ipv6", apiURL: "http://[::]:8081"},
		{name: "mapped unspecified ipv4", apiURL: "http://[::ffff:0.0.0.0]:8081"},
		{name: "multicast ipv4", apiURL: "http://224.0.0.1:8081"},
		{name: "multicast ipv6", apiURL: "http://[ff02::1]:8081"},
		{name: "mapped multicast ipv4", apiURL: "http://[::ffff:224.0.0.1]:8081"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := NewPowerDNSProvider(PowerDNSConfig{
				APIURL:   testCase.apiURL,
				APIKey:   "secret",
				ServerID: "localhost",
			}, nil)
			if err == nil || !strings.Contains(err.Error(), "PowerDNS API URL host is unsafe") {
				t.Fatalf("NewPowerDNSProvider error = %v, want unsafe host rejection", err)
			}
		})
	}
}

func TestPowerDNSProviderAcceptsPathPrefixedAPIURL(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/pdns/api/v1/servers/localhost" {
			t.Fatalf("path = %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"id":"localhost"}`))
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL+"/pdns/", "secret")
	result := provider.HealthCheck(context.Background())
	if result.Status != "healthy" {
		t.Fatalf("health status = %s, message=%s", result.Status, result.Message)
	}
}

func TestPowerDNSProviderNormalizesServerID(t *testing.T) {
	provider, err := NewPowerDNSProvider(PowerDNSConfig{
		APIURL: "http://powerdns.internal:8081",
		APIKey: "secret",
	}, nil)
	if err != nil {
		t.Fatalf("NewPowerDNSProvider rejected default server ID: %v", err)
	}
	if provider.serverID != "localhost" {
		t.Fatalf("default serverID = %q, want localhost", provider.serverID)
	}

	provider, err = NewPowerDNSProvider(PowerDNSConfig{
		APIURL:   "http://powerdns.internal:8081",
		APIKey:   "secret",
		ServerID: "site-a_01.powerdns",
	}, nil)
	if err != nil {
		t.Fatalf("NewPowerDNSProvider rejected explicit server ID: %v", err)
	}
	if provider.serverID != "site-a_01.powerdns" {
		t.Fatalf("explicit serverID = %q", provider.serverID)
	}
}

func TestPowerDNSProviderRejectsUnsafeServerID(t *testing.T) {
	for _, testCase := range []struct {
		name     string
		serverID string
	}{
		{name: "blank", serverID: " "},
		{name: "leading space", serverID: " localhost"},
		{name: "trailing space", serverID: "localhost "},
		{name: "path", serverID: "localhost/api"},
		{name: "port", serverID: "localhost:8081"},
		{name: "query", serverID: "localhost?token=secret"},
		{name: "control", serverID: "localhost\nnext"},
		{name: "oversized", serverID: strings.Repeat("a", 129)},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := NewPowerDNSProvider(PowerDNSConfig{
				APIURL:   "http://powerdns.internal:8081",
				APIKey:   "secret",
				ServerID: testCase.serverID,
			}, nil)
			if err == nil || !strings.Contains(err.Error(), "server ID is invalid") {
				t.Fatalf("NewPowerDNSProvider error = %v, want server ID rejection", err)
			}
		})
	}
}

func TestPowerDNSProviderHealthCheckUsesServerPathAndAPIKey(t *testing.T) {
	const apiKey = "test-secret-token"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("method = %s, want GET", r.Method)
		}
		if r.URL.Path != "/api/v1/servers/localhost" {
			t.Fatalf("path = %s", r.URL.Path)
		}
		if got := r.Header.Get("X-API-Key"); got != apiKey {
			t.Fatalf("X-API-Key = %q", got)
		}
		_, _ = w.Write([]byte(`{"id":"localhost"}`))
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, apiKey)
	result := provider.HealthCheck(context.Background())
	if result.Status != "healthy" {
		t.Fatalf("health status = %s, message=%s", result.Status, result.Message)
	}
}

func TestPowerDNSProviderRejectsRedirectBeforeReplayingAPIKey(t *testing.T) {
	redirected := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirected = true
		_, _ = w.Write([]byte(`{"id":"localhost"}`))
	}))
	defer target.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/capture?token=secret-api-key", http.StatusTemporaryRedirect)
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	result := provider.HealthCheck(context.Background())
	if result.Status == "healthy" || result.Message != "PowerDNS redirect rejected" {
		t.Fatalf("redirecting health status = %s, message=%q; want generic redirect rejection", result.Status, result.Message)
	}
	if strings.Contains(result.Message, "secret-api-key") || strings.Contains(result.Message, target.URL) {
		t.Fatalf("redirecting health check exposed redirect target: %q", result.Message)
	}
	if redirected {
		t.Fatal("PowerDNS provider followed redirect away from the configured API URL")
	}
}

func TestPowerDNSProviderMutationRedirectIsOutcomeUnknown(t *testing.T) {
	redirected := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirected = true
		_, _ = w.Write([]byte(`{"id":"test.internal."}`))
	}))
	defer target.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Fatalf("method = %s, want POST", r.Method)
		}
		http.Redirect(w, r, target.URL+"/capture?token=secret-api-key", http.StatusTemporaryRedirect)
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	result, err := provider.CreateZone(context.Background(), Zone{
		Name: "test.internal",
		Kind: models.ZoneTypePrimary,
	}, ApplyOptions{})
	if !IsMutationOutcomeUnknown(err) {
		t.Fatalf("CreateZone error = %T %v, want mutation outcome unknown", err, err)
	}
	if result.Applied || result.Message != "PowerDNS zone create failed" {
		t.Fatalf("unexpected redirect mutation result: %#v", result)
	}
	if err == nil || err.Error() != "PowerDNS redirect rejected" {
		t.Fatalf("CreateZone error = %v, want generic redirect rejection", err)
	}
	if strings.Contains(err.Error(), "secret-api-key") || strings.Contains(err.Error(), target.URL) {
		t.Fatalf("redirecting mutation exposed redirect target: %q", err.Error())
	}
	if redirected {
		t.Fatal("PowerDNS provider followed mutation redirect away from the configured API URL")
	}
}

func TestPowerDNSProviderRejectsInvalidListZoneSerialEvidence(t *testing.T) {
	for _, serial := range []int64{-1, 4294967296} {
		t.Run(strconv.FormatInt(serial, 10), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Fatalf("method = %s, want GET", r.Method)
				}
				if r.URL.Path != "/api/v1/servers/localhost/zones" {
					t.Fatalf("path = %s", r.URL.Path)
				}
				_ = json.NewEncoder(w).Encode([]map[string]any{{
					"name": "corp.internal.", "kind": "Native", "serial": serial,
				}})
			}))
			defer server.Close()

			provider := newPowerDNSTestProvider(t, server.URL, "secret")
			if _, err := provider.ListZones(context.Background()); err == nil || !strings.Contains(err.Error(), "invalid SOA serial evidence") {
				t.Fatalf("ListZones invalid serial %d error = %v, want serial-evidence rejection", serial, err)
			}
		})
	}
}

func TestPowerDNSProviderRejectsInvalidListZoneNameEvidence(t *testing.T) {
	for _, zoneName := range []string{"", "bad..internal.", "-bad.internal.", "corp.internal.\nnext"} {
		t.Run(strconv.Quote(zoneName), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Fatalf("method = %s, want GET", r.Method)
				}
				if r.URL.Path != "/api/v1/servers/localhost/zones" {
					t.Fatalf("path = %s", r.URL.Path)
				}
				_ = json.NewEncoder(w).Encode([]map[string]any{{
					"name": zoneName, "kind": "Native", "serial": 2026072301,
				}})
			}))
			defer server.Close()

			provider := newPowerDNSTestProvider(t, server.URL, "secret")
			if _, err := provider.ListZones(context.Background()); err == nil || !strings.Contains(err.Error(), "invalid zone name evidence") {
				t.Fatalf("ListZones invalid zone name %q error = %v, want zone-name evidence rejection", zoneName, err)
			}
		})
	}
}

func TestPowerDNSProviderRejectsInvalidListZoneKindEvidence(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("method = %s, want GET", r.Method)
		}
		if r.URL.Path != "/api/v1/servers/localhost/zones" {
			t.Fatalf("path = %s", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode([]map[string]any{{
			"name": "corp.internal.", "kind": "ambiguous", "serial": 2026072301,
		}})
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	if _, err := provider.ListZones(context.Background()); err == nil || !strings.Contains(err.Error(), "invalid zone kind evidence") {
		t.Fatalf("ListZones invalid kind error = %v, want zone-kind evidence rejection", err)
	}
}

func TestPowerDNSProviderRejectsInvalidListZoneCatalogEvidence(t *testing.T) {
	for _, catalog := range []string{"bad..catalog.", "-catalog.internal.", "catalog.internal.\nnext"} {
		t.Run(strconv.Quote(catalog), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Fatalf("method = %s, want GET", r.Method)
				}
				if r.URL.Path != "/api/v1/servers/localhost/zones" {
					t.Fatalf("path = %s", r.URL.Path)
				}
				_ = json.NewEncoder(w).Encode([]map[string]any{{
					"name": "corp.internal.", "kind": "Native", "serial": 2026072301, "catalog": catalog,
				}})
			}))
			defer server.Close()

			provider := newPowerDNSTestProvider(t, server.URL, "secret")
			if _, err := provider.ListZones(context.Background()); err == nil || !strings.Contains(err.Error(), "invalid catalog evidence") {
				t.Fatalf("ListZones invalid catalog %q error = %v, want catalog-evidence rejection", catalog, err)
			}
		})
	}
}

func TestPowerDNSProviderCanonicalizesListZoneCatalogEvidence(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("method = %s, want GET", r.Method)
		}
		if r.URL.Path != "/api/v1/servers/localhost/zones" {
			t.Fatalf("path = %s", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode([]map[string]any{{
			"name": "corp.internal.", "kind": "Native", "serial": 2026072301, "catalog": "catalog.internal",
		}})
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	zones, err := provider.ListZones(context.Background())
	if err != nil {
		t.Fatalf("ListZones returned error: %v", err)
	}
	if len(zones) != 1 || zones[0].Catalog != "catalog.internal." {
		t.Fatalf("ListZones catalog evidence = %#v, want canonical catalog.internal.", zones)
	}
}

func TestPowerDNSProviderRejectsInvalidListZoneProviderTypeEvidence(t *testing.T) {
	for _, providerType := range []string{"Replica", "Producer\nnext", "Zone\x00"} {
		t.Run(strconv.Quote(providerType), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Fatalf("method = %s, want GET", r.Method)
				}
				if r.URL.Path != "/api/v1/servers/localhost/zones" {
					t.Fatalf("path = %s", r.URL.Path)
				}
				_ = json.NewEncoder(w).Encode([]map[string]any{{
					"name": "corp.internal.", "kind": "Native", "serial": 2026072301, "type": providerType,
				}})
			}))
			defer server.Close()

			provider := newPowerDNSTestProvider(t, server.URL, "secret")
			if _, err := provider.ListZones(context.Background()); err == nil || !strings.Contains(err.Error(), "invalid provider type evidence") {
				t.Fatalf("ListZones invalid provider type %q error = %v, want provider-type evidence rejection", providerType, err)
			}
		})
	}
}

func TestPowerDNSProviderCanonicalizesListZoneProviderTypeEvidence(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("method = %s, want GET", r.Method)
		}
		if r.URL.Path != "/api/v1/servers/localhost/zones" {
			t.Fatalf("path = %s", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode([]map[string]any{{
			"name": "catalog.internal.", "kind": "Native", "serial": 2026072301, "type": "producer",
		}})
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	zones, err := provider.ListZones(context.Background())
	if err != nil {
		t.Fatalf("ListZones returned error: %v", err)
	}
	if len(zones) != 1 || zones[0].ProviderType != "Producer" {
		t.Fatalf("ListZones provider type evidence = %#v, want canonical Producer", zones)
	}
}

func TestPowerDNSProviderCreateZonePayload(t *testing.T) {
	var created bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			if !created {
				t.Fatal("CreateZone read back zone before POST")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "test.internal.", "kind": "Native", "type": "Zone", "catalog": "", "serial": 2026072310,
				"rrsets": []map[string]any{{
					"name": "repo.test.internal.", "type": "A", "ttl": 300,
					"records": []map[string]any{{"content": "10.20.4.11", "disabled": false}},
				}},
			})
			return
		}
		if r.Method != http.MethodPost {
			t.Fatalf("method = %s, want POST", r.Method)
		}
		if r.URL.Path != "/api/v1/servers/localhost/zones" {
			t.Fatalf("path = %s", r.URL.Path)
		}
		var payload powerDNSZoneCreate
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("decode payload: %v", err)
		}
		if payload.Name != "test.internal." {
			t.Fatalf("zone name = %q", payload.Name)
		}
		if payload.Kind != "Native" {
			t.Fatalf("zone kind = %q", payload.Kind)
		}
		if len(payload.NameServers) != 1 || payload.NameServers[0] != "ns1.test.internal." {
			t.Fatalf("nameservers = %#v", payload.NameServers)
		}
		if len(payload.RRSets) != 1 {
			t.Fatalf("rrsets = %#v", payload.RRSets)
		}
		rrset := payload.RRSets[0]
		if rrset.Name != "repo.test.internal." || rrset.Type != "A" || rrset.TTL != 300 || rrset.ChangeType != "" {
			t.Fatalf("unexpected rrset: %#v", rrset)
		}
		if len(rrset.Records) != 1 || rrset.Records[0].Content != "10.20.4.11" || rrset.Records[0].Disabled {
			t.Fatalf("unexpected records: %#v", rrset.Records)
		}
		created = true
		_, _ = w.Write([]byte(`{"id":"test.internal."}`))
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	result, err := provider.CreateZone(context.Background(), Zone{
		Name:       "test.internal",
		Kind:       models.ZoneTypePrimary,
		DefaultTTL: 300,
		Records: []RecordSet{{
			Name:   "repo",
			Type:   models.RecordTypeA,
			TTL:    300,
			Values: []string{"10.20.4.11"},
		}},
	}, ApplyOptions{})
	if err != nil {
		t.Fatalf("CreateZone returned error: %v", err)
	}
	if !result.Applied || result.ExternalID != "test.internal." {
		t.Fatalf("unexpected result: %#v", result)
	}
	if result.Readback == nil || result.Readback.Status != "verified" || result.Readback.Scope != "rrset" || result.Readback.RecordName != "repo" || result.Readback.RecordType != models.RecordTypeA || result.Readback.ObservedSerial != 2026072310 || result.Readback.ObservedHash != result.Readback.ExpectedHash {
		t.Fatalf("unexpected create readback evidence: %#v", result.Readback)
	}
}

func TestPowerDNSProviderCreateZoneRequiresVerifiedReadback(t *testing.T) {
	var created bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "test.internal.", "kind": "Slave", "type": "Zone", "catalog": "", "serial": 2026072311,
			})
			return
		}
		if r.Method != http.MethodPost {
			t.Fatalf("method = %s, want POST", r.Method)
		}
		created = true
		_, _ = w.Write([]byte(`{"id":"test.internal."}`))
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	result, err := provider.CreateZone(context.Background(), Zone{
		Name: "test.internal",
		Kind: models.ZoneTypePrimary,
	}, ApplyOptions{})
	if !created {
		t.Fatal("CreateZone did not issue POST")
	}
	if !IsMutationOutcomeUnknown(err) {
		t.Fatalf("CreateZone error = %T %v, want mutation outcome unknown", err, err)
	}
	if result.Readback == nil || result.Readback.Status != "mismatch" || result.Readback.Scope != "zone" || result.Readback.ObservedHash == "" || result.Readback.ObservedHash == result.Readback.ExpectedHash {
		t.Fatalf("unexpected mismatched create readback evidence: %#v", result.Readback)
	}
}

func TestPowerDNSProviderCreateZoneRequiresInitialRRSetReadback(t *testing.T) {
	var created bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			if !created {
				t.Fatal("CreateZone read back zone before POST")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "test.internal.", "kind": "Native", "type": "Zone", "catalog": "", "serial": 2026072312,
				"rrsets": []map[string]any{{
					"name": "other.test.internal.", "type": "A", "ttl": 300,
					"records": []map[string]any{{"content": "10.20.4.12", "disabled": false}},
				}},
			})
			return
		}
		if r.Method != http.MethodPost {
			t.Fatalf("method = %s, want POST", r.Method)
		}
		created = true
		_, _ = w.Write([]byte(`{"id":"test.internal."}`))
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	result, err := provider.CreateZone(context.Background(), Zone{
		Name: "test.internal",
		Kind: models.ZoneTypePrimary,
		Records: []RecordSet{{
			Name:   "repo",
			Type:   models.RecordTypeA,
			TTL:    300,
			Values: []string{"10.20.4.11"},
		}},
	}, ApplyOptions{})
	if !created {
		t.Fatal("CreateZone did not issue POST")
	}
	if !IsMutationOutcomeUnknown(err) {
		t.Fatalf("CreateZone error = %T %v, want mutation outcome unknown", err, err)
	}
	if result.Readback == nil || result.Readback.Status != "mismatch" || result.Readback.Scope != "rrset" || result.Readback.RecordName != "repo" || result.Readback.ObservedHash == "" || result.Readback.ObservedHash == result.Readback.ExpectedHash {
		t.Fatalf("unexpected missing-RRset create readback evidence: %#v", result.Readback)
	}
}

func TestPowerDNSProviderRejectsMultiRRSetZoneCreateBeforeWrite(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("multi-RRset create issued %s after the atomicity gate", r.Method)
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	result, err := provider.CreateZone(context.Background(), Zone{
		Name: "atomicity.internal", Kind: models.ZoneTypePrimary,
		Records: []RecordSet{
			{Name: "api", Type: models.RecordTypeA, TTL: 300, Values: []string{"10.20.30.40"}},
			{Name: "mail", Type: models.RecordTypeMX, TTL: 300, Values: []string{"10 smtp.atomicity.internal"}},
		},
	}, ApplyOptions{})
	if !errors.Is(err, ErrMultiRRSetAtomicityUnproven) {
		t.Fatalf("error = %v, want ErrMultiRRSetAtomicityUnproven", err)
	}
	if result.Applied {
		t.Fatalf("multi-RRset create was reported applied: %#v", result)
	}
}

func TestPowerDNSProviderRejectsCatalogZoneCreateBeforeWrite(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("catalog zone create issued %s after the catalog gate", r.Method)
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	result, err := provider.CreateZone(context.Background(), Zone{
		Name:         "catalog.internal.",
		Kind:         models.ZoneTypePrimary,
		Catalog:      "catalog.internal.",
		ProviderType: "Producer",
	}, ApplyOptions{})
	if !errors.Is(err, ErrCatalogZoneMutation) {
		t.Fatalf("error = %v, want ErrCatalogZoneMutation", err)
	}
	if result.Applied {
		t.Fatalf("catalog zone create was reported applied: %#v", result)
	}
}

func TestPowerDNSProviderUpdateZoneUsesPUTForManagerOwnedKind(t *testing.T) {
	var patched bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			kind := "Native"
			if patched {
				kind = "Slave"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "corp.internal.", "kind": kind, "type": "Zone", "catalog": "", "serial": 2026072306})
			return
		}
		if r.Method != http.MethodPut {
			t.Fatalf("method = %s, want PUT", r.Method)
		}
		if r.URL.Path != "/api/v1/servers/localhost/zones/corp.internal." {
			t.Fatalf("path = %s", r.URL.Path)
		}
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("decode payload: %v", err)
		}
		if payload["kind"] != "Slave" {
			t.Fatalf("kind = %#v, want Slave", payload["kind"])
		}
		if len(payload) != 1 {
			t.Fatalf("metadata update must not include provider-owned fields: %#v", payload)
		}
		patched = true
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	result, err := provider.UpdateZone(context.Background(), Zone{
		Name: "corp.internal",
		Kind: models.ZoneTypeSecondary,
		Records: []RecordSet{{
			Name:   "api",
			Type:   models.RecordTypeA,
			TTL:    300,
			Values: []string{"10.20.30.40"},
		}},
	}, ApplyOptions{})
	if err != nil {
		t.Fatalf("UpdateZone returned error: %v", err)
	}
	if !result.Applied || result.Message != "zone metadata updated in PowerDNS" {
		t.Fatalf("unexpected result: %#v", result)
	}
	if result.Readback == nil || result.Readback.Status != "verified" || result.Readback.Scope != "zone" || result.Readback.ObservedSerial != 2026072306 || result.Readback.ObservedHash != result.Readback.ExpectedHash {
		t.Fatalf("unexpected update readback evidence: %#v", result.Readback)
	}
}

func TestPowerDNSProviderUpdateZoneRequiresVerifiedReadback(t *testing.T) {
	var patched bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "corp.internal.", "kind": "Native", "type": "Zone", "catalog": "", "serial": 2026072307})
			return
		}
		if r.Method != http.MethodPut {
			t.Fatalf("method = %s, want PUT", r.Method)
		}
		patched = true
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	result, err := provider.UpdateZone(context.Background(), Zone{
		Name: "corp.internal",
		Kind: models.ZoneTypeSecondary,
	}, ApplyOptions{})
	if !patched {
		t.Fatal("UpdateZone did not issue PUT")
	}
	if !IsMutationOutcomeUnknown(err) {
		t.Fatalf("UpdateZone error = %T %v, want mutation outcome unknown", err, err)
	}
	if result.Readback == nil || result.Readback.Status != "mismatch" || result.Readback.Scope != "zone" || result.Readback.ObservedHash == "" || result.Readback.ObservedHash == result.Readback.ExpectedHash {
		t.Fatalf("unexpected mismatched update readback evidence: %#v", result.Readback)
	}
}

func TestPowerDNSProviderUpsertRecordSetPayload(t *testing.T) {
	var patched bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			response := map[string]any{"name": "corp.internal.", "kind": "Native", "type": "Zone", "catalog": "", "serial": 2026072301}
			if patched {
				response["rrsets"] = []map[string]any{{
					"name": "mail.corp.internal.", "type": "MX", "ttl": 600,
					"records": []map[string]any{{"content": "10 smtp.corp.internal.", "disabled": false}},
				}}
			}
			_ = json.NewEncoder(w).Encode(response)
			return
		}
		if r.Method != http.MethodPatch {
			t.Fatalf("method = %s, want PATCH", r.Method)
		}
		if r.URL.Path != "/api/v1/servers/localhost/zones/corp.internal." {
			t.Fatalf("path = %s", r.URL.Path)
		}
		var payload powerDNSZonePatch
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("decode payload: %v", err)
		}
		if len(payload.RRSets) != 1 {
			t.Fatalf("rrsets = %#v", payload.RRSets)
		}
		rrset := payload.RRSets[0]
		if rrset.Name != "mail.corp.internal." || rrset.Type != "MX" || rrset.TTL != 600 || rrset.ChangeType != "REPLACE" {
			t.Fatalf("unexpected rrset: %#v", rrset)
		}
		if len(rrset.Records) != 1 || rrset.Records[0].Content != "10 smtp.corp.internal." {
			t.Fatalf("unexpected records: %#v", rrset.Records)
		}
		patched = true
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	result, err := provider.UpsertRecordSet(context.Background(), "corp.internal", RecordSet{
		Name:   "mail",
		Type:   models.RecordTypeMX,
		TTL:    600,
		Values: []string{"10 smtp.corp.internal"},
	}, ApplyOptions{})
	if err != nil {
		t.Fatalf("UpsertRecordSet returned error: %v", err)
	}
	if !result.Applied {
		t.Fatalf("expected applied result: %#v", result)
	}
	if result.Readback == nil || result.Readback.Status != "verified" || result.Readback.ObservedSerial != 2026072301 {
		t.Fatalf("unexpected readback evidence: %#v", result.Readback)
	}
}

func TestPowerDNSProviderUpsertTXTRecordSetQuotesAndEscapesContent(t *testing.T) {
	var patched bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			response := map[string]any{"name": "corp.internal.", "kind": "Native", "type": "Zone", "catalog": "", "serial": 2026072302}
			if patched {
				response["rrsets"] = []map[string]any{{
					"name": "_acme-challenge.api.corp.internal.", "type": "TXT", "ttl": 60,
					"records": []map[string]any{
						{"content": `"base64url-token_1234567890"`, "disabled": false},
						{"content": `"quote\"and\\slash"`, "disabled": false},
						{"content": `"already-quoted"`, "disabled": false},
					},
				}}
			}
			_ = json.NewEncoder(w).Encode(response)
			return
		}
		if r.Method != http.MethodPatch {
			t.Fatalf("method = %s, want PATCH", r.Method)
		}
		var payload powerDNSZonePatch
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("decode payload: %v", err)
		}
		if len(payload.RRSets) != 1 {
			t.Fatalf("rrsets = %#v", payload.RRSets)
		}
		rrset := payload.RRSets[0]
		if rrset.Name != "_acme-challenge.api.corp.internal." || rrset.Type != "TXT" || rrset.TTL != 60 || rrset.ChangeType != "REPLACE" {
			t.Fatalf("unexpected rrset: %#v", rrset)
		}
		got := []string{}
		for _, record := range rrset.Records {
			got = append(got, record.Content)
		}
		want := []string{`"base64url-token_1234567890"`, `"quote\"and\\slash"`, `"already-quoted"`}
		sort.Strings(got)
		sort.Strings(want)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("TXT content = %#v, want %#v", got, want)
		}
		patched = true
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	result, err := provider.UpsertRecordSet(context.Background(), "corp.internal", RecordSet{
		Name:   "_acme-challenge.api",
		Type:   models.RecordTypeTXT,
		TTL:    60,
		Values: []string{"base64url-token_1234567890", `quote"and\slash`, `"already-quoted"`},
	}, ApplyOptions{})
	if err != nil {
		t.Fatalf("UpsertRecordSet returned error: %v", err)
	}
	if !result.Applied {
		t.Fatalf("expected applied result: %#v", result)
	}
	if result.Readback == nil || result.Readback.Status != "verified" || result.Readback.ObservedSerial != 2026072302 {
		t.Fatalf("unexpected readback evidence: %#v", result.Readback)
	}
}

func TestPowerDNSProviderUpsertRecordSetRequiresVerifiedReadback(t *testing.T) {
	var patched bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			response := map[string]any{"name": "corp.internal.", "kind": "Native", "type": "Zone", "catalog": "", "serial": 2026072303}
			if patched {
				response["rrsets"] = []map[string]any{{
					"name": "api.corp.internal.", "type": "A", "ttl": 300,
					"records": []map[string]any{{"content": "10.20.30.41", "disabled": false}},
				}}
			}
			_ = json.NewEncoder(w).Encode(response)
			return
		}
		if r.Method != http.MethodPatch {
			t.Fatalf("method = %s, want PATCH", r.Method)
		}
		patched = true
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	result, err := provider.UpsertRecordSet(context.Background(), "corp.internal", RecordSet{
		Name: "api", Type: models.RecordTypeA, TTL: 300, Values: []string{"10.20.30.40"},
	}, ApplyOptions{})
	if !IsMutationOutcomeUnknown(err) {
		t.Fatalf("UpsertRecordSet error = %T %v, want mutation outcome unknown", err, err)
	}
	if result.Readback == nil || result.Readback.Status != "mismatch" || result.Readback.ObservedHash == "" || result.Readback.ObservedHash == result.Readback.ExpectedHash {
		t.Fatalf("unexpected mismatch readback evidence: %#v", result.Readback)
	}
}

func TestPowerDNSProviderDeleteRecordSetPayload(t *testing.T) {
	var patched bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			response := map[string]any{"name": "corp.internal.", "kind": "Native", "type": "Zone", "catalog": "", "serial": 2026072304}
			if !patched {
				response["rrsets"] = []map[string]any{{
					"name": "repo.corp.internal.", "type": "A", "ttl": 300,
					"records": []map[string]any{{"content": "10.20.30.40", "disabled": false}},
				}}
			}
			_ = json.NewEncoder(w).Encode(response)
			return
		}
		if r.Method != http.MethodPatch {
			t.Fatalf("method = %s, want PATCH", r.Method)
		}
		var payload map[string][]map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("decode payload: %v", err)
		}
		rrsets := payload["rrsets"]
		if len(rrsets) != 1 {
			t.Fatalf("rrsets = %#v", rrsets)
		}
		rrset := rrsets[0]
		if rrset["name"] != "repo.corp.internal." || rrset["type"] != "A" || rrset["changetype"] != "DELETE" {
			t.Fatalf("unexpected rrset: %#v", rrset)
		}
		if _, ok := rrset["ttl"]; ok {
			t.Fatalf("delete rrset must not include ttl: %#v", rrset)
		}
		if _, ok := rrset["records"]; ok {
			t.Fatalf("delete rrset must not include records: %#v", rrset)
		}
		patched = true
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	result, err := provider.DeleteRecordSet(context.Background(), "corp.internal.", "repo", models.RecordTypeA, ApplyOptions{})
	if err != nil {
		t.Fatalf("DeleteRecordSet returned error: %v", err)
	}
	if !result.Applied {
		t.Fatalf("expected applied result: %#v", result)
	}
	if result.Readback == nil || result.Readback.Status != "verified" || result.Readback.ObservedSerial != 2026072304 || result.Readback.ObservedHash != result.Readback.ExpectedHash {
		t.Fatalf("unexpected delete readback evidence: %#v", result.Readback)
	}
}

func TestPowerDNSProviderDeleteRecordSetRequiresVerifiedAbsenceReadback(t *testing.T) {
	var patched bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			response := map[string]any{"name": "corp.internal.", "kind": "Native", "type": "Zone", "catalog": "", "serial": 2026072305}
			response["rrsets"] = []map[string]any{{
				"name": "repo.corp.internal.", "type": "A", "ttl": 300,
				"records": []map[string]any{{"content": "10.20.30.40", "disabled": false}},
			}}
			_ = json.NewEncoder(w).Encode(response)
			return
		}
		if r.Method != http.MethodPatch {
			t.Fatalf("method = %s, want PATCH", r.Method)
		}
		patched = true
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	result, err := provider.DeleteRecordSet(context.Background(), "corp.internal.", "repo", models.RecordTypeA, ApplyOptions{})
	if !patched {
		t.Fatal("DeleteRecordSet did not issue PATCH")
	}
	if !IsMutationOutcomeUnknown(err) {
		t.Fatalf("DeleteRecordSet error = %T %v, want mutation outcome unknown", err, err)
	}
	if result.Readback == nil || result.Readback.Status != "mismatch" || result.Readback.ObservedHash == "" || result.Readback.ObservedHash == result.Readback.ExpectedHash {
		t.Fatalf("unexpected stale delete readback evidence: %#v", result.Readback)
	}
}

func TestPowerDNSProviderDeleteZoneUsesDELETE(t *testing.T) {
	var deleted bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			if r.URL.Path == "/api/v1/servers/localhost/zones" {
				zones := []map[string]any{}
				if !deleted {
					zones = append(zones, map[string]any{"name": "test.internal.", "kind": "Native", "type": "Zone", "catalog": "", "serial": 2026072308})
				}
				_ = json.NewEncoder(w).Encode(zones)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "test.internal.", "kind": "Native", "type": "Zone", "catalog": "", "serial": 2026072308})
			return
		}
		if r.Method != http.MethodDelete {
			t.Fatalf("method = %s, want DELETE", r.Method)
		}
		if r.URL.Path != "/api/v1/servers/localhost/zones/test.internal." {
			t.Fatalf("path = %s", r.URL.Path)
		}
		deleted = true
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	result, err := provider.DeleteZone(context.Background(), "test.internal", ApplyOptions{})
	if err != nil {
		t.Fatalf("DeleteZone returned error: %v", err)
	}
	if !result.Applied {
		t.Fatalf("expected applied result: %#v", result)
	}
	if result.Readback == nil || result.Readback.Status != "verified" || result.Readback.Scope != "zone" || result.Readback.ObservedHash != result.Readback.ExpectedHash {
		t.Fatalf("unexpected delete-zone readback evidence: %#v", result.Readback)
	}
}

func TestPowerDNSProviderDeleteZoneRequiresVerifiedAbsenceReadback(t *testing.T) {
	var deleted bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			if r.URL.Path == "/api/v1/servers/localhost/zones" {
				_ = json.NewEncoder(w).Encode([]map[string]any{{
					"name": "test.internal.", "kind": "Native", "type": "Zone", "catalog": "", "serial": 2026072309,
				}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "test.internal.", "kind": "Native", "type": "Zone", "catalog": "", "serial": 2026072309})
			return
		}
		if r.Method != http.MethodDelete {
			t.Fatalf("method = %s, want DELETE", r.Method)
		}
		deleted = true
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	result, err := provider.DeleteZone(context.Background(), "test.internal", ApplyOptions{})
	if !deleted {
		t.Fatal("DeleteZone did not issue DELETE")
	}
	if !IsMutationOutcomeUnknown(err) {
		t.Fatalf("DeleteZone error = %T %v, want mutation outcome unknown", err, err)
	}
	if result.Readback == nil || result.Readback.Status != "mismatch" || result.Readback.Scope != "zone" || result.Readback.ObservedHash == "" || result.Readback.ObservedHash == result.Readback.ExpectedHash {
		t.Fatalf("unexpected stale delete-zone readback evidence: %#v", result.Readback)
	}
}

func TestPowerDNSProviderReadZoneReturnsCanonicalServingState(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("method = %s, want GET", r.Method)
		}
		if r.URL.Path != "/api/v1/servers/localhost/zones/corp.internal." {
			t.Fatalf("path = %s", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name":   "CORP.INTERNAL.",
			"kind":   "Native",
			"serial": 2026071601,
			"rrsets": []map[string]any{
				{
					"name": "api.corp.internal.", "type": "A", "ttl": 300,
					"records": []map[string]any{
						{"content": "10.20.30.40", "disabled": false},
						{"content": "10.20.30.99", "disabled": true},
					},
				},
				{
					"name": "_acme-challenge.corp.internal.", "type": "TXT", "ttl": 60,
					"records": []map[string]any{{"content": `"token\"value"`, "disabled": false}},
				},
				{
					"name": "mail.corp.internal.", "type": "MX", "ttl": 600,
					"records": []map[string]any{{"content": "10 smtp.corp.internal.", "disabled": false}},
				},
			},
		})
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	zone, err := provider.ReadZone(context.Background(), "Corp.Internal")
	if err != nil {
		t.Fatalf("ReadZone returned error: %v", err)
	}
	if zone.Name != "corp.internal." || zone.Kind != models.ZoneTypePrimary || zone.Serial != 2026071601 {
		t.Fatalf("unexpected zone metadata: %#v", zone)
	}
	want := []RecordSet{
		{Name: "_acme-challenge", Type: models.RecordTypeTXT, TTL: 60, Values: []string{`token"value`}},
		{Name: "api", Type: models.RecordTypeA, TTL: 300, Values: []string{"10.20.30.40"}},
		{Name: "mail", Type: models.RecordTypeMX, TTL: 600, Values: []string{"10 smtp.corp.internal."}},
	}
	if !reflect.DeepEqual(zone.Records, want) {
		t.Fatalf("canonical serving RRsets differ: got %#v want %#v", zone.Records, want)
	}
}

func TestPowerDNSProviderAcceptsReadbackExtensionFields(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("method = %s, want GET", r.Method)
		}
		_, _ = w.Write([]byte(`{
			"name": "corp.internal.",
			"kind": "Native",
			"serial": 2026071601,
			"unexpected": {"provider": "extension"},
			"rrsets": [{
				"name": "api.corp.internal.",
				"type": "A",
				"ttl": 300,
				"comments": [{"content": "ignored"}],
				"records": [{
					"content": "10.20.30.40",
					"disabled": false,
					"metadata": {"observed": true}
				}]
			}]
		}`))
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	zone, err := provider.ReadZone(context.Background(), "corp.internal.")
	if err != nil {
		t.Fatalf("ReadZone with extension fields returned error: %v", err)
	}
	if len(zone.Records) != 1 || zone.Records[0].Name != "api" || zone.Records[0].Values[0] != "10.20.30.40" {
		t.Fatalf("extension readback zone = %#v", zone)
	}
}

func TestPowerDNSProviderRejectsMismatchedReadbackZoneName(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("method = %s, want GET", r.Method)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name":   "other.internal.",
			"kind":   "Native",
			"serial": 2026071601,
			"rrsets": []map[string]any{{
				"name": "api.other.internal.", "type": "A", "ttl": 300,
				"records": []map[string]any{{"content": "10.20.30.40", "disabled": false}},
			}},
		})
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	if _, err := provider.ReadZone(context.Background(), "corp.internal."); err == nil || !strings.Contains(err.Error(), "mismatched zone name") {
		t.Fatalf("ReadZone mismatched response error = %v, want mismatched-zone rejection", err)
	}
}

func TestPowerDNSProviderRejectsInvalidReadbackZoneNameEvidence(t *testing.T) {
	for _, zoneName := range []string{"", "bad..internal.", "-bad.internal.", "corp.internal.\nnext"} {
		t.Run(strconv.Quote(zoneName), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Fatalf("method = %s, want GET", r.Method)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"name":   zoneName,
					"kind":   "Native",
					"serial": 2026071601,
					"rrsets": []map[string]any{{
						"name": "api.corp.internal.", "type": "A", "ttl": 300,
						"records": []map[string]any{{"content": "10.20.30.40", "disabled": false}},
					}},
				})
			}))
			defer server.Close()

			provider := newPowerDNSTestProvider(t, server.URL, "secret")
			if _, err := provider.ReadZone(context.Background(), "corp.internal."); err == nil || !strings.Contains(err.Error(), "invalid zone name evidence") {
				t.Fatalf("ReadZone invalid zone name %q error = %v, want zone-name evidence rejection", zoneName, err)
			}
		})
	}
}

func TestPowerDNSProviderRejectsInvalidReadbackSerialEvidence(t *testing.T) {
	for _, serial := range []int64{-1, 4294967296} {
		t.Run(strconv.FormatInt(serial, 10), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Fatalf("method = %s, want GET", r.Method)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"name":   "corp.internal.",
					"kind":   "Native",
					"serial": serial,
					"rrsets": []map[string]any{{
						"name": "api.corp.internal.", "type": "A", "ttl": 300,
						"records": []map[string]any{{"content": "10.20.30.40", "disabled": false}},
					}},
				})
			}))
			defer server.Close()

			provider := newPowerDNSTestProvider(t, server.URL, "secret")
			if _, err := provider.ReadZone(context.Background(), "corp.internal."); err == nil || !strings.Contains(err.Error(), "invalid SOA serial evidence") {
				t.Fatalf("ReadZone invalid serial %d error = %v, want serial-evidence rejection", serial, err)
			}
		})
	}
}

func TestPowerDNSProviderRejectsInvalidReadbackZoneKindEvidence(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("method = %s, want GET", r.Method)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name":   "corp.internal.",
			"kind":   "ambiguous",
			"serial": 2026071601,
			"rrsets": []map[string]any{{
				"name": "api.corp.internal.", "type": "A", "ttl": 300,
				"records": []map[string]any{{"content": "10.20.30.40", "disabled": false}},
			}},
		})
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	if _, err := provider.ReadZone(context.Background(), "corp.internal."); err == nil || !strings.Contains(err.Error(), "invalid zone kind evidence") {
		t.Fatalf("ReadZone invalid kind error = %v, want zone-kind evidence rejection", err)
	}
}

func TestPowerDNSProviderRejectsInvalidReadbackCatalogEvidence(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("method = %s, want GET", r.Method)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name":    "corp.internal.",
			"kind":    "Native",
			"serial":  2026071601,
			"catalog": "catalog.internal.\nnext",
			"rrsets": []map[string]any{{
				"name": "api.corp.internal.", "type": "A", "ttl": 300,
				"records": []map[string]any{{"content": "10.20.30.40", "disabled": false}},
			}},
		})
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	if _, err := provider.ReadZone(context.Background(), "corp.internal."); err == nil || !strings.Contains(err.Error(), "invalid catalog evidence") {
		t.Fatalf("ReadZone invalid catalog error = %v, want catalog-evidence rejection", err)
	}
}

func TestPowerDNSProviderRejectsInvalidReadbackProviderTypeEvidence(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("method = %s, want GET", r.Method)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name":   "corp.internal.",
			"kind":   "Native",
			"serial": 2026071601,
			"type":   "Replica",
			"rrsets": []map[string]any{{
				"name": "api.corp.internal.", "type": "A", "ttl": 300,
				"records": []map[string]any{{"content": "10.20.30.40", "disabled": false}},
			}},
		})
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	if _, err := provider.ReadZone(context.Background(), "corp.internal."); err == nil || !strings.Contains(err.Error(), "invalid provider type evidence") {
		t.Fatalf("ReadZone invalid provider type error = %v, want provider-type evidence rejection", err)
	}
}

func TestPowerDNSProviderCanonicalizesReadbackProviderTypeEvidence(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("method = %s, want GET", r.Method)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name":   "corp.internal.",
			"kind":   "Native",
			"serial": 2026071601,
			"type":   "consumer",
			"rrsets": []map[string]any{{
				"name": "api.corp.internal.", "type": "A", "ttl": 300,
				"records": []map[string]any{{"content": "10.20.30.40", "disabled": false}},
			}},
		})
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	zone, err := provider.ReadZone(context.Background(), "corp.internal.")
	if err != nil {
		t.Fatalf("ReadZone returned error: %v", err)
	}
	if zone.ProviderType != "Consumer" {
		t.Fatalf("ReadZone provider type = %q, want Consumer", zone.ProviderType)
	}
}

func TestPowerDNSProviderRejectsInvalidRRSetReadbackEvidence(t *testing.T) {
	for _, test := range []struct {
		name  string
		rrset map[string]any
	}{
		{
			name: "non-positive TTL",
			rrset: map[string]any{
				"name": "api.corp.internal.", "type": "A", "ttl": 0,
				"records": []map[string]any{{"content": "10.20.30.40", "disabled": false}},
			},
		},
		{
			name: "invalid value",
			rrset: map[string]any{
				"name": "api.corp.internal.", "type": "A", "ttl": 300,
				"records": []map[string]any{{"content": "not-an-address", "disabled": false}},
			},
		},
		{
			name: "unsupported type",
			rrset: map[string]any{
				"name": "api.corp.internal.", "type": "UNSUPPORTED", "ttl": 300,
				"records": []map[string]any{{"content": "10.20.30.40", "disabled": false}},
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Fatalf("method = %s, want GET", r.Method)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"name": "corp.internal.", "kind": "Native", "serial": 2026071601,
					"rrsets": []map[string]any{test.rrset},
				})
			}))
			defer server.Close()

			provider := newPowerDNSTestProvider(t, server.URL, "secret")
			if _, err := provider.ReadZone(context.Background(), "corp.internal."); err == nil || !strings.Contains(err.Error(), "invalid RRset readback evidence") {
				t.Fatalf("ReadZone invalid RRset error = %v, want invalid-evidence rejection", err)
			}
		})
	}
}

func TestPowerDNSProviderRejectsAmbiguousSuccessResponseJSON(t *testing.T) {
	for _, test := range []struct {
		name string
		body string
	}{
		{
			name: "duplicate top-level field",
			body: `{"name":"corp.internal.","name":"other.internal.","kind":"Native","rrsets":[]}`,
		},
		{
			name: "case-variant top-level field",
			body: `{"name":"corp.internal.","Name":"other.internal.","kind":"Native","rrsets":[]}`,
		},
		{
			name: "duplicate nested field",
			body: `{"name":"corp.internal.","kind":"Native","rrsets":[{"name":"api.corp.internal.","type":"A","ttl":300,"records":[{"content":"10.20.30.40","content":"10.20.30.41","disabled":false}]}]}`,
		},
		{
			name: "case-variant nested field",
			body: `{"name":"corp.internal.","kind":"Native","rrsets":[{"name":"api.corp.internal.","type":"A","ttl":300,"records":[{"content":"10.20.30.40","Content":"10.20.30.41","disabled":false}]}]}`,
		},
		{
			name: "trailing document",
			body: `{"name":"corp.internal.","kind":"Native","rrsets":[]} {"name":"other.internal.","kind":"Native","rrsets":[]}`,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Fatalf("method = %s, want GET", r.Method)
				}
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()

			provider := newPowerDNSTestProvider(t, server.URL, "secret")
			if _, err := provider.ReadZone(context.Background(), "corp.internal."); err == nil {
				t.Fatal("ReadZone accepted ambiguous PowerDNS success response")
			}
		})
	}
}

func TestPowerDNSProviderRejectsOversizedSuccessResponseBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("method = %s, want GET", r.Method)
		}
		_, _ = w.Write([]byte(`{"name":"corp.internal.","kind":"Native","rrsets":"`))
		_, _ = w.Write([]byte(strings.Repeat("x", maxPowerDNSSuccessResponseBody+1)))
		_, _ = w.Write([]byte(`"}`))
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	if _, err := provider.ReadZone(context.Background(), "corp.internal."); err == nil || !strings.Contains(err.Error(), "exceeds size limit") {
		t.Fatalf("ReadZone oversized response error = %v, want size-limit rejection", err)
	}
}

func TestPowerDNSProviderRejectsEmptyReadbackBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("method = %s, want GET", r.Method)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	if _, err := provider.ReadZone(context.Background(), "corp.internal."); err == nil || !strings.Contains(err.Error(), "empty response body") {
		t.Fatalf("ReadZone error = %v, want empty-body protocol error", err)
	}
}

func TestPowerDNSProviderCreateZoneEmptyBodyIsOutcomeUnknown(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Fatalf("method = %s, want POST", r.Method)
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	_, err := provider.CreateZone(context.Background(), Zone{
		Name: "test.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300,
	}, ApplyOptions{})
	if !IsMutationOutcomeUnknown(err) {
		t.Fatalf("CreateZone error = %T %v, want mutation outcome unknown", err, err)
	}
	if err == nil || !strings.Contains(err.Error(), "empty response body") {
		t.Fatalf("CreateZone error = %v, want empty-body protocol error cause", err)
	}
}

func TestPowerDNSProviderNon2xxErrorIsStructuredAndRedacted(t *testing.T) {
	const apiKey = "must-not-leak"
	const rawTXT = "qwertyuiopasdfghjklzxcvbnm_123456"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"denied","echo":"must-not-leak","detail":"Record TXT '`+rawTXT+`' was rejected"}`, http.StatusForbidden)
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, apiKey)
	_, err := provider.ListZones(context.Background())
	if err == nil {
		t.Fatal("expected error")
	}
	var pdnsErr PowerDNSError
	if !errors.As(err, &pdnsErr) {
		t.Fatalf("expected PowerDNSError, got %T: %v", err, err)
	}
	if pdnsErr.Method != http.MethodGet || pdnsErr.Path != "/api/v1/servers/localhost/zones" || pdnsErr.StatusCode != http.StatusForbidden {
		t.Fatalf("unexpected structured error: %#v", pdnsErr)
	}
	if strings.Contains(err.Error(), apiKey) {
		t.Fatal("error leaked API key")
	}
	if strings.Contains(err.Error(), rawTXT) {
		t.Fatal("error leaked raw TXT value")
	}
	if !strings.Contains(err.Error(), "<redacted>") {
		t.Fatal("error did not include redaction marker")
	}
}

func TestPowerDNSProviderMutationErrorIsOutcomeUnknown(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "corp.internal.", "kind": "Native", "type": "Zone", "catalog": ""})
			return
		}
		if r.Method != http.MethodPatch {
			t.Fatalf("method = %s, want PATCH", r.Method)
		}
		http.Error(w, `{"error":"backend response unavailable"}`, http.StatusServiceUnavailable)
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	_, err := provider.UpsertRecordSet(context.Background(), "corp.internal.", RecordSet{
		Name: "api", Type: models.RecordTypeA, TTL: 300, Values: []string{"10.20.4.95"},
	}, ApplyOptions{})
	if err == nil {
		t.Fatal("expected mutation error")
	}
	if !IsMutationOutcomeUnknown(err) {
		t.Fatalf("mutating PowerDNS error was represented as a known failure: %T %v", err, err)
	}
	var pdnsErr PowerDNSError
	if !errors.As(err, &pdnsErr) || pdnsErr.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("structured PowerDNS cause was not retained: %T %v", err, err)
	}
}

func TestPowerDNSProviderRejectsCatalogMemberMutation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("catalog member mutation issued %s after preflight", r.Method)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name": "member.internal.", "kind": "Native", "type": "Zone", "catalog": "catalog.internal.",
		})
	}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	result, err := provider.UpsertRecordSet(context.Background(), "member.internal.", RecordSet{
		Name: "api", Type: models.RecordTypeA, TTL: 300, Values: []string{"10.20.30.40"},
	}, ApplyOptions{})
	if !errors.Is(err, ErrCatalogZoneMutation) {
		t.Fatalf("error = %v, want ErrCatalogZoneMutation", err)
	}
	if result.Applied {
		t.Fatalf("catalog member mutation was reported applied: %#v", result)
	}
}

func TestPowerDNSProviderRejectsCatalogProducerConsumerMutation(t *testing.T) {
	for _, providerType := range []string{"Producer", "Consumer"} {
		t.Run(providerType, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Fatalf("catalog %s mutation issued %s after preflight", providerType, r.Method)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"name": "catalog.internal.", "kind": "Native", "type": providerType, "catalog": "",
				})
			}))
			defer server.Close()

			provider := newPowerDNSTestProvider(t, server.URL, "secret")
			result, err := provider.DeleteZone(context.Background(), "catalog.internal.", ApplyOptions{})
			if !errors.Is(err, ErrCatalogZoneMutation) {
				t.Fatalf("error = %v, want ErrCatalogZoneMutation", err)
			}
			if result.Applied {
				t.Fatalf("catalog %s mutation was reported applied: %#v", providerType, result)
			}
		})
	}
}

func TestPowerDNSProviderDNSSECActionRequiresVerifiedReadback(t *testing.T) {
	tests := []struct {
		name           string
		action         string
		statusResponse map[string]any
		keys           []map[string]any
	}{
		{
			name:           "enable missing status evidence",
			action:         "enable",
			statusResponse: map[string]any{"name": "corp.internal."},
		},
		{
			name:           "enable unsigned after patch",
			action:         "enable",
			statusResponse: map[string]any{"name": "corp.internal.", "dnssec": true},
			keys:           []map[string]any{},
		},
		{
			name:           "enable inactive key after patch",
			action:         "enable",
			statusResponse: map[string]any{"name": "corp.internal.", "dnssec": true},
			keys: []map[string]any{{
				"id": 1001, "keytype": "ksk", "algorithm": "ECDSAP256SHA256", "active": false, "ds": "1001 13 2 abcdef",
			}},
		},
		{
			name:           "enable active key without material after patch",
			action:         "enable",
			statusResponse: map[string]any{"name": "corp.internal.", "dnssec": true},
			keys: []map[string]any{{
				"id": 1001, "keytype": "ksk", "algorithm": "ECDSAP256SHA256", "active": true,
			}},
		},
		{
			name:           "disable missing status evidence",
			action:         "disable",
			statusResponse: map[string]any{"name": "corp.internal.", "dnssec": nil},
		},
		{
			name:           "disable still enabled after update",
			action:         "disable",
			statusResponse: map[string]any{"name": "corp.internal.", "dnssec": true},
			keys: []map[string]any{{
				"id": 1001, "keytype": "ksk", "algorithm": "ECDSAP256SHA256", "active": true, "ds": "1001 13 2 abcdef",
			}},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(powerDNSDNSSECActionTestHandler(t, test.action, test.statusResponse, test.keys))
			defer server.Close()

			provider := newPowerDNSTestProvider(t, server.URL, "secret")
			var (
				result DNSSECProviderActionResult
				err    error
			)
			switch test.action {
			case "enable":
				result, err = provider.EnableDNSSEC(context.Background(), "corp.internal.", ApplyOptions{})
			case "disable":
				result, err = provider.DisableDNSSEC(context.Background(), "corp.internal.", ApplyOptions{})
			default:
				t.Fatalf("unsupported action %s", test.action)
			}
			if !IsMutationOutcomeUnknown(err) {
				t.Fatalf("%s error = %T %v, want mutation outcome unknown", test.action, err, err)
			}
			if result.Applied || result.Status != "failed" {
				t.Fatalf("%s result = %#v, want failed unapplied result", test.action, result)
			}
		})
	}
}

func TestPowerDNSProviderRejectsInvalidDNSSECStatusReadbackEvidence(t *testing.T) {
	for _, test := range []struct {
		name     string
		response map[string]any
	}{
		{name: "missing dnssec field", response: map[string]any{"name": "corp.internal."}},
		{name: "null dnssec field", response: map[string]any{"name": "corp.internal.", "dnssec": nil}},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(powerDNSDNSSECStatusTestHandler(t, test.response))
			defer server.Close()

			provider := newPowerDNSTestProvider(t, server.URL, "secret")
			if _, err := provider.DNSSECStatus(context.Background(), "corp.internal."); err == nil || !strings.Contains(err.Error(), "invalid DNSSEC status evidence") {
				t.Fatalf("DNSSECStatus error = %v, want status-evidence rejection", err)
			}
		})
	}
}

func TestPowerDNSProviderRejectsInvalidDNSSECStatusZoneNameEvidence(t *testing.T) {
	for _, test := range []struct {
		name     string
		response map[string]any
		want     string
	}{
		{name: "missing zone name", response: map[string]any{"dnssec": true}, want: "invalid DNSSEC zone name evidence"},
		{name: "invalid zone name", response: map[string]any{"name": "corp.internal.\nnext", "dnssec": true}, want: "invalid DNSSEC zone name evidence"},
		{name: "mismatched zone name", response: map[string]any{"name": "other.internal.", "dnssec": true}, want: "mismatched DNSSEC zone name"},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(powerDNSDNSSECStatusTestHandler(t, test.response))
			defer server.Close()

			provider := newPowerDNSTestProvider(t, server.URL, "secret")
			if _, err := provider.DNSSECStatus(context.Background(), "corp.internal."); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("DNSSECStatus error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestPowerDNSProviderRequiresActiveDNSSECKeyMaterialForSignedStatus(t *testing.T) {
	for _, test := range []struct {
		name string
		keys []map[string]any
	}{
		{
			name: "inactive key material",
			keys: []map[string]any{{
				"id": 1001, "keytype": "ksk", "algorithm": "ECDSAP256SHA256", "active": false, "ds": "1001 13 2 abcdef",
			}},
		},
		{
			name: "active key without material",
			keys: []map[string]any{{
				"id": 1001, "keytype": "ksk", "algorithm": "ECDSAP256SHA256", "active": true,
			}},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(powerDNSDNSSECTestHandler(t, test.keys))
			defer server.Close()

			provider := newPowerDNSTestProvider(t, server.URL, "secret")
			status, err := provider.DNSSECStatus(context.Background(), "corp.internal.")
			if err != nil {
				t.Fatalf("DNSSECStatus returned error: %v", err)
			}
			if !status.Supported || !status.Enabled || status.Signed || status.Status != "enabled" || status.TrustAnchor != nil {
				t.Fatalf("DNSSECStatus = %#v, want enabled but unsigned without trust anchor", status)
			}
		})
	}
}

func TestPowerDNSProviderRejectsInvalidDNSSECKeyReadbackEvidence(t *testing.T) {
	tests := []struct {
		name string
		key  map[string]any
		want string
	}{
		{
			name: "negative key id",
			key:  map[string]any{"id": -1, "keytype": "ksk", "algorithm": "ECDSAP256SHA256", "active": true, "ds": "12345 13 2 abcdef"},
			want: "invalid DNSSEC key ID evidence",
		},
		{
			name: "over uint32 key id",
			key:  map[string]any{"id": uint64(1) << 32, "keytype": "ksk", "algorithm": "ECDSAP256SHA256", "active": true, "ds": "12345 13 2 abcdef"},
			want: "invalid DNSSEC key ID evidence",
		},
		{
			name: "control key type",
			key:  map[string]any{"id": 1, "keytype": "ksk\nnext", "algorithm": "ECDSAP256SHA256", "active": true, "ds": "12345 13 2 abcdef"},
			want: "invalid DNSSEC key type evidence",
		},
		{
			name: "control dnskey material",
			key:  map[string]any{"id": 1, "keytype": "ksk", "algorithm": "ECDSAP256SHA256", "active": true, "dnskey": "257 3 13 abc\nnext"},
			want: "invalid DNSKEY evidence",
		},
		{
			name: "oversized ds material",
			key:  map[string]any{"id": 1, "keytype": "ksk", "algorithm": "ECDSAP256SHA256", "active": true, "ds": strings.Repeat("a", maxPowerDNSDNSSECTextLength+1)},
			want: "invalid DS evidence",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(powerDNSDNSSECTestHandler(t, []map[string]any{test.key}))
			defer server.Close()

			provider := newPowerDNSTestProvider(t, server.URL, "secret")
			status, err := provider.DNSSECStatus(context.Background(), "corp.internal.")
			if err != nil {
				t.Fatalf("DNSSECStatus returned error: %v", err)
			}
			if status.Status != "failed" || status.Supported || status.Signed || len(status.Keys) != 0 || status.TrustAnchor != nil || !strings.Contains(status.Message, test.want) {
				t.Fatalf("DNSSECStatus invalid evidence status = %#v, want failed unsupported status with %q", status, test.want)
			}
			if _, err := provider.ExportTrustAnchor(context.Background(), "corp.internal."); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("ExportTrustAnchor error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestPowerDNSProviderCanonicalizesDNSSECKeyReadbackEvidence(t *testing.T) {
	server := httptest.NewServer(powerDNSDNSSECTestHandler(t, []map[string]any{{
		"id":        12345,
		"keytype":   " KSK ",
		"algorithm": " ECDSAP256SHA256 ",
		"active":    true,
		"published": true,
		"dnskey":    " 257 3 13 AwEAAexample ",
		"ds":        []string{"12345 13 1 beef", " 12345 13 2 abcdef ", "12345 13 4 cafe"},
	}}))
	defer server.Close()

	provider := newPowerDNSTestProvider(t, server.URL, "secret")
	status, err := provider.DNSSECStatus(context.Background(), "corp.internal.")
	if err != nil {
		t.Fatalf("DNSSECStatus returned error: %v", err)
	}
	if len(status.Keys) != 1 {
		t.Fatalf("DNSSECStatus keys = %#v, want one key", status.Keys)
	}
	key := status.Keys[0]
	if key.KeyTag != 12345 || key.KeyType != "ksk" || key.Algorithm != "ECDSAP256SHA256" || key.DNSKEY != "257 3 13 AwEAAexample" || key.DS != "12345 13 2 abcdef" {
		t.Fatalf("DNSSECStatus key = %#v, want canonical readback evidence", key)
	}
	if status.TrustAnchor == nil || status.TrustAnchor.Type != "DS" || status.TrustAnchor.DS != "12345 13 2 abcdef" || status.TrustAnchor.DNSKEY != "257 3 13 AwEAAexample" {
		t.Fatalf("DNSSECStatus trust anchor = %#v, want canonical anchor evidence", status.TrustAnchor)
	}
}

func powerDNSDNSSECActionTestHandler(t *testing.T, action string, statusResponse map[string]any, keys []map[string]any) http.Handler {
	t.Helper()
	var preflightComplete bool
	var updateComplete bool
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/corp.internal." && !preflightComplete:
			preflightComplete = true
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "corp.internal.", "kind": "Native", "serial": 2026072301, "type": "Zone", "catalog": "",
			})
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/servers/localhost/zones/corp.internal.":
			if !preflightComplete {
				t.Fatal("DNSSEC action updated before catalog preflight")
			}
			var body map[string]bool
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatalf("decode DNSSEC update body: %v", err)
			}
			wantEnabled := action == "enable"
			if body["dnssec"] != wantEnabled {
				t.Fatalf("DNSSEC update body = %#v, want dnssec=%t", body, wantEnabled)
			}
			updateComplete = true
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/corp.internal.":
			if !updateComplete {
				t.Fatal("DNSSEC status readback occurred before update")
			}
			_ = json.NewEncoder(w).Encode(statusResponse)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/corp.internal./cryptokeys":
			if !updateComplete {
				t.Fatal("DNSSEC key readback occurred before update")
			}
			_ = json.NewEncoder(w).Encode(keys)
		default:
			t.Fatalf("unexpected PowerDNS DNSSEC action request %s %s", r.Method, r.URL.Path)
		}
	})
}

func powerDNSDNSSECStatusTestHandler(t *testing.T, response map[string]any) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("method = %s, want GET", r.Method)
		}
		if r.URL.Path != "/api/v1/servers/localhost/zones/corp.internal." {
			t.Fatalf("unexpected PowerDNS DNSSEC status path %s", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(response)
	})
}

func powerDNSDNSSECTestHandler(t *testing.T, keys []map[string]any) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("method = %s, want GET", r.Method)
		}
		switch r.URL.Path {
		case "/api/v1/servers/localhost/zones/corp.internal.":
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "corp.internal.", "dnssec": true})
		case "/api/v1/servers/localhost/zones/corp.internal./cryptokeys":
			_ = json.NewEncoder(w).Encode(keys)
		default:
			t.Fatalf("unexpected PowerDNS DNSSEC path %s", r.URL.Path)
		}
	})
}

func TestPowerDNSNameNormalization(t *testing.T) {
	tests := []struct {
		zone string
		name string
		want string
	}{
		{zone: "corp.internal", name: "@", want: "corp.internal."},
		{zone: "corp.internal.", name: "repo", want: "repo.corp.internal."},
		{zone: "corp.internal.", name: "repo.corp.internal", want: "repo.corp.internal."},
		{zone: "corp.internal.", name: "repo.corp.internal.", want: "repo.corp.internal."},
	}

	for _, tt := range tests {
		if got := powerDNSRecordName(tt.zone, tt.name); got != tt.want {
			t.Fatalf("powerDNSRecordName(%q, %q) = %q, want %q", tt.zone, tt.name, got, tt.want)
		}
	}

	if got := relativeRecordNameForZone("corp.internal.", "repo.corp.internal."); got != "repo" {
		t.Fatalf("relative record name = %q", got)
	}
	if got := powerDNSRecordContent(models.RecordTypeSRV, "10 20 443 service.corp.internal"); got != "10 20 443 service.corp.internal." {
		t.Fatalf("SRV content = %q", got)
	}
}

func newPowerDNSTestProvider(t *testing.T, apiURL string, apiKey string) *PowerDNSProvider {
	t.Helper()
	provider, err := NewPowerDNSProvider(PowerDNSConfig{
		APIURL:   apiURL,
		APIKey:   apiKey,
		ServerID: "localhost",
	}, nil)
	if err != nil {
		t.Fatalf("NewPowerDNSProvider returned error: %v", err)
	}
	return provider
}

func writePowerDNSTestClientCert(t *testing.T) (string, string) {
	return writePowerDNSTestClientCertWithTemplate(t, nil)
}

func writePowerDNSTestClientCertWithTemplate(t *testing.T, mutate func(*x509.Certificate)) (string, string) {
	t.Helper()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatalf("generate client certificate serial: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "hexdns-manager-powerdns-test"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if mutate != nil {
		mutate(template)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatalf("create client certificate: %v", err)
	}
	dir := t.TempDir()
	certFile := filepath.Join(dir, "client.crt")
	keyFile := filepath.Join(dir, "client.key")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey)})
	if err := os.WriteFile(certFile, certPEM, 0o644); err != nil {
		t.Fatalf("write client certificate: %v", err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("write client key: %v", err)
	}
	return certFile, keyFile
}
