package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/config"
)

func TestBuildTLSConfigClientCAAndClientAuth(t *testing.T) {
	caPath := filepath.Join(t.TempDir(), "client-ca.pem")
	if err := os.WriteFile(caPath, testClientCAPEM(t), 0o600); err != nil {
		t.Fatalf("write CA: %v", err)
	}

	cfg, err := buildTLSConfig(config.Config{TLSClientCAFile: caPath})
	if err != nil {
		t.Fatalf("buildTLSConfig optional client CA: %v", err)
	}
	if cfg.ClientCAs == nil {
		t.Fatal("ClientCAs was not configured")
	}
	if cfg.ClientAuth.String() != "VerifyClientCertIfGiven" {
		t.Fatalf("ClientAuth=%s", cfg.ClientAuth)
	}

	cfg, err = buildTLSConfig(config.Config{TLSClientCAFile: caPath, TLSRequireClientCertForAgent: true})
	if err != nil {
		t.Fatalf("buildTLSConfig required client CA: %v", err)
	}
	if cfg.ClientAuth.String() != "RequireAndVerifyClientCert" {
		t.Fatalf("ClientAuth=%s", cfg.ClientAuth)
	}
}

func TestBuildTLSConfigRejectsInvalidClientCA(t *testing.T) {
	caPath := filepath.Join(t.TempDir(), "invalid-ca.pem")
	if err := os.WriteFile(caPath, []byte("not a pem"), 0o600); err != nil {
		t.Fatalf("write invalid CA: %v", err)
	}
	if _, err := buildTLSConfig(config.Config{TLSClientCAFile: caPath}); err == nil {
		t.Fatal("expected invalid client CA to be rejected")
	}
}

func TestClientCAReloaderSwapsValidPoolAndRetainsPreviousOnInvalidReplacement(t *testing.T) {
	caPath := filepath.Join(t.TempDir(), "client-ca.pem")
	first := testClientCAPEM(t)
	if err := os.WriteFile(caPath, first, 0o600); err != nil {
		t.Fatalf("write first CA: %v", err)
	}

	base, err := buildTLSConfig(config.Config{TLSClientCAFile: caPath})
	if err != nil {
		t.Fatalf("build TLS config: %v", err)
	}
	reloader, err := newClientCAReloader(caPath, base)
	if err != nil {
		t.Fatalf("create client CA reloader: %v", err)
	}
	if reloader == nil {
		t.Fatal("expected client CA reloader")
	}
	initial, err := reloader.GetConfigForClient(nil)
	if err != nil {
		t.Fatalf("read initial client CA: %v", err)
	}
	initialSubjects := initial.ClientCAs.Subjects()

	second := testClientCAPEMNamed(t, "replacement client ca")
	if err := os.WriteFile(caPath, second, 0o600); err != nil {
		t.Fatalf("write replacement CA: %v", err)
	}
	if err := reloader.Reload(); err != nil {
		t.Fatalf("reload valid client CA: %v", err)
	}
	replacement, err := reloader.GetConfigForClient(nil)
	if err != nil {
		t.Fatalf("read replacement client CA: %v", err)
	}
	if bytes.Equal(initialSubjects[0], replacement.ClientCAs.Subjects()[0]) {
		t.Fatal("valid replacement did not change the client trust pool")
	}

	if err := os.WriteFile(caPath, []byte("not a certificate"), 0o600); err != nil {
		t.Fatalf("write invalid replacement: %v", err)
	}
	if err := reloader.Reload(); err == nil {
		t.Fatal("invalid client CA replacement unexpectedly succeeded")
	}
	retained, err := reloader.GetConfigForClient(nil)
	if err != nil {
		t.Fatalf("read retained client CA: %v", err)
	}
	if !bytes.Equal(replacement.ClientCAs.Subjects()[0], retained.ClientCAs.Subjects()[0]) {
		t.Fatal("invalid replacement displaced the last valid client trust pool")
	}
}

func TestBuildOIDCAuthenticatorRejectsPaddedCAPath(t *testing.T) {
	for _, testCase := range []struct {
		name string
		path string
	}{
		{name: "whitespace only", path: " "},
		{name: "leading whitespace", path: " /tmp/oidc-ca.pem"},
		{name: "trailing whitespace", path: "/tmp/oidc-ca.pem "},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := buildOIDCAuthenticator(config.Config{
				OIDCEnabled:                     true,
				IdentityProvider:                "oidc",
				OIDCCAFile:                      testCase.path,
				OIDCIssuerURL:                   "https://idp.example.test/realms/hexdns",
				OIDCJWKSURL:                     "https://idp.example.test/realms/hexdns/protocol/openid-connect/certs",
				OIDCAudience:                    "hexdns-manager",
				OIDCAuthorizedParty:             "hexdns-console",
				OIDCRequiredAMRValues:           []string{"pwd"},
				OIDCMaxAuthenticationAgeSeconds: 300,
			})
			if err == nil || !strings.Contains(err.Error(), "OIDC CA file path must not include surrounding whitespace") {
				t.Fatalf("buildOIDCAuthenticator error = %v, want padded CA path rejection", err)
			}
		})
	}
}

func testClientCAPEM(t *testing.T) []byte {
	return testClientCAPEMNamed(t, "test client ca")
}

func testClientCAPEMNamed(t *testing.T, commonName string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA certificate: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
