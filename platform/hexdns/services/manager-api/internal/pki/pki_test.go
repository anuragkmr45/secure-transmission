package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDevCAIsCreatedOnlyWhenEnabledAndSignsCSR(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "ca.pem")
	keyFile := filepath.Join(dir, "ca-key.pem")
	if _, err := New(Config{Mode: ModeDevLocalCA, CACertFile: certFile, CAKeyFile: keyFile}); err == nil {
		t.Fatal("expected missing CA files to fail without dev auto-create")
	}
	manager, err := New(Config{
		Mode:          ModeDevLocalCA,
		CACertFile:    certFile,
		CAKeyFile:     keyFile,
		DevAutoCreate: true,
		NodeCertTTL:   time.Hour,
	})
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}
	csrPEM := testCSR(t, "node-1")
	signed, err := manager.SignCSR(csrPEM, time.Hour)
	if err != nil {
		t.Fatalf("SignCSR returned error: %v", err)
	}
	if signed.CertificatePEM == "" || signed.CACertificatePEM == "" || signed.Fingerprint == "" {
		t.Fatalf("expected certificate, CA, and fingerprint: %#v", signed)
	}
	if !signed.ExpiresAt.After(time.Now().UTC()) {
		t.Fatalf("expected future expiry, got %s", signed.ExpiresAt)
	}
	block, _ := pem.Decode([]byte(signed.CertificatePEM))
	if block == nil {
		t.Fatal("signed certificate PEM did not contain a certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse signed certificate: %v", err)
	}
	if !signed.ExpiresAt.Equal(cert.NotAfter) {
		t.Fatalf("signed expiry = %s, want encoded certificate expiry %s", signed.ExpiresAt, cert.NotAfter)
	}
}

func TestNewRejectsNonExactPKIModeBeforeAutoCreate(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "ca.pem")
	keyFile := filepath.Join(dir, "ca-key.pem")

	if _, err := New(Config{
		Mode:          " " + ModeDevLocalCA,
		CACertFile:    certFile,
		CAKeyFile:     keyFile,
		DevAutoCreate: true,
	}); err == nil {
		t.Fatal("New accepted a non-exact PKI mode")
	}
	if _, err := os.Lstat(certFile); !os.IsNotExist(err) {
		t.Fatalf("New wrote CA certificate before rejecting malformed mode, lstat error = %v", err)
	}
	if _, err := os.Lstat(keyFile); !os.IsNotExist(err) {
		t.Fatalf("New wrote CA key before rejecting malformed mode, lstat error = %v", err)
	}
}

func TestNewRejectsNonCanonicalDevAutoCreatePathsBeforeWrite(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "ca.pem")
	keyFile := filepath.Join(dir, "ca-key.pem")

	if _, err := New(Config{
		Mode:          ModeDevLocalCA,
		CACertFile:    certFile + " ",
		CAKeyFile:     keyFile,
		DevAutoCreate: true,
	}); err == nil {
		t.Fatal("New accepted a non-canonical dev auto-create certificate path")
	}
	if _, err := os.Lstat(certFile + " "); !os.IsNotExist(err) {
		t.Fatalf("New wrote padded CA certificate before path validation, lstat error = %v", err)
	}
	if _, err := os.Lstat(keyFile); !os.IsNotExist(err) {
		t.Fatalf("New wrote CA key before certificate path validation, lstat error = %v", err)
	}
}

func TestNewRejectsDevAutoCreateSymlinkedParentBeforeWrite(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "outside-pki")
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatalf("create outside PKI directory: %v", err)
	}
	parent := filepath.Join(t.TempDir(), "pki")
	if err := os.Symlink(outside, parent); err != nil {
		t.Fatalf("create symlinked PKI parent: %v", err)
	}

	if _, err := New(Config{
		Mode:          ModeDevLocalCA,
		CACertFile:    filepath.Join(parent, "ca.pem"),
		CAKeyFile:     filepath.Join(parent, "ca-key.pem"),
		DevAutoCreate: true,
	}); err == nil {
		t.Fatal("New accepted a symlinked dev auto-create PKI parent")
	}
	if _, err := os.Lstat(filepath.Join(outside, "ca.pem")); !os.IsNotExist(err) {
		t.Fatalf("New wrote CA certificate through symlinked parent, lstat error = %v", err)
	}
	if _, err := os.Lstat(filepath.Join(outside, "ca-key.pem")); !os.IsNotExist(err) {
		t.Fatalf("New wrote CA key through symlinked parent, lstat error = %v", err)
	}
}

func TestNewRejectsInvalidSigningCA(t *testing.T) {
	for _, test := range []struct {
		name      string
		isCA      bool
		keyUsage  x509.KeyUsage
		notBefore time.Time
		notAfter  time.Time
	}{
		{
			name:      "non CA",
			isCA:      false,
			keyUsage:  x509.KeyUsageDigitalSignature,
			notBefore: time.Now().UTC().Add(-time.Minute),
			notAfter:  time.Now().UTC().Add(time.Hour),
		},
		{
			name:      "missing keyCertSign",
			isCA:      true,
			keyUsage:  x509.KeyUsageDigitalSignature,
			notBefore: time.Now().UTC().Add(-time.Minute),
			notAfter:  time.Now().UTC().Add(time.Hour),
		},
		{
			name:      "expired",
			isCA:      true,
			keyUsage:  x509.KeyUsageCertSign,
			notBefore: time.Now().UTC().Add(-2 * time.Hour),
			notAfter:  time.Now().UTC().Add(-time.Hour),
		},
		{
			name:      "not yet valid",
			isCA:      true,
			keyUsage:  x509.KeyUsageCertSign,
			notBefore: time.Now().UTC().Add(time.Hour),
			notAfter:  time.Now().UTC().Add(2 * time.Hour),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			certPEM, keyPEM := testPKICA(t, test.isCA, test.keyUsage, test.notBefore, test.notAfter)
			certFile := filepath.Join(dir, "ca.pem")
			keyFile := filepath.Join(dir, "ca-key.pem")
			if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
				t.Fatalf("write CA certificate: %v", err)
			}
			if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
				t.Fatalf("write CA key: %v", err)
			}
			if _, err := New(Config{Mode: ModeExternalCA, CACertFile: certFile, CAKeyFile: keyFile}); err == nil {
				t.Fatalf("New accepted %s signing CA", test.name)
			}
		})
	}
}

func TestNewRejectsUnsafePKIMaterialFiles(t *testing.T) {
	certPEM, keyPEM := testPKICA(t, true, x509.KeyUsageCertSign, time.Now().UTC().Add(-time.Minute), time.Now().UTC().Add(time.Hour))
	tests := []struct {
		name  string
		setup func(t *testing.T) (string, string)
	}{
		{
			name: "symlinked CA certificate",
			setup: func(t *testing.T) (string, string) {
				dir := t.TempDir()
				certFile := filepath.Join(dir, "ca.pem")
				keyFile := filepath.Join(dir, "ca-key.pem")
				target := filepath.Join(dir, "target-ca.pem")
				if err := os.WriteFile(target, certPEM, 0o644); err != nil {
					t.Fatalf("write target CA certificate: %v", err)
				}
				if err := os.Symlink(target, certFile); err != nil {
					t.Fatalf("symlink CA certificate: %v", err)
				}
				if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
					t.Fatalf("write CA key: %v", err)
				}
				return certFile, keyFile
			},
		},
		{
			name: "symlinked CA key",
			setup: func(t *testing.T) (string, string) {
				dir := t.TempDir()
				certFile := filepath.Join(dir, "ca.pem")
				keyFile := filepath.Join(dir, "ca-key.pem")
				target := filepath.Join(dir, "target-ca-key.pem")
				if err := os.WriteFile(certFile, certPEM, 0o644); err != nil {
					t.Fatalf("write CA certificate: %v", err)
				}
				if err := os.WriteFile(target, keyPEM, 0o600); err != nil {
					t.Fatalf("write target CA key: %v", err)
				}
				if err := os.Symlink(target, keyFile); err != nil {
					t.Fatalf("symlink CA key: %v", err)
				}
				return certFile, keyFile
			},
		},
		{
			name: "group readable CA key",
			setup: func(t *testing.T) (string, string) {
				dir := t.TempDir()
				certFile := filepath.Join(dir, "ca.pem")
				keyFile := filepath.Join(dir, "ca-key.pem")
				if err := os.WriteFile(certFile, certPEM, 0o644); err != nil {
					t.Fatalf("write CA certificate: %v", err)
				}
				if err := os.WriteFile(keyFile, keyPEM, 0o640); err != nil {
					t.Fatalf("write CA key: %v", err)
				}
				return certFile, keyFile
			},
		},
		{
			name: "world writable CA certificate",
			setup: func(t *testing.T) (string, string) {
				dir := t.TempDir()
				certFile := filepath.Join(dir, "ca.pem")
				keyFile := filepath.Join(dir, "ca-key.pem")
				if err := os.WriteFile(certFile, certPEM, 0o666); err != nil {
					t.Fatalf("write CA certificate: %v", err)
				}
				if err := os.Chmod(certFile, 0o666); err != nil {
					t.Fatalf("chmod CA certificate: %v", err)
				}
				if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
					t.Fatalf("write CA key: %v", err)
				}
				return certFile, keyFile
			},
		},
		{
			name: "group writable parent",
			setup: func(t *testing.T) (string, string) {
				dir := filepath.Join(t.TempDir(), "pki")
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatalf("create PKI directory: %v", err)
				}
				if err := os.Chmod(dir, 0o770); err != nil {
					t.Fatalf("chmod PKI directory: %v", err)
				}
				t.Cleanup(func() {
					_ = os.Chmod(dir, 0o700)
				})
				certFile := filepath.Join(dir, "ca.pem")
				keyFile := filepath.Join(dir, "ca-key.pem")
				if err := os.WriteFile(certFile, certPEM, 0o644); err != nil {
					t.Fatalf("write CA certificate: %v", err)
				}
				if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
					t.Fatalf("write CA key: %v", err)
				}
				return certFile, keyFile
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			certFile, keyFile := test.setup(t)
			if _, err := New(Config{Mode: ModeExternalCA, CACertFile: certFile, CAKeyFile: keyFile}); err == nil {
				t.Fatal("New accepted unsafe PKI material")
			}
		})
	}
}

func TestSignCSRForIdentityRejectsCallerSelectedSubjectAndSAN(t *testing.T) {
	dir := t.TempDir()
	manager, err := New(Config{
		Mode:          ModeDevLocalCA,
		CACertFile:    filepath.Join(dir, "ca.pem"),
		CAKeyFile:     filepath.Join(dir, "ca-key.pem"),
		DevAutoCreate: true,
		NodeCertTTL:   time.Hour,
	})
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}
	identity := CSRIdentity{CommonName: "node-1", DNSNames: []string{"node-1"}}
	if _, err := manager.SignCSRForIdentity(testCSRWithIdentity(t, "node-1", []string{"node-1"}, nil), time.Hour, identity); err != nil {
		t.Fatalf("exact scoped CSR was rejected: %v", err)
	}
	for _, test := range []struct {
		name         string
		commonName   string
		dnsNames     []string
		organization []string
		extraNames   []pkix.AttributeTypeAndValue
	}{
		{name: "different common name", commonName: "node-other", dnsNames: []string{"node-1"}},
		{name: "padded common name", commonName: " node-1 ", dnsNames: []string{"node-1"}},
		{name: "uppercase common name", commonName: "NODE-1", dnsNames: []string{"node-1"}},
		{name: "extra DNS identity", commonName: "node-1", dnsNames: []string{"node-1", "manager.internal"}},
		{name: "uppercase DNS identity", commonName: "node-1", dnsNames: []string{"NODE-1"}},
		{name: "trailing dot DNS identity", commonName: "node-1", dnsNames: []string{"node-1."}},
		{name: "duplicate canonical DNS identity", commonName: "node-1", dnsNames: []string{"node-1", "NODE-1."}},
		{name: "wildcard DNS identity", commonName: "node-1", dnsNames: []string{"*.node-1"}},
		{name: "padded DNS identity", commonName: "node-1", dnsNames: []string{" node-1 "}},
		{name: "malformed DNS identity", commonName: "node-1", dnsNames: []string{"node_1"}},
		{name: "subject injection", commonName: "node-1", dnsNames: []string{"node-1"}, organization: []string{"unexpected"}},
		{name: "unknown subject injection", commonName: "node-1", dnsNames: []string{"node-1"}, extraNames: []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: "unexpected"}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			csr := testCSRWithSubject(t, pkix.Name{CommonName: test.commonName, Organization: test.organization, ExtraNames: test.extraNames}, test.dnsNames)
			if _, err := manager.SignCSRForIdentity(csr, time.Hour, identity); err == nil {
				t.Fatal("identity-scoped signer accepted a caller-selected subject or SAN")
			}
		})
	}
	if _, err := manager.SignCSRForIdentity(testCSRWithIdentity(t, "node_1", []string{"node_1"}, nil), time.Hour, CSRIdentity{
		CommonName: "node_1",
		DNSNames:   []string{"node_1"},
	}); err == nil {
		t.Fatal("identity-scoped signer accepted malformed authorized DNS identity")
	}
}

func testCSR(t *testing.T, commonName string) string {
	return testCSRWithIdentity(t, commonName, nil, nil)
}

func testCSRWithIdentity(t *testing.T, commonName string, dnsNames []string, organization []string) string {
	return testCSRWithSubject(t, pkix.Name{CommonName: commonName, Organization: organization}, dnsNames)
}

func testCSRWithSubject(t *testing.T, subject pkix.Name, dnsNames []string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey returned error: %v", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  subject,
		DNSNames: dnsNames,
	}, key)
	if err != nil {
		t.Fatalf("CreateCertificateRequest returned error: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func testPKICA(t *testing.T, isCA bool, keyUsage x509.KeyUsage, notBefore time.Time, notAfter time.Time) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey returned error: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          timeSerial(t),
		Subject:               pkix.Name{CommonName: "test Manager CA"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              keyUsage,
		IsCA:                  isCA,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate returned error: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey returned error: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func timeSerial(t *testing.T) *big.Int {
	t.Helper()
	return big.NewInt(time.Now().UTC().UnixNano())
}
