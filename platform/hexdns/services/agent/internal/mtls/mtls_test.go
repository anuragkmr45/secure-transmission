package mtls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEnsureKeyAndCSRStoresPrivateKeyLocally(t *testing.T) {
	dir := t.TempDir()
	paths := ConfigPaths{
		CAFile:   filepath.Join(dir, "ca.pem"),
		CertFile: filepath.Join(dir, "node.pem"),
		KeyFile:  filepath.Join(dir, "node-key.pem"),
	}
	csrPEM, err := EnsureKeyAndCSR(paths, "node-1", []string{"node-1"}, nil)
	if err != nil {
		t.Fatalf("EnsureKeyAndCSR returned error: %v", err)
	}
	csr, err := x509.ParseCertificateRequest(mustPEMBlock(t, csrPEM, "CERTIFICATE REQUEST"))
	if err != nil {
		t.Fatalf("ParseCertificateRequest returned error: %v", err)
	}
	if csr.Subject.CommonName != "node-1" {
		t.Fatalf("unexpected CSR common name %q", csr.Subject.CommonName)
	}
	if _, err := ClientTLSConfig(ConfigPaths{}); err != nil {
		t.Fatalf("ClientTLSConfig should tolerate missing cert/CA files until configured: %v", err)
	}
}

func TestGenerateKeyAndCSRCanonicalizesNodeIdentity(t *testing.T) {
	csrPEM, keyPEM, err := GenerateKeyAndCSR("NODE-1.EXAMPLE.", []string{"NODE-1.EXAMPLE."}, nil)
	if err != nil {
		t.Fatalf("GenerateKeyAndCSR rejected canonicalizable identity: %v", err)
	}
	if len(keyPEM) == 0 {
		t.Fatal("GenerateKeyAndCSR did not return replacement key material")
	}
	csr, err := x509.ParseCertificateRequest(mustPEMBlock(t, csrPEM, "CERTIFICATE REQUEST"))
	if err != nil {
		t.Fatalf("ParseCertificateRequest returned error: %v", err)
	}
	if csr.Subject.CommonName != "node-1.example" {
		t.Fatalf("CSR common name = %q, want canonical node-1.example", csr.Subject.CommonName)
	}
	if len(csr.DNSNames) != 1 || csr.DNSNames[0] != "node-1.example" {
		t.Fatalf("CSR DNS names = %#v, want canonical node-1.example", csr.DNSNames)
	}
}

func TestGenerateKeyAndCSRRejectsMalformedNodeIdentity(t *testing.T) {
	for _, test := range []struct {
		name       string
		commonName string
		dnsNames   []string
		ips        []net.IP
	}{
		{name: "blank common name", commonName: "", dnsNames: []string{"node-1"}},
		{name: "padded common name", commonName: " node-1", dnsNames: []string{"node-1"}},
		{name: "wildcard common name", commonName: "*.node-1", dnsNames: []string{"node-1"}},
		{name: "underscore common name", commonName: "node_1", dnsNames: []string{"node_1"}},
		{name: "missing dns name", commonName: "node-1"},
		{name: "mismatched dns name", commonName: "node-1", dnsNames: []string{"node-other"}},
		{name: "padded dns name", commonName: "node-1", dnsNames: []string{"node-1 "}},
		{name: "duplicate dns name", commonName: "node-1", dnsNames: []string{"node-1", "NODE-1"}},
		{name: "nil ip identity", commonName: "node-1", dnsNames: []string{"node-1"}, ips: []net.IP{nil}},
		{name: "ip identity", commonName: "node-1", dnsNames: []string{"node-1"}, ips: []net.IP{net.ParseIP("192.0.2.10")}},
		{name: "duplicate ip identity", commonName: "node-1", dnsNames: []string{"node-1"}, ips: []net.IP{net.ParseIP("192.0.2.10"), net.ParseIP("192.0.2.10")}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if csrPEM, keyPEM, err := GenerateKeyAndCSR(test.commonName, test.dnsNames, test.ips); err == nil {
				t.Fatalf("GenerateKeyAndCSR accepted malformed identity and returned CSR/key lengths %d/%d", len(csrPEM), len(keyPEM))
			}
		})
	}
}

func TestValidateNodeCertificateIdentityRequiresExactHostnameBinding(t *testing.T) {
	caCert, caKey, _ := newTestCA(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate node key: %v", err)
	}
	valid := issueTestNodeCertificateWithProfile(t, caCert, caKey, &key.PublicKey, "NODE-1.EXAMPLE.", func(template *x509.Certificate) {
		template.DNSNames = []string{"NODE-1.EXAMPLE."}
	})
	if err := ValidateNodeCertificateIdentity(valid, "node-1.example"); err != nil {
		t.Fatalf("ValidateNodeCertificateIdentity rejected canonical identity: %v", err)
	}

	for _, test := range []struct {
		name     string
		hostname string
		edit     func(*x509.Certificate)
	}{
		{
			name:     "common name mismatch",
			hostname: "node-1",
			edit: func(template *x509.Certificate) {
				template.Subject.CommonName = "node-other"
				template.DNSNames = []string{"node-1"}
			},
		},
		{
			name:     "dns mismatch",
			hostname: "node-1",
			edit: func(template *x509.Certificate) {
				template.DNSNames = []string{"node-other"}
			},
		},
		{
			name:     "extra dns identity",
			hostname: "node-1",
			edit: func(template *x509.Certificate) {
				template.DNSNames = []string{"node-1", "manager.internal"}
			},
		},
		{
			name:     "ip identity",
			hostname: "node-1",
			edit: func(template *x509.Certificate) {
				template.DNSNames = []string{"node-1"}
				template.IPAddresses = []net.IP{net.ParseIP("192.0.2.10")}
			},
		},
		{
			name:     "missing dns identity",
			hostname: "node-1",
			edit:     nil,
		},
		{
			name:     "invalid configured hostname",
			hostname: " node-1",
			edit: func(template *x509.Certificate) {
				template.DNSNames = []string{"node-1"}
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			cert := issueTestNodeCertificateWithProfile(t, caCert, caKey, &key.PublicKey, "node-1", test.edit)
			if err := ValidateNodeCertificateIdentity(cert, test.hostname); err == nil {
				t.Fatalf("ValidateNodeCertificateIdentity accepted %s", test.name)
			}
		})
	}
}

func TestEnsureKeyAndCSRRejectsMalformedIdentityBeforeKeyCreation(t *testing.T) {
	dir := t.TempDir()
	paths := ConfigPaths{KeyFile: filepath.Join(dir, "node-key.pem")}
	if _, err := EnsureKeyAndCSR(paths, " node-1", []string{"node-1"}, nil); err == nil {
		t.Fatal("EnsureKeyAndCSR accepted a padded node identity")
	}
	if _, err := os.Stat(paths.KeyFile); !os.IsNotExist(err) {
		t.Fatalf("invalid CSR identity created a node key: %v", err)
	}
}

func TestClientTLSConfigRequiredRejectsMissingOrInvalidMaterial(t *testing.T) {
	dir := t.TempDir()
	paths := ConfigPaths{
		CAFile:   filepath.Join(dir, "missing-ca.pem"),
		CertFile: filepath.Join(dir, "missing-node.pem"),
		KeyFile:  filepath.Join(dir, "missing-key.pem"),
	}
	if _, err := ClientTLSConfigRequired(paths); err == nil {
		t.Fatal("required mTLS config accepted missing trust and identity material")
	}
	if err := os.WriteFile(paths.CAFile, []byte("not a certificate"), 0o600); err != nil {
		t.Fatalf("write invalid CA: %v", err)
	}
	if _, err := ClientTLSConfigRequired(paths); err == nil {
		t.Fatal("required mTLS config accepted invalid CA material")
	}
}

func TestClientTLSConfigRequiredRejectsTrailingCAMaterial(t *testing.T) {
	dir := t.TempDir()
	paths := ConfigPaths{
		CAFile:   filepath.Join(dir, "ca.pem"),
		CertFile: filepath.Join(dir, "node.pem"),
		KeyFile:  filepath.Join(dir, "node-key.pem"),
	}
	localKey, err := loadOrCreatePrivateKey(paths.KeyFile)
	if err != nil {
		t.Fatalf("create private key: %v", err)
	}
	caCert, caKey, caPEM := newTestCA(t)
	nodeCert := issueTestNodeCertificate(t, caCert, caKey, &localKey.PublicKey, "node-1")
	if err := os.WriteFile(paths.CAFile, []byte(caPEM+"\nnot certificate material\n"), 0o600); err != nil {
		t.Fatalf("write malformed CA: %v", err)
	}
	if err := os.WriteFile(paths.CertFile, []byte(nodeCert), 0o600); err != nil {
		t.Fatalf("write node certificate: %v", err)
	}
	if _, err := ClientTLSConfigRequired(paths); err == nil {
		t.Fatal("required mTLS config accepted trailing garbage after Manager CA material")
	}
}

func TestClientTLSConfigRequiredRejectsInactiveManagerCA(t *testing.T) {
	for _, test := range []struct {
		name      string
		notBefore time.Time
		notAfter  time.Time
	}{
		{
			name:      "expired",
			notBefore: time.Now().UTC().Add(-2 * time.Hour),
			notAfter:  time.Now().UTC().Add(-time.Hour),
		},
		{
			name:      "not yet valid",
			notBefore: time.Now().UTC().Add(time.Hour),
			notAfter:  time.Now().UTC().Add(2 * time.Hour),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			paths := ConfigPaths{
				CAFile:   filepath.Join(dir, "ca.pem"),
				CertFile: filepath.Join(dir, "node.pem"),
				KeyFile:  filepath.Join(dir, "node-key.pem"),
			}
			localKey, err := loadOrCreatePrivateKey(paths.KeyFile)
			if err != nil {
				t.Fatalf("create private key: %v", err)
			}
			caCert, caKey, caPEM := newTestCAWithValidity(t, test.notBefore, test.notAfter)
			nodeCert := issueTestNodeCertificate(t, caCert, caKey, &localKey.PublicKey, "node-1")
			if err := os.WriteFile(paths.CAFile, []byte(caPEM), 0o600); err != nil {
				t.Fatalf("write CA: %v", err)
			}
			if err := os.WriteFile(paths.CertFile, []byte(nodeCert), 0o600); err != nil {
				t.Fatalf("write node certificate: %v", err)
			}
			if _, err := ClientTLSConfigRequired(paths); err == nil {
				t.Fatalf("required mTLS config accepted %s Manager CA", test.name)
			}
		})
	}
}

func TestClientTLSConfigRequiredRejectsUntrustedNodeCertificate(t *testing.T) {
	dir := t.TempDir()
	paths := ConfigPaths{
		CAFile:   filepath.Join(dir, "ca.pem"),
		CertFile: filepath.Join(dir, "node.pem"),
		KeyFile:  filepath.Join(dir, "node-key.pem"),
	}
	localKey, err := loadOrCreatePrivateKey(paths.KeyFile)
	if err != nil {
		t.Fatalf("create private key: %v", err)
	}
	_, _, configuredCAPEM := newTestCA(t)
	otherCA, otherCAKey, _ := newTestCA(t)
	nodeCert := issueTestNodeCertificate(t, otherCA, otherCAKey, &localKey.PublicKey, "node-1")
	if err := os.WriteFile(paths.CAFile, []byte(configuredCAPEM), 0o600); err != nil {
		t.Fatalf("write configured CA: %v", err)
	}
	if err := os.WriteFile(paths.CertFile, []byte(nodeCert), 0o600); err != nil {
		t.Fatalf("write untrusted node certificate: %v", err)
	}
	if _, err := ClientTLSConfigRequired(paths); err == nil {
		t.Fatal("required mTLS config accepted a node certificate signed by a different CA")
	}
}

func TestClientTLSConfigRequiredRejectsUnsafeNodeCertificateProfile(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*x509.Certificate)
	}{
		{
			name: "missing client auth eku",
			edit: func(template *x509.Certificate) {
				template.ExtKeyUsage = nil
			},
		},
		{
			name: "server auth only",
			edit: func(template *x509.Certificate) {
				template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			},
		},
		{
			name: "certificate authority leaf",
			edit: func(template *x509.Certificate) {
				template.IsCA = true
				template.BasicConstraintsValid = true
				template.KeyUsage |= x509.KeyUsageCertSign
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			paths := ConfigPaths{
				CAFile:   filepath.Join(dir, "ca.pem"),
				CertFile: filepath.Join(dir, "node.pem"),
				KeyFile:  filepath.Join(dir, "node-key.pem"),
			}
			localKey, err := loadOrCreatePrivateKey(paths.KeyFile)
			if err != nil {
				t.Fatalf("create private key: %v", err)
			}
			caCert, caKey, caPEM := newTestCA(t)
			nodeCert := issueTestNodeCertificateWithProfile(t, caCert, caKey, &localKey.PublicKey, "node-1", test.edit)
			if err := os.WriteFile(paths.CAFile, []byte(caPEM), 0o600); err != nil {
				t.Fatalf("write CA: %v", err)
			}
			if err := os.WriteFile(paths.CertFile, []byte(nodeCert), 0o600); err != nil {
				t.Fatalf("write node certificate: %v", err)
			}
			if _, err := ClientTLSConfigRequired(paths); err == nil {
				t.Fatalf("required mTLS config accepted node certificate profile %s", test.name)
			}
		})
	}
}

func TestClientTLSConfigRequiredRejectsNonCAManagerTrustAnchor(t *testing.T) {
	dir := t.TempDir()
	paths := ConfigPaths{
		CAFile:   filepath.Join(dir, "ca.pem"),
		CertFile: filepath.Join(dir, "node.pem"),
		KeyFile:  filepath.Join(dir, "node-key.pem"),
	}
	localKey, err := loadOrCreatePrivateKey(paths.KeyFile)
	if err != nil {
		t.Fatalf("create private key: %v", err)
	}
	nonCA, nonCAKey, nonCAPEM := newTestNonCAIssuer(t)
	nodeCert := issueTestNodeCertificate(t, nonCA, nonCAKey, &localKey.PublicKey, "node-1")
	if err := os.WriteFile(paths.CAFile, []byte(nonCAPEM), 0o600); err != nil {
		t.Fatalf("write non-CA trust anchor: %v", err)
	}
	if err := os.WriteFile(paths.CertFile, []byte(nodeCert), 0o600); err != nil {
		t.Fatalf("write node certificate: %v", err)
	}
	if _, err := ClientTLSConfigRequired(paths); err == nil {
		t.Fatal("required mTLS config accepted a non-CA Manager trust anchor")
	}
}

func TestClientTLSConfigRequiredRejectsTrailingNodeIdentityMaterial(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(t *testing.T, paths ConfigPaths)
	}{
		{
			name: "node certificate",
			edit: func(t *testing.T, paths ConfigPaths) {
				t.Helper()
				cert, err := os.ReadFile(paths.CertFile)
				if err != nil {
					t.Fatalf("read node certificate: %v", err)
				}
				if err := os.WriteFile(paths.CertFile, append(cert, []byte("\nnot certificate material\n")...), 0o600); err != nil {
					t.Fatalf("write malformed node certificate: %v", err)
				}
			},
		},
		{
			name: "node private key",
			edit: func(t *testing.T, paths ConfigPaths) {
				t.Helper()
				key, err := os.ReadFile(paths.KeyFile)
				if err != nil {
					t.Fatalf("read node private key: %v", err)
				}
				if err := os.WriteFile(paths.KeyFile, append(key, []byte("\nnot private key material\n")...), 0o600); err != nil {
					t.Fatalf("write malformed node private key: %v", err)
				}
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			paths := ConfigPaths{
				CAFile:   filepath.Join(dir, "ca.pem"),
				CertFile: filepath.Join(dir, "node.pem"),
				KeyFile:  filepath.Join(dir, "node-key.pem"),
			}
			localKey, err := loadOrCreatePrivateKey(paths.KeyFile)
			if err != nil {
				t.Fatalf("create private key: %v", err)
			}
			caCert, caKey, caPEM := newTestCA(t)
			nodeCert := issueTestNodeCertificate(t, caCert, caKey, &localKey.PublicKey, "node-1")
			if err := os.WriteFile(paths.CAFile, []byte(caPEM), 0o600); err != nil {
				t.Fatalf("write CA: %v", err)
			}
			if err := os.WriteFile(paths.CertFile, []byte(nodeCert), 0o600); err != nil {
				t.Fatalf("write node certificate: %v", err)
			}
			test.edit(t, paths)
			if _, err := ClientTLSConfigRequired(paths); err == nil {
				t.Fatalf("required mTLS config accepted trailing garbage after %s material", test.name)
			}
		})
	}
}

func TestClientTLSConfigRequiredRejectsInactiveNodeCertificate(t *testing.T) {
	for _, test := range []struct {
		name      string
		notBefore time.Time
		notAfter  time.Time
	}{
		{
			name:      "expired",
			notBefore: time.Now().UTC().Add(-2 * time.Hour),
			notAfter:  time.Now().UTC().Add(-time.Hour),
		},
		{
			name:      "not yet valid",
			notBefore: time.Now().UTC().Add(time.Hour),
			notAfter:  time.Now().UTC().Add(2 * time.Hour),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			paths := ConfigPaths{
				CAFile:   filepath.Join(dir, "ca.pem"),
				CertFile: filepath.Join(dir, "node.pem"),
				KeyFile:  filepath.Join(dir, "node-key.pem"),
			}
			localKey, err := loadOrCreatePrivateKey(paths.KeyFile)
			if err != nil {
				t.Fatalf("create private key: %v", err)
			}
			caCert, caKey, caPEM := newTestCA(t)
			nodeCert := issueTestNodeCertificateWithValidity(t, caCert, caKey, &localKey.PublicKey, "node-1", test.notBefore, test.notAfter)
			if err := os.WriteFile(paths.CAFile, []byte(caPEM), 0o600); err != nil {
				t.Fatalf("write CA: %v", err)
			}
			if err := os.WriteFile(paths.CertFile, []byte(nodeCert), 0o600); err != nil {
				t.Fatalf("write node certificate: %v", err)
			}
			if _, err := ClientTLSConfigRequired(paths); err == nil {
				t.Fatalf("required mTLS config accepted %s node certificate", test.name)
			}
		})
	}
}

func TestClientTLSConfigRequiredRejectsSymlinkedPrivateKey(t *testing.T) {
	dir := t.TempDir()
	realKeyPath := filepath.Join(dir, "real-node-key.pem")
	localKey, err := loadOrCreatePrivateKey(realKeyPath)
	if err != nil {
		t.Fatalf("create real private key: %v", err)
	}
	caCert, caKey, caPEM := newTestCA(t)
	paths := ConfigPaths{
		CAFile:   filepath.Join(dir, "ca.pem"),
		CertFile: filepath.Join(dir, "node.pem"),
		KeyFile:  filepath.Join(dir, "node-key.pem"),
	}
	if err := os.WriteFile(paths.CAFile, []byte(caPEM), 0o600); err != nil {
		t.Fatalf("write CA: %v", err)
	}
	nodeCert := issueTestNodeCertificate(t, caCert, caKey, &localKey.PublicKey, "node-1")
	if err := os.WriteFile(paths.CertFile, []byte(nodeCert), 0o600); err != nil {
		t.Fatalf("write node certificate: %v", err)
	}
	if err := os.Symlink(realKeyPath, paths.KeyFile); err != nil {
		t.Fatalf("create private-key symlink: %v", err)
	}
	if _, err := ClientTLSConfigRequired(paths); err == nil {
		t.Fatal("required mTLS config accepted a symlinked node private key")
	}
}

func TestClientTLSConfigRequiredRejectsSymlinkedCertificateMaterial(t *testing.T) {
	for _, test := range []struct {
		name     string
		linkPath func(ConfigPaths) string
	}{
		{name: "manager CA", linkPath: func(paths ConfigPaths) string { return paths.CAFile }},
		{name: "node certificate", linkPath: func(paths ConfigPaths) string { return paths.CertFile }},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			paths := ConfigPaths{
				CAFile:   filepath.Join(dir, "ca.pem"),
				CertFile: filepath.Join(dir, "node.pem"),
				KeyFile:  filepath.Join(dir, "node-key.pem"),
			}
			localKey, err := loadOrCreatePrivateKey(paths.KeyFile)
			if err != nil {
				t.Fatalf("create private key: %v", err)
			}
			caCert, caKey, caPEM := newTestCA(t)
			nodeCert := issueTestNodeCertificate(t, caCert, caKey, &localKey.PublicKey, "node-1")
			if err := os.WriteFile(paths.CAFile, []byte(caPEM), 0o600); err != nil {
				t.Fatalf("write CA: %v", err)
			}
			if err := os.WriteFile(paths.CertFile, []byte(nodeCert), 0o600); err != nil {
				t.Fatalf("write node certificate: %v", err)
			}
			linkPath := test.linkPath(paths)
			realPath := filepath.Join(dir, "real-"+filepath.Base(linkPath))
			original, err := os.ReadFile(linkPath)
			if err != nil {
				t.Fatalf("read original material: %v", err)
			}
			if err := os.WriteFile(realPath, original, 0o600); err != nil {
				t.Fatalf("write real material target: %v", err)
			}
			if err := os.Remove(linkPath); err != nil {
				t.Fatalf("remove direct material path: %v", err)
			}
			if err := os.Symlink(realPath, linkPath); err != nil {
				t.Fatalf("create material symlink: %v", err)
			}
			if _, err := ClientTLSConfigRequired(paths); err == nil {
				t.Fatalf("required mTLS config accepted a symlinked %s file", test.name)
			}
		})
	}
}

func TestReadValidatedMaterialFileNoFollowRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.pem")
	link := filepath.Join(dir, "link.pem")
	if err := os.WriteFile(target, []byte("certificate material"), 0o600); err != nil {
		t.Fatalf("write target material: %v", err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("create material symlink: %v", err)
	}
	_, err := readValidatedMaterialFileNoFollow(link, 1024, func(os.FileInfo) error { return nil }, errors.New("material size is invalid"))
	if err == nil {
		t.Fatal("no-follow material reader accepted a symlink")
	}
}

func TestClientTLSConfigRequiredRejectsWritableCertificateAncestors(t *testing.T) {
	root := t.TempDir()
	writableRoot := filepath.Join(root, "operator-writable")
	certDir := filepath.Join(writableRoot, "certs")
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		t.Fatalf("create certificate directory: %v", err)
	}
	paths := ConfigPaths{
		CAFile:   filepath.Join(certDir, "ca.pem"),
		CertFile: filepath.Join(certDir, "node.pem"),
		KeyFile:  filepath.Join(certDir, "node-key.pem"),
	}
	localKey, err := loadOrCreatePrivateKey(paths.KeyFile)
	if err != nil {
		t.Fatalf("create private key: %v", err)
	}
	caCert, caKey, caPEM := newTestCA(t)
	nodeCert := issueTestNodeCertificate(t, caCert, caKey, &localKey.PublicKey, "node-1")
	if err := os.WriteFile(paths.CAFile, []byte(caPEM), 0o600); err != nil {
		t.Fatalf("write CA: %v", err)
	}
	if err := os.WriteFile(paths.CertFile, []byte(nodeCert), 0o600); err != nil {
		t.Fatalf("write node certificate: %v", err)
	}
	if err := os.Chmod(writableRoot, 0o777); err != nil {
		t.Fatalf("make certificate ancestor writable: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(writableRoot, 0o700)
	})
	if _, err := ClientTLSConfigRequired(paths); err == nil {
		t.Fatal("required mTLS config accepted certificate material below a non-sticky group/world-writable ancestor")
	}
}

func TestClientTLSConfigRequiredRejectsUnsafeMaterialFileModes(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(t *testing.T, paths ConfigPaths)
	}{
		{
			name: "group-readable node private key",
			edit: func(t *testing.T, paths ConfigPaths) {
				t.Helper()
				if err := os.Chmod(paths.KeyFile, 0o640); err != nil {
					t.Fatalf("chmod node private key: %v", err)
				}
			},
		},
		{
			name: "group-writable node certificate",
			edit: func(t *testing.T, paths ConfigPaths) {
				t.Helper()
				if err := os.Chmod(paths.CertFile, 0o620); err != nil {
					t.Fatalf("chmod node certificate: %v", err)
				}
			},
		},
		{
			name: "world-writable Manager CA",
			edit: func(t *testing.T, paths ConfigPaths) {
				t.Helper()
				if err := os.Chmod(paths.CAFile, 0o622); err != nil {
					t.Fatalf("chmod Manager CA: %v", err)
				}
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			paths := ConfigPaths{
				CAFile:   filepath.Join(dir, "ca.pem"),
				CertFile: filepath.Join(dir, "node.pem"),
				KeyFile:  filepath.Join(dir, "node-key.pem"),
			}
			localKey, err := loadOrCreatePrivateKey(paths.KeyFile)
			if err != nil {
				t.Fatalf("create private key: %v", err)
			}
			caCert, caKey, caPEM := newTestCA(t)
			nodeCert := issueTestNodeCertificate(t, caCert, caKey, &localKey.PublicKey, "node-1")
			if err := os.WriteFile(paths.CAFile, []byte(caPEM), 0o600); err != nil {
				t.Fatalf("write CA: %v", err)
			}
			if err := os.WriteFile(paths.CertFile, []byte(nodeCert), 0o600); err != nil {
				t.Fatalf("write node certificate: %v", err)
			}
			test.edit(t, paths)
			if _, err := ClientTLSConfigRequired(paths); err == nil {
				t.Fatalf("required mTLS config accepted %s", test.name)
			}
		})
	}
}

func TestClientTLSConfigRequiredRejectsNonCanonicalMaterialPaths(t *testing.T) {
	dir := t.TempDir()
	materialDir := filepath.Join(dir, "material")
	if err := os.Mkdir(materialDir, 0o700); err != nil {
		t.Fatalf("create material directory: %v", err)
	}
	paths := ConfigPaths{
		CAFile:   filepath.Join(materialDir, "ca.pem"),
		CertFile: filepath.Join(materialDir, "node.pem"),
		KeyFile:  filepath.Join(materialDir, "node-key.pem"),
	}
	localKey, err := loadOrCreatePrivateKey(paths.KeyFile)
	if err != nil {
		t.Fatalf("create private key: %v", err)
	}
	caCert, caKey, caPEM := newTestCA(t)
	nodeCert := issueTestNodeCertificate(t, caCert, caKey, &localKey.PublicKey, "node-1")
	if err := os.WriteFile(paths.CAFile, []byte(caPEM), 0o600); err != nil {
		t.Fatalf("write CA: %v", err)
	}
	if err := os.WriteFile(paths.CertFile, []byte(nodeCert), 0o600); err != nil {
		t.Fatalf("write node certificate: %v", err)
	}
	spacedCA := filepath.Join(materialDir, "ca-spaced.pem ")
	if err := os.WriteFile(spacedCA, []byte(caPEM), 0o600); err != nil {
		t.Fatalf("write spaced CA: %v", err)
	}

	previousWorkingDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("get working directory: %v", err)
	}
	if err := os.Chdir(materialDir); err != nil {
		t.Fatalf("chdir to material directory: %v", err)
	}
	defer func() {
		if err := os.Chdir(previousWorkingDir); err != nil {
			t.Fatalf("restore working directory: %v", err)
		}
	}()

	uncleanCert := materialDir + string(filepath.Separator) + ".." + string(filepath.Separator) + "material" + string(filepath.Separator) + "node.pem"
	tests := []struct {
		name string
		edit func(ConfigPaths) ConfigPaths
	}{
		{name: "relative CA", edit: func(candidate ConfigPaths) ConfigPaths {
			candidate.CAFile = "ca.pem"
			return candidate
		}},
		{name: "spaced CA", edit: func(candidate ConfigPaths) ConfigPaths {
			candidate.CAFile = spacedCA
			return candidate
		}},
		{name: "unclean node certificate", edit: func(candidate ConfigPaths) ConfigPaths {
			candidate.CertFile = uncleanCert
			return candidate
		}},
		{name: "root-parent private key", edit: func(candidate ConfigPaths) ConfigPaths {
			candidate.KeyFile = "/node-key.pem"
			return candidate
		}},
		{name: "directory marker node certificate", edit: func(candidate ConfigPaths) ConfigPaths {
			candidate.CertFile = materialDir + string(filepath.Separator) + "."
			return candidate
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := ClientTLSConfigRequired(test.edit(paths)); err == nil {
				t.Fatalf("ClientTLSConfigRequired accepted %s", test.name)
			}
		})
	}
}

func TestEnsureKeyAndCSRRejectsSymlinkedPrivateKey(t *testing.T) {
	dir := t.TempDir()
	realKeyPath := filepath.Join(dir, "real-node-key.pem")
	if _, err := loadOrCreatePrivateKey(realKeyPath); err != nil {
		t.Fatalf("create real private key: %v", err)
	}
	paths := ConfigPaths{
		KeyFile: filepath.Join(dir, "node-key.pem"),
	}
	if err := os.Symlink(realKeyPath, paths.KeyFile); err != nil {
		t.Fatalf("create private-key symlink: %v", err)
	}
	if _, err := EnsureKeyAndCSR(paths, "node-1", []string{"node-1"}, nil); err == nil {
		t.Fatal("EnsureKeyAndCSR accepted a symlinked node private key")
	}
}

func TestStoreCertificatesRejectsMissingCertificate(t *testing.T) {
	paths := ConfigPaths{
		CAFile:   filepath.Join(t.TempDir(), "ca.pem"),
		CertFile: filepath.Join(t.TempDir(), "node.pem"),
		KeyFile:  filepath.Join(t.TempDir(), "node-key.pem"),
	}
	if err := StoreCertificates(paths, "", ""); err == nil {
		t.Fatal("certificate rotation accepted an empty node certificate")
	}
}

func TestStoreCertificatesRejectsTrailingCAMaterial(t *testing.T) {
	dir := t.TempDir()
	paths := ConfigPaths{
		CAFile:   filepath.Join(dir, "ca.pem"),
		CertFile: filepath.Join(dir, "node.pem"),
		KeyFile:  filepath.Join(dir, "node-key.pem"),
	}
	localKey, err := loadOrCreatePrivateKey(paths.KeyFile)
	if err != nil {
		t.Fatalf("create private key: %v", err)
	}
	caCert, caKey, caPEM := newTestCA(t)
	nodeCert := issueTestNodeCertificate(t, caCert, caKey, &localKey.PublicKey, "node-1")
	if err := StoreCertificates(paths, nodeCert, caPEM+"\nnot certificate material\n"); err == nil {
		t.Fatal("certificate rotation accepted trailing garbage after Manager CA material")
	}
	if _, err := os.Stat(paths.CertFile); !os.IsNotExist(err) {
		t.Fatalf("rejected CA material wrote node certificate: %v", err)
	}
}

func TestStoreCertificatesRejectsNonCAManagerTrustAnchor(t *testing.T) {
	dir := t.TempDir()
	paths := ConfigPaths{
		CAFile:   filepath.Join(dir, "ca.pem"),
		CertFile: filepath.Join(dir, "node.pem"),
		KeyFile:  filepath.Join(dir, "node-key.pem"),
	}
	localKey, err := loadOrCreatePrivateKey(paths.KeyFile)
	if err != nil {
		t.Fatalf("create private key: %v", err)
	}
	nonCA, nonCAKey, nonCAPEM := newTestNonCAIssuer(t)
	nodeCert := issueTestNodeCertificate(t, nonCA, nonCAKey, &localKey.PublicKey, "node-1")
	if err := StoreCertificates(paths, nodeCert, nonCAPEM); err == nil {
		t.Fatal("StoreCertificates accepted a non-CA Manager trust anchor")
	}
	if _, err := os.Stat(paths.CertFile); !os.IsNotExist(err) {
		t.Fatalf("rejected non-CA trust anchor wrote node certificate: %v", err)
	}
}

func TestStoreCertificatesRejectsInactiveManagerTrustAnchor(t *testing.T) {
	for _, test := range []struct {
		name      string
		notBefore time.Time
		notAfter  time.Time
	}{
		{
			name:      "expired",
			notBefore: time.Now().UTC().Add(-2 * time.Hour),
			notAfter:  time.Now().UTC().Add(-time.Hour),
		},
		{
			name:      "not yet valid",
			notBefore: time.Now().UTC().Add(time.Hour),
			notAfter:  time.Now().UTC().Add(2 * time.Hour),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			paths := ConfigPaths{
				CAFile:   filepath.Join(dir, "ca.pem"),
				CertFile: filepath.Join(dir, "node.pem"),
				KeyFile:  filepath.Join(dir, "node-key.pem"),
			}
			localKey, err := loadOrCreatePrivateKey(paths.KeyFile)
			if err != nil {
				t.Fatalf("create private key: %v", err)
			}
			caCert, caKey, caPEM := newTestCAWithValidity(t, test.notBefore, test.notAfter)
			nodeCert := issueTestNodeCertificate(t, caCert, caKey, &localKey.PublicKey, "node-1")
			if err := StoreCertificates(paths, nodeCert, caPEM); err == nil {
				t.Fatalf("StoreCertificates accepted %s Manager trust anchor", test.name)
			}
			if _, err := os.Stat(paths.CertFile); !os.IsNotExist(err) {
				t.Fatalf("rejected %s trust anchor wrote node certificate: %v", test.name, err)
			}
		})
	}
}

func TestStoreCertificatesRejectsUnsafeNodeCertificateProfile(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*x509.Certificate)
	}{
		{
			name: "missing client auth eku",
			edit: func(template *x509.Certificate) {
				template.ExtKeyUsage = nil
			},
		},
		{
			name: "certificate authority leaf",
			edit: func(template *x509.Certificate) {
				template.IsCA = true
				template.BasicConstraintsValid = true
				template.KeyUsage |= x509.KeyUsageCertSign
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			paths := ConfigPaths{
				CAFile:   filepath.Join(dir, "ca.pem"),
				CertFile: filepath.Join(dir, "node.pem"),
				KeyFile:  filepath.Join(dir, "node-key.pem"),
			}
			localKey, err := loadOrCreatePrivateKey(paths.KeyFile)
			if err != nil {
				t.Fatalf("create private key: %v", err)
			}
			caCert, caKey, caPEM := newTestCA(t)
			nodeCert := issueTestNodeCertificateWithProfile(t, caCert, caKey, &localKey.PublicKey, "node-1", test.edit)
			if err := StoreCertificates(paths, nodeCert, caPEM); err == nil {
				t.Fatalf("StoreCertificates accepted node certificate profile %s", test.name)
			}
			if _, err := os.Stat(paths.CertFile); !os.IsNotExist(err) {
				t.Fatalf("rejected node certificate profile wrote node certificate: %v", err)
			}
		})
	}
}

func TestStoreCertificatesRejectsTrailingNodeCertificateMaterial(t *testing.T) {
	dir := t.TempDir()
	paths := ConfigPaths{
		CAFile:   filepath.Join(dir, "ca.pem"),
		CertFile: filepath.Join(dir, "node.pem"),
		KeyFile:  filepath.Join(dir, "node-key.pem"),
	}
	localKey, err := loadOrCreatePrivateKey(paths.KeyFile)
	if err != nil {
		t.Fatalf("create private key: %v", err)
	}
	caCert, caKey, caPEM := newTestCA(t)
	nodeCert := issueTestNodeCertificate(t, caCert, caKey, &localKey.PublicKey, "node-1")
	if err := StoreCertificates(paths, nodeCert+"\nnot certificate material\n", caPEM); err == nil {
		t.Fatal("certificate rotation accepted trailing garbage after node certificate material")
	}
	if _, err := os.Stat(paths.CertFile); !os.IsNotExist(err) {
		t.Fatalf("rejected node certificate material wrote node certificate: %v", err)
	}
}

func TestDefaultCertificatePathsUseAtomicBundle(t *testing.T) {
	dir := t.TempDir()
	paths := DefaultCertPaths(dir)
	localKey, err := loadOrCreatePrivateKey(paths.KeyFile)
	if err != nil {
		t.Fatalf("create local key: %v", err)
	}
	caCert, caKey, caPEM := newTestCA(t)
	nodeCert := issueTestNodeCertificate(t, caCert, caKey, &localKey.PublicKey, "node-1")
	if err := StoreCertificates(paths, nodeCert, caPEM); err != nil {
		t.Fatalf("store bundled certificate set: %v", err)
	}
	if _, err := os.Stat(paths.BundlePointerFile); err != nil {
		t.Fatalf("certificate generation pointer missing: %v", err)
	}
	bundlePath, err := ActiveBundlePath(paths)
	if err != nil {
		t.Fatalf("resolve active certificate generation: %v", err)
	}
	if bundlePath == "" {
		t.Fatal("active certificate generation path is empty")
	}
	if _, err := os.Stat(bundlePath); err != nil {
		t.Fatalf("active certificate generation missing: %v", err)
	}
	if _, err := os.Stat(paths.CertFile); !os.IsNotExist(err) {
		t.Fatalf("default direct certificate projection exists unexpectedly: %v", err)
	}
	if _, err := os.Stat(paths.CAFile); !os.IsNotExist(err) {
		t.Fatalf("default direct CA projection exists unexpectedly: %v", err)
	}
	certPEM, storedCAPEM, err := ReadCertificateMaterial(paths)
	if err != nil {
		t.Fatalf("read bundled certificate material: %v", err)
	}
	if string(certPEM) != nodeCert || string(storedCAPEM) != caPEM {
		t.Fatal("bundled certificate material did not round-trip exactly")
	}
	if err := StoreCertificates(paths, nodeCert, ""); err != nil {
		t.Fatalf("bundle rotation did not reuse the active CA chain: %v", err)
	}
	if _, err := ClientTLSConfigRequired(paths); err != nil {
		t.Fatalf("ClientTLSConfigRequired rejected the atomic bundle: %v", err)
	}
}

func TestReadCertificateMaterialRejectsTrailingBundleMaterial(t *testing.T) {
	dir := t.TempDir()
	paths := DefaultCertPaths(dir)
	localKey, err := loadOrCreatePrivateKey(paths.KeyFile)
	if err != nil {
		t.Fatalf("create local key: %v", err)
	}
	caCert, caKey, caPEM := newTestCA(t)
	nodeCert := issueTestNodeCertificate(t, caCert, caKey, &localKey.PublicKey, "node-1")
	if err := StoreCertificates(paths, nodeCert, caPEM); err != nil {
		t.Fatalf("store bundled certificate set: %v", err)
	}
	bundlePath, err := ActiveBundlePath(paths)
	if err != nil {
		t.Fatalf("resolve active bundle: %v", err)
	}
	bundle, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatalf("read active bundle: %v", err)
	}
	if err := os.WriteFile(bundlePath, append(bundle, []byte("\nnot certificate material\n")...), 0o600); err != nil {
		t.Fatalf("write malformed active bundle: %v", err)
	}
	if _, _, err := ReadCertificateMaterial(paths); err == nil {
		t.Fatal("ReadCertificateMaterial accepted trailing garbage after bundled certificate material")
	}
}

func TestInfoRejectsTrailingBundleMaterial(t *testing.T) {
	dir := t.TempDir()
	paths := DefaultCertPaths(dir)
	localKey, err := loadOrCreatePrivateKey(paths.KeyFile)
	if err != nil {
		t.Fatalf("create local key: %v", err)
	}
	caCert, caKey, caPEM := newTestCA(t)
	nodeCert := issueTestNodeCertificate(t, caCert, caKey, &localKey.PublicKey, "node-1")
	if err := StoreCertificates(paths, nodeCert, caPEM); err != nil {
		t.Fatalf("store bundled certificate set: %v", err)
	}
	certPath, err := CertificatePath(paths)
	if err != nil {
		t.Fatalf("resolve active certificate path: %v", err)
	}
	bundle, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read active bundle: %v", err)
	}
	if err := os.WriteFile(certPath, append(bundle, []byte("\nnot certificate material\n")...), 0o600); err != nil {
		t.Fatalf("write malformed active bundle: %v", err)
	}
	if _, err := Info(certPath); err == nil {
		t.Fatal("Info accepted trailing garbage after bundled certificate material")
	}
}

func TestCertificatePathRejectsInvalidActiveBundleBeforeDirectFallback(t *testing.T) {
	dir := t.TempDir()
	paths := DefaultCertPaths(dir)
	localKey, err := loadOrCreatePrivateKey(paths.KeyFile)
	if err != nil {
		t.Fatalf("create local key: %v", err)
	}
	caCert, caKey, caPEM := newTestCA(t)
	nodeCert := issueTestNodeCertificate(t, caCert, caKey, &localKey.PublicKey, "node-1")
	if err := os.MkdirAll(filepath.Dir(paths.CertFile), 0o700); err != nil {
		t.Fatalf("create direct certificate directory: %v", err)
	}
	if err := os.WriteFile(paths.CertFile, []byte(nodeCert), 0o600); err != nil {
		t.Fatalf("write direct certificate fallback: %v", err)
	}
	if err := StoreCertificates(paths, nodeCert, caPEM); err != nil {
		t.Fatalf("store bundled certificate set: %v", err)
	}
	if err := os.WriteFile(paths.BundlePointerFile, []byte("../node-cert.pem\n"), 0o600); err != nil {
		t.Fatalf("corrupt active generation pointer: %v", err)
	}
	if _, err := CertificatePath(paths); err == nil {
		t.Fatal("CertificatePath ignored an invalid active generation pointer and returned the direct certificate fallback")
	}
}

func TestStoreCertificatesWithKeyRotatesActivePrivateKeyAtomically(t *testing.T) {
	dir := t.TempDir()
	paths := DefaultCertPaths(dir)
	oldKey, err := loadOrCreatePrivateKey(paths.KeyFile)
	if err != nil {
		t.Fatalf("create initial key: %v", err)
	}
	caCert, caKey, caPEM := newTestCA(t)
	oldCert := issueTestNodeCertificate(t, caCert, caKey, &oldKey.PublicKey, "node-1")
	if err := StoreCertificates(paths, oldCert, caPEM); err != nil {
		t.Fatalf("store initial identity: %v", err)
	}

	csrPEM, replacementKeyPEM, err := GenerateKeyAndCSR("node-1", []string{"node-1"}, nil)
	if err != nil {
		t.Fatalf("generate replacement key and CSR: %v", err)
	}
	csr, err := x509.ParseCertificateRequest(mustPEMBlock(t, csrPEM, "CERTIFICATE REQUEST"))
	if err != nil {
		t.Fatalf("parse replacement CSR: %v", err)
	}
	replacementPublicKey, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("replacement CSR public key type=%T, want ECDSA", csr.PublicKey)
	}
	newCert := issueTestNodeCertificate(t, caCert, caKey, replacementPublicKey, "node-1")
	if err := StoreCertificatesWithKey(paths, newCert, caPEM, replacementKeyPEM); err != nil {
		t.Fatalf("store rotated identity: %v", err)
	}

	activeKey, err := loadOrCreatePrivateKey(paths.KeyFile)
	if err != nil {
		t.Fatalf("read rotated key: %v", err)
	}
	if activeKey.PublicKey.X.Cmp(oldKey.PublicKey.X) == 0 && activeKey.PublicKey.Y.Cmp(oldKey.PublicKey.Y) == 0 {
		t.Fatal("certificate renewal reused the previous private key")
	}
	if _, err := ClientTLSConfigRequired(paths); err != nil {
		t.Fatalf("rotated identity is not a usable client configuration: %v", err)
	}
}

func TestRecoverPendingRotationRestoresAtomicBundle(t *testing.T) {
	dir := t.TempDir()
	paths := DefaultCertPaths(dir)
	localKey, err := loadOrCreatePrivateKey(paths.KeyFile)
	if err != nil {
		t.Fatalf("create local key: %v", err)
	}
	oldCA, oldCAKey, oldCAPEM := newTestCA(t)
	oldCert := issueTestNodeCertificate(t, oldCA, oldCAKey, &localKey.PublicKey, "node-1")
	if err := StoreCertificates(paths, oldCert, oldCAPEM); err != nil {
		t.Fatalf("store old bundle: %v", err)
	}
	previousBundlePath, err := ActiveBundlePath(paths)
	if err != nil {
		t.Fatalf("resolve old bundle: %v", err)
	}
	previousBundle, err := os.ReadFile(previousBundlePath)
	if err != nil {
		t.Fatalf("read old bundle: %v", err)
	}
	previousPointer, err := os.ReadFile(paths.BundlePointerFile)
	if err != nil {
		t.Fatalf("read old generation pointer: %v", err)
	}
	newCA, newCAKey, newCAPEM := newTestCA(t)
	newCert := issueTestNodeCertificate(t, newCA, newCAKey, &localKey.PublicKey, "node-1")
	if err := writeRotationJournal(paths, rotationJournal{
		Version:               rotationJournalVersion,
		CAFile:                paths.CAFile,
		CertFile:              paths.CertFile,
		BundleFile:            paths.BundleFile,
		BundleDir:             paths.BundleDir,
		BundlePointerFile:     paths.BundlePointerFile,
		PreviousBundle:        previousBundle,
		PreviousBundleExists:  true,
		PreviousPointer:       previousPointer,
		PreviousPointerExists: true,
	}); err != nil {
		t.Fatalf("write bundle rotation journal: %v", err)
	}
	newBundle := append([]byte(newCert), []byte(newCAPEM)...)
	newGeneration, err := newBundleGenerationPath(paths)
	if err != nil {
		t.Fatalf("allocate replacement generation: %v", err)
	}
	if err := atomicWriteFile(newGeneration, newBundle, 0o600); err != nil {
		t.Fatalf("write replacement bundle: %v", err)
	}
	if err := atomicWriteFile(paths.BundlePointerFile, []byte(filepath.Base(newGeneration)+"\n"), 0o600); err != nil {
		t.Fatalf("activate replacement generation: %v", err)
	}
	recovered, err := RecoverPendingRotation(paths)
	if err != nil {
		t.Fatalf("RecoverPendingRotation returned error: %v", err)
	}
	if !recovered {
		t.Fatal("RecoverPendingRotation did not report bundle recovery")
	}
	gotBundlePath, err := ActiveBundlePath(paths)
	if err != nil {
		t.Fatalf("resolve recovered bundle: %v", err)
	}
	gotBundle, err := os.ReadFile(gotBundlePath)
	if err != nil {
		t.Fatalf("read recovered bundle: %v", err)
	}
	if string(gotBundle) != string(previousBundle) {
		t.Fatal("bundle recovery did not restore the previous atomic identity")
	}
}

func TestRecoverPendingRotationRejectsMalformedPreviousPointer(t *testing.T) {
	dir := t.TempDir()
	paths := DefaultCertPaths(dir)
	localKey, err := loadOrCreatePrivateKey(paths.KeyFile)
	if err != nil {
		t.Fatalf("create local key: %v", err)
	}
	oldCA, oldCAKey, oldCAPEM := newTestCA(t)
	oldCert := issueTestNodeCertificate(t, oldCA, oldCAKey, &localKey.PublicKey, "node-1")
	if err := StoreCertificates(paths, oldCert, oldCAPEM); err != nil {
		t.Fatalf("store old bundle: %v", err)
	}
	previousBundlePath, err := ActiveBundlePath(paths)
	if err != nil {
		t.Fatalf("resolve old bundle: %v", err)
	}
	previousBundle, err := os.ReadFile(previousBundlePath)
	if err != nil {
		t.Fatalf("read old bundle: %v", err)
	}
	if err := writeRotationJournal(paths, rotationJournal{
		Version:               rotationJournalVersion,
		CAFile:                paths.CAFile,
		CertFile:              paths.CertFile,
		BundleFile:            paths.BundleFile,
		BundleDir:             paths.BundleDir,
		BundlePointerFile:     paths.BundlePointerFile,
		PreviousBundle:        previousBundle,
		PreviousBundleExists:  true,
		PreviousPointer:       []byte("../outside.pem\n"),
		PreviousPointerExists: true,
	}); err != nil {
		t.Fatalf("write bundle rotation journal: %v", err)
	}

	if _, err := RecoverPendingRotation(paths); err == nil {
		t.Fatal("RecoverPendingRotation accepted a malformed previous generation pointer")
	}
	if _, err := os.Stat(rotationJournalPath(paths)); err != nil {
		t.Fatalf("rejected journal was not retained for inspection: %v", err)
	}
}

func TestActiveBundlePathRejectsPointerTraversalAndSymlink(t *testing.T) {
	dir := t.TempDir()
	paths := DefaultCertPaths(dir)
	if err := os.MkdirAll(paths.BundleDir, 0o700); err != nil {
		t.Fatalf("create generation directory: %v", err)
	}
	if err := os.WriteFile(paths.BundlePointerFile, []byte("../outside.pem\n"), 0o600); err != nil {
		t.Fatalf("write traversal pointer: %v", err)
	}
	if _, err := ActiveBundlePath(paths); err == nil {
		t.Fatal("generation pointer accepted a path traversal")
	}
	if err := os.Remove(paths.BundlePointerFile); err != nil {
		t.Fatalf("remove traversal pointer: %v", err)
	}
	victim := filepath.Join(dir, "victim.pem")
	if err := os.WriteFile(victim, []byte("not identity"), 0o600); err != nil {
		t.Fatalf("write victim: %v", err)
	}
	link := filepath.Join(paths.BundleDir, "identity-link.pem")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatalf("create generation symlink: %v", err)
	}
	if err := os.WriteFile(paths.BundlePointerFile, []byte(filepath.Base(link)+"\n"), 0o600); err != nil {
		t.Fatalf("write symlink pointer: %v", err)
	}
	if _, err := ActiveBundlePath(paths); err == nil {
		t.Fatal("generation pointer accepted a symlink target")
	}
}

func TestActiveBundlePathRejectsPaddedGenerationPointer(t *testing.T) {
	for _, test := range []struct {
		name    string
		pointer func(string) string
	}{
		{name: "leading space", pointer: func(base string) string { return " " + base + "\n" }},
		{name: "trailing space", pointer: func(base string) string { return base + " \n" }},
		{name: "tab", pointer: func(base string) string { return base + "\t\n" }},
		{name: "crlf", pointer: func(base string) string { return base + "\r\n" }},
		{name: "extra newline", pointer: func(base string) string { return base + "\n\n" }},
		{name: "invalid utf8", pointer: func(base string) string { return "identity-\xff.pem\n" }},
		{name: "replacement rune", pointer: func(base string) string { return "identity-\ufffd.pem\n" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			paths := DefaultCertPaths(dir)
			if err := os.MkdirAll(paths.BundleDir, 0o700); err != nil {
				t.Fatalf("create generation directory: %v", err)
			}
			generation := filepath.Join(paths.BundleDir, "identity-1.pem")
			if err := os.WriteFile(generation, []byte("certificate generation"), 0o600); err != nil {
				t.Fatalf("write generation: %v", err)
			}
			if err := os.WriteFile(paths.BundlePointerFile, []byte(test.pointer(filepath.Base(generation))), 0o600); err != nil {
				t.Fatalf("write padded generation pointer: %v", err)
			}
			if _, err := ActiveBundlePath(paths); err == nil {
				t.Fatalf("ActiveBundlePath accepted %s generation pointer", test.name)
			}
		})
	}
}

func TestParseCertificateGenerationPointerRejectsMalformedText(t *testing.T) {
	for _, pointer := range [][]byte{
		[]byte("identity-\xff.pem\n"),
		[]byte("identity-\ufffd.pem\n"),
		[]byte("identity-\x00.pem\n"),
		[]byte("identity-\x1f.pem\n"),
	} {
		if name, err := parseCertificateGenerationPointer(pointer); err == nil {
			t.Fatalf("parseCertificateGenerationPointer accepted malformed pointer name %q", name)
		}
	}
}

func TestActiveBundlePathRejectsOversizedGenerationPointer(t *testing.T) {
	dir := t.TempDir()
	paths := DefaultCertPaths(dir)
	if err := os.MkdirAll(paths.BundleDir, 0o700); err != nil {
		t.Fatalf("create generation directory: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(paths.BundlePointerFile), 0o700); err != nil {
		t.Fatalf("create certificate directory: %v", err)
	}
	if err := os.WriteFile(paths.BundlePointerFile, []byte(strings.Repeat("x", maxCertificatePointerFileBytes+1)), 0o600); err != nil {
		t.Fatalf("write oversized generation pointer: %v", err)
	}
	if _, err := ActiveBundlePath(paths); err == nil {
		t.Fatal("generation pointer accepted oversized control data")
	}
}

func TestActiveBundlePathRejectsSymlinkedLegacyBundle(t *testing.T) {
	dir := t.TempDir()
	realBundle := filepath.Join(dir, "real-node-identity.pem")
	if err := os.WriteFile(realBundle, []byte("certificate bundle"), 0o600); err != nil {
		t.Fatalf("write real bundle: %v", err)
	}
	paths := ConfigPaths{BundleFile: filepath.Join(dir, "node-identity.pem")}
	if err := os.Symlink(realBundle, paths.BundleFile); err != nil {
		t.Fatalf("create bundle symlink: %v", err)
	}
	if _, err := ActiveBundlePath(paths); err == nil {
		t.Fatal("legacy bundle resolver accepted a symlinked certificate bundle")
	}
}

func TestActiveBundlePathRejectsSymlinkedCertificateAncestors(t *testing.T) {
	root := t.TempDir()
	realCertDir := filepath.Join(root, "real-certs")
	if err := os.MkdirAll(filepath.Join(realCertDir, "node-identity-generations"), 0o700); err != nil {
		t.Fatalf("create real certificate directory: %v", err)
	}
	certDir := filepath.Join(root, "certs")
	if err := os.Symlink(realCertDir, certDir); err != nil {
		t.Fatalf("create certificate directory symlink: %v", err)
	}
	paths := DefaultCertPaths(root)
	generation := filepath.Join(realCertDir, "node-identity-generations", "identity-1.pem")
	if err := os.WriteFile(generation, []byte("certificate bundle"), 0o600); err != nil {
		t.Fatalf("write generation: %v", err)
	}
	if err := os.WriteFile(filepath.Join(realCertDir, "node-identity.current"), []byte(filepath.Base(generation)+"\n"), 0o600); err != nil {
		t.Fatalf("write generation pointer: %v", err)
	}
	if _, err := ActiveBundlePath(paths); err == nil {
		t.Fatal("certificate generation accepted a symlinked parent directory")
	}
}

func TestActiveBundlePathRejectsWritableControlFiles(t *testing.T) {
	for _, test := range []struct {
		name  string
		setup func(t *testing.T) ConfigPaths
	}{
		{
			name: "legacy bundle",
			setup: func(t *testing.T) ConfigPaths {
				t.Helper()
				certDir := filepath.Join(t.TempDir(), "certs")
				if err := os.MkdirAll(certDir, 0o700); err != nil {
					t.Fatalf("create certificate directory: %v", err)
				}
				bundleFile := filepath.Join(certDir, "node-identity.pem")
				if err := os.WriteFile(bundleFile, []byte("certificate bundle"), 0o600); err != nil {
					t.Fatalf("write legacy bundle: %v", err)
				}
				if err := os.Chmod(bundleFile, 0o622); err != nil {
					t.Fatalf("chmod legacy bundle: %v", err)
				}
				return ConfigPaths{BundleFile: bundleFile}
			},
		},
		{
			name: "generation pointer",
			setup: func(t *testing.T) ConfigPaths {
				t.Helper()
				certDir := filepath.Join(t.TempDir(), "certs")
				generationDir := filepath.Join(certDir, "node-identity-generations")
				if err := os.MkdirAll(generationDir, 0o700); err != nil {
					t.Fatalf("create generation directory: %v", err)
				}
				generation := filepath.Join(generationDir, "identity-1.pem")
				if err := os.WriteFile(generation, []byte("certificate generation"), 0o600); err != nil {
					t.Fatalf("write generation: %v", err)
				}
				pointerFile := filepath.Join(certDir, "node-identity.current")
				if err := os.WriteFile(pointerFile, []byte(filepath.Base(generation)+"\n"), 0o600); err != nil {
					t.Fatalf("write pointer: %v", err)
				}
				if err := os.Chmod(pointerFile, 0o622); err != nil {
					t.Fatalf("chmod pointer: %v", err)
				}
				return ConfigPaths{BundlePointerFile: pointerFile, BundleDir: generationDir}
			},
		},
		{
			name: "selected generation",
			setup: func(t *testing.T) ConfigPaths {
				t.Helper()
				certDir := filepath.Join(t.TempDir(), "certs")
				generationDir := filepath.Join(certDir, "node-identity-generations")
				if err := os.MkdirAll(generationDir, 0o700); err != nil {
					t.Fatalf("create generation directory: %v", err)
				}
				generation := filepath.Join(generationDir, "identity-1.pem")
				if err := os.WriteFile(generation, []byte("certificate generation"), 0o600); err != nil {
					t.Fatalf("write generation: %v", err)
				}
				if err := os.Chmod(generation, 0o622); err != nil {
					t.Fatalf("chmod generation: %v", err)
				}
				pointerFile := filepath.Join(certDir, "node-identity.current")
				if err := os.WriteFile(pointerFile, []byte(filepath.Base(generation)+"\n"), 0o600); err != nil {
					t.Fatalf("write pointer: %v", err)
				}
				return ConfigPaths{BundlePointerFile: pointerFile, BundleDir: generationDir}
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := ActiveBundlePath(test.setup(t)); err == nil {
				t.Fatalf("ActiveBundlePath accepted writable %s control file", test.name)
			}
		})
	}
}

func TestActiveBundlePathRejectsNonCanonicalBundlePaths(t *testing.T) {
	root := t.TempDir()
	certDir := filepath.Join(root, "certs")
	generationDir := filepath.Join(certDir, "node-identity-generations")
	if err := os.MkdirAll(generationDir, 0o700); err != nil {
		t.Fatalf("create generation directory: %v", err)
	}
	bundleFile := filepath.Join(certDir, "node-identity.pem")
	if err := os.WriteFile(bundleFile, []byte("certificate bundle"), 0o600); err != nil {
		t.Fatalf("write legacy bundle: %v", err)
	}
	generation := filepath.Join(generationDir, "identity-1.pem")
	if err := os.WriteFile(generation, []byte("certificate generation"), 0o600); err != nil {
		t.Fatalf("write generation: %v", err)
	}
	pointerFile := filepath.Join(certDir, "node-identity.current")
	if err := os.WriteFile(pointerFile, []byte(filepath.Base(generation)+"\n"), 0o600); err != nil {
		t.Fatalf("write pointer: %v", err)
	}

	previousWorkingDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("get working directory: %v", err)
	}
	if err := os.Chdir(certDir); err != nil {
		t.Fatalf("chdir to certificate directory: %v", err)
	}
	defer func() {
		if err := os.Chdir(previousWorkingDir); err != nil {
			t.Fatalf("restore working directory: %v", err)
		}
	}()

	uncleanBundle := certDir + string(filepath.Separator) + ".." + string(filepath.Separator) + "certs" + string(filepath.Separator) + "node-identity.pem"
	uncleanGenerationDir := certDir + string(filepath.Separator) + ".." + string(filepath.Separator) + "certs" + string(filepath.Separator) + "node-identity-generations"
	tests := []struct {
		name  string
		paths ConfigPaths
	}{
		{name: "relative legacy bundle", paths: ConfigPaths{BundleFile: "node-identity.pem"}},
		{name: "spaced legacy bundle", paths: ConfigPaths{BundleFile: bundleFile + " "}},
		{name: "unclean legacy bundle", paths: ConfigPaths{BundleFile: uncleanBundle}},
		{name: "root-parent legacy bundle", paths: ConfigPaths{BundleFile: string(filepath.Separator) + "node-identity.pem"}},
		{name: "relative generation pointer", paths: ConfigPaths{BundlePointerFile: "node-identity.current", BundleDir: generationDir}},
		{name: "spaced generation pointer", paths: ConfigPaths{BundlePointerFile: pointerFile + " ", BundleDir: generationDir}},
		{name: "relative generation directory", paths: ConfigPaths{BundlePointerFile: pointerFile, BundleDir: "node-identity-generations"}},
		{name: "unclean generation directory", paths: ConfigPaths{BundlePointerFile: pointerFile, BundleDir: uncleanGenerationDir}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := ActiveBundlePath(test.paths); err == nil {
				t.Fatalf("ActiveBundlePath accepted %s", test.name)
			}
		})
	}
}

func TestStoreCertificatesRejectsSymlinkedCertificateAncestors(t *testing.T) {
	root := t.TempDir()
	realCertDir := filepath.Join(root, "real-certs")
	if err := os.MkdirAll(realCertDir, 0o700); err != nil {
		t.Fatalf("create real certificate directory: %v", err)
	}
	certDir := filepath.Join(root, "certs")
	if err := os.Symlink(realCertDir, certDir); err != nil {
		t.Fatalf("create certificate directory symlink: %v", err)
	}
	paths := DefaultCertPaths(root)
	localKey, err := loadOrCreatePrivateKey(filepath.Join(realCertDir, "node-key.pem"))
	if err != nil {
		t.Fatalf("create local key: %v", err)
	}
	caCert, caKey, caPEM := newTestCA(t)
	nodeCert := issueTestNodeCertificate(t, caCert, caKey, &localKey.PublicKey, "node-1")
	if err := StoreCertificates(paths, nodeCert, caPEM); err == nil {
		t.Fatal("certificate rotation accepted a symlinked parent directory")
	}
	if _, err := os.Stat(filepath.Join(realCertDir, "node-identity.current")); !os.IsNotExist(err) {
		t.Fatalf("rejected rotation wrote through symlink: err=%v", err)
	}
}

func TestStoreCertificatesRejectsWritableCertificateAncestors(t *testing.T) {
	root := t.TempDir()
	writableRoot := filepath.Join(root, "operator-writable")
	certDir := filepath.Join(writableRoot, "certs")
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		t.Fatalf("create certificate directory: %v", err)
	}
	paths := DefaultCertPaths(writableRoot)
	localKey, err := loadOrCreatePrivateKey(paths.KeyFile)
	if err != nil {
		t.Fatalf("create local key: %v", err)
	}
	caCert, caKey, caPEM := newTestCA(t)
	nodeCert := issueTestNodeCertificate(t, caCert, caKey, &localKey.PublicKey, "node-1")
	if err := os.Chmod(writableRoot, 0o777); err != nil {
		t.Fatalf("make certificate ancestor writable: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(writableRoot, 0o700)
	})
	if err := StoreCertificates(paths, nodeCert, caPEM); err == nil {
		t.Fatal("certificate rotation accepted a non-sticky group/world-writable ancestor")
	}
	if _, err := os.Stat(paths.BundlePointerFile); !os.IsNotExist(err) {
		t.Fatalf("rejected rotation wrote through writable ancestor: err=%v", err)
	}
}

func TestStoreCertificatesRejectsNonCanonicalBundleWritePaths(t *testing.T) {
	dir := t.TempDir()
	base := DefaultCertPaths(dir)
	localKey, err := loadOrCreatePrivateKey(base.KeyFile)
	if err != nil {
		t.Fatalf("create local key: %v", err)
	}
	caCert, caKey, caPEM := newTestCA(t)
	nodeCert := issueTestNodeCertificate(t, caCert, caKey, &localKey.PublicKey, "node-1")

	certDir := filepath.Dir(base.BundlePointerFile)
	previousWorkingDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("get working directory: %v", err)
	}
	if err := os.Chdir(certDir); err != nil {
		t.Fatalf("chdir to certificate directory: %v", err)
	}
	defer func() {
		if err := os.Chdir(previousWorkingDir); err != nil {
			t.Fatalf("restore working directory: %v", err)
		}
	}()

	uncleanGenerationDir := certDir + string(filepath.Separator) + ".." + string(filepath.Separator) + filepath.Base(certDir) + string(filepath.Separator) + "node-identity-generations"
	tests := []struct {
		name string
		edit func(ConfigPaths) ConfigPaths
	}{
		{name: "relative generation pointer", edit: func(candidate ConfigPaths) ConfigPaths {
			candidate.BundlePointerFile = "node-identity.current"
			return candidate
		}},
		{name: "spaced generation pointer", edit: func(candidate ConfigPaths) ConfigPaths {
			candidate.BundlePointerFile = candidate.BundlePointerFile + " "
			return candidate
		}},
		{name: "unclean generation directory", edit: func(candidate ConfigPaths) ConfigPaths {
			candidate.BundleDir = uncleanGenerationDir
			return candidate
		}},
		{name: "root-parent legacy bundle", edit: func(candidate ConfigPaths) ConfigPaths {
			candidate.BundlePointerFile = ""
			candidate.BundleDir = ""
			candidate.BundleFile = string(filepath.Separator) + "node-identity.pem"
			return candidate
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := test.edit(base)
			if err := StoreCertificates(candidate, nodeCert, caPEM); err == nil {
				t.Fatalf("StoreCertificates accepted %s", test.name)
			}
		})
	}
	if _, err := os.Stat(base.BundlePointerFile); !os.IsNotExist(err) {
		t.Fatalf("rejected rotations wrote generation pointer: %v", err)
	}
}

func TestStoreCertificatesRejectsSymlinkedCAReuse(t *testing.T) {
	dir := t.TempDir()
	paths := ConfigPaths{
		CAFile:   filepath.Join(dir, "ca.pem"),
		CertFile: filepath.Join(dir, "node.pem"),
		KeyFile:  filepath.Join(dir, "node-key.pem"),
	}
	localKey, err := loadOrCreatePrivateKey(paths.KeyFile)
	if err != nil {
		t.Fatalf("create local key: %v", err)
	}
	caCert, caKey, caPEM := newTestCA(t)
	realCAPath := filepath.Join(dir, "real-ca.pem")
	if err := os.WriteFile(realCAPath, []byte(caPEM), 0o600); err != nil {
		t.Fatalf("write real CA: %v", err)
	}
	if err := os.Symlink(realCAPath, paths.CAFile); err != nil {
		t.Fatalf("create CA symlink: %v", err)
	}
	nodeCert := issueTestNodeCertificate(t, caCert, caKey, &localKey.PublicKey, "node-1")
	if err := StoreCertificates(paths, nodeCert, ""); err == nil {
		t.Fatal("certificate rotation reused a Manager CA through a symlink")
	}
	if _, err := os.Stat(paths.CertFile); !os.IsNotExist(err) {
		t.Fatalf("rejected CA reuse wrote node certificate: %v", err)
	}
}

func TestGenerationPointerActivationLeavesPreviousGenerationOnFailure(t *testing.T) {
	dir := t.TempDir()
	paths := DefaultCertPaths(dir)
	localKey, err := loadOrCreatePrivateKey(paths.KeyFile)
	if err != nil {
		t.Fatalf("create local key: %v", err)
	}
	caCert, caKey, caPEM := newTestCA(t)
	oldCert := issueTestNodeCertificate(t, caCert, caKey, &localKey.PublicKey, "node-1")
	if err := StoreCertificates(paths, oldCert, caPEM); err != nil {
		t.Fatalf("store old certificate set: %v", err)
	}
	oldPath, err := ActiveBundlePath(paths)
	if err != nil {
		t.Fatalf("resolve old generation: %v", err)
	}
	if err := os.WriteFile(paths.BundlePointerFile, []byte("../outside.pem\n"), 0o600); err != nil {
		t.Fatalf("write malformed pointer: %v", err)
	}
	newCert := issueTestNodeCertificate(t, caCert, caKey, &localKey.PublicKey, "node-1")
	if err := StoreCertificates(paths, newCert, caPEM); err == nil {
		t.Fatal("certificate rotation unexpectedly succeeded with an invalid generation pointer")
	}
	if got, err := os.ReadFile(paths.BundlePointerFile); err != nil || string(got) != "../outside.pem\n" {
		t.Fatalf("failed rotation changed malformed generation pointer: got=%q err=%v", got, err)
	}
	if _, err := os.Stat(oldPath); err != nil {
		t.Fatalf("failed rotation removed previous generation: %v", err)
	}
}

func TestStoreCertificatesRejectsKeyMismatchWithoutReplacingActiveCertificate(t *testing.T) {
	dir := t.TempDir()
	paths := ConfigPaths{
		CAFile:   filepath.Join(dir, "ca.pem"),
		CertFile: filepath.Join(dir, "node.pem"),
		KeyFile:  filepath.Join(dir, "node-key.pem"),
	}
	localKey, err := loadOrCreatePrivateKey(paths.KeyFile)
	if err != nil {
		t.Fatalf("create local key: %v", err)
	}
	caCert, caKey, caPEM := newTestCA(t)
	validCert := issueTestNodeCertificate(t, caCert, caKey, &localKey.PublicKey, "node-1")
	if err := StoreCertificates(paths, validCert, caPEM); err != nil {
		t.Fatalf("store initial certificate: %v", err)
	}
	before, err := os.ReadFile(paths.CertFile)
	if err != nil {
		t.Fatalf("read initial certificate: %v", err)
	}

	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate mismatched key: %v", err)
	}
	mismatchedCert := issueTestNodeCertificate(t, caCert, caKey, &otherKey.PublicKey, "node-1")
	if err := StoreCertificates(paths, mismatchedCert, caPEM); err == nil {
		t.Fatal("certificate rotation accepted a certificate for a different private key")
	}
	after, err := os.ReadFile(paths.CertFile)
	if err != nil {
		t.Fatalf("read certificate after rejected rotation: %v", err)
	}
	if string(after) != string(before) {
		t.Fatal("rejected certificate rotation changed the active certificate")
	}
}

func TestStoreCertificatesReplacesCertificateSymlinkWithoutFollowingIt(t *testing.T) {
	dir := t.TempDir()
	paths := ConfigPaths{
		CAFile:   filepath.Join(dir, "ca.pem"),
		CertFile: filepath.Join(dir, "node.pem"),
		KeyFile:  filepath.Join(dir, "node-key.pem"),
	}
	localKey, err := loadOrCreatePrivateKey(paths.KeyFile)
	if err != nil {
		t.Fatalf("create local key: %v", err)
	}
	caCert, caKey, caPEM := newTestCA(t)
	validCert := issueTestNodeCertificate(t, caCert, caKey, &localKey.PublicKey, "node-1")
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("do-not-overwrite"), 0o600); err != nil {
		t.Fatalf("write victim: %v", err)
	}
	if err := os.Symlink(victim, paths.CertFile); err != nil {
		t.Fatalf("create certificate symlink: %v", err)
	}
	if err := StoreCertificates(paths, validCert, caPEM); err != nil {
		t.Fatalf("store certificate over symlink: %v", err)
	}
	if got, err := os.ReadFile(victim); err != nil || string(got) != "do-not-overwrite" {
		t.Fatalf("certificate write followed symlink: content=%q err=%v", got, err)
	}
	info, err := os.Lstat(paths.CertFile)
	if err != nil {
		t.Fatalf("lstat certificate: %v", err)
	}
	if !info.Mode().IsRegular() {
		t.Fatalf("certificate path mode=%v, want regular file", info.Mode())
	}
}

func TestStoreCertificatesReplacesCASymlinkWithoutFollowingIt(t *testing.T) {
	dir := t.TempDir()
	paths := ConfigPaths{
		CAFile:   filepath.Join(dir, "ca.pem"),
		CertFile: filepath.Join(dir, "node.pem"),
		KeyFile:  filepath.Join(dir, "node-key.pem"),
	}
	localKey, err := loadOrCreatePrivateKey(paths.KeyFile)
	if err != nil {
		t.Fatalf("create local key: %v", err)
	}
	caCert, caKey, caPEM := newTestCA(t)
	nodeCert := issueTestNodeCertificate(t, caCert, caKey, &localKey.PublicKey, "node-1")
	victim := filepath.Join(dir, "victim-ca.pem")
	if err := os.WriteFile(victim, []byte("do-not-overwrite"), 0o600); err != nil {
		t.Fatalf("write victim CA target: %v", err)
	}
	if err := os.Symlink(victim, paths.CAFile); err != nil {
		t.Fatalf("create CA symlink: %v", err)
	}
	if err := StoreCertificates(paths, nodeCert, caPEM); err != nil {
		t.Fatalf("store certificate over CA symlink: %v", err)
	}
	if got, err := os.ReadFile(victim); err != nil || string(got) != "do-not-overwrite" {
		t.Fatalf("CA write followed symlink: content=%q err=%v", got, err)
	}
	info, err := os.Lstat(paths.CAFile)
	if err != nil {
		t.Fatalf("lstat CA: %v", err)
	}
	if !info.Mode().IsRegular() {
		t.Fatalf("CA path mode=%v, want regular file", info.Mode())
	}
}

func TestRecoverPendingRotationRestoresPreviousCompletePair(t *testing.T) {
	dir := t.TempDir()
	paths := ConfigPaths{
		CAFile:   filepath.Join(dir, "ca.pem"),
		CertFile: filepath.Join(dir, "node.pem"),
		KeyFile:  filepath.Join(dir, "node-key.pem"),
	}
	localKey, err := loadOrCreatePrivateKey(paths.KeyFile)
	if err != nil {
		t.Fatalf("create local key: %v", err)
	}
	oldCA, oldCAKey, oldCAPEM := newTestCA(t)
	oldCert := issueTestNodeCertificate(t, oldCA, oldCAKey, &localKey.PublicKey, "node-1")
	if err := StoreCertificates(paths, oldCert, oldCAPEM); err != nil {
		t.Fatalf("store old certificate set: %v", err)
	}
	previousCA, err := os.ReadFile(paths.CAFile)
	if err != nil {
		t.Fatalf("read old CA: %v", err)
	}
	previousCert, err := os.ReadFile(paths.CertFile)
	if err != nil {
		t.Fatalf("read old certificate: %v", err)
	}
	newCA, newCAKey, newCAPEM := newTestCA(t)
	newCert := issueTestNodeCertificate(t, newCA, newCAKey, &localKey.PublicKey, "node-1")
	if err := writeRotationJournal(paths, rotationJournal{
		Version:            rotationJournalVersion,
		CAFile:             paths.CAFile,
		CertFile:           paths.CertFile,
		ReplaceCA:          true,
		PreviousCAExists:   true,
		PreviousCA:         previousCA,
		PreviousCertExists: true,
		PreviousCert:       previousCert,
	}); err != nil {
		t.Fatalf("write rotation journal: %v", err)
	}
	if err := atomicWriteFile(paths.CAFile, []byte(newCAPEM), 0o644); err != nil {
		t.Fatalf("write replacement CA: %v", err)
	}
	if err := atomicWriteFile(paths.CertFile, []byte(newCert), 0o600); err != nil {
		t.Fatalf("write replacement certificate: %v", err)
	}
	recovered, err := RecoverPendingRotation(paths)
	if err != nil {
		t.Fatalf("RecoverPendingRotation returned error: %v", err)
	}
	if !recovered {
		t.Fatal("RecoverPendingRotation did not report a recovered journal")
	}
	gotCA, err := os.ReadFile(paths.CAFile)
	if err != nil {
		t.Fatalf("read recovered CA: %v", err)
	}
	gotCert, err := os.ReadFile(paths.CertFile)
	if err != nil {
		t.Fatalf("read recovered certificate: %v", err)
	}
	if string(gotCA) != string(previousCA) || string(gotCert) != string(previousCert) {
		t.Fatal("recovery did not restore the previous complete certificate pair")
	}
	if _, err := os.Stat(rotationJournalPath(paths)); !os.IsNotExist(err) {
		t.Fatalf("rotation journal remains after recovery: %v", err)
	}
}

func TestRecoverPendingRotationRejectsJournalForDifferentPaths(t *testing.T) {
	dir := t.TempDir()
	paths := ConfigPaths{
		CAFile:   filepath.Join(dir, "ca.pem"),
		CertFile: filepath.Join(dir, "node.pem"),
		KeyFile:  filepath.Join(dir, "node-key.pem"),
	}
	if err := writeRotationJournal(paths, rotationJournal{
		Version:  rotationJournalVersion,
		CAFile:   filepath.Join(dir, "other-ca.pem"),
		CertFile: paths.CertFile,
	}); err != nil {
		t.Fatalf("write rotation journal: %v", err)
	}
	if _, err := RecoverPendingRotation(paths); err == nil {
		t.Fatal("RecoverPendingRotation accepted a journal for a different CA path")
	}
}

func TestRecoverPendingRotationRejectsAmbiguousJournalJSON(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(string) string
	}{
		{
			name: "duplicate version",
			edit: func(data string) string {
				return strings.Replace(data, `"version":1`, `"version":0,"version":1`, 1)
			},
		},
		{
			name: "case variant duplicate previous pointer",
			edit: func(data string) string {
				return strings.Replace(data, `"previousPointerExists":false`, `"PreviousPointerExists":true,"previousPointerExists":false`, 1)
			},
		},
		{
			name: "unknown field",
			edit: func(data string) string {
				return strings.Replace(data, `"version":1`, `"version":1,"unexpectedControl":true`, 1)
			},
		},
		{
			name: "trailing document",
			edit: func(data string) string {
				return data + `{}`
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			paths := DefaultCertPaths(dir)
			if err := os.MkdirAll(filepath.Dir(paths.BundlePointerFile), 0o700); err != nil {
				t.Fatalf("create certificate directory: %v", err)
			}
			journalPath := rotationJournalPath(paths)
			journal := rotationJournal{
				Version:           rotationJournalVersion,
				CAFile:            paths.CAFile,
				CertFile:          paths.CertFile,
				BundleFile:        paths.BundleFile,
				BundleDir:         paths.BundleDir,
				BundlePointerFile: paths.BundlePointerFile,
			}
			data, err := json.Marshal(journal)
			if err != nil {
				t.Fatalf("encode journal: %v", err)
			}
			tampered := test.edit(string(data))
			if tampered == string(data) {
				t.Fatalf("test did not tamper journal: %s", test.name)
			}
			if err := os.WriteFile(journalPath, []byte(tampered), 0o600); err != nil {
				t.Fatalf("write tampered journal: %v", err)
			}

			if _, err := RecoverPendingRotation(paths); err == nil {
				t.Fatalf("RecoverPendingRotation accepted %s journal JSON", test.name)
			}
			if _, err := os.Stat(journalPath); err != nil {
				t.Fatalf("rejected journal was not retained for inspection: %v", err)
			}
		})
	}
}

func TestRecoverPendingRotationRejectsSymlinkedJournal(t *testing.T) {
	dir := t.TempDir()
	paths := ConfigPaths{
		CAFile:   filepath.Join(dir, "ca.pem"),
		CertFile: filepath.Join(dir, "node.pem"),
		KeyFile:  filepath.Join(dir, "node-key.pem"),
	}
	localKey, err := loadOrCreatePrivateKey(paths.KeyFile)
	if err != nil {
		t.Fatalf("create local key: %v", err)
	}
	oldCA, oldCAKey, oldCAPEM := newTestCA(t)
	oldCert := issueTestNodeCertificate(t, oldCA, oldCAKey, &localKey.PublicKey, "node-1")
	if err := StoreCertificates(paths, oldCert, oldCAPEM); err != nil {
		t.Fatalf("store old certificate set: %v", err)
	}
	previousCA, err := os.ReadFile(paths.CAFile)
	if err != nil {
		t.Fatalf("read old CA: %v", err)
	}
	previousCert, err := os.ReadFile(paths.CertFile)
	if err != nil {
		t.Fatalf("read old certificate: %v", err)
	}
	newCA, newCAKey, newCAPEM := newTestCA(t)
	newCert := issueTestNodeCertificate(t, newCA, newCAKey, &localKey.PublicKey, "node-1")
	journal := rotationJournal{
		Version:            rotationJournalVersion,
		CAFile:             paths.CAFile,
		CertFile:           paths.CertFile,
		ReplaceCA:          true,
		PreviousCAExists:   true,
		PreviousCA:         previousCA,
		PreviousCertExists: true,
		PreviousCert:       previousCert,
	}
	journalData, err := json.Marshal(journal)
	if err != nil {
		t.Fatalf("marshal journal: %v", err)
	}
	realJournal := filepath.Join(dir, "external-rotation-journal.json")
	if err := os.WriteFile(realJournal, journalData, 0o600); err != nil {
		t.Fatalf("write external journal: %v", err)
	}
	journalPath := rotationJournalPath(paths)
	if err := os.Symlink(realJournal, journalPath); err != nil {
		t.Fatalf("create symlinked journal: %v", err)
	}
	if err := atomicWriteFile(paths.CAFile, []byte(newCAPEM), 0o644); err != nil {
		t.Fatalf("write replacement CA: %v", err)
	}
	if err := atomicWriteFile(paths.CertFile, []byte(newCert), 0o600); err != nil {
		t.Fatalf("write replacement certificate: %v", err)
	}
	if _, err := RecoverPendingRotation(paths); err == nil {
		t.Fatal("RecoverPendingRotation accepted a symlinked rotation journal")
	}
	gotCA, err := os.ReadFile(paths.CAFile)
	if err != nil {
		t.Fatalf("read CA after rejected recovery: %v", err)
	}
	gotCert, err := os.ReadFile(paths.CertFile)
	if err != nil {
		t.Fatalf("read certificate after rejected recovery: %v", err)
	}
	if string(gotCA) != newCAPEM || string(gotCert) != newCert {
		t.Fatal("rejected symlinked journal changed active certificate material")
	}
}

func TestRecoverPendingRotationRejectsSymlinkedJournalAncestorBeforeParsing(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	externalCertDir := filepath.Join(root, "external-certs")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("create state directory: %v", err)
	}
	if err := os.MkdirAll(externalCertDir, 0o700); err != nil {
		t.Fatalf("create external certificate directory: %v", err)
	}
	if err := os.Symlink(externalCertDir, filepath.Join(stateDir, "certs")); err != nil {
		t.Fatalf("create symlinked certificate directory: %v", err)
	}
	paths := DefaultCertPaths(stateDir)
	if err := os.WriteFile(rotationJournalPath(paths), []byte(`{"version":`), 0o600); err != nil {
		t.Fatalf("write malformed journal through symlinked ancestor: %v", err)
	}

	recovered, err := RecoverPendingRotation(paths)
	if err == nil || recovered {
		t.Fatalf("RecoverPendingRotation recovered=%t err=%v, want symlinked ancestor rejection", recovered, err)
	}
	if !strings.Contains(err.Error(), "certificate rotation journal directory") {
		t.Fatalf("RecoverPendingRotation error=%v, want directory custody rejection before parsing", err)
	}
}

func TestRecoverPendingRotationRejectsAccessibleOrOversizedJournal(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(t *testing.T, journalPath string)
	}{
		{
			name: "group readable",
			edit: func(t *testing.T, journalPath string) {
				t.Helper()
				if err := os.Chmod(journalPath, 0o640); err != nil {
					t.Fatalf("chmod journal: %v", err)
				}
			},
		},
		{
			name: "oversized",
			edit: func(t *testing.T, journalPath string) {
				t.Helper()
				if err := os.WriteFile(journalPath, []byte(strings.Repeat("x", maxRotationJournalFileBytes+1)), 0o600); err != nil {
					t.Fatalf("write oversized journal: %v", err)
				}
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			paths := ConfigPaths{
				CAFile:   filepath.Join(dir, "ca.pem"),
				CertFile: filepath.Join(dir, "node.pem"),
				KeyFile:  filepath.Join(dir, "node-key.pem"),
			}
			if err := writeRotationJournal(paths, rotationJournal{
				Version:  rotationJournalVersion,
				CAFile:   paths.CAFile,
				CertFile: paths.CertFile,
			}); err != nil {
				t.Fatalf("write rotation journal: %v", err)
			}
			test.edit(t, rotationJournalPath(paths))
			if _, err := RecoverPendingRotation(paths); err == nil {
				t.Fatalf("RecoverPendingRotation accepted %s rotation journal", test.name)
			}
		})
	}
}

func TestRecoverPendingRotationRejectsNonCanonicalConfiguredPaths(t *testing.T) {
	root := t.TempDir()
	certDir := filepath.Join(root, "certs")
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		t.Fatalf("create certificate directory: %v", err)
	}
	previousWorkingDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("get working directory: %v", err)
	}
	if err := os.Chdir(certDir); err != nil {
		t.Fatalf("chdir to certificate directory: %v", err)
	}
	defer func() {
		if err := os.Chdir(previousWorkingDir); err != nil {
			t.Fatalf("restore working directory: %v", err)
		}
	}()

	canonical := ConfigPaths{
		CAFile:   filepath.Join(certDir, "ca.pem"),
		CertFile: filepath.Join(certDir, "node.pem"),
		KeyFile:  filepath.Join(certDir, "node-key.pem"),
	}
	uncleanCert := certDir + string(filepath.Separator) + ".." + string(filepath.Separator) + "certs" + string(filepath.Separator) + "node.pem"
	tests := []struct {
		name  string
		paths ConfigPaths
	}{
		{name: "relative node certificate", paths: ConfigPaths{CAFile: canonical.CAFile, CertFile: "node.pem", KeyFile: canonical.KeyFile}},
		{name: "spaced node certificate", paths: ConfigPaths{CAFile: canonical.CAFile, CertFile: canonical.CertFile + " ", KeyFile: canonical.KeyFile}},
		{name: "unclean node certificate", paths: ConfigPaths{CAFile: canonical.CAFile, CertFile: uncleanCert, KeyFile: canonical.KeyFile}},
		{name: "relative bundle file", paths: ConfigPaths{CAFile: canonical.CAFile, CertFile: canonical.CertFile, KeyFile: canonical.KeyFile, BundleFile: "node-identity.pem"}},
		{name: "root-parent bundle file", paths: ConfigPaths{CAFile: canonical.CAFile, CertFile: canonical.CertFile, KeyFile: canonical.KeyFile, BundleFile: string(filepath.Separator) + "node-identity.pem"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := RecoverPendingRotation(test.paths); err == nil {
				t.Fatalf("RecoverPendingRotation accepted %s", test.name)
			}
		})
	}
}

func newTestCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey, string) {
	t.Helper()
	now := time.Now().UTC()
	return newTestCAWithValidity(t, now.Add(-time.Minute), now.Add(time.Hour))
}

func newTestCAWithValidity(t *testing.T, notBefore time.Time, notAfter time.Time) (*x509.Certificate, *ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test Agent CA"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA certificate: %v", err)
	}
	return cert, key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func newTestNonCAIssuer(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate non-CA key: %v", err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(now.UnixNano()),
		Subject:               pkix.Name{CommonName: "not an Agent CA"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create non-CA certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse non-CA certificate: %v", err)
	}
	return cert, key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func issueTestNodeCertificate(t *testing.T, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, publicKey *ecdsa.PublicKey, commonName string) string {
	t.Helper()
	now := time.Now().UTC()
	return issueTestNodeCertificateWithValidity(t, caCert, caKey, publicKey, commonName, now.Add(-time.Minute), now.Add(time.Hour))
}

func issueTestNodeCertificateWithValidity(t *testing.T, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, publicKey *ecdsa.PublicKey, commonName string, notBefore time.Time, notAfter time.Time) string {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UTC().UnixNano()),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, caCert, publicKey, caKey)
	if err != nil {
		t.Fatalf("create node certificate: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func issueTestNodeCertificateWithProfile(t *testing.T, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, publicKey *ecdsa.PublicKey, commonName string, edit func(*x509.Certificate)) string {
	t.Helper()
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UTC().UnixNano()),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if edit != nil {
		edit(template)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, caCert, publicKey, caKey)
	if err != nil {
		t.Fatalf("create node certificate: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func mustPEMBlock(t *testing.T, value string, blockType string) []byte {
	t.Helper()
	block, _ := pem.Decode([]byte(value))
	if block == nil || block.Type != blockType {
		t.Fatalf("expected %s PEM block", blockType)
	}
	return block.Bytes
}
