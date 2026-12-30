package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

const (
	ModeDisabled   = "disabled"
	ModeDevLocalCA = "dev-local-ca"
	ModeExternalCA = "external-ca"

	maxPKIMaterialFileBytes = 1 << 20
)

type Config struct {
	Mode          string
	CACertFile    string
	CAKeyFile     string
	DevAutoCreate bool
	NodeCertTTL   time.Duration
	RenewBefore   time.Duration
}

type Manager struct {
	cfg    Config
	caCert *x509.Certificate
	caKey  any
	caPEM  []byte
}

type SignedCertificate struct {
	CertificatePEM   string
	CACertificatePEM string
	Fingerprint      string
	SerialNumber     string
	ExpiresAt        time.Time
	Subject          string
}

type CSRIdentity struct {
	CommonName  string
	DNSNames    []string
	IPAddresses []net.IP
}

func New(cfg Config) (*Manager, error) {
	if cfg.Mode == "" {
		cfg.Mode = ModeDisabled
	}
	if cfg.Mode != strings.TrimSpace(cfg.Mode) {
		return nil, errors.New("PKI mode must be exact")
	}
	switch cfg.Mode {
	case ModeDisabled, ModeDevLocalCA, ModeExternalCA:
	default:
		return nil, errors.New("PKI mode is unsupported")
	}
	if cfg.NodeCertTTL <= 0 {
		cfg.NodeCertTTL = 90 * 24 * time.Hour
	}
	m := &Manager{cfg: cfg}
	if cfg.Mode == ModeDisabled {
		return m, nil
	}
	if cfg.CACertFile == "" || cfg.CAKeyFile == "" {
		return nil, errors.New("PKI CA certificate and key files are required when PKI is enabled")
	}
	certFile, err := canonicalPKIMaterialPath(cfg.CACertFile)
	if err != nil {
		return nil, err
	}
	keyFile, err := canonicalPKIMaterialPath(cfg.CAKeyFile)
	if err != nil {
		return nil, err
	}
	cfg.CACertFile = certFile
	cfg.CAKeyFile = keyFile
	m.cfg = cfg
	if cfg.Mode == ModeDevLocalCA && cfg.DevAutoCreate {
		if err := validatePKIMaterialCreatePath(cfg.CACertFile); err != nil {
			return nil, err
		}
		if err := validatePKIMaterialCreatePath(cfg.CAKeyFile); err != nil {
			return nil, err
		}
		if err := ensureDevCA(cfg.CACertFile, cfg.CAKeyFile); err != nil {
			return nil, err
		}
	}
	certPEM, err := readPKIMaterialFile(cfg.CACertFile, false)
	if err != nil {
		return nil, fmt.Errorf("load CA certificate: %w", err)
	}
	keyPEM, err := readPKIMaterialFile(cfg.CAKeyFile, true)
	if err != nil {
		return nil, fmt.Errorf("load CA key: %w", err)
	}
	cert, err := parseCertificatePEM(certPEM)
	if err != nil {
		return nil, err
	}
	if err := validateSigningCA(cert); err != nil {
		return nil, err
	}
	key, err := parsePrivateKeyPEM(keyPEM)
	if err != nil {
		return nil, err
	}
	m.caCert = cert
	m.caKey = key
	m.caPEM = certPEM
	return m, nil
}

func (m *Manager) Enabled() bool {
	return m != nil && m.cfg.Mode != ModeDisabled
}

func (m *Manager) CACertificatePEM() string {
	if m == nil {
		return ""
	}
	return string(m.caPEM)
}

func (m *Manager) SignCSR(csrPEM string, ttl time.Duration) (SignedCertificate, error) {
	if !m.Enabled() {
		return SignedCertificate{}, errors.New("PKI is disabled")
	}
	csr, err := ParseCSRPEM([]byte(csrPEM))
	if err != nil {
		return SignedCertificate{}, err
	}
	if err := csr.CheckSignature(); err != nil {
		return SignedCertificate{}, fmt.Errorf("CSR signature verification failed: %w", err)
	}
	return m.signCSR(csr, ttl)
}

// SignCSRForIdentity signs only a CSR whose subject and SANs exactly match the
// identity already authorized by enrollment or the authenticated node record.
func (m *Manager) SignCSRForIdentity(csrPEM string, ttl time.Duration, identity CSRIdentity) (SignedCertificate, error) {
	if !m.Enabled() {
		return SignedCertificate{}, errors.New("PKI is disabled")
	}
	csr, err := ParseCSRPEM([]byte(csrPEM))
	if err != nil {
		return SignedCertificate{}, err
	}
	if err := csr.CheckSignature(); err != nil {
		return SignedCertificate{}, fmt.Errorf("CSR signature verification failed: %w", err)
	}
	if err := validateCSRIdentity(csr, identity); err != nil {
		return SignedCertificate{}, err
	}
	return m.signCSR(csr, ttl)
}

func (m *Manager) signCSR(csr *x509.CertificateRequest, ttl time.Duration) (SignedCertificate, error) {
	if ttl <= 0 {
		ttl = m.cfg.NodeCertTTL
	}
	now := time.Now().UTC()
	serial, err := newSerial()
	if err != nil {
		return SignedCertificate{}, err
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               csr.Subject,
		DNSNames:              csr.DNSNames,
		IPAddresses:           csr.IPAddresses,
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	if template.Subject.CommonName == "" {
		template.Subject.CommonName = "hexdns-node"
	}
	der, err := x509.CreateCertificate(rand.Reader, template, m.caCert, csr.PublicKey, m.caKey)
	if err != nil {
		return SignedCertificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return SignedCertificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	fingerprint, err := FingerprintPEM(certPEM)
	if err != nil {
		return SignedCertificate{}, err
	}
	return SignedCertificate{
		CertificatePEM:   string(certPEM),
		CACertificatePEM: string(m.caPEM),
		Fingerprint:      fingerprint,
		SerialNumber:     serial.Text(16),
		ExpiresAt:        leaf.NotAfter,
		Subject:          template.Subject.String(),
	}, nil
}

func validateCSRIdentity(csr *x509.CertificateRequest, identity CSRIdentity) error {
	commonName := canonicalDNSName(identity.CommonName)
	csrCommonName := canonicalDNSName(csr.Subject.CommonName)
	if identity.CommonName != commonName || csr.Subject.CommonName != csrCommonName ||
		!validCSRNodeDNSIdentity(commonName) || !validCSRNodeDNSIdentity(csrCommonName) || csrCommonName != commonName {
		return errors.New("CSR common name does not match the authorized node identity")
	}
	commonNameOID := asn1.ObjectIdentifier{2, 5, 4, 3}
	if len(csr.Subject.Names) != 1 || !csr.Subject.Names[0].Type.Equal(commonNameOID) {
		return errors.New("CSR subject contains unauthorized attributes")
	}
	if len(csr.Subject.Country) != 0 || len(csr.Subject.Organization) != 0 || len(csr.Subject.OrganizationalUnit) != 0 ||
		len(csr.Subject.Locality) != 0 || len(csr.Subject.Province) != 0 || len(csr.Subject.StreetAddress) != 0 ||
		len(csr.Subject.PostalCode) != 0 || strings.TrimSpace(csr.Subject.SerialNumber) != "" {
		return errors.New("CSR subject contains unauthorized attributes")
	}
	if len(csr.EmailAddresses) != 0 || len(csr.URIs) != 0 {
		return errors.New("CSR contains unauthorized alternative identities")
	}
	if err := rejectDuplicateCanonicalDNSNames(csr.DNSNames); err != nil {
		return err
	}
	if err := rejectDuplicateCanonicalIPAddresses(csr.IPAddresses); err != nil {
		return err
	}
	if !equalCanonicalDNSNames(csr.DNSNames, identity.DNSNames) {
		return errors.New("CSR DNS names do not match the authorized node identity")
	}
	if !equalCanonicalIPAddresses(csr.IPAddresses, identity.IPAddresses) {
		return errors.New("CSR IP addresses do not match the authorized node identity")
	}
	return nil
}

func canonicalDNSName(value string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
}

func validCSRNodeDNSIdentity(value string) bool {
	value = canonicalDNSName(value)
	if value == "" || len(value) > 253 || strings.ContainsAny(value, "* \t\r\n") {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if (char >= 'a' && char <= 'z') || (char >= '0' && char <= '9') || char == '-' {
				continue
			}
			return false
		}
	}
	return true
}

func rejectDuplicateCanonicalDNSNames(values []string) error {
	seen := map[string]struct{}{}
	for _, value := range values {
		if value != canonicalDNSName(value) {
			return errors.New("CSR DNS names contain an invalid identity")
		}
		value = canonicalDNSName(value)
		if !validCSRNodeDNSIdentity(value) {
			return errors.New("CSR DNS names contain an invalid identity")
		}
		if _, exists := seen[value]; exists {
			return errors.New("CSR DNS names contain duplicate identities")
		}
		seen[value] = struct{}{}
	}
	return nil
}

func rejectDuplicateCanonicalIPAddresses(values []net.IP) error {
	seen := map[string]struct{}{}
	for _, value := range values {
		text := value.String()
		if text == "<nil>" {
			return errors.New("CSR IP addresses contain an empty identity")
		}
		if _, exists := seen[text]; exists {
			return errors.New("CSR IP addresses contain duplicate identities")
		}
		seen[text] = struct{}{}
	}
	return nil
}

func equalCanonicalDNSNames(left []string, right []string) bool {
	canonical := func(values []string) []string {
		out := make([]string, 0, len(values))
		seen := map[string]struct{}{}
		for _, value := range values {
			if value != canonicalDNSName(value) {
				return nil
			}
			value = canonicalDNSName(value)
			if !validCSRNodeDNSIdentity(value) {
				return nil
			}
			if _, exists := seen[value]; exists {
				continue
			}
			seen[value] = struct{}{}
			out = append(out, value)
		}
		sort.Strings(out)
		return out
	}
	return equalStrings(canonical(left), canonical(right))
}

func equalCanonicalIPAddresses(left []net.IP, right []net.IP) bool {
	canonical := func(values []net.IP) []string {
		out := make([]string, 0, len(values))
		seen := map[string]struct{}{}
		for _, value := range values {
			text := value.String()
			if text == "<nil>" {
				continue
			}
			if _, exists := seen[text]; exists {
				continue
			}
			seen[text] = struct{}{}
			out = append(out, text)
		}
		sort.Strings(out)
		return out
	}
	return equalStrings(canonical(left), canonical(right))
}

func equalStrings(left []string, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func ParseCSRPEM(data []byte) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("invalid CSR PEM")
	}
	return x509.ParseCertificateRequest(block.Bytes)
}

func FingerprintPEM(data []byte) (string, error) {
	cert, err := parseCertificatePEM(data)
	if err != nil {
		return "", err
	}
	return FingerprintCertificate(cert), nil
}

func FingerprintCertificate(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

func parseCertificatePEM(data []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("invalid certificate PEM")
	}
	return x509.ParseCertificate(block.Bytes)
}

func validateSigningCA(cert *x509.Certificate) error {
	if cert == nil {
		return errors.New("PKI CA certificate is invalid")
	}
	if !cert.BasicConstraintsValid || !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return errors.New("PKI CA certificate must be a certificate authority with keyCertSign")
	}
	now := time.Now().UTC()
	if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return errors.New("PKI CA certificate is not currently valid")
	}
	return nil
}

func readPKIMaterialFile(path string, private bool) ([]byte, error) {
	cleaned, err := canonicalPKIMaterialPath(path)
	if err != nil {
		return nil, err
	}
	if err := validatePKIMaterialAncestors(filepath.Dir(cleaned)); err != nil {
		return nil, err
	}
	info, err := os.Lstat(cleaned)
	if err != nil {
		return nil, errors.New("PKI material file is unavailable")
	}
	if err := validatePKIMaterialFileInfo(info, private); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(cleaned, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errors.New("PKI material file is unavailable")
	}
	file := os.NewFile(uintptr(fd), "hexdns-manager-pki-material")
	defer file.Close()
	info, err = file.Stat()
	if err != nil {
		return nil, errors.New("PKI material file is unavailable")
	}
	if err := validatePKIMaterialFileInfo(info, private); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(file, maxPKIMaterialFileBytes+1))
	if err != nil || len(data) == 0 || len(data) > maxPKIMaterialFileBytes {
		return nil, errors.New("PKI material file is invalid")
	}
	return data, nil
}

func canonicalPKIMaterialPath(path string) (string, error) {
	rawPath := path
	path = strings.TrimSpace(path)
	if path == "" || rawPath != path || !filepath.IsAbs(path) {
		return "", errors.New("PKI material path must be absolute")
	}
	cleaned := filepath.Clean(path)
	if cleaned != path || filepath.Base(cleaned) == "." || filepath.Dir(cleaned) == string(filepath.Separator) {
		return "", errors.New("PKI material path must be canonical")
	}
	return cleaned, nil
}

func validatePKIMaterialAncestors(path string) error {
	target := filepath.Clean(path)
	for current := target; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("PKI material directory is unavailable")
		}
		if current == target {
			if info.Mode().Perm()&0o022 != 0 {
				return errors.New("PKI material parent must not be group/world writable")
			}
		} else if info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0 {
			return errors.New("PKI material ancestor must not be group/world writable unless sticky")
		}
		parent := filepath.Dir(current)
		if parent == current {
			return nil
		}
	}
}

func validatePKIMaterialCreatePath(path string) error {
	target := filepath.Dir(path)
	for current := target; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil {
			if os.IsNotExist(err) {
				parent := filepath.Dir(current)
				if parent == current {
					return errors.New("PKI material directory is unavailable")
				}
				continue
			}
			return errors.New("PKI material directory is unavailable")
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("PKI material directory is unavailable")
		}
		if current == target {
			if info.Mode().Perm()&0o022 != 0 {
				return errors.New("PKI material parent must not be group/world writable")
			}
		} else if info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0 {
			return errors.New("PKI material ancestor must not be group/world writable unless sticky")
		}
		parent := filepath.Dir(current)
		if parent == current {
			return nil
		}
	}
}

func validatePKIMaterialFileInfo(info os.FileInfo, private bool) error {
	if info == nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxPKIMaterialFileBytes {
		return errors.New("PKI material file is invalid")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return errors.New("PKI material file must not be group/world writable")
	}
	if private {
		if info.Mode().Perm()&0o077 != 0 {
			return errors.New("PKI private key must not be group/world accessible")
		}
		if !ownedByCurrentUser(info) {
			return errors.New("PKI private key must be owned by the Manager user")
		}
	}
	return nil
}

func ownedByCurrentUser(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid())
}

func parsePrivateKeyPEM(data []byte) (any, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("invalid private key PEM")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	return nil, errors.New("unsupported private key PEM")
}

func ensureDevCA(certFile string, keyFile string) error {
	if _, certErr := os.Stat(certFile); certErr == nil {
		if _, keyErr := os.Stat(keyFile); keyErr == nil {
			return nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(certFile), 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(keyFile), 0o700); err != nil {
		return err
	}
	if err := validatePKIMaterialAncestors(filepath.Dir(certFile)); err != nil {
		return err
	}
	if err := validatePKIMaterialAncestors(filepath.Dir(keyFile)); err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := newSerial()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "HexDNS Airgap Dev Local CA"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certFile, certPEM, 0o644); err != nil {
		return err
	}
	return os.WriteFile(keyFile, keyPEM, 0o600)
}

func newSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}
