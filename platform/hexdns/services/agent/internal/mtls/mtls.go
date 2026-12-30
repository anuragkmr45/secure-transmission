package mtls

import (
	"bytes"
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
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

type ConfigPaths struct {
	CAFile   string
	CertFile string
	KeyFile  string
	// BundleFile is the legacy/default fallback identity file. It contains the
	// node certificate followed by the Manager CA chain. Empty keeps direct-file
	// compatibility for explicitly configured or legacy deployments.
	BundleFile string
	// BundleDir and BundlePointerFile form the default generation-pointer
	// activation protocol. The pointer names one immutable certificate+CA
	// generation under BundleDir; empty keeps the direct atomic bundle path.
	BundleDir         string
	BundlePointerFile string
}

type CertificateInfo struct {
	Subject     string `json:"subject"`
	Fingerprint string `json:"fingerprint"`
	NotBefore   string `json:"notBefore"`
	NotAfter    string `json:"notAfter"`
}

const rotationJournalVersion = 1
const maxPrivateKeyFileBytes = 16 * 1024
const maxCertificateMaterialFileBytes = 256 * 1024
const maxCertificatePointerFileBytes = 256
const maxRotationJournalFileBytes = 2 * maxCertificateMaterialFileBytes

type rotationJournal struct {
	Version               int    `json:"version"`
	CAFile                string `json:"caFile"`
	CertFile              string `json:"certFile"`
	BundleFile            string `json:"bundleFile,omitempty"`
	BundleDir             string `json:"bundleDir,omitempty"`
	BundlePointerFile     string `json:"bundlePointerFile,omitempty"`
	ReplaceCA             bool   `json:"replaceCA"`
	ReplaceKey            bool   `json:"replaceKey"`
	PreviousCAExists      bool   `json:"previousCAExists"`
	PreviousCA            []byte `json:"previousCA,omitempty"`
	PreviousKey           []byte `json:"previousKey,omitempty"`
	PreviousKeyExists     bool   `json:"previousKeyExists"`
	PreviousCert          []byte `json:"previousCert,omitempty"`
	PreviousCertExists    bool   `json:"previousCertExists"`
	PreviousBundle        []byte `json:"previousBundle,omitempty"`
	PreviousBundleExists  bool   `json:"previousBundleExists"`
	PreviousPointer       []byte `json:"previousPointer,omitempty"`
	PreviousPointerExists bool   `json:"previousPointerExists"`
}

func ClientTLSConfig(paths ConfigPaths) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	var caData []byte
	if strings.TrimSpace(paths.CAFile) != "" || strings.TrimSpace(paths.BundleFile) != "" || strings.TrimSpace(paths.BundlePointerFile) != "" {
		data, err := caCertificateData(paths)
		if err != nil {
			return nil, err
		}
		if len(bytes.TrimSpace(data)) > 0 {
			pool := x509.NewCertPool()
			if err := validateCertificatePEMChain(data, "manager CA"); err != nil {
				return nil, err
			}
			if err := validateOperationalCertificateChainValidity(data, "manager CA"); err != nil {
				return nil, err
			}
			if err := validateCertificateAuthorityChain(data, "manager CA"); err != nil {
				return nil, err
			}
			if !pool.AppendCertsFromPEM(data) {
				return nil, errors.New("could not parse manager CA certificate")
			}
			cfg.RootCAs = pool
			caData = data
		}
	}
	hasCert := strings.TrimSpace(paths.CertFile) != ""
	hasKey := strings.TrimSpace(paths.KeyFile) != ""
	if hasCert != hasKey {
		return nil, errors.New("both client certificate and private key paths are required")
	}
	if hasCert {
		certPEM, err := certificateData(paths)
		if err != nil {
			return nil, err
		}
		keyPEM, err := readPrivateKeyFile(paths.KeyFile)
		if err != nil {
			return nil, err
		}
		if err := validateCertificatePEMChain(certPEM, "node"); err != nil {
			return nil, err
		}
		if err := validateOperationalCertificateValidity(certPEM, "node"); err != nil {
			return nil, err
		}
		if err := validateNodeClientCertificateProfile(certPEM); err != nil {
			return nil, err
		}
		if len(bytes.TrimSpace(caData)) > 0 {
			if err := validateClientCertificateTrustedByCA(certPEM, caData); err != nil {
				return nil, err
			}
		}
		if _, err := parsePrivateKeyPEM(keyPEM); err != nil {
			return nil, err
		}
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}

// ClientTLSConfigRequired builds an operational mTLS configuration from an
// explicitly provisioned Manager trust anchor and node identity. It never falls
// back to system roots or a bearer-only client when material is absent.
func ClientTLSConfigRequired(paths ConfigPaths) (*tls.Config, error) {
	if strings.TrimSpace(paths.CAFile) == "" {
		return nil, errors.New("manager CA certificate path is required for mTLS")
	}
	if strings.TrimSpace(paths.CertFile) == "" || strings.TrimSpace(paths.KeyFile) == "" {
		return nil, errors.New("node certificate and private key paths are required for mTLS")
	}
	return ClientTLSConfig(paths)
}

func activeBundlePath(paths ConfigPaths) (string, error) {
	pointerFile, hasPointer, err := canonicalOptionalMaterialFilePath(paths.BundlePointerFile, "certificate generation pointer")
	if err != nil {
		return "", err
	}
	if !hasPointer {
		bundleFile, hasBundle, err := canonicalOptionalMaterialFilePath(paths.BundleFile, "certificate bundle")
		if err != nil {
			return "", err
		}
		if !hasBundle {
			return "", nil
		}
		if err := validateDirectoryAncestors(filepath.Dir(bundleFile)); err != nil {
			return "", fmt.Errorf("validate certificate bundle directory: %w", err)
		}
		info, err := os.Lstat(bundleFile)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return "", nil
			}
			return "", err
		}
		if err := validateCertificateControlFileInfo(info, "certificate bundle"); err != nil {
			return "", err
		}
		return bundleFile, nil
	}

	if err := validateDirectoryAncestors(filepath.Dir(pointerFile)); err != nil {
		return "", fmt.Errorf("validate certificate pointer directory: %w", err)
	}

	pointerInfo, err := os.Lstat(pointerFile)
	if errors.Is(err, os.ErrNotExist) {
		// A missing pointer is the pre-pointer compatibility state. Keep the
		// old bundle readable while a first generation is being staged.
		bundleFile, hasBundle, pathErr := canonicalOptionalMaterialFilePath(paths.BundleFile, "certificate bundle")
		if pathErr != nil {
			return "", pathErr
		}
		if !hasBundle {
			return "", nil
		}
		if err := validateDirectoryAncestors(filepath.Dir(bundleFile)); err != nil {
			return "", fmt.Errorf("validate certificate bundle directory: %w", err)
		}
		info, statErr := os.Lstat(bundleFile)
		if statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				return "", nil
			}
			return "", statErr
		}
		if err := validateCertificateControlFileInfo(info, "certificate bundle"); err != nil {
			return "", err
		}
		return bundleFile, nil
	}
	if err != nil {
		return "", err
	}
	if err := validateCertificatePointerFileInfo(pointerInfo); err != nil {
		return "", err
	}
	pointer, err := readCertificatePointerFile(pointerFile)
	if err != nil {
		return "", err
	}
	name, err := parseCertificateGenerationPointer(pointer)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(paths.BundleDir) == "" {
		return "", errors.New("certificate generation directory is not configured")
	}
	bundleDir, err := canonicalMaterialDirPath(paths.BundleDir, "certificate generation directory")
	if err != nil {
		return "", err
	}
	if err := validateDirectoryAncestors(bundleDir); err != nil {
		return "", fmt.Errorf("validate certificate generation directory: %w", err)
	}
	target := filepath.Join(bundleDir, name)
	relative, err := filepath.Rel(bundleDir, target)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", errors.New("certificate generation pointer escapes its directory")
	}
	targetInfo, err := os.Lstat(target)
	if err != nil {
		return "", err
	}
	if err := validateCertificateControlFileInfo(targetInfo, "certificate generation"); err != nil {
		return "", err
	}
	return target, nil
}

func parseCertificateGenerationPointer(pointer []byte) (string, error) {
	value := string(pointer)
	if strings.HasSuffix(value, "\n") {
		value = strings.TrimSuffix(value, "\n")
	}
	if value == "" ||
		!utf8.ValidString(value) ||
		strings.ContainsRune(value, utf8.RuneError) ||
		strings.ContainsFunc(value, unicode.IsControl) ||
		value != filepath.Base(value) ||
		strings.ContainsAny(value, " \t\r\n/\\") ||
		len(value) > 128 {
		return "", errors.New("certificate generation pointer is invalid")
	}
	return value, nil
}

// ActiveBundlePath returns the validated current generation path, or an empty
// path when no bundle has been provisioned yet.
func ActiveBundlePath(paths ConfigPaths) (string, error) {
	return activeBundlePath(paths)
}

// CertificatePath returns the active node certificate path, preferring the
// validated generation pointer, then the legacy bundle/direct certificate.
func CertificatePath(paths ConfigPaths) (string, error) {
	if path, err := activeBundlePath(paths); err != nil {
		return "", err
	} else if path != "" {
		return path, nil
	}
	if _, err := canonicalMaterialFilePath(paths.CertFile, "node certificate"); err != nil {
		return "", err
	}
	return paths.CertFile, nil
}

// ReadCertificateMaterial returns the active node certificate and Manager CA
// bytes. Generation-bundled material is split at the first PEM certificate;
// direct files remain supported for migration and explicitly configured
// deployments.
func ReadCertificateMaterial(paths ConfigPaths) ([]byte, []byte, error) {
	if path, err := activeBundlePath(paths); err == nil && path != "" {
		if data, err := readCertificateMaterialFile(path); err == nil {
			block, rest := pem.Decode(data)
			if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) == 0 {
				return nil, nil, errors.New("invalid certificate bundle")
			}
			certPEM := pem.EncodeToMemory(block)
			if err := validateSingleCertificatePEM(certPEM, "node"); err != nil {
				return nil, nil, err
			}
			if err := validateCertificatePEMChain(rest, "manager CA"); err != nil {
				return nil, nil, err
			}
			return certPEM, rest, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, nil, err
		}
	} else if err != nil {
		return nil, nil, err
	}
	if err := validateDirectoryAncestors(filepath.Dir(paths.CertFile)); err != nil {
		return nil, nil, fmt.Errorf("validate node certificate directory: %w", err)
	}
	if err := validateDirectoryAncestors(filepath.Dir(paths.CAFile)); err != nil {
		return nil, nil, fmt.Errorf("validate Manager CA directory: %w", err)
	}
	certData, err := readCertificateMaterialFile(paths.CertFile)
	if err != nil {
		return nil, nil, err
	}
	caData, err := readCertificateMaterialFile(paths.CAFile)
	if err != nil {
		return nil, nil, err
	}
	if err := validateCertificatePEMChain(certData, "node"); err != nil {
		return nil, nil, err
	}
	if err := validateCertificatePEMChain(caData, "manager CA"); err != nil {
		return nil, nil, err
	}
	return certData, caData, nil
}

func certificateData(paths ConfigPaths) ([]byte, error) {
	if path, err := activeBundlePath(paths); err == nil && path != "" {
		if data, err := readCertificateMaterialFile(path); err == nil {
			block, _ := pem.Decode(data)
			if block == nil || block.Type != "CERTIFICATE" {
				return nil, errors.New("invalid certificate bundle")
			}
			return pem.EncodeToMemory(block), nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if err := validateDirectoryAncestors(filepath.Dir(paths.CertFile)); err != nil {
		return nil, fmt.Errorf("validate node certificate directory: %w", err)
	}
	return readCertificateMaterialFile(paths.CertFile)
}

func caCertificateData(paths ConfigPaths) ([]byte, error) {
	if path, err := activeBundlePath(paths); err == nil && path != "" {
		if data, err := readCertificateMaterialFile(path); err == nil {
			_, rest := pem.Decode(data)
			if len(bytes.TrimSpace(rest)) == 0 {
				return nil, errors.New("certificate bundle does not contain a Manager CA")
			}
			return rest, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if strings.TrimSpace(paths.CAFile) == "" {
		return nil, nil
	}
	if err := validateDirectoryAncestors(filepath.Dir(paths.CAFile)); err != nil {
		return nil, fmt.Errorf("validate Manager CA directory: %w", err)
	}
	return readCertificateMaterialFile(paths.CAFile)
}

func DefaultCertPaths(stateDir string) ConfigPaths {
	certDir := filepath.Join(stateDir, "certs")
	return ConfigPaths{
		CAFile:            filepath.Join(certDir, "manager-ca.pem"),
		CertFile:          filepath.Join(certDir, "node-cert.pem"),
		KeyFile:           filepath.Join(certDir, "node-key.pem"),
		BundleFile:        filepath.Join(certDir, "node-identity.pem"),
		BundleDir:         filepath.Join(certDir, "node-identity-generations"),
		BundlePointerFile: filepath.Join(certDir, "node-identity.current"),
	}
}

func EnsureKeyAndCSR(paths ConfigPaths, commonName string, dnsNames []string, ips []net.IP) (string, error) {
	if err := validateCertificateRequestIdentity(commonName, dnsNames, ips); err != nil {
		return "", err
	}
	key, err := loadOrCreatePrivateKey(paths.KeyFile)
	if err != nil {
		return "", err
	}
	return certificateRequest(key, commonName, dnsNames, ips)
}

// GenerateKeyAndCSR creates a replacement ECDSA identity without touching the
// active private-key file. Callers can submit the CSR and commit the returned
// key together with the issued certificate through StoreCertificatesWithKey.
// Keeping the key in memory until the Manager has issued a matching
// certificate prevents a failed renewal from breaking the currently usable
// identity.
func GenerateKeyAndCSR(commonName string, dnsNames []string, ips []net.IP) (string, []byte, error) {
	if err := validateCertificateRequestIdentity(commonName, dnsNames, ips); err != nil {
		return "", nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", nil, err
	}
	csrPEM, err := certificateRequest(key, commonName, dnsNames, ips)
	if err != nil {
		return "", nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", nil, err
	}
	return csrPEM, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
}

func certificateRequest(key *ecdsa.PrivateKey, commonName string, dnsNames []string, ips []net.IP) (string, error) {
	if err := validateCertificateRequestIdentity(commonName, dnsNames, ips); err != nil {
		return "", err
	}
	template := &x509.CertificateRequest{
		Subject:     pkix.Name{CommonName: canonicalCertificateRequestDNSIdentity(commonName)},
		DNSNames:    canonicalCertificateRequestDNSIdentities(dnsNames),
		IPAddresses: ips,
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

func validateCertificateRequestIdentity(commonName string, dnsNames []string, ips []net.IP) error {
	if commonName != strings.TrimSpace(commonName) || !validCertificateRequestDNSIdentity(commonName) {
		return errors.New("node CSR common name is invalid")
	}
	expectedDNSName := canonicalCertificateRequestDNSIdentity(commonName)
	if len(dnsNames) != 1 {
		return errors.New("node CSR requires exactly one DNS identity")
	}
	seenDNS := map[string]struct{}{}
	for _, dnsName := range dnsNames {
		if dnsName != strings.TrimSpace(dnsName) || !validCertificateRequestDNSIdentity(dnsName) {
			return errors.New("node CSR DNS identity is invalid")
		}
		canonicalName := canonicalCertificateRequestDNSIdentity(dnsName)
		if canonicalName != expectedDNSName {
			return errors.New("node CSR DNS identity must match the common name")
		}
		if _, exists := seenDNS[canonicalName]; exists {
			return errors.New("node CSR DNS identities contain duplicates")
		}
		seenDNS[canonicalName] = struct{}{}
	}
	if len(ips) != 0 {
		return errors.New("node CSR IP identities are not allowed")
	}
	return nil
}

func canonicalCertificateRequestDNSIdentity(value string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
}

func canonicalCertificateRequestDNSIdentities(values []string) []string {
	out := make([]string, len(values))
	for index, value := range values {
		out[index] = canonicalCertificateRequestDNSIdentity(value)
	}
	return out
}

func validCertificateRequestDNSIdentity(value string) bool {
	value = canonicalCertificateRequestDNSIdentity(value)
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

func StoreCertificates(paths ConfigPaths, nodeCertPEM string, caCertPEM string) error {
	return storeCertificates(paths, nodeCertPEM, caCertPEM, nil)
}

// StoreCertificatesWithKey atomically activates a newly issued certificate
// and its matching replacement private key. An empty keyPEM preserves the
// existing key and is equivalent to StoreCertificates.
func StoreCertificatesWithKey(paths ConfigPaths, nodeCertPEM string, caCertPEM string, keyPEM []byte) error {
	return storeCertificates(paths, nodeCertPEM, caCertPEM, keyPEM)
}

// ValidateNodeCertificateIdentity verifies that a Manager-issued node
// certificate is bound only to the expected Agent DNS identity.
func ValidateNodeCertificateIdentity(nodeCertPEM string, hostname string) error {
	if strings.TrimSpace(nodeCertPEM) == "" {
		return errors.New("node certificate is required")
	}
	if hostname != strings.TrimSpace(hostname) || !validCertificateRequestDNSIdentity(hostname) {
		return errors.New("configured node hostname is invalid")
	}
	if err := validateSingleCertificatePEM([]byte(nodeCertPEM), "node"); err != nil {
		return err
	}
	cert, err := parseCertificatePEM([]byte(nodeCertPEM))
	if err != nil {
		return err
	}
	expected := canonicalCertificateRequestDNSIdentity(hostname)
	if cert.Subject.CommonName != strings.TrimSpace(cert.Subject.CommonName) ||
		!validCertificateRequestDNSIdentity(cert.Subject.CommonName) ||
		canonicalCertificateRequestDNSIdentity(cert.Subject.CommonName) != expected {
		return errors.New("node certificate common name does not match configured hostname")
	}
	if len(cert.DNSNames) != 1 ||
		cert.DNSNames[0] != strings.TrimSpace(cert.DNSNames[0]) ||
		!validCertificateRequestDNSIdentity(cert.DNSNames[0]) ||
		canonicalCertificateRequestDNSIdentity(cert.DNSNames[0]) != expected {
		return errors.New("node certificate DNS identity does not match configured hostname")
	}
	if len(cert.IPAddresses) != 0 {
		return errors.New("node certificate contains unauthorized IP identities")
	}
	return nil
}

func CertificateInfoFromPEM(nodeCertPEM string) (CertificateInfo, error) {
	cert, err := parseCertificatePEM([]byte(nodeCertPEM))
	if err != nil {
		return CertificateInfo{}, err
	}
	return CertificateInfo{
		Subject:     cert.Subject.String(),
		Fingerprint: Fingerprint(cert),
		NotBefore:   cert.NotBefore.UTC().Format(time.RFC3339Nano),
		NotAfter:    cert.NotAfter.UTC().Format(time.RFC3339Nano),
	}, nil
}

func storeCertificates(paths ConfigPaths, nodeCertPEM string, caCertPEM string, replacementKeyPEM []byte) error {
	if strings.TrimSpace(nodeCertPEM) == "" {
		return errors.New("node certificate is required")
	}
	if strings.TrimSpace(paths.CertFile) == "" || strings.TrimSpace(paths.KeyFile) == "" {
		return errors.New("node certificate and private key paths are required")
	}
	if err := validateConfiguredCertificateWritePaths(paths); err != nil {
		return err
	}
	keyPEM := replacementKeyPEM
	replaceKey := len(keyPEM) > 0
	if !replaceKey {
		var err error
		keyPEM, err = readPrivateKeyFile(paths.KeyFile)
		if err != nil {
			return fmt.Errorf("read local node private key: %w", err)
		}
	}
	if err := validateSingleCertificatePEM([]byte(nodeCertPEM), "node"); err != nil {
		return err
	}
	if _, err := parsePrivateKeyPEM(keyPEM); err != nil {
		return err
	}
	if _, err := tls.X509KeyPair([]byte(nodeCertPEM), keyPEM); err != nil {
		return errors.New("node certificate does not match the local private key")
	}
	leaf, err := parseCertificatePEM([]byte(nodeCertPEM))
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return errors.New("node certificate is not currently valid")
	}
	if err := validateNodeClientCertificateProfile([]byte(nodeCertPEM)); err != nil {
		return err
	}

	caData := []byte(caCertPEM)
	replaceCA := strings.TrimSpace(caCertPEM) != ""
	if !replaceCA {
		if bundlePath, bundleErr := activeBundlePath(paths); bundleErr != nil {
			return fmt.Errorf("inspect existing certificate bundle: %w", bundleErr)
		} else if bundlePath != "" {
			_, caData, err = ReadCertificateMaterial(paths)
			if err != nil {
				return fmt.Errorf("read existing Manager CA certificate from bundle: %w", err)
			}
		} else {
			if strings.TrimSpace(paths.CAFile) == "" {
				return errors.New("manager CA certificate is required")
			}
			caData, err = readCertificateMaterialFile(paths.CAFile)
			if err != nil {
				return fmt.Errorf("read existing Manager CA certificate: %w", err)
			}
		}
	}
	roots := x509.NewCertPool()
	if err := validateCertificatePEMChain(caData, "manager CA"); err != nil {
		return err
	}
	if err := validateOperationalCertificateChainValidity(caData, "manager CA"); err != nil {
		return err
	}
	if err := validateCertificateAuthorityChain(caData, "manager CA"); err != nil {
		return err
	}
	if !roots.AppendCertsFromPEM(caData) {
		return errors.New("invalid Manager CA certificate")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return errors.New("node certificate is not trusted by the configured Manager CA")
	}

	previousBundle := []byte(nil)
	previousBundleExists := false
	if bundlePath, pathErr := activeBundlePath(paths); pathErr != nil {
		return fmt.Errorf("inspect existing certificate bundle: %w", pathErr)
	} else if bundlePath != "" {
		previousBundle, err = readCertificateMaterialFile(bundlePath)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read existing certificate bundle: %w", err)
		}
		previousBundleExists = err == nil
	}
	previousPointer := []byte(nil)
	var pointerErr error
	if strings.TrimSpace(paths.BundlePointerFile) != "" {
		previousPointer, pointerErr = readCertificatePointerFile(paths.BundlePointerFile)
		if pointerErr != nil && !errors.Is(pointerErr, os.ErrNotExist) {
			return fmt.Errorf("read existing certificate generation pointer: %w", pointerErr)
		}
		if errors.Is(pointerErr, os.ErrNotExist) {
			previousPointer = nil
		}
	}
	previousCert, previousCertExists, certErr := readCertificateMaterialForJournal(paths.CertFile)
	if certErr != nil {
		return fmt.Errorf("read existing node certificate: %w", certErr)
	}
	previousCA, previousCAExists, caErr := readCertificateMaterialForJournal(paths.CAFile)
	if caErr != nil {
		return fmt.Errorf("read existing Manager CA certificate: %w", caErr)
	}
	previousKey, keyErr := readPrivateKeyFile(paths.KeyFile)
	if keyErr != nil && !errors.Is(keyErr, os.ErrNotExist) {
		return fmt.Errorf("read existing node private key: %w", keyErr)
	}
	journal := rotationJournal{
		Version:               rotationJournalVersion,
		CAFile:                paths.CAFile,
		CertFile:              paths.CertFile,
		BundleFile:            paths.BundleFile,
		ReplaceCA:             replaceCA,
		ReplaceKey:            replaceKey,
		PreviousCAExists:      previousCAExists,
		PreviousCA:            previousCA,
		PreviousKey:           previousKey,
		PreviousKeyExists:     keyErr == nil,
		PreviousCert:          previousCert,
		PreviousCertExists:    previousCertExists,
		PreviousBundle:        previousBundle,
		PreviousBundleExists:  previousBundleExists,
		PreviousPointer:       previousPointer,
		PreviousPointerExists: pointerErr == nil && strings.TrimSpace(paths.BundlePointerFile) != "",
		BundleDir:             paths.BundleDir,
		BundlePointerFile:     paths.BundlePointerFile,
	}
	if err := writeRotationJournal(paths, journal); err != nil {
		return fmt.Errorf("prepare certificate rotation: %w", err)
	}
	rollback := func(cause error) error {
		if _, recoverErr := RecoverPendingRotation(paths); recoverErr != nil {
			return errors.Join(cause, fmt.Errorf("restore previous certificate set: %w", recoverErr))
		}
		return cause
	}

	// Validate the complete replacement set before touching active paths. The
	// default bundle uses an immutable generation plus an atomic pointer; direct
	// bundle and split-file paths retain compatibility behavior.
	if strings.TrimSpace(paths.BundlePointerFile) != "" {
		bundle := append(append([]byte{}, []byte(nodeCertPEM)...), caData...)
		generationPath, err := newBundleGenerationPath(paths)
		if err != nil {
			return rollback(err)
		}
		if err := atomicWriteFile(generationPath, bundle, 0o600); err != nil {
			return rollback(fmt.Errorf("store certificate generation: %w", err))
		}
		if replaceKey {
			if err := atomicWriteFile(paths.KeyFile, keyPEM, 0o600); err != nil {
				return rollback(fmt.Errorf("store replacement node private key: %w", err))
			}
		}
		if err := atomicWriteFile(paths.BundlePointerFile, []byte(filepath.Base(generationPath)+"\n"), 0o600); err != nil {
			return rollback(fmt.Errorf("activate certificate generation: %w", err))
		}
		if err := removeRotationJournal(paths); err != nil {
			return rollback(fmt.Errorf("finalize certificate generation activation: %w", err))
		}
		return nil
	}
	if strings.TrimSpace(paths.BundleFile) != "" {
		bundle := append(append([]byte{}, []byte(nodeCertPEM)...), caData...)
		if err := atomicWriteFile(paths.BundleFile, bundle, 0o600); err != nil {
			return rollback(fmt.Errorf("store certificate bundle: %w", err))
		}
		if replaceKey {
			if err := atomicWriteFile(paths.KeyFile, keyPEM, 0o600); err != nil {
				return rollback(fmt.Errorf("store replacement node private key: %w", err))
			}
		}
		if err := removeRotationJournal(paths); err != nil {
			return rollback(fmt.Errorf("finalize certificate rotation: %w", err))
		}
		return nil
	}
	if replaceCA {
		if strings.TrimSpace(paths.CAFile) == "" {
			return rollback(errors.New("manager CA certificate path is required"))
		}
		if err := atomicWriteFile(paths.CAFile, caData, 0o644); err != nil {
			return rollback(fmt.Errorf("store Manager CA certificate: %w", err))
		}
	}
	if replaceKey {
		if err := atomicWriteFile(paths.KeyFile, keyPEM, 0o600); err != nil {
			return rollback(fmt.Errorf("store replacement node private key: %w", err))
		}
	}
	if err := atomicWriteFile(paths.CertFile, []byte(nodeCertPEM), 0o600); err != nil {
		return rollback(fmt.Errorf("store node certificate: %w", err))
	}
	if err := removeRotationJournal(paths); err != nil {
		return rollback(fmt.Errorf("finalize certificate rotation: %w", err))
	}
	return nil
}

// RecoverPendingRotation restores the previous complete certificate set when
// a process stopped after writing the rotation journal but before removing it.
// It returns true when a journal was found and recovered.
func RecoverPendingRotation(paths ConfigPaths) (bool, error) {
	journalPath, err := canonicalRotationJournalPath(paths)
	if err != nil {
		return false, err
	}
	if err := validateDirectoryAncestors(filepath.Dir(journalPath)); err != nil {
		return false, fmt.Errorf("validate certificate rotation journal directory: %w", err)
	}
	info, err := os.Lstat(journalPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect certificate rotation journal: %w", err)
	}
	if err := validateRotationJournalFileInfo(info); err != nil {
		return false, err
	}
	data, err := readValidatedMaterialFileNoFollow(journalPath, maxRotationJournalFileBytes, validateRotationJournalFileInfo, errors.New("certificate rotation journal size is invalid"))
	if err != nil {
		return false, fmt.Errorf("read certificate rotation journal: %w", err)
	}
	journal, err := decodeRotationJournal(data)
	if err != nil {
		return false, fmt.Errorf("parse certificate rotation journal: %w", err)
	}
	bundleMatches := journal.BundleFile == paths.BundleFile || (journal.BundleFile == "" && strings.TrimSpace(paths.BundleFile) != "")
	directoryMatches := journal.BundleDir == paths.BundleDir || (journal.BundleDir == "" && strings.TrimSpace(paths.BundleDir) != "")
	pointerMatches := journal.BundlePointerFile == paths.BundlePointerFile || (journal.BundlePointerFile == "" && strings.TrimSpace(paths.BundlePointerFile) != "")
	if journal.Version != rotationJournalVersion || journal.CAFile != paths.CAFile || journal.CertFile != paths.CertFile || !bundleMatches || !directoryMatches || !pointerMatches {
		return false, errors.New("certificate rotation journal does not match configured paths")
	}
	if strings.TrimSpace(journal.BundlePointerFile) != "" {
		if journal.PreviousPointerExists {
			if _, err := parseCertificateGenerationPointer(journal.PreviousPointer); err != nil {
				return false, fmt.Errorf("validate previous certificate generation pointer: %w", err)
			}
			if err := atomicWriteFile(paths.BundlePointerFile, journal.PreviousPointer, 0o600); err != nil {
				return false, fmt.Errorf("restore previous certificate generation pointer: %w", err)
			}
		} else if err := removeFileIfPresent(paths.BundlePointerFile); err != nil {
			return false, fmt.Errorf("remove incomplete certificate generation pointer: %w", err)
		}
		if err := restorePreviousKey(paths, journal); err != nil {
			return false, err
		}
		if err := removeRotationJournal(paths); err != nil {
			return false, fmt.Errorf("remove recovered certificate rotation journal: %w", err)
		}
		return true, nil
	}
	if strings.TrimSpace(journal.BundleFile) != "" {
		if journal.PreviousBundleExists {
			if err := atomicWriteFile(paths.BundleFile, journal.PreviousBundle, 0o600); err != nil {
				return false, fmt.Errorf("restore previous certificate bundle: %w", err)
			}
		} else if err := removeFileIfPresent(paths.BundleFile); err != nil {
			return false, fmt.Errorf("remove incomplete certificate bundle: %w", err)
		}
		if err := restorePreviousKey(paths, journal); err != nil {
			return false, err
		}
		if err := removeRotationJournal(paths); err != nil {
			return false, fmt.Errorf("remove recovered certificate rotation journal: %w", err)
		}
		return true, nil
	}
	if journal.PreviousCertExists {
		if err := atomicWriteFile(paths.CertFile, journal.PreviousCert, 0o600); err != nil {
			return false, fmt.Errorf("restore previous node certificate: %w", err)
		}
	} else if err := removeFileIfPresent(paths.CertFile); err != nil {
		return false, fmt.Errorf("remove incomplete node certificate: %w", err)
	}
	if journal.ReplaceCA {
		if journal.PreviousCAExists {
			if err := atomicWriteFile(paths.CAFile, journal.PreviousCA, 0o644); err != nil {
				return false, fmt.Errorf("restore previous Manager CA certificate: %w", err)
			}
		} else if err := removeFileIfPresent(paths.CAFile); err != nil {
			return false, fmt.Errorf("remove incomplete Manager CA certificate: %w", err)
		}
	}
	if err := restorePreviousKey(paths, journal); err != nil {
		return false, err
	}
	if err := removeRotationJournal(paths); err != nil {
		return false, fmt.Errorf("remove recovered certificate rotation journal: %w", err)
	}
	return true, nil
}

func decodeRotationJournal(data []byte) (rotationJournal, error) {
	if err := rejectDuplicateJSONFields(data); err != nil {
		return rotationJournal{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var journal rotationJournal
	if err := decoder.Decode(&journal); err != nil {
		return rotationJournal{}, err
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return rotationJournal{}, errors.New("rotation journal contains trailing data")
	}
	return journal, nil
}

func rejectDuplicateJSONFields(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	return rejectDuplicateJSONValue(decoder)
}

func rejectDuplicateJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := map[string]struct{}{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("rotation journal object key is invalid")
			}
			canonicalKey := strings.ToLower(key)
			if _, exists := seen[canonicalKey]; exists {
				return errors.New("rotation journal contains duplicate fields")
			}
			seen[canonicalKey] = struct{}{}
			if err := rejectDuplicateJSONValue(decoder); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return errors.New("rotation journal object is invalid")
		}
	case '[':
		for decoder.More() {
			if err := rejectDuplicateJSONValue(decoder); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return errors.New("rotation journal array is invalid")
		}
	default:
		return errors.New("rotation journal is invalid")
	}
	return nil
}

func restorePreviousKey(paths ConfigPaths, journal rotationJournal) error {
	if !journal.ReplaceKey {
		return nil
	}
	if journal.PreviousKeyExists {
		if err := atomicWriteFile(paths.KeyFile, journal.PreviousKey, 0o600); err != nil {
			return fmt.Errorf("restore previous node private key: %w", err)
		}
		return nil
	}
	if err := removeFileIfPresent(paths.KeyFile); err != nil {
		return fmt.Errorf("remove incomplete node private key: %w", err)
	}
	return nil
}

func rotationJournalPath(paths ConfigPaths) string {
	if strings.TrimSpace(paths.BundleFile) != "" {
		return filepath.Join(filepath.Dir(paths.BundleFile), ".certificate-rotation.json")
	}
	return filepath.Join(filepath.Dir(paths.CertFile), ".certificate-rotation.json")
}

func canonicalRotationJournalPath(paths ConfigPaths) (string, error) {
	bundleFile, hasBundle, err := canonicalOptionalMaterialFilePath(paths.BundleFile, "certificate bundle")
	if err != nil {
		return "", err
	}
	if hasBundle {
		return filepath.Join(filepath.Dir(bundleFile), ".certificate-rotation.json"), nil
	}
	certFile, err := canonicalMaterialFilePath(paths.CertFile, "node certificate")
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(certFile), ".certificate-rotation.json"), nil
}

func newBundleGenerationPath(paths ConfigPaths) (string, error) {
	if strings.TrimSpace(paths.BundleDir) == "" {
		return "", errors.New("certificate generation directory is required")
	}
	bundleDir, err := canonicalMaterialDirPath(paths.BundleDir, "certificate generation directory")
	if err != nil {
		return "", err
	}
	if err := validateDirectoryAncestors(bundleDir); err != nil {
		return "", fmt.Errorf("validate certificate generation directory: %w", err)
	}
	if err := os.MkdirAll(bundleDir, 0o700); err != nil {
		return "", fmt.Errorf("create certificate generation directory: %w", err)
	}
	if err := validateDirectoryAncestors(bundleDir); err != nil {
		return "", fmt.Errorf("revalidate certificate generation directory: %w", err)
	}
	base := time.Now().UTC().UnixNano()
	for suffix := 0; suffix < 16; suffix++ {
		name := fmt.Sprintf("identity-%d-%d.pem", base, suffix)
		path := filepath.Join(bundleDir, name)
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			return path, nil
		} else if err != nil {
			return "", fmt.Errorf("inspect certificate generation path: %w", err)
		}
	}
	return "", errors.New("could not allocate a unique certificate generation path")
}

func writeRotationJournal(paths ConfigPaths, journal rotationJournal) error {
	data, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	journalPath, err := canonicalRotationJournalPath(paths)
	if err != nil {
		return err
	}
	return atomicWriteFile(journalPath, data, 0o600)
}

func removeRotationJournal(paths ConfigPaths) error {
	journalPath, err := canonicalRotationJournalPath(paths)
	if err != nil {
		return err
	}
	if err := validateDirectoryAncestors(filepath.Dir(journalPath)); err != nil {
		return fmt.Errorf("validate certificate journal directory: %w", err)
	}
	if err := removeFileIfPresent(journalPath); err != nil {
		return err
	}
	directory, err := os.Open(filepath.Dir(journalPath))
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

func removeFileIfPresent(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	var err error
	path, err = canonicalMaterialFilePath(path, "certificate write")
	if err != nil {
		return err
	}
	directory := filepath.Dir(path)
	if err := validateDirectoryAncestors(directory); err != nil {
		return fmt.Errorf("validate certificate write directory: %w", err)
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	if err := validateDirectoryAncestors(directory); err != nil {
		return fmt.Errorf("revalidate certificate write directory: %w", err)
	}
	temporary, err := os.CreateTemp(directory, ".certificate-*.tmp")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(mode); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return err
	}
	handle, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer handle.Close()
	return handle.Sync()
}

// validateDirectoryAncestors rejects symlinked, non-directory, and unsafe
// writable components before certificate material is read or written. The
// final file may be absent (rotation creates it), but every existing directory
// component must remain inside the configured path boundary.
func validateDirectoryAncestors(path string) error {
	path = filepath.Clean(path)
	materialDirectory := path
	for {
		info, err := os.Lstat(path)
		switch {
		case err == nil:
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("path component %q is a symlink", path)
			}
			if !info.IsDir() {
				return fmt.Errorf("path component %q is not a directory", path)
			}
			if path == materialDirectory && info.Mode().Perm()&0o022 != 0 {
				return fmt.Errorf("path component %q is group/world writable", path)
			}
			if path != materialDirectory && info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0 {
				return fmt.Errorf("path component %q is group/world writable without sticky bit", path)
			}
		case errors.Is(err, os.ErrNotExist):
			// A missing component will be created by the caller; continue
			// upward so an existing symlinked ancestor cannot be bypassed.
		default:
			return err
		}
		parent := filepath.Dir(path)
		if parent == path {
			return nil
		}
		path = parent
	}
}

func validateCertificateControlFileInfo(info os.FileInfo, label string) error {
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", label)
	}
	if info.Size() <= 0 || info.Size() > maxCertificateMaterialFileBytes {
		return fmt.Errorf("%s size is invalid", label)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s must not be group/world writable", label)
	}
	return nil
}

func validateCertificatePointerFileInfo(info os.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("certificate generation pointer is not a regular file")
	}
	if info.Size() <= 0 || info.Size() > maxCertificatePointerFileBytes {
		return errors.New("certificate generation pointer size is invalid")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return errors.New("certificate generation pointer must not be group/world writable")
	}
	return nil
}

func validateRotationJournalFileInfo(info os.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("certificate rotation journal is not a regular file")
	}
	if info.Size() <= 0 || info.Size() > maxRotationJournalFileBytes {
		return errors.New("certificate rotation journal size is invalid")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return errors.New("certificate rotation journal must not be group/world accessible")
	}
	if !ownedByCurrentUser(info) {
		return errors.New("certificate rotation journal must be owned by the Agent user")
	}
	return nil
}

func parseCertificatePEM(data []byte) (*x509.Certificate, error) {
	block, rest := pem.Decode(bytes.TrimSpace(data))
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("invalid node certificate PEM")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, errors.New("invalid node certificate")
	}
	return certificate, nil
}

func validateSingleCertificatePEM(data []byte, label string) error {
	block, rest := pem.Decode(bytes.TrimSpace(data))
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return fmt.Errorf("invalid %s certificate PEM", label)
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return fmt.Errorf("invalid %s certificate", label)
	}
	return nil
}

func validateCertificatePEMChain(data []byte, label string) error {
	remaining := bytes.TrimSpace(data)
	if len(remaining) == 0 {
		return fmt.Errorf("invalid %s certificate PEM", label)
	}
	for len(remaining) > 0 {
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" {
			return fmt.Errorf("invalid %s certificate PEM", label)
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return fmt.Errorf("invalid %s certificate", label)
		}
		remaining = bytes.TrimSpace(rest)
	}
	return nil
}

func validateOperationalCertificateValidity(data []byte, label string) error {
	cert, err := parseCertificatePEM(data)
	if err != nil {
		return err
	}
	return validateCertificateTimeWindow(cert, label)
}

func validateOperationalCertificateChainValidity(data []byte, label string) error {
	remaining := bytes.TrimSpace(data)
	if len(remaining) == 0 {
		return fmt.Errorf("invalid %s certificate PEM", label)
	}
	for len(remaining) > 0 {
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" {
			return fmt.Errorf("invalid %s certificate PEM", label)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("invalid %s certificate", label)
		}
		if err := validateCertificateTimeWindow(cert, label); err != nil {
			return err
		}
		remaining = bytes.TrimSpace(rest)
	}
	return nil
}

func validateCertificateAuthorityChain(data []byte, label string) error {
	remaining := bytes.TrimSpace(data)
	if len(remaining) == 0 {
		return fmt.Errorf("invalid %s certificate PEM", label)
	}
	for len(remaining) > 0 {
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" {
			return fmt.Errorf("invalid %s certificate PEM", label)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("invalid %s certificate", label)
		}
		if !cert.BasicConstraintsValid || !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
			return fmt.Errorf("%s certificate is not a certificate authority", label)
		}
		remaining = bytes.TrimSpace(rest)
	}
	return nil
}

func validateClientCertificateTrustedByCA(certPEM []byte, caPEM []byte) error {
	leaf, err := parseCertificatePEM(certPEM)
	if err != nil {
		return err
	}
	if err := validateNodeClientCertificateProfile(certPEM); err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if err := validateCertificatePEMChain(caPEM, "manager CA"); err != nil {
		return err
	}
	if !roots.AppendCertsFromPEM(caPEM) {
		return errors.New("invalid Manager CA certificate")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return errors.New("node certificate is not trusted by the configured Manager CA")
	}
	return nil
}

func validateNodeClientCertificateProfile(certPEM []byte) error {
	cert, err := parseCertificatePEM(certPEM)
	if err != nil {
		return err
	}
	if cert.BasicConstraintsValid && cert.IsCA {
		return errors.New("node certificate must not be a certificate authority")
	}
	if cert.KeyUsage&x509.KeyUsageCertSign != 0 {
		return errors.New("node certificate must not be allowed to sign certificates")
	}
	for _, usage := range cert.ExtKeyUsage {
		if usage == x509.ExtKeyUsageClientAuth {
			return nil
		}
	}
	return errors.New("node certificate must explicitly allow client authentication")
}

func validateCertificateTimeWindow(cert *x509.Certificate, label string) error {
	now := time.Now().UTC()
	if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return fmt.Errorf("%s certificate is not currently valid", label)
	}
	return nil
}

func Info(certFile string) (CertificateInfo, error) {
	cert, err := loadCertificate(certFile)
	if err != nil {
		return CertificateInfo{}, err
	}
	return CertificateInfo{
		Subject:     cert.Subject.String(),
		Fingerprint: Fingerprint(cert),
		NotBefore:   cert.NotBefore.UTC().Format(time.RFC3339Nano),
		NotAfter:    cert.NotAfter.UTC().Format(time.RFC3339Nano),
	}, nil
}

func ExpiresWithin(certFile string, window time.Duration) (bool, error) {
	cert, err := loadCertificate(certFile)
	if err != nil {
		return false, err
	}
	return time.Until(cert.NotAfter) <= window, nil
}

func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

func loadOrCreatePrivateKey(path string) (*ecdsa.PrivateKey, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("client key path is required")
	}
	if data, err := readPrivateKeyFile(path); err == nil {
		return parsePrivateKeyPEM(data)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := atomicWriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

func parsePrivateKeyPEM(data []byte) (*ecdsa.PrivateKey, error) {
	block, rest := pem.Decode(bytes.TrimSpace(data))
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("invalid node private key PEM")
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("invalid node private key")
	}
	ecKey, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("node private key must be ECDSA")
	}
	return ecKey, nil
}

func readPrivateKeyFile(path string) ([]byte, error) {
	path, err := canonicalMaterialFilePath(path, "client key")
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("client key path is required")
	}
	if err := validateDirectoryAncestors(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("validate node key directory: %w", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxPrivateKeyFileBytes {
		return nil, errors.New("node private key file is invalid")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("node private key file must not be group/world accessible")
	}
	if !ownedByCurrentUser(info) {
		return nil, errors.New("node private key file must be owned by the Agent user")
	}
	return readValidatedMaterialFileNoFollow(path, maxPrivateKeyFileBytes, validatePrivateKeyFileInfo, errors.New("node private key file is invalid"))
}

// ReadPrivateKeyMaterial returns the configured node private key after the
// same custody checks used for operational mTLS client setup.
func ReadPrivateKeyMaterial(paths ConfigPaths) ([]byte, error) {
	return readPrivateKeyFile(paths.KeyFile)
}

func readCertificateMaterialFile(path string) ([]byte, error) {
	path, err := canonicalMaterialFilePath(path, "certificate")
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("certificate path is required")
	}
	if err := validateDirectoryAncestors(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("validate certificate directory: %w", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxCertificateMaterialFileBytes {
		return nil, errors.New("certificate material file is invalid")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("certificate material file must not be group/world writable")
	}
	return readValidatedMaterialFileNoFollow(path, maxCertificateMaterialFileBytes, func(info os.FileInfo) error {
		return validateCertificateControlFileInfo(info, "certificate material file")
	}, errors.New("certificate material file is invalid"))
}

func readCertificatePointerFile(path string) ([]byte, error) {
	path, err := canonicalMaterialFilePath(path, "certificate generation pointer")
	if err != nil {
		return nil, err
	}
	if err := validateDirectoryAncestors(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("validate certificate pointer directory: %w", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if err := validateCertificatePointerFileInfo(info); err != nil {
		return nil, err
	}
	return readValidatedMaterialFileNoFollow(path, maxCertificatePointerFileBytes, validateCertificatePointerFileInfo, errors.New("certificate generation pointer size is invalid"))
}

func validatePrivateKeyFileInfo(info os.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxPrivateKeyFileBytes {
		return errors.New("node private key file is invalid")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return errors.New("node private key file must not be group/world accessible")
	}
	if !ownedByCurrentUser(info) {
		return errors.New("node private key file must be owned by the Agent user")
	}
	return nil
}

func readValidatedMaterialFileNoFollow(path string, maxBytes int64, validateInfo func(os.FileInfo) error, invalidSize error) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "hexdns-agent-mtls-material")
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if err := validateInfo(info); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || int64(len(data)) > maxBytes {
		return nil, invalidSize
	}
	return data, nil
}

func readCertificateMaterialForJournal(path string) ([]byte, bool, error) {
	if strings.TrimSpace(path) == "" {
		return nil, false, nil
	}
	var err error
	path, err = canonicalMaterialFilePath(path, "certificate")
	if err != nil {
		return nil, false, err
	}
	if err := validateDirectoryAncestors(filepath.Dir(path)); err != nil {
		return nil, false, fmt.Errorf("validate certificate directory: %w", err)
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, false, nil
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxCertificateMaterialFileBytes {
		return nil, false, errors.New("certificate material file is invalid")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return nil, false, errors.New("certificate material file must not be group/world writable")
	}
	data, err := readValidatedMaterialFileNoFollow(path, maxCertificateMaterialFileBytes, func(info os.FileInfo) error {
		return validateCertificateControlFileInfo(info, "certificate material file")
	}, errors.New("certificate material file is invalid"))
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

func ownedByCurrentUser(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid())
}

func canonicalMaterialFilePath(path string, label string) (string, error) {
	rawPath := path
	path = strings.TrimSpace(path)
	if path == "" || rawPath != path || !filepath.IsAbs(path) {
		return "", fmt.Errorf("%s path must be absolute", label)
	}
	cleaned := filepath.Clean(path)
	if cleaned != path || filepath.Base(cleaned) == "." || filepath.Dir(cleaned) == string(filepath.Separator) {
		return "", fmt.Errorf("%s path must be canonical", label)
	}
	return cleaned, nil
}

func canonicalOptionalMaterialFilePath(path string, label string) (string, bool, error) {
	if path == "" {
		return "", false, nil
	}
	canonical, err := canonicalMaterialFilePath(path, label)
	if err != nil {
		return "", false, err
	}
	return canonical, true, nil
}

func canonicalMaterialDirPath(path string, label string) (string, error) {
	rawPath := path
	path = strings.TrimSpace(path)
	if path == "" || rawPath != path || !filepath.IsAbs(path) {
		return "", fmt.Errorf("%s path must be absolute", label)
	}
	cleaned := filepath.Clean(path)
	if cleaned != path || filepath.Base(cleaned) == "." || cleaned == string(filepath.Separator) || filepath.Dir(cleaned) == string(filepath.Separator) {
		return "", fmt.Errorf("%s path must be canonical", label)
	}
	return cleaned, nil
}

func canonicalOptionalMaterialDirPath(path string, label string) (string, bool, error) {
	if path == "" {
		return "", false, nil
	}
	canonical, err := canonicalMaterialDirPath(path, label)
	if err != nil {
		return "", false, err
	}
	return canonical, true, nil
}

func validateConfiguredCertificateWritePaths(paths ConfigPaths) error {
	if _, err := canonicalMaterialFilePath(paths.CertFile, "node certificate"); err != nil {
		return err
	}
	if _, err := canonicalMaterialFilePath(paths.KeyFile, "client key"); err != nil {
		return err
	}
	if _, _, err := canonicalOptionalMaterialFilePath(paths.CAFile, "certificate"); err != nil {
		return err
	}
	if _, _, err := canonicalOptionalMaterialFilePath(paths.BundleFile, "certificate bundle"); err != nil {
		return err
	}
	if _, _, err := canonicalOptionalMaterialFilePath(paths.BundlePointerFile, "certificate generation pointer"); err != nil {
		return err
	}
	if _, _, err := canonicalOptionalMaterialDirPath(paths.BundleDir, "certificate generation directory"); err != nil {
		return err
	}
	return nil
}

func loadCertificate(path string) (*x509.Certificate, error) {
	data, err := readCertificateMaterialFile(path)
	if err != nil {
		return nil, err
	}
	if err := validateCertificatePEMChain(data, "certificate"); err != nil {
		return nil, err
	}
	block, _ := pem.Decode(bytes.TrimSpace(data))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("invalid certificate PEM")
	}
	return x509.ParseCertificate(block.Bytes)
}
