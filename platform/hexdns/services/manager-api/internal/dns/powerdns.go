package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	pathpkg "path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/validation"
)

type PowerDNSConfig struct {
	APIURL         string
	APIKey         string
	ServerID       string
	Timeout        time.Duration
	CAFile         string
	ClientCertFile string
	ClientKeyFile  string
	TLSServerName  string
}

type PowerDNSProvider struct {
	apiURL   string
	apiKey   string
	serverID string
	cfg      PowerDNSConfig
	timeout  time.Duration
	client   atomic.Pointer[http.Client]
}

const (
	maxPowerDNSSuccessResponseBody = 2 << 20
	maxPowerDNSDNSSECTextLength    = 8192
	maxPowerDNSAPIKeyBytes         = 4096
	maxPowerDNSTLSMaterialBytes    = 1 << 20
)

var errPowerDNSRedirect = errors.New("PowerDNS redirect rejected")

type PowerDNSError struct {
	Method     string
	Path       string
	StatusCode int
	Message    string
}

func (e PowerDNSError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("PowerDNS API %s %s returned status %d", e.Method, e.Path, e.StatusCode)
	}
	return fmt.Sprintf("PowerDNS API %s %s returned status %d: %s", e.Method, e.Path, e.StatusCode, e.Message)
}

func NewPowerDNSProvider(cfg PowerDNSConfig, client *http.Client) (*PowerDNSProvider, error) {
	apiURL := strings.TrimSpace(cfg.APIURL)
	if apiURL == "" {
		return nil, fmt.Errorf("PowerDNS API URL is required")
	}
	if apiURL != cfg.APIURL {
		return nil, fmt.Errorf("PowerDNS API URL must not include surrounding whitespace")
	}
	if !utf8.ValidString(apiURL) || hasReplacementRune(apiURL) || hasControl(apiURL) {
		return nil, fmt.Errorf("PowerDNS API URL is invalid")
	}
	apiKey := strings.TrimSpace(cfg.APIKey)
	if apiKey == "" {
		return nil, fmt.Errorf("PowerDNS API key is required")
	}
	if apiKey != cfg.APIKey {
		return nil, fmt.Errorf("PowerDNS API key must not include surrounding whitespace")
	}
	if len(apiKey) > maxPowerDNSAPIKeyBytes || !utf8.ValidString(apiKey) || hasReplacementRune(apiKey) || hasControl(apiKey) {
		return nil, fmt.Errorf("PowerDNS API key contains invalid header characters")
	}
	parsed, err := url.Parse(apiURL)
	if err != nil {
		return nil, err
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("PowerDNS API URL must use http or https")
	}
	if parsed.Host == "" {
		return nil, fmt.Errorf("PowerDNS API URL must include a host")
	}
	if err := validatePowerDNSAPIURLHost(parsed.Hostname()); err != nil {
		return nil, err
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || parsed.RawFragment != "" {
		return nil, fmt.Errorf("PowerDNS API URL must not include user info, query, or fragment")
	}
	if err := validatePowerDNSAPIURLPath(parsed); err != nil {
		return nil, err
	}
	tlsServerName, err := normalizePowerDNSTLSServerName(cfg.TLSServerName)
	if err != nil {
		return nil, err
	}
	cfg.TLSServerName = tlsServerName
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	if client != nil {
		if parsed.Scheme == "https" {
			return nil, fmt.Errorf("custom PowerDNS clients are not permitted for https API URLs")
		}
		if powerDNSTLSSettingsConfigured(cfg) {
			return nil, fmt.Errorf("custom PowerDNS clients are not permitted when TLS settings are configured")
		}
	}
	if client == nil {
		client, err = newPowerDNSHTTPClient(cfg, parsed, timeout)
		if err != nil {
			return nil, err
		}
	} else {
		client = powerDNSHTTPClientWithRedirectReject(client)
	}
	serverID, err := normalizePowerDNSServerID(cfg.ServerID)
	if err != nil {
		return nil, err
	}

	provider := &PowerDNSProvider{
		apiURL:   strings.TrimRight(apiURL, "/"),
		apiKey:   apiKey,
		serverID: serverID,
		cfg:      cfg,
		timeout:  timeout,
	}
	provider.client.Store(client)
	return provider, nil
}

func validatePowerDNSAPIURLHost(host string) error {
	if host == "" {
		return fmt.Errorf("PowerDNS API URL must include a host")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if addr.IsUnspecified() || addr.IsMulticast() {
			return fmt.Errorf("PowerDNS API URL host is unsafe")
		}
	}
	return nil
}

func validatePowerDNSAPIURLPath(parsed *url.URL) error {
	if parsed == nil {
		return fmt.Errorf("PowerDNS API URL path is invalid")
	}
	if parsed.RawPath != "" {
		return fmt.Errorf("PowerDNS API URL path must be canonical")
	}
	prefix := parsed.Path
	if prefix == "" || prefix == "/" {
		return nil
	}
	if !utf8.ValidString(prefix) || hasReplacementRune(prefix) || hasControl(prefix) || strings.TrimSpace(prefix) != prefix {
		return fmt.Errorf("PowerDNS API URL path is invalid")
	}
	cleaned := pathpkg.Clean(prefix)
	if cleaned == "." || cleaned == "/" {
		return fmt.Errorf("PowerDNS API URL path must be canonical")
	}
	if cleaned != strings.TrimRight(prefix, "/") {
		return fmt.Errorf("PowerDNS API URL path must be canonical")
	}
	for _, segment := range strings.Split(strings.Trim(prefix, "/"), "/") {
		if segment == "" || segment == "." || segment == ".." {
			return fmt.Errorf("PowerDNS API URL path must be canonical")
		}
	}
	return nil
}

// ReloadTLS rebuilds the outbound PowerDNS HTTPS client from the configured
// CA/client-certificate/key files and swaps it only after the complete bundle
// is valid. The trust-plane operator owns issuance and staging; SIGHUP merely
// activates a replacement. HTTP providers have no TLS material to reload.
func (p *PowerDNSProvider) ReloadTLS() error {
	if p == nil || !strings.HasPrefix(strings.ToLower(strings.TrimSpace(p.apiURL)), "https://") {
		return nil
	}
	parsed, err := url.Parse(p.apiURL)
	if err != nil {
		return fmt.Errorf("parse PowerDNS API URL for TLS reload: %w", err)
	}
	client, err := newPowerDNSHTTPClient(p.cfg, parsed, p.timeout)
	if err != nil {
		return fmt.Errorf("load PowerDNS TLS bundle: %w", err)
	}
	p.client.Store(client)
	return nil
}

func powerDNSTLSSettingsConfigured(cfg PowerDNSConfig) bool {
	return cfg.CAFile != "" ||
		cfg.ClientCertFile != "" ||
		cfg.ClientKeyFile != "" ||
		cfg.TLSServerName != ""
}

func normalizePowerDNSServerID(raw string) (string, error) {
	if raw == "" {
		return "localhost", nil
	}
	serverID := strings.TrimSpace(raw)
	if serverID == "" || serverID != raw || len(serverID) > 128 {
		return "", fmt.Errorf("PowerDNS server ID is invalid")
	}
	for _, char := range serverID {
		if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && (char < '0' || char > '9') && char != '-' && char != '_' && char != '.' {
			return "", fmt.Errorf("PowerDNS server ID is invalid")
		}
	}
	return serverID, nil
}

func normalizePowerDNSTLSServerName(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	serverName := strings.TrimSpace(raw)
	if serverName == "" || serverName != raw || len(serverName) > 253 || hasControl(serverName) {
		return "", fmt.Errorf("PowerDNS TLS server name is invalid")
	}
	if addr, err := netip.ParseAddr(serverName); err == nil {
		addr = addr.Unmap()
		if addr.IsUnspecified() || addr.IsMulticast() {
			return "", fmt.Errorf("PowerDNS TLS server name is invalid")
		}
		return addr.String(), nil
	}
	serverName = strings.ToLower(serverName)
	if strings.HasSuffix(serverName, ".") || strings.ContainsAny(serverName, ":/\\[]@?#") {
		return "", fmt.Errorf("PowerDNS TLS server name is invalid")
	}
	for _, label := range strings.Split(serverName, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("PowerDNS TLS server name is invalid")
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return "", fmt.Errorf("PowerDNS TLS server name is invalid")
			}
		}
	}
	return serverName, nil
}

func hasControl(value string) bool {
	for _, char := range value {
		if char < 0x20 || char == 0x7f {
			return true
		}
	}
	return false
}

func hasReplacementRune(value string) bool {
	return strings.ContainsRune(value, utf8.RuneError)
}

func newPowerDNSHTTPClient(cfg PowerDNSConfig, parsed *url.URL, timeout time.Duration) (*http.Client, error) {
	caFile := cfg.CAFile
	clientCertFile := cfg.ClientCertFile
	clientKeyFile := cfg.ClientKeyFile
	serverName := cfg.TLSServerName
	if parsed.Scheme == "http" {
		if caFile != "" || clientCertFile != "" || clientKeyFile != "" || serverName != "" {
			return nil, fmt.Errorf("PowerDNS TLS settings require an https API URL")
		}
		return powerDNSHTTPClientWithRedirectReject(&http.Client{Timeout: timeout}), nil
	}
	if (clientCertFile == "") != (clientKeyFile == "") {
		return nil, fmt.Errorf("PowerDNS client certificate and key must be configured together")
	}

	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverName}
	if caFile != "" {
		caPEM, err := readPowerDNSTLSMaterial(caFile, false)
		if err != nil {
			return nil, fmt.Errorf("read PowerDNS CA file: %w", err)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("parse PowerDNS CA file")
		}
		tlsConfig.RootCAs = roots
	}
	if clientCertFile != "" {
		certPEM, certErr := readPowerDNSTLSMaterial(clientCertFile, false)
		keyPEM, keyErr := readPowerDNSTLSMaterial(clientKeyFile, true)
		if certErr != nil || keyErr != nil {
			return nil, fmt.Errorf("load PowerDNS client certificate and key")
		}
		certificate, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, fmt.Errorf("load PowerDNS client certificate and key: %w", err)
		}
		if err := validatePowerDNSClientCertificate(certificate, time.Now().UTC()); err != nil {
			return nil, err
		}
		tlsConfig.Certificates = []tls.Certificate{certificate}
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsConfig
	return powerDNSHTTPClientWithRedirectReject(&http.Client{Timeout: timeout, Transport: transport}), nil
}

func readPowerDNSTLSMaterial(path string, private bool) ([]byte, error) {
	rawPath := path
	path = strings.TrimSpace(path)
	if path == "" || rawPath != path || !filepath.IsAbs(path) {
		return nil, fmt.Errorf("PowerDNS TLS material path must be absolute")
	}
	if filepath.Clean(path) != path || filepath.Base(path) == "." || filepath.Dir(path) == string(filepath.Separator) {
		return nil, fmt.Errorf("PowerDNS TLS material path must be canonical")
	}
	if err := validatePowerDNSTLSMaterialPath(path); err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("PowerDNS TLS material is unavailable")
	}
	if err := validatePowerDNSTLSMaterialInfo(info, private); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("PowerDNS TLS material is unavailable")
	}
	file := os.NewFile(uintptr(fd), "powerdns-tls-material")
	defer file.Close()
	info, err = file.Stat()
	if err != nil {
		return nil, fmt.Errorf("PowerDNS TLS material is unavailable")
	}
	if err := validatePowerDNSTLSMaterialInfo(info, private); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(file, maxPowerDNSTLSMaterialBytes+1))
	if err != nil || len(data) == 0 || len(data) > maxPowerDNSTLSMaterialBytes {
		return nil, fmt.Errorf("PowerDNS TLS material is unavailable")
	}
	return data, nil
}

func validatePowerDNSTLSMaterialPath(path string) error {
	materialParent := filepath.Dir(filepath.Clean(path))
	current := materialParent
	for {
		info, err := os.Lstat(current)
		if err != nil {
			return fmt.Errorf("PowerDNS TLS material is unavailable")
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("PowerDNS TLS material is unavailable")
		}
		if current == materialParent && info.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("PowerDNS TLS material parent must not be group/world writable")
		}
		if current != materialParent && info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0 {
			return fmt.Errorf("PowerDNS TLS material ancestor must not be group/world writable unless sticky")
		}
		parent := filepath.Dir(current)
		if parent == current {
			return nil
		}
		current = parent
	}
}

func validatePowerDNSTLSMaterialInfo(info os.FileInfo, private bool) error {
	if info == nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxPowerDNSTLSMaterialBytes {
		return fmt.Errorf("PowerDNS TLS material is unavailable")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("PowerDNS TLS material must not be group/world writable")
	}
	if private && info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("PowerDNS private key must not be group/world accessible")
	}
	if private && !ownedByCurrentUser(info) {
		return fmt.Errorf("PowerDNS private key must be owned by the manager user")
	}
	return nil
}

func ownedByCurrentUser(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid())
}

func powerDNSHTTPClientWithRedirectReject(client *http.Client) *http.Client {
	hardened := *client
	hardened.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return errPowerDNSRedirect
	}
	return &hardened
}

func validatePowerDNSClientCertificate(certificate tls.Certificate, now time.Time) error {
	if len(certificate.Certificate) == 0 {
		return fmt.Errorf("PowerDNS client certificate is invalid")
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return fmt.Errorf("PowerDNS client certificate is invalid")
	}
	if leaf.IsCA {
		return fmt.Errorf("PowerDNS client certificate must be a non-CA leaf")
	}
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return fmt.Errorf("PowerDNS client certificate is outside its validity interval")
	}
	hasClientAuth := false
	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageClientAuth {
			hasClientAuth = true
			break
		}
	}
	if !hasClientAuth {
		return fmt.Errorf("PowerDNS client certificate must allow TLS client authentication")
	}
	return nil
}

func (p *PowerDNSProvider) Name() string {
	return "powerdns"
}

func (p *PowerDNSProvider) CreateZone(ctx context.Context, zone Zone, opts ApplyOptions) (ApplyResult, error) {
	zone = CloneZone(zone)
	diff := NewDiff(p.Name(), OperationCreateZone, zone.Name, DiffChange{Action: "add", Path: "zone", After: zone})
	if opts.DryRun {
		return Result(p.Name(), OperationCreateZone, zone.Name, opts, "planned", "PowerDNS zone create planned", diff), nil
	}
	// A create request has no existing provider object to preflight. Reject
	// catalog metadata carried by the requested object itself so the V1 lane
	// cannot create a producer, consumer, or catalog-managed zone by omission.
	if IsCatalogManagedZone(zone) {
		return Result(p.Name(), OperationCreateZone, zone.Name, opts, "failed", "PowerDNS catalog-managed zone create blocked", diff), CatalogZoneMutationError{
			ZoneName: zone.Name, Catalog: zone.Catalog, ProviderType: zone.ProviderType,
		}
	}
	if len(zone.Records) > 1 {
		return Result(p.Name(), OperationCreateZone, zone.Name, opts, "failed", "PowerDNS multi-RRset zone create blocked", diff), MultiRRSetAtomicityError{
			ZoneName: zone.Name, RRSetCount: len(zone.Records),
		}
	}

	zoneName := CanonicalZoneName(zone.Name)
	rrsets := powerDNSRRSets(zoneName, zone.Records, "")
	if len(rrsets) == 0 && powerDNSZoneKind(zone.Kind) == "Native" {
		rrsets = powerDNSDefaultZoneRRSets(zoneName)
	}
	nameServers := []string{"ns1." + zoneName}
	if powerDNSRRSetsContainType(rrsets, "NS") {
		nameServers = []string{}
	}
	payload := powerDNSZoneCreate{
		Name:        zoneName,
		Kind:        powerDNSZoneKind(zone.Kind),
		SOAEditAPI:  "",
		Masters:     []string{},
		NameServers: nameServers,
		RRSets:      rrsets,
	}
	var response struct {
		ID string `json:"id"`
	}
	if err := p.request(ctx, http.MethodPost, p.serverPath("/zones"), payload, &response); err != nil {
		return Result(p.Name(), OperationCreateZone, zone.Name, opts, "failed", "PowerDNS zone create failed", diff), err
	}
	result := Result(p.Name(), OperationCreateZone, zone.Name, opts, "applied", "zone created in PowerDNS", diff)
	result.ExternalID = response.ID
	verified, err := p.verifyZoneMetadataMutationReadback(ctx, result, zone)
	if err != nil || len(zone.Records) == 0 {
		return verified, err
	}
	canonicalExpected, err := CanonicalizeReadbackRecordSet(zone.Records[0])
	if err != nil {
		return verified, err
	}
	return p.verifyRecordSetMutationReadback(ctx, verified, CanonicalZoneName(zone.Name), canonicalExpected.Name, canonicalExpected.Type, &canonicalExpected)
}

func (p *PowerDNSProvider) UpdateZone(ctx context.Context, zone Zone, opts ApplyOptions) (ApplyResult, error) {
	zone = CloneZone(zone)
	diff := NewDiff(p.Name(), OperationUpdateZone, zone.Name, DiffChange{Action: "replace", Path: "zone.kind", After: zone.Kind})
	if opts.DryRun {
		return Result(p.Name(), OperationUpdateZone, zone.Name, opts, "planned", "PowerDNS zone update planned", diff), nil
	}
	if err := p.ensureZoneMutationAllowed(ctx, zone.Name); err != nil {
		return Result(p.Name(), OperationUpdateZone, zone.Name, opts, "failed", "PowerDNS catalog-managed zone update blocked", diff), err
	}
	// PowerDNS exposes zone metadata through PUT.  Keep this payload scoped to
	// the Manager-owned kind field so an update cannot accidentally clear
	// provider-owned masters, nameservers, or other zone metadata.
	payload := powerDNSZoneUpdate{Kind: powerDNSZoneKind(zone.Kind)}
	if err := p.request(ctx, http.MethodPut, p.zonePath(zone.Name), payload, nil); err != nil {
		return Result(p.Name(), OperationUpdateZone, zone.Name, opts, "failed", "PowerDNS zone metadata update failed", diff), err
	}
	result := Result(p.Name(), OperationUpdateZone, zone.Name, opts, "applied", "zone metadata updated in PowerDNS", diff)
	return p.verifyZoneMetadataMutationReadback(ctx, result, zone)
}

func (p *PowerDNSProvider) DeleteZone(ctx context.Context, zoneName string, opts ApplyOptions) (ApplyResult, error) {
	zoneName = CanonicalZoneName(zoneName)
	diff := NewDiff(p.Name(), OperationDeleteZone, zoneName, DiffChange{Action: "delete", Path: "zone", Before: zoneName})
	if opts.DryRun {
		return Result(p.Name(), OperationDeleteZone, zoneName, opts, "planned", "PowerDNS zone delete planned", diff), nil
	}
	if err := p.ensureZoneMutationAllowed(ctx, zoneName); err != nil {
		return Result(p.Name(), OperationDeleteZone, zoneName, opts, "failed", "PowerDNS catalog-managed zone delete blocked", diff), err
	}
	if err := p.request(ctx, http.MethodDelete, p.zonePath(zoneName), nil, nil); err != nil {
		return Result(p.Name(), OperationDeleteZone, zoneName, opts, "failed", "PowerDNS zone delete failed", diff), err
	}
	result := Result(p.Name(), OperationDeleteZone, zoneName, opts, "applied", "zone deleted in PowerDNS", diff)
	return p.verifyZoneDeletionReadback(ctx, result, zoneName)
}

func (p *PowerDNSProvider) verifyZoneMetadataMutationReadback(ctx context.Context, result ApplyResult, expected Zone) (ApplyResult, error) {
	expected.Name = CanonicalZoneName(expected.Name)
	expectedHash, err := CanonicalZoneMetadataHash(Zone{Name: expected.Name, Kind: expected.Kind})
	if err != nil {
		return result, err
	}
	readback := &models.ProviderReadbackEvidence{
		Status:       "unavailable",
		Scope:        "zone",
		ZoneName:     expected.Name,
		ExpectedHash: expectedHash,
	}
	observed, err := p.ReadZone(ctx, expected.Name)
	if err != nil {
		result.Readback = readback
		return result, MutationOutcomeUnknownError{Cause: fmt.Errorf("PowerDNS zone metadata read-back is unavailable for %s", readback.ZoneName)}
	}
	readback.ObservedSerial = observed.Serial
	readback.ObservedAt = timeNowUTC().Format(time.RFC3339Nano)
	observedHash, hashErr := CanonicalZoneMetadataHash(observed)
	if hashErr == nil {
		readback.ObservedHash = observedHash
	}
	if observed.Serial <= 0 {
		readback.Status = "mismatch"
		result.Readback = readback
		return result, MutationOutcomeUnknownError{Cause: fmt.Errorf("PowerDNS zone metadata read-back lacks serial evidence for %s", readback.ZoneName)}
	}
	if hashErr != nil || observed.Name != expected.Name || observed.Kind != expected.Kind {
		readback.Status = "mismatch"
		result.Readback = readback
		return result, MutationOutcomeUnknownError{Cause: fmt.Errorf("PowerDNS zone metadata read-back did not match intended state for %s", readback.ZoneName)}
	}
	readback.Status = "verified"
	result.Readback = readback
	return result, nil
}

func (p *PowerDNSProvider) verifyZoneDeletionReadback(ctx context.Context, result ApplyResult, zoneName string) (ApplyResult, error) {
	zoneName = CanonicalZoneName(zoneName)
	expectedHash, err := CanonicalZoneAbsenceHash(zoneName)
	if err != nil {
		return result, err
	}
	readback := &models.ProviderReadbackEvidence{
		Status:       "unavailable",
		Scope:        "zone",
		ZoneName:     zoneName,
		ExpectedHash: expectedHash,
	}
	zones, err := p.ListZones(ctx)
	if err != nil {
		result.Readback = readback
		return result, MutationOutcomeUnknownError{Cause: fmt.Errorf("PowerDNS zone deletion read-back is unavailable for %s", readback.ZoneName)}
	}
	readback.ObservedAt = timeNowUTC().Format(time.RFC3339Nano)
	for _, zone := range zones {
		if CanonicalZoneName(zone.Name) != zoneName {
			continue
		}
		readback.Status = "mismatch"
		readback.ObservedSerial = zone.Serial
		if observedHash, hashErr := CanonicalZoneMetadataHash(zone); hashErr == nil {
			readback.ObservedHash = observedHash
		}
		result.Readback = readback
		return result, MutationOutcomeUnknownError{Cause: fmt.Errorf("PowerDNS zone deletion read-back still contains %s", readback.ZoneName)}
	}
	readback.Status = "verified"
	readback.ObservedHash = expectedHash
	result.Readback = readback
	return result, nil
}

func (p *PowerDNSProvider) ListZones(ctx context.Context) ([]Zone, error) {
	var response []struct {
		Name    string `json:"name"`
		Kind    string `json:"kind"`
		Serial  int64  `json:"serial"`
		Type    string `json:"type"`
		Catalog string `json:"catalog"`
	}
	if err := p.request(ctx, http.MethodGet, p.serverPath("/zones"), nil, &response); err != nil {
		return nil, err
	}
	zones := make([]Zone, 0, len(response))
	for _, z := range response {
		observedName, err := canonicalPowerDNSListZoneName(z.Name)
		if err != nil {
			return nil, fmt.Errorf("PowerDNS API returned invalid zone name evidence: %w", err)
		}
		if !validPowerDNSSOASerial(z.Serial) {
			return nil, fmt.Errorf("PowerDNS API returned invalid SOA serial evidence for %s", observedName)
		}
		observedKind, err := powerDNSReadbackZoneKind(z.Kind)
		if err != nil {
			return nil, fmt.Errorf("PowerDNS API returned invalid zone kind evidence for %s: %w", observedName, err)
		}
		observedCatalog, err := canonicalPowerDNSCatalogName(z.Catalog)
		if err != nil {
			return nil, fmt.Errorf("PowerDNS API returned invalid catalog evidence for %s: %w", observedName, err)
		}
		observedType, err := canonicalPowerDNSProviderType(z.Type)
		if err != nil {
			return nil, fmt.Errorf("PowerDNS API returned invalid provider type evidence for %s: %w", observedName, err)
		}
		zones = append(zones, Zone{Name: observedName, Kind: observedKind, Serial: z.Serial, Catalog: observedCatalog, ProviderType: observedType})
	}
	return zones, nil
}

func canonicalPowerDNSListZoneName(name string) (string, error) {
	result, err := validation.NormalizeZoneName(name)
	if err != nil {
		return "", err
	}
	return result.Name, nil
}

func canonicalPowerDNSCatalogName(name string) (string, error) {
	if name == "" {
		return "", nil
	}
	result, err := validation.NormalizeZoneName(name)
	if err != nil {
		return "", err
	}
	return result.Name, nil
}

func (p *PowerDNSProvider) ReadZone(ctx context.Context, zoneName string) (Zone, error) {
	zoneName = CanonicalZoneName(zoneName)
	var response powerDNSZoneResponse
	if err := p.request(ctx, http.MethodGet, p.zonePath(zoneName), nil, &response); err != nil {
		return Zone{}, err
	}
	observedName, err := canonicalPowerDNSListZoneName(response.Name)
	if err != nil {
		return Zone{}, fmt.Errorf("PowerDNS API returned invalid zone name evidence: %w", err)
	}
	if observedName != zoneName {
		return Zone{}, fmt.Errorf("PowerDNS API returned mismatched zone name %s", observedName)
	}
	if !validPowerDNSSOASerial(response.Serial) {
		return Zone{}, fmt.Errorf("PowerDNS API returned invalid SOA serial evidence for %s", observedName)
	}
	observedKind, err := powerDNSReadbackZoneKind(response.Kind)
	if err != nil {
		return Zone{}, fmt.Errorf("PowerDNS API returned invalid zone kind evidence for %s: %w", observedName, err)
	}
	observedCatalog, err := canonicalPowerDNSCatalogName(response.Catalog)
	if err != nil {
		return Zone{}, fmt.Errorf("PowerDNS API returned invalid catalog evidence for %s: %w", observedName, err)
	}
	observedType, err := canonicalPowerDNSProviderType(response.Type)
	if err != nil {
		return Zone{}, fmt.Errorf("PowerDNS API returned invalid provider type evidence for %s: %w", observedName, err)
	}
	zone := Zone{
		Name:         observedName,
		Kind:         observedKind,
		Serial:       response.Serial,
		Catalog:      observedCatalog,
		ProviderType: observedType,
	}
	for _, rrset := range response.RRSets {
		recordSet := RecordSet{
			Name: relativeRecordNameForZone(observedName, rrset.Name),
			Type: models.RecordType(strings.ToUpper(strings.TrimSpace(rrset.Type))),
			TTL:  rrset.TTL,
		}
		for _, record := range rrset.Records {
			if record.Disabled {
				continue
			}
			recordSet.Values = append(recordSet.Values, powerDNSObservedRecordContent(recordSet.Type, record.Content))
		}
		if len(recordSet.Values) == 0 {
			continue
		}
		canonical, err := CanonicalizeReadbackRecordSet(recordSet)
		if err != nil {
			return Zone{}, fmt.Errorf("PowerDNS API returned invalid RRset readback evidence for %s: %w", observedName, err)
		}
		zone.Records = append(zone.Records, canonical)
	}
	sort.Slice(zone.Records, func(i, j int) bool {
		return RecordSetKey(zone.Records[i].Name, zone.Records[i].Type) < RecordSetKey(zone.Records[j].Name, zone.Records[j].Type)
	})
	return zone, nil
}

func validPowerDNSSOASerial(serial int64) bool {
	return serial >= 0 && serial <= math.MaxUint32
}

func (p *PowerDNSProvider) ensureZoneMutationAllowed(ctx context.Context, zoneName string) error {
	observed, err := p.ReadZone(ctx, zoneName)
	if err != nil {
		return err
	}
	if !IsCatalogManagedZone(observed) {
		return nil
	}
	return CatalogZoneMutationError{
		ZoneName: observed.Name, Catalog: observed.Catalog, ProviderType: observed.ProviderType,
	}
}

func (p *PowerDNSProvider) UpsertRecordSet(ctx context.Context, zoneName string, recordSet RecordSet, opts ApplyOptions) (ApplyResult, error) {
	recordSet = CloneRecordSet(recordSet)
	zoneName = CanonicalZoneName(zoneName)
	diff := UpsertDiff(p.Name(), zoneName, nil, recordSet)
	if opts.DryRun {
		return Result(p.Name(), OperationUpsertRecordSet, zoneName, opts, "planned", "PowerDNS record set upsert planned", diff), nil
	}
	canonicalExpected, err := CanonicalizeReadbackRecordSet(recordSet)
	if err != nil {
		return Result(p.Name(), OperationUpsertRecordSet, zoneName, opts, "failed", "PowerDNS record set upsert rejected", diff), err
	}
	if err := p.ensureZoneMutationAllowed(ctx, zoneName); err != nil {
		return Result(p.Name(), OperationUpsertRecordSet, zoneName, opts, "failed", "PowerDNS catalog-managed record upsert blocked", diff), err
	}
	payload := powerDNSZonePatch{
		RRSets: powerDNSRRSets(zoneName, []RecordSet{recordSet}, "REPLACE"),
	}
	if err := p.request(ctx, http.MethodPatch, p.zonePath(zoneName), payload, nil); err != nil {
		return Result(p.Name(), OperationUpsertRecordSet, zoneName, opts, "failed", "PowerDNS record set upsert failed", diff), err
	}
	result := Result(p.Name(), OperationUpsertRecordSet, zoneName, opts, "applied", "record set upserted in PowerDNS", diff)
	return p.verifyRecordSetMutationReadback(ctx, result, zoneName, canonicalExpected.Name, canonicalExpected.Type, &canonicalExpected)
}

func (p *PowerDNSProvider) verifyRecordSetMutationReadback(ctx context.Context, result ApplyResult, zoneName string, name string, recordType models.RecordType, expected *RecordSet) (ApplyResult, error) {
	targetName, err := canonicalRecordName(name)
	if err != nil {
		return result, err
	}
	targetType, err := canonicalRecordType(recordType)
	if err != nil {
		return result, err
	}
	expectedHash, err := CanonicalRecordSetStateHash(zoneName, targetName, targetType, expected)
	if err != nil {
		return result, err
	}
	readback := &models.ProviderReadbackEvidence{
		Status:       "unavailable",
		Scope:        "rrset",
		ZoneName:     zoneName,
		RecordName:   targetName,
		RecordType:   targetType,
		ExpectedHash: expectedHash,
	}
	observedZone, err := p.ReadZone(ctx, zoneName)
	if err != nil {
		result.Readback = readback
		return result, MutationOutcomeUnknownError{Cause: fmt.Errorf("PowerDNS RRset read-back is unavailable for %s %s in %s", readback.RecordName, readback.RecordType, readback.ZoneName)}
	}
	readback.ObservedSerial = observedZone.Serial
	readback.ObservedAt = timeNowUTC().Format(time.RFC3339Nano)
	if observedZone.Serial <= 0 {
		readback.Status = "mismatch"
		result.Readback = readback
		return result, MutationOutcomeUnknownError{Cause: fmt.Errorf("PowerDNS RRset read-back lacks serial evidence for %s %s in %s", readback.RecordName, readback.RecordType, readback.ZoneName)}
	}
	matching := make([]RecordSet, 0, 1)
	for _, candidate := range observedZone.Records {
		if RecordSetKey(candidate.Name, candidate.Type) != RecordSetKey(targetName, targetType) {
			continue
		}
		matching = append(matching, candidate)
	}
	observedHash := ""
	if len(matching) == 1 {
		observedHash, err = CanonicalRecordSetStateHash(zoneName, targetName, targetType, &matching[0])
	} else if len(matching) == 0 {
		observedHash, err = CanonicalRecordSetStateHash(zoneName, targetName, targetType, nil)
	} else {
		observedHash, err = CanonicalRecordSetConflictHash(zoneName, targetName, targetType, matching)
	}
	if err != nil {
		readback.Status = "mismatch"
		result.Readback = readback
		return result, MutationOutcomeUnknownError{Cause: fmt.Errorf("PowerDNS RRset read-back could not be hashed for %s %s in %s", readback.RecordName, readback.RecordType, readback.ZoneName)}
	}
	readback.ObservedHash = observedHash
	expectedPresent := expected != nil
	observedPresent := len(matching) == 1
	if observedPresent != expectedPresent || observedHash != expectedHash {
		readback.Status = "mismatch"
		result.Readback = readback
		return result, MutationOutcomeUnknownError{Cause: fmt.Errorf("PowerDNS RRset read-back did not match intended state for %s %s in %s", readback.RecordName, readback.RecordType, readback.ZoneName)}
	}
	readback.Status = "verified"
	result.Readback = readback
	return result, nil
}

func (p *PowerDNSProvider) DeleteRecordSet(ctx context.Context, zoneName string, name string, recordType models.RecordType, opts ApplyOptions) (ApplyResult, error) {
	zoneName = CanonicalZoneName(zoneName)
	diff := NewDiff(p.Name(), OperationDeleteRecordSet, zoneName, DiffChange{
		Action: "delete",
		Path:   fmt.Sprintf("records[%s %s]", RelativeRecordName(name), recordType),
	})
	if opts.DryRun {
		return Result(p.Name(), OperationDeleteRecordSet, zoneName, opts, "planned", "PowerDNS record set delete planned", diff), nil
	}
	if err := p.ensureZoneMutationAllowed(ctx, zoneName); err != nil {
		return Result(p.Name(), OperationDeleteRecordSet, zoneName, opts, "failed", "PowerDNS catalog-managed record delete blocked", diff), err
	}
	payload := powerDNSZonePatch{
		RRSets: []powerDNSRRSet{{
			Name:       powerDNSRecordName(zoneName, name),
			Type:       string(recordType),
			ChangeType: "DELETE",
		}},
	}
	if err := p.request(ctx, http.MethodPatch, p.zonePath(zoneName), payload, nil); err != nil {
		return Result(p.Name(), OperationDeleteRecordSet, zoneName, opts, "failed", "PowerDNS record set delete failed", diff), err
	}
	result := Result(p.Name(), OperationDeleteRecordSet, zoneName, opts, "applied", "record set deleted in PowerDNS", diff)
	return p.verifyRecordSetMutationReadback(ctx, result, zoneName, name, recordType, nil)
}

func (p *PowerDNSProvider) ExportZone(ctx context.Context, zoneName string) (ZoneExport, error) {
	zoneName = CanonicalZoneName(zoneName)
	zone, err := p.ReadZone(ctx, zoneName)
	if err != nil {
		return ZoneExport{}, err
	}

	var builder strings.Builder
	builder.WriteString("$ORIGIN " + zoneName + "\n")
	for _, rrset := range zone.Records {
		for _, value := range rrset.Values {
			builder.WriteString(fmt.Sprintf("%s %d IN %s %s\n", rrset.Name, rrset.TTL, rrset.Type, powerDNSRecordContent(rrset.Type, value)))
		}
	}
	return ZoneExport{
		Provider: p.Name(),
		ZoneName: zoneName,
		Format:   "bind-zone",
		Content:  builder.String(),
		At:       timeNowUTC().Format(time.RFC3339Nano),
	}, nil
}

func (p *PowerDNSProvider) DNSSECStatus(ctx context.Context, zoneName string) (DNSSECProviderStatus, error) {
	zoneName = CanonicalZoneName(zoneName)
	var zoneResponse powerDNSDNSSECZoneStatusResponse
	if err := p.request(ctx, http.MethodGet, p.zonePath(zoneName), nil, &zoneResponse); err != nil {
		return DNSSECProviderStatus{}, err
	}
	observedName, err := canonicalPowerDNSListZoneName(zoneResponse.Name)
	if err != nil {
		return DNSSECProviderStatus{}, fmt.Errorf("PowerDNS API returned invalid DNSSEC zone name evidence: %w", err)
	}
	if observedName != zoneName {
		return DNSSECProviderStatus{}, fmt.Errorf("PowerDNS API returned mismatched DNSSEC zone name %s", observedName)
	}
	dnssecEnabled, err := canonicalPowerDNSDNSSECEnabled(zoneResponse.DNSSEC)
	if err != nil {
		return DNSSECProviderStatus{}, fmt.Errorf("PowerDNS API returned invalid DNSSEC status evidence for %s: %w", observedName, err)
	}
	keys, trustAnchor, keyErr := p.dnssecKeys(ctx, observedName)
	if keyErr != nil {
		status := DNSSECProviderStatus{
			Provider:              p.Name(),
			ZoneName:              observedName,
			Supported:             false,
			Enabled:               dnssecEnabled,
			Signed:                false,
			Status:                "unsupported",
			Message:               "PowerDNS DNSSEC key API is unavailable or disabled",
			PrivateKeysAccessible: false,
			At:                    timeNowUTC().Format(time.RFC3339Nano),
		}
		if !isPowerDNSNotFound(keyErr) {
			status.Status = "failed"
			status.Message = safePowerDNSError(keyErr)
		}
		return status, nil
	}
	signed := dnssecEnabled && hasActiveDNSSECKeyMaterial(keys)
	return DNSSECProviderStatus{
		Provider:              p.Name(),
		ZoneName:              observedName,
		Supported:             true,
		Enabled:               dnssecEnabled,
		Signed:                signed,
		Status:                dnssecStatusString(dnssecEnabled, signed),
		Keys:                  keys,
		TrustAnchor:           trustAnchor,
		PrivateKeysAccessible: false,
		At:                    timeNowUTC().Format(time.RFC3339Nano),
	}, nil
}

func (p *PowerDNSProvider) EnableDNSSEC(ctx context.Context, zoneName string, opts ApplyOptions) (DNSSECProviderActionResult, error) {
	zoneName = CanonicalZoneName(zoneName)
	if opts.DryRun {
		return DNSSECProviderActionResult{
			Provider:  p.Name(),
			ZoneName:  zoneName,
			Operation: string(OperationEnableDNSSEC),
			DryRun:    true,
			Supported: true,
			Status:    "planned",
			Message:   "PowerDNS DNSSEC enable planned",
			At:        timeNowUTC().Format(time.RFC3339Nano),
		}, nil
	}
	if err := p.ensureZoneMutationAllowed(ctx, zoneName); err != nil {
		return DNSSECProviderActionResult{
			Provider: p.Name(), ZoneName: zoneName, Operation: string(OperationEnableDNSSEC),
			Applied: false, Supported: true, Status: "failed", Message: err.Error(), At: timeNowUTC().Format(time.RFC3339Nano),
		}, err
	}
	if err := p.request(ctx, http.MethodPut, p.zonePath(zoneName), map[string]any{"dnssec": true}, nil); err != nil {
		status := "failed"
		supported := true
		if isPowerDNSNotFound(err) {
			status = "unsupported"
			supported = false
		}
		return DNSSECProviderActionResult{
			Provider:  p.Name(),
			ZoneName:  zoneName,
			Operation: string(OperationEnableDNSSEC),
			DryRun:    false,
			Applied:   false,
			Supported: supported,
			Status:    status,
			Message:   safePowerDNSError(err),
			At:        timeNowUTC().Format(time.RFC3339Nano),
		}, err
	}
	status, err := p.verifiedDNSSECActionStatus(ctx, zoneName, true)
	if err != nil {
		return DNSSECProviderActionResult{
			Provider: p.Name(), ZoneName: zoneName, Operation: string(OperationEnableDNSSEC),
			Applied: false, Supported: true, Status: "failed", Message: safePowerDNSError(err), At: timeNowUTC().Format(time.RFC3339Nano),
		}, err
	}
	return DNSSECProviderActionResult{
		Provider:    p.Name(),
		ZoneName:    zoneName,
		Operation:   string(OperationEnableDNSSEC),
		DryRun:      false,
		Applied:     true,
		Supported:   status.Supported,
		Status:      "applied",
		Message:     "PowerDNS DNSSEC enabled",
		TrustAnchor: status.TrustAnchor,
		At:          timeNowUTC().Format(time.RFC3339Nano),
	}, nil
}

func (p *PowerDNSProvider) DisableDNSSEC(ctx context.Context, zoneName string, opts ApplyOptions) (DNSSECProviderActionResult, error) {
	zoneName = CanonicalZoneName(zoneName)
	if opts.DryRun {
		return DNSSECProviderActionResult{
			Provider:  p.Name(),
			ZoneName:  zoneName,
			Operation: string(OperationDisableDNSSEC),
			DryRun:    true,
			Supported: true,
			Status:    "planned",
			Message:   "PowerDNS DNSSEC disable planned",
			At:        timeNowUTC().Format(time.RFC3339Nano),
		}, nil
	}
	if err := p.ensureZoneMutationAllowed(ctx, zoneName); err != nil {
		return DNSSECProviderActionResult{
			Provider: p.Name(), ZoneName: zoneName, Operation: string(OperationDisableDNSSEC),
			Applied: false, Supported: true, Status: "failed", Message: err.Error(), At: timeNowUTC().Format(time.RFC3339Nano),
		}, err
	}
	if err := p.request(ctx, http.MethodPut, p.zonePath(zoneName), map[string]any{"dnssec": false}, nil); err != nil {
		status := "failed"
		supported := true
		if isPowerDNSNotFound(err) {
			status = "unsupported"
			supported = false
		}
		return DNSSECProviderActionResult{
			Provider:  p.Name(),
			ZoneName:  zoneName,
			Operation: string(OperationDisableDNSSEC),
			DryRun:    false,
			Applied:   false,
			Supported: supported,
			Status:    status,
			Message:   safePowerDNSError(err),
			At:        timeNowUTC().Format(time.RFC3339Nano),
		}, err
	}
	if _, err := p.verifiedDNSSECActionStatus(ctx, zoneName, false); err != nil {
		return DNSSECProviderActionResult{
			Provider: p.Name(), ZoneName: zoneName, Operation: string(OperationDisableDNSSEC),
			Applied: false, Supported: true, Status: "failed", Message: safePowerDNSError(err), At: timeNowUTC().Format(time.RFC3339Nano),
		}, err
	}
	return DNSSECProviderActionResult{
		Provider:  p.Name(),
		ZoneName:  zoneName,
		Operation: string(OperationDisableDNSSEC),
		DryRun:    false,
		Applied:   true,
		Supported: true,
		Status:    "applied",
		Message:   "PowerDNS DNSSEC disabled",
		At:        timeNowUTC().Format(time.RFC3339Nano),
	}, nil
}

func (p *PowerDNSProvider) verifiedDNSSECActionStatus(ctx context.Context, zoneName string, enabled bool) (DNSSECProviderStatus, error) {
	status, err := p.DNSSECStatus(ctx, zoneName)
	if err != nil {
		return DNSSECProviderStatus{}, MutationOutcomeUnknownError{Cause: err}
	}
	if status.Provider != p.Name() || CanonicalZoneName(status.ZoneName) != CanonicalZoneName(zoneName) || !status.Supported || status.Enabled != enabled || status.Signed != enabled {
		return status, MutationOutcomeUnknownError{Cause: fmt.Errorf("PowerDNS DNSSEC readback did not match requested enabled=%t", enabled)}
	}
	return status, nil
}

func (p *PowerDNSProvider) ExportTrustAnchor(ctx context.Context, zoneName string) (DNSSECTrustAnchor, error) {
	zoneName = CanonicalZoneName(zoneName)
	_, anchor, err := p.dnssecKeys(ctx, zoneName)
	if err != nil {
		return DNSSECTrustAnchor{}, err
	}
	if anchor == nil || (anchor.DS == "" && anchor.DNSKEY == "") {
		return DNSSECTrustAnchor{}, ErrNotImplemented
	}
	return *anchor, nil
}

func (p *PowerDNSProvider) HealthCheck(ctx context.Context) HealthResult {
	var response map[string]any
	if err := p.request(ctx, http.MethodGet, p.serverPath(""), nil, &response); err != nil {
		return HealthResult{Provider: p.Name(), Status: "down", Message: err.Error(), At: timeNowUTC().Format(time.RFC3339Nano)}
	}
	return HealthResult{Provider: p.Name(), Status: "healthy", Message: "PowerDNS API reachable", At: timeNowUTC().Format(time.RFC3339Nano)}
}

func (p *PowerDNSProvider) dnssecKeys(ctx context.Context, zoneName string) ([]DNSSECProviderKey, *DNSSECTrustAnchor, error) {
	var response []struct {
		ID        int             `json:"id"`
		KeyType   string          `json:"keytype"`
		Type      string          `json:"type"`
		Algorithm string          `json:"algorithm"`
		Active    bool            `json:"active"`
		Published bool            `json:"published"`
		DNSKEY    string          `json:"dnskey"`
		DS        json.RawMessage `json:"ds"`
	}
	if err := p.request(ctx, http.MethodGet, p.zonePath(zoneName)+"/cryptokeys", nil, &response); err != nil {
		return nil, nil, err
	}
	keys := make([]DNSSECProviderKey, 0, len(response))
	var anchor *DNSSECTrustAnchor
	for _, key := range response {
		keyID, err := canonicalPowerDNSDNSSECKeyID(key.ID)
		if err != nil {
			return nil, nil, fmt.Errorf("PowerDNS API returned invalid DNSSEC key ID evidence for %s: %w", zoneName, err)
		}
		keyType, err := canonicalPowerDNSDNSSECText(firstNonEmptyDNS(key.KeyType, key.Type, "unknown"), "DNSSEC key type")
		if err != nil {
			return nil, nil, fmt.Errorf("PowerDNS API returned invalid DNSSEC key type evidence for %s: %w", zoneName, err)
		}
		keyType = strings.ToLower(keyType)
		algorithm, err := canonicalPowerDNSDNSSECText(firstNonEmptyDNS(key.Algorithm, "unknown"), "DNSSEC algorithm")
		if err != nil {
			return nil, nil, fmt.Errorf("PowerDNS API returned invalid DNSSEC algorithm evidence for %s: %w", zoneName, err)
		}
		dnskey, err := canonicalPowerDNSDNSSECMaterial(key.DNSKEY, "DNSKEY")
		if err != nil {
			return nil, nil, fmt.Errorf("PowerDNS API returned invalid DNSKEY evidence for %s: %w", zoneName, err)
		}
		ds, err := canonicalPowerDNSDNSSECMaterialValue(key.DS, "DS")
		if err != nil {
			return nil, nil, fmt.Errorf("PowerDNS API returned invalid DS evidence for %s: %w", zoneName, err)
		}
		status := "inactive"
		if key.Active {
			status = "active"
		}
		out := DNSSECProviderKey{
			KeyType:   keyType,
			Algorithm: algorithm,
			KeyTag:    keyID,
			DNSKEY:    dnskey,
			DS:        ds,
			Status:    status,
			Active:    key.Active,
		}
		keys = append(keys, out)
		if anchor == nil && key.Active && (ds != "" || dnskey != "") {
			anchor = &DNSSECTrustAnchor{
				Name:   zoneName,
				Type:   trustAnchorType(ds, dnskey),
				DNSKEY: dnskey,
				DS:     ds,
				Status: "published",
			}
		}
	}
	return keys, anchor, nil
}

func canonicalPowerDNSDNSSECKeyID(id int) (int, error) {
	if id < 0 || int64(id) > math.MaxUint32 {
		return 0, fmt.Errorf("DNSSEC key ID %d is outside uint32 range", id)
	}
	return id, nil
}

func canonicalPowerDNSDNSSECText(value string, field string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", fmt.Errorf("%s is empty", field)
	}
	if len(value) > 128 || hasControl(value) {
		return "", fmt.Errorf("%s is invalid", field)
	}
	return value, nil
}

func canonicalPowerDNSDNSSECMaterial(value string, field string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	if len(value) > maxPowerDNSDNSSECTextLength || hasControl(value) {
		return "", fmt.Errorf("%s material is invalid", field)
	}
	return value, nil
}

func canonicalPowerDNSDNSSECMaterialValue(raw json.RawMessage, field string) (string, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return "", nil
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return canonicalPowerDNSDNSSECMaterial(single, field)
	}
	var values []string
	if err := json.Unmarshal(raw, &values); err != nil {
		return "", fmt.Errorf("%s material must be a string or string array", field)
	}
	canonical := make([]string, 0, len(values))
	for _, value := range values {
		material, err := canonicalPowerDNSDNSSECMaterial(value, field)
		if err != nil {
			return "", err
		}
		if material != "" {
			canonical = append(canonical, material)
		}
	}
	if len(canonical) == 0 {
		return "", nil
	}
	if strings.EqualFold(field, "DS") {
		for _, digestType := range []string{"2", "4"} {
			for _, material := range canonical {
				parts := strings.Fields(material)
				if len(parts) >= 4 && parts[2] == digestType {
					return material, nil
				}
			}
		}
	}
	sort.Strings(canonical)
	return canonical[0], nil
}

func hasActiveDNSSECKeyMaterial(keys []DNSSECProviderKey) bool {
	for _, key := range keys {
		if key.Active && (key.DNSKEY != "" || key.DS != "") {
			return true
		}
	}
	return false
}

func dnssecStatusString(enabled bool, signed bool) string {
	if !enabled {
		return "disabled"
	}
	if !signed {
		return "enabled"
	}
	return "signed"
}

func isPowerDNSNotFound(err error) bool {
	var pdnsErr PowerDNSError
	if errors.As(err, &pdnsErr) {
		return pdnsErr.StatusCode == http.StatusNotFound || pdnsErr.StatusCode == http.StatusNotImplemented
	}
	return false
}

func safePowerDNSError(err error) string {
	if err == nil {
		return ""
	}
	message := err.Error()
	if len(message) > 240 {
		return message[:240]
	}
	return message
}

func trustAnchorType(ds string, dnskey string) string {
	if strings.TrimSpace(ds) != "" {
		return "DS"
	}
	if strings.TrimSpace(dnskey) != "" {
		return "DNSKEY"
	}
	return "DS"
}

func firstNonEmptyDNS(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func (p *PowerDNSProvider) serverPath(path string) string {
	if path == "" {
		return "/api/v1/servers/" + url.PathEscape(p.serverID)
	}
	return "/api/v1/servers/" + url.PathEscape(p.serverID) + path
}

func (p *PowerDNSProvider) zonePath(zoneName string) string {
	return p.serverPath("/zones/" + url.PathEscape(CanonicalZoneName(zoneName)))
}

func (p *PowerDNSProvider) request(ctx context.Context, method string, path string, body any, target any) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.apiURL+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("X-API-Key", p.apiKey)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	client := p.client.Load()
	if client == nil {
		return errors.New("PowerDNS HTTP client is not loaded")
	}
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, errPowerDNSRedirect) {
			if isMutatingHTTPMethod(method) {
				return MutationOutcomeUnknownError{Cause: errPowerDNSRedirect}
			}
			return errPowerDNSRedirect
		}
		if isMutatingHTTPMethod(method) {
			return MutationOutcomeUnknownError{Cause: err}
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		providerErr := PowerDNSError{
			Method:     method,
			Path:       path,
			StatusCode: resp.StatusCode,
			Message:    p.redactedPowerDNSMessage(data),
		}
		if isMutatingHTTPMethod(method) {
			return MutationOutcomeUnknownError{Cause: providerErr}
		}
		return providerErr
	}
	if target == nil {
		return nil
	}
	if err := p.decodeSuccessResponse(resp.Body, method, path, target); err != nil {
		if isMutatingHTTPMethod(method) {
			return MutationOutcomeUnknownError{Cause: err}
		}
		return err
	}
	return nil
}

func (p *PowerDNSProvider) decodeSuccessResponse(body io.Reader, method string, path string, target any) error {
	data, err := io.ReadAll(io.LimitReader(body, maxPowerDNSSuccessResponseBody+1))
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return fmt.Errorf("PowerDNS API %s %s returned empty response body", method, path)
	}
	if len(data) > maxPowerDNSSuccessResponseBody {
		return fmt.Errorf("PowerDNS API %s %s response body exceeds size limit", method, path)
	}
	if err := rejectDuplicatePowerDNSSuccessResponseFields(data); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return fmt.Errorf("PowerDNS API %s %s returned trailing response data", method, path)
	}
	return nil
}

func rejectDuplicatePowerDNSSuccessResponseFields(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	return rejectDuplicatePowerDNSSuccessResponseValue(decoder)
}

func rejectDuplicatePowerDNSSuccessResponseValue(decoder *json.Decoder) error {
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
				return errors.New("PowerDNS response object key is invalid")
			}
			canonicalKey := strings.ToLower(key)
			if _, exists := seen[canonicalKey]; exists {
				return errors.New("PowerDNS response contains duplicate fields")
			}
			seen[canonicalKey] = struct{}{}
			if err := rejectDuplicatePowerDNSSuccessResponseValue(decoder); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return errors.New("PowerDNS response object is invalid")
		}
	case '[':
		for decoder.More() {
			if err := rejectDuplicatePowerDNSSuccessResponseValue(decoder); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return errors.New("PowerDNS response array is invalid")
		}
	default:
		return errors.New("PowerDNS response is invalid")
	}
	return nil
}

func isMutatingHTTPMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

type powerDNSZoneCreate struct {
	Name        string          `json:"name"`
	Kind        string          `json:"kind"`
	SOAEditAPI  string          `json:"soa_edit_api"`
	Masters     []string        `json:"masters"`
	NameServers []string        `json:"nameservers"`
	RRSets      []powerDNSRRSet `json:"rrsets,omitempty"`
}

type powerDNSZonePatch struct {
	RRSets []powerDNSRRSet `json:"rrsets"`
}

type powerDNSZoneUpdate struct {
	Kind string `json:"kind"`
}

type powerDNSZoneResponse struct {
	Name    string          `json:"name"`
	Kind    string          `json:"kind"`
	Serial  int64           `json:"serial"`
	Type    string          `json:"type"`
	Catalog string          `json:"catalog"`
	RRSets  []powerDNSRRSet `json:"rrsets"`
}

type powerDNSDNSSECZoneStatusResponse struct {
	Name   string `json:"name"`
	DNSSEC *bool  `json:"dnssec"`
}

type powerDNSRRSet struct {
	Name       string           `json:"name"`
	Type       string           `json:"type"`
	TTL        int              `json:"ttl,omitempty"`
	ChangeType string           `json:"changetype,omitempty"`
	Records    []powerDNSRecord `json:"records,omitempty"`
}

type powerDNSRecord struct {
	Content  string `json:"content"`
	Disabled bool   `json:"disabled"`
}

func powerDNSZoneKind(kind models.ZoneType) string {
	switch kind {
	case models.ZoneTypeSecondary:
		return "Slave"
	default:
		return "Native"
	}
}

func powerDNSModelZoneKind(kind string) models.ZoneType {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "slave", "secondary":
		return models.ZoneTypeSecondary
	case "native", "master", "primary":
		return models.ZoneTypePrimary
	default:
		return ""
	}
}

func powerDNSReadbackZoneKind(kind string) (models.ZoneType, error) {
	modelKind := powerDNSModelZoneKind(kind)
	if modelKind == "" {
		return "", fmt.Errorf("unsupported PowerDNS zone kind %q", kind)
	}
	return modelKind, nil
}

func canonicalPowerDNSProviderType(providerType string) (string, error) {
	providerType = strings.TrimSpace(providerType)
	switch strings.ToLower(providerType) {
	case "":
		return "", nil
	case "zone":
		return "Zone", nil
	case "producer":
		return "Producer", nil
	case "consumer":
		return "Consumer", nil
	default:
		return "", fmt.Errorf("unsupported PowerDNS provider type %q", providerType)
	}
}

func canonicalPowerDNSDNSSECEnabled(enabled *bool) (bool, error) {
	if enabled == nil {
		return false, errors.New("DNSSEC status field is required")
	}
	return *enabled, nil
}

func powerDNSRRSets(zoneName string, recordSets []RecordSet, changeType string) []powerDNSRRSet {
	out := make([]powerDNSRRSet, 0, len(recordSets))
	for _, recordSet := range recordSets {
		records := make([]powerDNSRecord, 0, len(recordSet.Values))
		for _, value := range recordSet.Values {
			records = append(records, powerDNSRecord{
				Content:  powerDNSRecordContent(recordSet.Type, value),
				Disabled: false,
			})
		}
		out = append(out, powerDNSRRSet{
			Name:       powerDNSRecordName(zoneName, recordSet.Name),
			Type:       string(recordSet.Type),
			TTL:        recordSet.TTL,
			ChangeType: changeType,
			Records:    records,
		})
	}
	return out
}

func powerDNSDefaultZoneRRSets(zoneName string) []powerDNSRRSet {
	return []powerDNSRRSet{
		{
			Name: zoneName,
			Type: "SOA",
			TTL:  300,
			Records: []powerDNSRecord{{
				Content:  fmt.Sprintf("ns1.%s hostmaster.%s 2026072401 3600 600 86400 300", zoneName, zoneName),
				Disabled: false,
			}},
		},
		{
			Name: zoneName,
			Type: "NS",
			TTL:  300,
			Records: []powerDNSRecord{{
				Content:  "ns1." + zoneName,
				Disabled: false,
			}},
		},
	}
}

func powerDNSRRSetsContainType(rrsets []powerDNSRRSet, recordType string) bool {
	for _, rrset := range rrsets {
		if strings.EqualFold(rrset.Type, recordType) {
			return true
		}
	}
	return false
}

func powerDNSRecordName(zoneName string, name string) string {
	zoneName = CanonicalZoneName(zoneName)
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" || name == "@" || name == "." {
		return zoneName
	}

	zoneWithoutDot := strings.TrimSuffix(zoneName, ".")
	name = strings.TrimSuffix(name, ".")
	if name == zoneWithoutDot || strings.HasSuffix(name, "."+zoneWithoutDot) {
		return name + "."
	}
	return name + "." + zoneName
}

func relativeRecordNameForZone(zoneName string, name string) string {
	zoneName = CanonicalZoneName(zoneName)
	name = CanonicalZoneName(name)
	if name == zoneName {
		return "@"
	}
	suffix := "." + zoneName
	if strings.HasSuffix(name, suffix) {
		return strings.TrimSuffix(name, suffix)
	}
	return strings.TrimSuffix(name, ".")
}

func powerDNSRecordContent(recordType models.RecordType, value string) string {
	value = strings.TrimSpace(value)
	switch recordType {
	case models.RecordTypeTXT:
		return powerDNSTXTContent(value)
	case models.RecordTypeCNAME, models.RecordTypeNS, models.RecordTypePTR:
		return CanonicalZoneName(value)
	case models.RecordTypeMX:
		parts := strings.Fields(value)
		if len(parts) == 2 {
			return parts[0] + " " + CanonicalZoneName(parts[1])
		}
	case models.RecordTypeSRV:
		parts := strings.Fields(value)
		if len(parts) == 4 {
			return strings.Join(parts[:3], " ") + " " + CanonicalZoneName(parts[3])
		}
	case models.RecordTypeSOA:
		parts := strings.Fields(value)
		if len(parts) == 7 {
			parts[0] = CanonicalZoneName(parts[0])
			parts[1] = CanonicalZoneName(parts[1])
			return strings.Join(parts, " ")
		}
	}
	return value
}

func powerDNSTXTContent(value string) string {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, `"`) && strings.HasSuffix(value, `"`) && len(value) >= 2 {
		if unquoted, err := strconv.Unquote(value); err == nil {
			value = unquoted
		}
	}
	escaped := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value)
	return `"` + escaped + `"`
}

func powerDNSObservedRecordContent(recordType models.RecordType, value string) string {
	value = strings.TrimSpace(value)
	if recordType != models.RecordTypeTXT {
		return value
	}
	if strings.HasPrefix(value, `"`) && strings.HasSuffix(value, `"`) && len(value) >= 2 {
		if unquoted, err := strconv.Unquote(value); err == nil {
			return unquoted
		}
	}
	return value
}

var (
	powerDNSSingleQuotedTokenLikePattern = regexp.MustCompile(`'[A-Za-z0-9_-]{20,}'`)
	powerDNSDoubleQuotedTokenLikePattern = regexp.MustCompile(`"[A-Za-z0-9_-]{20,}"`)
)

func (p *PowerDNSProvider) redactedPowerDNSMessage(data []byte) string {
	message := strings.TrimSpace(string(data))
	if len(message) > 512 {
		message = message[:512]
	}
	if p.apiKey != "" {
		message = strings.ReplaceAll(message, p.apiKey, "<redacted>")
	}
	message = powerDNSSingleQuotedTokenLikePattern.ReplaceAllString(message, `'<redacted>'`)
	message = powerDNSDoubleQuotedTokenLikePattern.ReplaceAllString(message, `"<redacted>"`)
	return message
}
