package writer

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	maxPowerDNSAPIKeyBytes         = 4096
	maxPowerDNSTLSMaterialBytes    = 1 << 20
	powerDNSAuthorityMarkerAccount = "hexdns-zone-writer"
	powerDNSAuthorityMarkerKind    = "HEXDNS-WRITER-FENCE"
)

// PowerDNSBackendConfig is intentionally consumed only by the privileged
// writer process. The Agent renderer and Manager never receive this object.
type PowerDNSBackendConfig struct {
	APIURL                   string
	APIKey                   string
	AllowHTTP                bool
	ServerID                 string
	Timeout                  time.Duration
	CAFile                   string
	ClientCertFile           string
	ClientKeyFile            string
	TLSServerName            string
	AuthorityMarker          bool
	RequireAuthorityMetadata bool
}

type PowerDNSBackend struct {
	apiURL                   string
	apiKey                   string
	serverID                 string
	authorityMarker          bool
	requireAuthorityMetadata bool
	client                   *http.Client
}

type PowerDNSError struct {
	Method     string
	Path       string
	StatusCode int
}

func (e PowerDNSError) Error() string {
	return fmt.Sprintf("PowerDNS writer request %s %s returned status %d", e.Method, e.Path, e.StatusCode)
}

func NewPowerDNSBackend(cfg PowerDNSBackendConfig) (*PowerDNSBackend, error) {
	apiKey := strings.TrimSpace(cfg.APIKey)
	apiURL := strings.TrimSpace(cfg.APIURL)
	if apiURL == "" || apiKey == "" {
		return nil, errors.New("PowerDNS writer API URL and API key are required")
	}
	if cfg.RequireAuthorityMetadata && !cfg.AuthorityMarker {
		return nil, errors.New("PowerDNS authority metadata requirement needs authority marker enabled")
	}
	if apiURL != cfg.APIURL {
		return nil, errors.New("PowerDNS writer API URL must not include surrounding whitespace")
	}
	if !utf8.ValidString(apiURL) || hasReplacementRune(apiURL) || hasControl(apiURL) {
		return nil, errors.New("PowerDNS writer API URL is invalid")
	}
	if apiKey != cfg.APIKey {
		return nil, errors.New("PowerDNS writer API key must not include surrounding whitespace")
	}
	if len(apiKey) > maxPowerDNSAPIKeyBytes || !utf8.ValidString(apiKey) || hasReplacementRune(apiKey) || strings.ContainsFunc(apiKey, unicode.IsControl) {
		return nil, errors.New("PowerDNS writer API key is invalid")
	}
	parsed, err := url.Parse(strings.TrimRight(apiURL, "/"))
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil, errors.New("PowerDNS writer API URL must use http or https")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return nil, errors.New("PowerDNS writer API URL must not include userinfo, query, or fragment")
	}
	if err := validatePowerDNSAPIURLHost(parsed.Hostname()); err != nil {
		return nil, err
	}
	if parsed.Scheme == "http" && !cfg.AllowHTTP {
		return nil, errors.New("PowerDNS writer requires HTTPS unless explicitly allowed for lab use")
	}
	timeout, err := normalizeGatewayTimeout(cfg.Timeout)
	if err != nil {
		return nil, err
	}
	tlsServerName, err := NormalizePowerDNSTLSServerName(cfg.TLSServerName)
	if err != nil {
		return nil, err
	}
	cfg.TLSServerName = tlsServerName
	client, err := newPowerDNSClient(cfg, parsed, timeout)
	if err != nil {
		return nil, err
	}
	serverID, err := NormalizePowerDNSServerID(cfg.ServerID)
	if err != nil {
		return nil, err
	}
	return &PowerDNSBackend{apiURL: parsed.String(), apiKey: apiKey, serverID: serverID, authorityMarker: cfg.AuthorityMarker, requireAuthorityMetadata: cfg.RequireAuthorityMetadata, client: client}, nil
}

func validatePowerDNSAPIURLHost(host string) error {
	if host == "" {
		return errors.New("PowerDNS writer API URL must include a host")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if addr.IsUnspecified() || addr.IsMulticast() {
			return errors.New("PowerDNS writer API URL host is unsafe")
		}
	}
	return nil
}

func (p *PowerDNSBackend) Replace(ctx context.Context, request Request) (Result, error) {
	return p.replace(ctx, request, nil)
}

func (p *PowerDNSBackend) replaceAfterAuthorityMarker(ctx context.Context, request Request, expectedMarker string, expectedPresent bool) (Result, error) {
	return p.replace(ctx, request, &powerDNSAuthorityMarkerExpectation{marker: expectedMarker, present: expectedPresent})
}

type powerDNSAuthorityMarkerExpectation struct {
	marker  string
	present bool
}

func (p *PowerDNSBackend) replace(ctx context.Context, request Request, expectedAuthorityMarker *powerDNSAuthorityMarkerExpectation) (Result, error) {
	if p == nil {
		return Result{}, ErrGatewayUnavailable
	}
	if err := request.ValidateAt(time.Now().UTC()); err != nil {
		return Result{}, err
	}
	canonical, err := request.Canonicalize()
	if err != nil {
		return Result{}, err
	}
	if err := validatePowerDNSReplacementRequest(canonical); err != nil {
		return Result{}, err
	}
	desiredHash, err := CanonicalRecordSetsHash(canonical.ZoneName, canonical.RecordSets)
	if err != nil {
		return Result{}, err
	}
	currentKeys, currentReadback, err := p.readRRSetKeys(ctx, canonical.ZoneName)
	if err != nil {
		return Result{}, err
	}
	if p.authorityMarker && p.requireAuthorityMetadata {
		if err := p.preflightRequiredAuthorityMetadata(ctx, canonical.ZoneName); err != nil {
			return Result{}, fmt.Errorf("%w: PowerDNS authority metadata preflight failed", ErrGatewayRejected)
		}
	}
	if expectedAuthorityMarker != nil {
		if err := p.verifyExpectedAuthorityMarker(ctx, canonical.ZoneName, *expectedAuthorityMarker); err != nil {
			return Result{}, err
		}
	}
	desiredSOASerial, err := requestSOASerial(canonical)
	if err != nil {
		return Result{}, err
	}
	if desiredSOASerial < currentReadback.SOASerial {
		return Result{}, fmt.Errorf("%w: desired SOA serial is older than current PowerDNS state", ErrGatewayRejected)
	}
	if desiredSOASerial == currentReadback.SOASerial {
		if err := VerifyReadback(canonical, currentReadback); err != nil {
			return Result{}, fmt.Errorf("%w: desired SOA serial must advance current PowerDNS state", ErrGatewayRejected)
		}
		if p.authorityMarker {
			expectedMarker, err := authorityMarkerForRequest(canonical, desiredHash)
			if err != nil {
				return Result{}, err
			}
			marker, present, err := p.ReadAuthorityMarker(ctx, canonical.ZoneName)
			if err != nil || !present || marker != expectedMarker {
				return Result{}, fmt.Errorf("%w: desired SOA serial must advance current PowerDNS state", ErrGatewayRejected)
			}
		}
		return Result{
			Applied:           true,
			Idempotent:        true,
			DesiredStateHash:  desiredHash,
			ObservedStateHash: mustRecordSetHash(currentReadback.ZoneName, currentReadback.RecordSets),
			ObservedSOASerial: currentReadback.SOASerial,
		}, nil
	}
	var authorityMarker string
	if p.authorityMarker {
		authorityMarker, err = authorityMarkerForRequest(canonical, desiredHash)
		if err != nil {
			return Result{}, err
		}
	}
	payload, err := powerDNSCompleteReplacementPatch(canonical, currentKeys, authorityMarker)
	if err != nil {
		return Result{}, err
	}
	path := p.zonePath(canonical.ZoneName)
	if err := p.request(ctx, http.MethodPatch, path, payload, nil); err != nil {
		return Result{}, err
	}
	readback, err := p.Read(ctx, canonical.ZoneName)
	if err != nil {
		return Result{}, err
	}
	if err := VerifyReadback(canonical, readback); err != nil {
		if !errors.Is(err, ErrReadbackMismatch) {
			return Result{}, err
		}
		return Result{
			Applied:           true,
			DesiredStateHash:  desiredHash,
			ObservedStateHash: mustRecordSetHash(readback.ZoneName, readback.RecordSets),
			ObservedSOASerial: readback.SOASerial,
		}, err
	}
	result := Result{
		Applied:           true,
		DesiredStateHash:  desiredHash,
		ObservedStateHash: mustRecordSetHash(readback.ZoneName, readback.RecordSets),
		ObservedSOASerial: readback.SOASerial,
	}
	if p.authorityMarker {
		if err := p.writeAuthorityMarker(ctx, canonical.ZoneName, authorityMarker); err != nil && (p.requireAuthorityMetadata || !powerDNSMetadataUnsupported(err)) {
			return result, err
		}
		marker, present, err := p.ReadAuthorityMarker(ctx, canonical.ZoneName)
		if err != nil {
			return result, err
		}
		if !present || marker != authorityMarker {
			return result, ErrReadbackMismatch
		}
	}
	return result, nil
}

func (p *PowerDNSBackend) verifyExpectedAuthorityMarker(ctx context.Context, zoneName string, expected powerDNSAuthorityMarkerExpectation) error {
	if !p.authorityMarker {
		return nil
	}
	if expected.present && !validAuthorityMarker(expected.marker) {
		return ErrGatewayProtocol
	}
	marker, present, err := p.ReadAuthorityMarker(ctx, zoneName)
	if err != nil {
		return fmt.Errorf("%w: PowerDNS authority marker compare failed", ErrGatewayRejected)
	}
	if present != expected.present {
		return fmt.Errorf("%w: PowerDNS authority marker compare failed", ErrGatewayRejected)
	}
	if expected.present && marker != expected.marker {
		return fmt.Errorf("%w: PowerDNS authority marker compare failed", ErrGatewayRejected)
	}
	if !expected.present && marker != "" {
		return fmt.Errorf("%w: PowerDNS authority marker compare failed", ErrGatewayRejected)
	}
	return nil
}

func (p *PowerDNSBackend) Read(ctx context.Context, zoneName string) (Readback, error) {
	if p == nil {
		return Readback{}, ErrGatewayUnavailable
	}
	if err := validateReadZoneName(zoneName); err != nil {
		return Readback{}, err
	}
	var response powerDNSZoneResponse
	if err := p.request(ctx, http.MethodGet, p.zonePath(zoneName), nil, &response); err != nil {
		return Readback{}, err
	}
	return powerDNSReadback(zoneName, response)
}

func (p *PowerDNSBackend) ReadAuthorityMarker(ctx context.Context, zoneName string) (string, bool, error) {
	if p == nil {
		return "", false, ErrGatewayUnavailable
	}
	if !p.authorityMarker {
		return "", false, nil
	}
	if err := validateReadZoneName(zoneName); err != nil {
		return "", false, err
	}
	var response powerDNSZoneResponse
	if err := p.request(ctx, http.MethodGet, p.zonePath(zoneName), nil, &response); err != nil {
		return "", false, err
	}
	if _, err := powerDNSReadbackForKeyDiscovery(zoneName, response); err != nil {
		return "", false, err
	}
	commentMarker, commentPresent, err := powerDNSAuthorityMarkerFromRRsets(zoneName, response.RRSets)
	if err != nil {
		return "", false, err
	}
	metadataMarker, metadataPresent, err := p.readAuthorityMarkerMetadata(ctx, zoneName)
	if err != nil {
		return "", false, err
	}
	if metadataPresent && commentPresent && metadataMarker != commentMarker {
		return "", false, ErrGatewayProtocol
	}
	if metadataPresent {
		return metadataMarker, true, nil
	}
	return commentMarker, commentPresent, nil
}

func (p *PowerDNSBackend) readRRSetKeys(ctx context.Context, zoneName string) ([]powerDNSRRSetKey, Readback, error) {
	if err := validateReadZoneName(zoneName); err != nil {
		return nil, Readback{}, err
	}
	var response powerDNSZoneResponse
	if err := p.request(ctx, http.MethodGet, p.zonePath(zoneName), nil, &response); err != nil {
		return nil, Readback{}, err
	}
	readback, err := powerDNSReadbackForKeyDiscovery(zoneName, response)
	if err != nil {
		return nil, Readback{}, err
	}
	keys, err := powerDNSObservedRRSetKeys(zoneName, response.RRSets)
	if err != nil {
		return nil, Readback{}, err
	}
	return keys, readback, nil
}

func powerDNSReadback(zoneName string, response powerDNSZoneResponse) (Readback, error) {
	return powerDNSReadbackWithOptions(zoneName, response, powerDNSReadbackOptions{})
}

func powerDNSReadbackForKeyDiscovery(zoneName string, response powerDNSZoneResponse) (Readback, error) {
	return powerDNSReadbackWithOptions(zoneName, response, powerDNSReadbackOptions{allowDisabledRecords: true})
}

type powerDNSReadbackOptions struct {
	allowDisabledRecords bool
}

func powerDNSReadbackWithOptions(zoneName string, response powerDNSZoneResponse, options powerDNSReadbackOptions) (Readback, error) {
	observedZone, err := powerDNSResponseZoneName(zoneName, response.Name)
	if err != nil {
		return Readback{}, err
	}
	if response.Serial == 0 {
		return Readback{}, fmt.Errorf("%w: PowerDNS zone serial is invalid", ErrInvalidReadback)
	}
	readback := Readback{ZoneName: observedZone, SOASerial: response.Serial}
	seenRRSetIdentities := make(map[string]struct{}, len(response.RRSets))
	for _, rrset := range response.RRSets {
		if rrset.Name != strings.TrimSpace(rrset.Name) || rrset.Type != strings.TrimSpace(rrset.Type) {
			return Readback{}, fmt.Errorf("%w: PowerDNS RRset identity is invalid", ErrInvalidReadback)
		}
		name := strings.ToLower(rrset.Name)
		typ := strings.ToUpper(rrset.Type)
		if rrset.Name != name || rrset.Type != typ {
			return Readback{}, fmt.Errorf("%w: PowerDNS RRset identity is invalid", ErrInvalidReadback)
		}
		if name == "" || typ == "" {
			return Readback{}, ErrGatewayProtocol
		}
		if !validOwnerName(name, observedZone) || !validRecordType(typ) {
			return Readback{}, fmt.Errorf("%w: PowerDNS RRset identity is invalid", ErrInvalidReadback)
		}
		key := powerDNSRRSetKeyString(powerDNSRRSetKey{Name: name, Type: typ})
		if _, exists := seenRRSetIdentities[key]; exists {
			return Readback{}, fmt.Errorf("%w: PowerDNS RRset identity is duplicated", ErrInvalidReadback)
		}
		seenRRSetIdentities[key] = struct{}{}
		values := make([]string, 0, len(rrset.Records))
		for _, record := range rrset.Records {
			if record.Disabled {
				if !options.allowDisabledRecords {
					return Readback{}, fmt.Errorf("%w: PowerDNS readback contains disabled records", ErrInvalidReadback)
				}
				continue
			}
			values = append(values, record.Content)
		}
		if typ == "SOA" {
			if name != observedZone {
				return Readback{}, fmt.Errorf("%w: PowerDNS SOA RRset must be at the zone apex", ErrInvalidReadback)
			}
			if len(values) != 1 {
				return Readback{}, fmt.Errorf("%w: PowerDNS SOA RRset must contain exactly one active value", ErrInvalidReadback)
			}
			serial, serialErr := soaSerial(values[0])
			if serialErr != nil || serial == 0 {
				return Readback{}, fmt.Errorf("%w: PowerDNS SOA serial is invalid", ErrInvalidReadback)
			}
			if readback.SOASerial != 0 && readback.SOASerial != serial {
				return Readback{}, fmt.Errorf("%w: PowerDNS zone serial differs from apex SOA serial", ErrInvalidReadback)
			}
			readback.SOASerial = serial
		}
		if len(values) == 0 {
			continue
		}
		observedValues, err := powerDNSObservedRecordContents(typ, values)
		if err != nil {
			return Readback{}, fmt.Errorf("%w: PowerDNS TXT RRset content is invalid", ErrInvalidReadback)
		}
		readback.RecordSets = append(readback.RecordSets, RecordSet{
			Name: name, Type: typ, TTL: rrset.TTL, Values: observedValues,
		})
	}
	if _, err := ReadbackSOASerial(zoneName, readback); err != nil {
		return Readback{}, err
	}
	return readback, nil
}

func powerDNSResponseZoneName(zoneName string, responseName string) (string, error) {
	if responseName != strings.TrimSpace(responseName) {
		return "", fmt.Errorf("%w: zone name differs", ErrInvalidReadback)
	}
	observedZone := strings.ToLower(responseName)
	if responseName != observedZone {
		return "", fmt.Errorf("%w: zone name differs", ErrInvalidReadback)
	}
	if observedZone == "" || !validZoneName(observedZone) || observedZone != strings.ToLower(zoneName) {
		return "", fmt.Errorf("%w: zone name differs", ErrInvalidReadback)
	}
	return observedZone, nil
}

func validatePowerDNSReplacementRequest(request Request) error {
	if err := validateCompleteZoneApexSOA(request.ZoneName, request.RecordSets); err != nil {
		return fmt.Errorf("%w: PowerDNS replacement %v", ErrGatewayRejected, err)
	}
	return nil
}

type powerDNSZoneResponse struct {
	Name   string          `json:"name"`
	Serial uint32          `json:"serial"`
	RRSets []powerDNSRRSet `json:"rrsets"`
}

type powerDNSPatch struct {
	RRSets []powerDNSRRSet `json:"rrsets"`
}

type powerDNSRRSet struct {
	Name       string            `json:"name"`
	Type       string            `json:"type"`
	TTL        int               `json:"ttl,omitempty"`
	ChangeType string            `json:"changetype,omitempty"`
	Records    []powerDNSRecord  `json:"records,omitempty"`
	Comments   []powerDNSComment `json:"comments,omitempty"`
}

type powerDNSRecord struct {
	Content  string `json:"content"`
	Disabled bool   `json:"disabled,omitempty"`
}

type powerDNSComment struct {
	Content    string `json:"content"`
	Account    string `json:"account,omitempty"`
	ModifiedAt int64  `json:"modified_at,omitempty"`
}

type powerDNSMetadata struct {
	Kind     string   `json:"kind,omitempty"`
	Metadata []string `json:"metadata"`
}

type powerDNSRRSetKey struct {
	Name string
	Type string
}

func powerDNSCompleteReplacementPatch(canonical Request, currentKeys []powerDNSRRSetKey, authorityMarker string) (powerDNSPatch, error) {
	desired, err := canonicalRecordSets(canonical.ZoneName, canonical.RecordSets)
	if err != nil {
		return powerDNSPatch{}, err
	}
	if authorityMarker != "" && !validAuthorityMarker(authorityMarker) {
		return powerDNSPatch{}, ErrGatewayProtocol
	}
	desiredKeys := make(map[string]struct{}, len(desired))
	rrsets := make([]powerDNSRRSet, 0, len(currentKeys)+len(desired))
	for _, recordSet := range desired {
		desiredKeys[recordSetKey(recordSet)] = struct{}{}
	}
	for _, key := range currentKeys {
		if _, ok := desiredKeys[powerDNSRRSetKeyString(key)]; ok {
			continue
		}
		rrsets = append(rrsets, powerDNSRRSet{
			Name:       key.Name,
			Type:       key.Type,
			ChangeType: "DELETE",
		})
	}
	for _, recordSet := range desired {
		records := make([]powerDNSRecord, len(recordSet.Values))
		for valueIndex, value := range recordSet.Values {
			records[valueIndex] = powerDNSRecord{Content: powerDNSRecordContent(recordSet.Type, value)}
		}
		var comments []powerDNSComment
		if authorityMarker != "" && recordSet.Name == canonical.ZoneName && recordSet.Type == "SOA" {
			comments = []powerDNSComment{{Content: authorityMarker, Account: powerDNSAuthorityMarkerAccount}}
		}
		rrsets = append(rrsets, powerDNSRRSet{
			Name:       recordSet.Name,
			Type:       recordSet.Type,
			TTL:        recordSet.TTL,
			ChangeType: "REPLACE",
			Records:    records,
			Comments:   comments,
		})
	}
	return powerDNSPatch{RRSets: rrsets}, nil
}

func powerDNSAuthorityMarkerFromRRsets(zoneName string, rrsets []powerDNSRRSet) (string, bool, error) {
	zoneName = strings.ToLower(zoneName)
	if !validZoneName(zoneName) {
		return "", false, fmt.Errorf("%w: zoneName is invalid", ErrInvalidReadback)
	}
	var markers []string
	for _, rrset := range rrsets {
		if strings.ToLower(rrset.Name) != zoneName || strings.ToUpper(rrset.Type) != "SOA" {
			continue
		}
		for _, comment := range rrset.Comments {
			if strings.HasPrefix(comment.Content, AuthorityMarkerPrefix) {
				if comment.Account != powerDNSAuthorityMarkerAccount {
					return "", false, ErrGatewayProtocol
				}
				markers = append(markers, comment.Content)
			}
		}
	}
	if len(markers) == 0 {
		return "", false, nil
	}
	if len(markers) != 1 || !validAuthorityMarker(markers[0]) {
		return "", false, ErrGatewayProtocol
	}
	return markers[0], true, nil
}

func powerDNSObservedRRSetKeys(zoneName string, rrsets []powerDNSRRSet) ([]powerDNSRRSetKey, error) {
	zoneName = strings.ToLower(zoneName)
	if !validZoneName(zoneName) {
		return nil, fmt.Errorf("%w: zoneName is invalid", ErrInvalidReadback)
	}
	keys := make([]powerDNSRRSetKey, 0, len(rrsets))
	seen := make(map[string]struct{}, len(rrsets))
	for _, rrset := range rrsets {
		if rrset.Name != strings.TrimSpace(rrset.Name) || rrset.Type != strings.TrimSpace(rrset.Type) {
			return nil, fmt.Errorf("%w: PowerDNS RRset identity is invalid", ErrInvalidReadback)
		}
		name := strings.ToLower(rrset.Name)
		typ := strings.ToUpper(rrset.Type)
		if rrset.Name != name || rrset.Type != typ {
			return nil, fmt.Errorf("%w: PowerDNS RRset identity is invalid", ErrInvalidReadback)
		}
		if !validOwnerName(name, zoneName) || !validRecordType(typ) {
			return nil, fmt.Errorf("%w: PowerDNS RRset identity is invalid", ErrInvalidReadback)
		}
		key := powerDNSRRSetKey{Name: name, Type: typ}
		keyString := powerDNSRRSetKeyString(key)
		if _, ok := seen[keyString]; ok {
			return nil, fmt.Errorf("%w: PowerDNS RRset identity is duplicated", ErrInvalidReadback)
		}
		seen[keyString] = struct{}{}
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Name != keys[j].Name {
			return keys[i].Name < keys[j].Name
		}
		return keys[i].Type < keys[j].Type
	})
	return keys, nil
}

func recordSetKey(recordSet RecordSet) string {
	return recordSet.Name + "\x00" + recordSet.Type
}

func powerDNSRRSetKeyString(key powerDNSRRSetKey) string {
	return key.Name + "\x00" + key.Type
}

func (p *PowerDNSBackend) zonePath(zoneName string) string {
	return "/api/v1/servers/" + url.PathEscape(p.serverID) + "/zones/" + url.PathEscape(strings.ToLower(strings.TrimSpace(zoneName)))
}

func (p *PowerDNSBackend) metadataPath(zoneName string, kind string) string {
	return p.zonePath(zoneName) + "/metadata/" + url.PathEscape(kind)
}

func (p *PowerDNSBackend) writeAuthorityMarker(ctx context.Context, zoneName string, marker string) error {
	if !validAuthorityMarker(marker) {
		return ErrGatewayProtocol
	}
	return p.writeAuthorityMarkerMetadata(ctx, zoneName, []string{marker})
}

func (p *PowerDNSBackend) writeAuthorityMarkerMetadata(ctx context.Context, zoneName string, metadata []string) error {
	if metadata == nil {
		metadata = []string{}
	}
	payload := powerDNSMetadata{Kind: powerDNSAuthorityMarkerKind, Metadata: metadata}
	return p.request(ctx, http.MethodPut, p.metadataPath(zoneName, powerDNSAuthorityMarkerKind), payload, nil)
}

func (p *PowerDNSBackend) preflightRequiredAuthorityMetadata(ctx context.Context, zoneName string) error {
	marker, present, err := p.readAuthorityMarkerMetadata(ctx, zoneName)
	if err != nil {
		return err
	}
	if present {
		if err := p.writeAuthorityMarkerMetadata(ctx, zoneName, []string{marker}); err != nil {
			return err
		}
		verifiedMarker, verifiedPresent, err := p.readAuthorityMarkerMetadata(ctx, zoneName)
		if err != nil {
			return err
		}
		if !verifiedPresent || verifiedMarker != marker {
			return ErrGatewayProtocol
		}
		return nil
	}
	if err := p.writeAuthorityMarkerMetadata(ctx, zoneName, nil); err != nil {
		return err
	}
	verifiedMarker, verifiedPresent, err := p.readAuthorityMarkerMetadata(ctx, zoneName)
	if err != nil {
		return err
	}
	if verifiedPresent || verifiedMarker != "" {
		return ErrGatewayProtocol
	}
	return nil
}

func (p *PowerDNSBackend) readAuthorityMarkerMetadata(ctx context.Context, zoneName string) (string, bool, error) {
	var response powerDNSMetadata
	err := p.request(ctx, http.MethodGet, p.metadataPath(zoneName, powerDNSAuthorityMarkerKind), nil, &response)
	if err != nil {
		if powerDNSMetadataUnsupported(err) {
			if p.requireAuthorityMetadata {
				return "", false, ErrGatewayProtocol
			}
			return "", false, nil
		}
		return "", false, err
	}
	if response.Kind != powerDNSAuthorityMarkerKind {
		return "", false, ErrGatewayProtocol
	}
	if response.Metadata == nil {
		return "", false, ErrGatewayProtocol
	}
	if len(response.Metadata) == 0 {
		return "", false, nil
	}
	if len(response.Metadata) != 1 || !validAuthorityMarker(response.Metadata[0]) {
		return "", false, ErrGatewayProtocol
	}
	return response.Metadata[0], true, nil
}

func powerDNSMetadataUnsupported(err error) bool {
	var pdnsErr PowerDNSError
	if !errors.As(err, &pdnsErr) {
		return false
	}
	switch pdnsErr.StatusCode {
	case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusUnprocessableEntity:
		return true
	default:
		return false
	}
}

func (p *PowerDNSBackend) request(ctx context.Context, method string, path string, body any, target any) error {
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
		return ErrGatewayUnavailable
	}
	req.Header.Set("X-API-Key", p.apiKey)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return ErrGatewayUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		return PowerDNSError{Method: method, Path: path, StatusCode: resp.StatusCode}
	}
	if target == nil {
		return nil
	}
	if !validPowerDNSJSONContentType(resp.Header.Get("Content-Type")) {
		return ErrGatewayProtocol
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxGatewayMessage+1))
	if err != nil || len(data) > maxGatewayMessage {
		return ErrGatewayProtocol
	}
	if err := rejectDuplicatePowerDNSResponseFields(data); err != nil {
		return ErrGatewayProtocol
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(target); err != nil {
		return ErrGatewayProtocol
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return ErrGatewayProtocol
	}
	return nil
}

func validPowerDNSJSONContentType(value string) bool {
	if strings.TrimSpace(value) == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(value)
	if err != nil {
		return false
	}
	mediaType = strings.ToLower(mediaType)
	return mediaType == "application/json" || strings.HasSuffix(mediaType, "+json")
}

func rejectDuplicatePowerDNSResponseFields(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	return rejectDuplicatePowerDNSResponseValue(decoder)
}

func rejectDuplicatePowerDNSResponseValue(decoder *json.Decoder) error {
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
			if err := rejectDuplicatePowerDNSResponseValue(decoder); err != nil {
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
			if err := rejectDuplicatePowerDNSResponseValue(decoder); err != nil {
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

func newPowerDNSClient(cfg PowerDNSBackendConfig, parsed *url.URL, timeout time.Duration) (*http.Client, error) {
	if parsed.Scheme == "http" {
		if cfg.CAFile != "" || cfg.ClientCertFile != "" || cfg.ClientKeyFile != "" || cfg.TLSServerName != "" {
			return nil, errors.New("PowerDNS TLS settings require an https API URL")
		}
		return newPowerDNSHTTPClient(timeout, nil), nil
	}
	if (cfg.ClientCertFile == "") != (cfg.ClientKeyFile == "") {
		return nil, errors.New("PowerDNS client certificate and key must be configured together")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: cfg.TLSServerName}
	if cfg.CAFile != "" {
		caPEM, err := readPowerDNSTLSMaterial(cfg.CAFile, false)
		if err != nil {
			return nil, errors.New("PowerDNS CA file could not be read")
		}
		certs, err := validatePowerDNSCABundle(caPEM, time.Now().UTC())
		if err != nil {
			return nil, errors.New("PowerDNS CA file is invalid")
		}
		roots := x509.NewCertPool()
		for _, cert := range certs {
			roots.AddCert(cert)
		}
		tlsConfig.RootCAs = roots
	}
	if cfg.ClientCertFile != "" {
		certPEM, certErr := readPowerDNSTLSMaterial(cfg.ClientCertFile, false)
		keyPEM, keyErr := readPowerDNSTLSMaterial(cfg.ClientKeyFile, true)
		if certErr != nil || keyErr != nil {
			return nil, errors.New("PowerDNS client certificate is invalid")
		}
		certificate, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, errors.New("PowerDNS client certificate is invalid")
		}
		if err := validatePowerDNSClientCertificate(certificate, time.Now().UTC()); err != nil {
			return nil, err
		}
		tlsConfig.Certificates = []tls.Certificate{certificate}
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsConfig
	return newPowerDNSHTTPClient(timeout, transport), nil
}

func newPowerDNSHTTPClient(timeout time.Duration, transport http.RoundTripper) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("PowerDNS redirect rejected")
		},
	}
}

func NormalizePowerDNSServerID(raw string) (string, error) {
	if raw == "" {
		return "localhost", nil
	}
	serverID := strings.TrimSpace(raw)
	if serverID == "" || serverID != raw || !validIdentity(serverID, MaxZoneIDBytes) {
		return "", errors.New("PowerDNS server ID is invalid")
	}
	return serverID, nil
}

func NormalizePowerDNSTLSServerName(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	serverName := strings.TrimSpace(raw)
	if serverName == "" || serverName != raw || len(serverName) > 253 || hasControl(serverName) {
		return "", errors.New("PowerDNS TLS server name is invalid")
	}
	if addr, err := netip.ParseAddr(serverName); err == nil {
		addr = addr.Unmap()
		if addr.IsUnspecified() || addr.IsMulticast() {
			return "", errors.New("PowerDNS TLS server name is invalid")
		}
		return addr.String(), nil
	}
	serverName = strings.ToLower(serverName)
	if strings.HasSuffix(serverName, ".") || strings.ContainsAny(serverName, ":/\\[]@?#") {
		return "", errors.New("PowerDNS TLS server name is invalid")
	}
	for _, label := range strings.Split(serverName, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("PowerDNS TLS server name is invalid")
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return "", errors.New("PowerDNS TLS server name is invalid")
			}
		}
	}
	return serverName, nil
}

func validatePowerDNSClientCertificate(certificate tls.Certificate, now time.Time) error {
	if len(certificate.Certificate) == 0 {
		return errors.New("PowerDNS client certificate is invalid")
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return errors.New("PowerDNS client certificate is invalid")
	}
	if leaf.IsCA {
		return errors.New("PowerDNS client certificate must be a non-CA leaf")
	}
	if leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return errors.New("PowerDNS client certificate must allow TLS client signing")
	}
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return errors.New("PowerDNS client certificate is outside its validity interval")
	}
	hasClientAuth := false
	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageClientAuth {
			hasClientAuth = true
			break
		}
	}
	if !hasClientAuth {
		return errors.New("PowerDNS client certificate must allow TLS client authentication")
	}
	return nil
}

func validatePowerDNSCABundle(caPEM []byte, now time.Time) ([]*x509.Certificate, error) {
	remaining := bytes.TrimSpace(caPEM)
	certs := make([]*x509.Certificate, 0, 1)
	for len(remaining) > 0 {
		block, rest := pem.Decode(remaining)
		if block == nil {
			return nil, errors.New("PowerDNS CA file is invalid")
		}
		if block.Type != "CERTIFICATE" {
			return nil, errors.New("PowerDNS CA file is invalid")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.New("PowerDNS CA file is invalid")
		}
		if !cert.BasicConstraintsValid || !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, errors.New("PowerDNS CA file must contain CA certificates")
		}
		if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			return nil, errors.New("PowerDNS CA certificate is outside its validity interval")
		}
		certs = append(certs, cert)
		remaining = bytes.TrimSpace(rest)
	}
	if len(certs) == 0 {
		return nil, errors.New("PowerDNS CA file is invalid")
	}
	return certs, nil
}

func readPowerDNSTLSMaterial(path string, private bool) ([]byte, error) {
	rawPath := path
	path = strings.TrimSpace(path)
	if path == "" || rawPath != path || !utf8.ValidString(path) || hasReplacementRune(path) || strings.ContainsFunc(path, unicode.IsControl) || !filepath.IsAbs(path) {
		return nil, errors.New("PowerDNS TLS material path must be absolute")
	}
	if filepath.Clean(path) != path || filepath.Base(path) == "." || filepath.Dir(path) == string(filepath.Separator) {
		return nil, errors.New("PowerDNS TLS material path must be canonical")
	}
	if err := validatePowerDNSTLSMaterialPath(path); err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, errors.New("PowerDNS TLS material is unavailable")
	}
	if err := validatePowerDNSTLSMaterialInfo(info, private); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errors.New("PowerDNS TLS material is unavailable")
	}
	file := os.NewFile(uintptr(fd), "powerdns-tls-material")
	defer file.Close()
	info, err = file.Stat()
	if err != nil {
		return nil, errors.New("PowerDNS TLS material is unavailable")
	}
	if err := validatePowerDNSTLSMaterialInfo(info, private); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(file, maxPowerDNSTLSMaterialBytes+1))
	if err != nil || len(data) == 0 || len(data) > maxPowerDNSTLSMaterialBytes {
		return nil, errors.New("PowerDNS TLS material is unavailable")
	}
	return data, nil
}

func validatePowerDNSTLSMaterialPath(path string) error {
	materialParent := filepath.Dir(filepath.Clean(path))
	current := materialParent
	for {
		info, err := os.Lstat(current)
		if err != nil {
			return errors.New("PowerDNS TLS material is unavailable")
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return errors.New("PowerDNS TLS material is unavailable")
		}
		if current == materialParent && info.Mode().Perm()&0o022 != 0 {
			return errors.New("PowerDNS TLS material parent must not be group/world writable")
		}
		if current != materialParent && info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0 {
			return errors.New("PowerDNS TLS material ancestor must not be group/world writable unless sticky")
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
		return errors.New("PowerDNS TLS material is unavailable")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return errors.New("PowerDNS TLS material must not be group/world writable")
	}
	if private && info.Mode().Perm()&0o077 != 0 {
		return errors.New("PowerDNS private key must not be group/world accessible")
	}
	if private && !ownedByCurrentUser(info) {
		return errors.New("PowerDNS private key must be owned by the writer user")
	}
	return nil
}

func powerDNSRecordContent(recordType string, value string) string {
	value = strings.TrimSpace(value)
	if strings.EqualFold(recordType, "TXT") {
		return quotePowerDNSTXT(value)
	}
	return value
}

func quotePowerDNSTXT(value string) string {
	if strings.HasPrefix(value, `"`) && strings.HasSuffix(value, `"`) && len(value) >= 2 {
		if unquoted, err := strconv.Unquote(value); err == nil {
			value = unquoted
		}
	}
	escaped := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value)
	return `"` + escaped + `"`
}

func powerDNSObservedRecordContents(recordType string, values []string) ([]string, error) {
	if !strings.EqualFold(recordType, "TXT") {
		return values, nil
	}
	out := make([]string, len(values))
	for index, value := range values {
		if value != strings.TrimSpace(value) {
			return nil, errors.New("TXT record content is invalid")
		}
		normalized, err := normalizeTXTCharacterStrings(value)
		if err != nil {
			return nil, err
		}
		out[index] = normalized
	}
	return out, nil
}

func soaSerial(value string) (uint32, error) {
	fields := strings.Fields(value)
	if len(fields) < 3 {
		return 0, errors.New("SOA value is incomplete")
	}
	serial, err := strconv.ParseUint(fields[2], 10, 32)
	if err != nil {
		return 0, errors.New("SOA serial is invalid")
	}
	return uint32(serial), nil
}

func mustRecordSetHash(zoneName string, sets []RecordSet) string {
	hash, err := CanonicalRecordSetsHash(zoneName, sets)
	if err != nil {
		return ""
	}
	return hash
}
