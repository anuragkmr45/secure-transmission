// Package writer defines the narrow contract between an Agent and the
// node-local DNS writer gateway.  It deliberately contains no PowerDNS
// credentials and does not make network calls.  The gateway implementation
// remains a separate, privileged process; this package only validates the
// complete RRset replacement envelope that it may accept.
package writer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	ProtocolVersion        = "hexdns.agent.zone-writer/v1"
	CanonicalizerVersion   = "hexdns-dns-v1"
	AuthorityMarkerPrefix  = "hexdns-zone-writer/v1:"
	sha256HexBytes         = 64
	MaxRecordSets          = 4096
	MaxValuesPerRecordSet  = 256
	MaxRecordValueBytes    = 4096
	MaxZoneIDBytes         = 128
	MaxDeliveryIDBytes     = 128
	MaxIdempotencyKeyBytes = 128
	MaxCanonicalNameBytes  = 254
	MaxRecordSetTTL        = 7 * 24 * 60 * 60
	maxWriterWindow        = 24 * time.Hour
)

var (
	ErrInvalidRequest   = errors.New("zone-writer request is invalid")
	ErrInvalidReadback  = errors.New("zone-writer readback is invalid")
	ErrReadbackMismatch = errors.New("zone-writer readback does not match desired state")
)

// RecordSet is a complete RRset. Values are not a patch: replacing a set
// replaces every value for the owner/type pair, preserving siblings by making
// them explicit in the desired payload.
type RecordSet struct {
	Name   string   `json:"name"`
	Type   string   `json:"type"`
	TTL    int      `json:"ttl"`
	Values []string `json:"values"`
}

// Request is the signed/fenced unit accepted by a node-local writer gateway.
// No PowerDNS API key, database credential, or private key is represented here.
type Request struct {
	Protocol             string      `json:"protocol"`
	CanonicalizerVersion string      `json:"canonicalizerVersion"`
	DeliveryID           string      `json:"deliveryId"`
	IdempotencyKey       string      `json:"idempotencyKey"`
	ZoneID               string      `json:"zoneId"`
	ZoneName             string      `json:"zoneName"`
	ZoneGeneration       int64       `json:"zoneGeneration"`
	ZoneEpoch            int64       `json:"zoneEpoch"`
	RecoveryEpoch        int64       `json:"recoveryEpoch"`
	FencingToken         int64       `json:"fencingToken"`
	NotBefore            string      `json:"notBefore"`
	ExpiresAt            string      `json:"expiresAt"`
	RecordSets           []RecordSet `json:"recordSets"`
}

// Readback is the effective state returned by the local gateway after a
// replacement. It is intentionally RRset-based so the Agent can require exact
// read-back rather than treating an HTTP success as DNS convergence.
type Readback struct {
	ZoneName   string      `json:"zoneName"`
	RecordSets []RecordSet `json:"recordSets"`
	SOASerial  uint32      `json:"soaSerial,omitempty"`
}

type Result struct {
	Applied           bool   `json:"applied"`
	Idempotent        bool   `json:"idempotent"`
	DesiredStateHash  string `json:"desiredStateHash"`
	ObservedStateHash string `json:"observedStateHash"`
	ObservedSOASerial uint32 `json:"observedSoaSerial,omitempty"`
}

type canonicalRecordSetDocument struct {
	CanonicalizerVersion string   `json:"canonicalizerVersion"`
	Name                 string   `json:"name"`
	Type                 string   `json:"type"`
	TTL                  int      `json:"ttl"`
	Values               []string `json:"values"`
}

type canonicalZoneRecordSetDigest struct {
	Name string `json:"name"`
	Type string `json:"type"`
	TTL  int    `json:"ttl"`
	Hash string `json:"hash"`
}

type canonicalZoneDocument struct {
	CanonicalizerVersion string                         `json:"canonicalizerVersion"`
	Zone                 string                         `json:"zone"`
	RecordSets           []canonicalZoneRecordSetDigest `json:"recordSets"`
}

type canonicalAuthorityMarkerDocument struct {
	CanonicalizerVersion string `json:"canonicalizerVersion"`
	ZoneID               string `json:"zoneId"`
	ZoneName             string `json:"zoneName"`
	ZoneGeneration       int64  `json:"zoneGeneration"`
	ZoneEpoch            int64  `json:"zoneEpoch"`
	RecoveryEpoch        int64  `json:"recoveryEpoch"`
	FencingToken         int64  `json:"fencingToken"`
	DesiredStateHash     string `json:"desiredStateHash"`
	DesiredSOASerial     uint32 `json:"desiredSoaSerial"`
}

// Gateway is the only dependency an Agent-side apply path should receive.
// Implementations must be loopback/Unix-socket scoped and own PowerDNS
// credentials. Manager, browser, and remote Agents must not implement this
// interface with a direct PowerDNS client.
type Gateway interface {
	Replace(ctx context.Context, request Request) (Result, error)
	Read(ctx context.Context, zoneName string) (Readback, error)
}

func (r Request) Validate() error {
	if r.Protocol != ProtocolVersion {
		return fmt.Errorf("%w: protocol must be %q", ErrInvalidRequest, ProtocolVersion)
	}
	if r.CanonicalizerVersion != CanonicalizerVersion {
		return fmt.Errorf("%w: canonicalizerVersion must be %q", ErrInvalidRequest, CanonicalizerVersion)
	}
	if !validIdentity(r.DeliveryID, MaxDeliveryIDBytes) || !validIdentity(r.IdempotencyKey, MaxIdempotencyKeyBytes) {
		return fmt.Errorf("%w: deliveryId and idempotencyKey must be bounded identities", ErrInvalidRequest)
	}
	if !validIdentity(r.ZoneID, MaxZoneIDBytes) || !validZoneIdentityName(r.ZoneName) {
		return fmt.Errorf("%w: zone identity is invalid", ErrInvalidRequest)
	}
	if r.ZoneGeneration <= 0 || r.ZoneEpoch <= 0 || r.RecoveryEpoch <= 0 || r.FencingToken <= 0 {
		return fmt.Errorf("%w: generation, epochs, and fencingToken must be positive", ErrInvalidRequest)
	}
	if !validWindow(r.NotBefore, r.ExpiresAt) {
		return fmt.Errorf("%w: notBefore/expiresAt window is invalid", ErrInvalidRequest)
	}
	if len(r.RecordSets) == 0 || len(r.RecordSets) > MaxRecordSets {
		return fmt.Errorf("%w: recordSets must contain 1..%d", ErrInvalidRequest, MaxRecordSets)
	}
	recordSets, err := canonicalRecordSets(r.ZoneName, r.RecordSets)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	if err := validateCompleteZoneApexSOA(r.ZoneName, recordSets); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	return nil
}

// ValidateAt additionally checks the signed window against a trusted caller
// time. Keeping this separate makes deterministic tests possible and prevents
// a gateway from silently adding an expiry grace period.
func (r Request) ValidateAt(now time.Time) error {
	if err := r.Validate(); err != nil {
		return err
	}
	notBefore, _ := time.Parse(time.RFC3339Nano, r.NotBefore)
	expiresAt, _ := time.Parse(time.RFC3339Nano, r.ExpiresAt)
	if now.Before(notBefore) || !now.Before(expiresAt) {
		return fmt.Errorf("%w: request is outside its writer window", ErrInvalidRequest)
	}
	return nil
}

// Canonicalize returns a copy with deterministic ordering. Duplicate values
// and duplicate owner/type pairs are rejected instead of silently collapsed.
func (r Request) Canonicalize() (Request, error) {
	if err := r.Validate(); err != nil {
		return Request{}, err
	}
	sets, err := canonicalRecordSets(r.ZoneName, r.RecordSets)
	if err != nil {
		return Request{}, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	r.ZoneName = strings.ToLower(r.ZoneName)
	r.RecordSets = sets
	return r, nil
}

func CanonicalRecordSetsHash(zoneName string, recordSets []RecordSet) (string, error) {
	zoneName, err := canonicalDesiredZoneName(zoneName)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	sets, err := canonicalDesiredRecordSets(zoneName, recordSets)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	digests := make([]canonicalZoneRecordSetDigest, 0, len(sets))
	for _, recordSet := range sets {
		hash, err := canonicalDesiredRecordSetHash(recordSet)
		if err != nil {
			return "", err
		}
		digests = append(digests, canonicalZoneRecordSetDigest{
			Name: recordSet.Name,
			Type: recordSet.Type,
			TTL:  recordSet.TTL,
			Hash: hash,
		})
	}
	return hashCanonicalWriterDocument(canonicalZoneDocument{
		CanonicalizerVersion: CanonicalizerVersion,
		Zone:                 zoneName,
		RecordSets:           digests,
	})
}

func CanonicalRecordSetHash(zoneName string, recordSet RecordSet) (string, error) {
	set, _, err := canonicalDesiredRecordSet(zoneName, recordSet)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	return canonicalDesiredRecordSetHash(set)
}

func authorityMarkerForRequest(request Request, desiredHash string) (string, error) {
	if !validHash(desiredHash) {
		return "", fmt.Errorf("%w: desired state hash is invalid", ErrInvalidRequest)
	}
	canonical, err := request.Canonicalize()
	if err != nil {
		return "", err
	}
	desiredSOASerial, err := requestSOASerial(canonical)
	if err != nil {
		return "", err
	}
	digest, err := hashCanonicalWriterDocument(canonicalAuthorityMarkerDocument{
		CanonicalizerVersion: CanonicalizerVersion,
		ZoneID:               canonical.ZoneID,
		ZoneName:             canonical.ZoneName,
		ZoneGeneration:       canonical.ZoneGeneration,
		ZoneEpoch:            canonical.ZoneEpoch,
		RecoveryEpoch:        canonical.RecoveryEpoch,
		FencingToken:         canonical.FencingToken,
		DesiredStateHash:     desiredHash,
		DesiredSOASerial:     desiredSOASerial,
	})
	if err != nil {
		return "", err
	}
	return AuthorityMarkerPrefix + digest, nil
}

func canonicalDesiredRecordSetHash(recordSet RecordSet) (string, error) {
	return hashCanonicalWriterDocument(canonicalRecordSetDocument{
		CanonicalizerVersion: CanonicalizerVersion,
		Name:                 recordSet.Name,
		Type:                 recordSet.Type,
		TTL:                  recordSet.TTL,
		Values:               recordSet.Values,
	})
}

// CanonicalWriterRecordSet returns the complete RRset shape accepted by the
// node-local writer. Manager delivery evidence hashes relative owner names,
// while PowerDNS writer requests require fully-qualified owner names.
func CanonicalWriterRecordSet(zoneName string, recordSet RecordSet) (RecordSet, error) {
	_, writerSet, err := canonicalDesiredRecordSetForWriter(zoneName, recordSet)
	if err != nil {
		return RecordSet{}, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	return writerSet, nil
}

func validateReadZoneName(zoneName string) error {
	if !validZoneIdentityName(zoneName) {
		return fmt.Errorf("%w: zoneName is invalid", ErrInvalidRequest)
	}
	return nil
}

func validateReadbackForZone(zoneName string, readback Readback) error {
	if err := validateReadZoneName(zoneName); err != nil {
		return err
	}
	canonicalZone := strings.ToLower(zoneName)
	if !validZoneIdentityName(readback.ZoneName) || strings.ToLower(readback.ZoneName) != canonicalZone {
		return fmt.Errorf("%w: zone name differs", ErrInvalidReadback)
	}
	for index, recordSet := range readback.RecordSets {
		if recordSet.Name != strings.ToLower(recordSet.Name) || recordSet.Type != strings.ToUpper(recordSet.Type) {
			return fmt.Errorf("%w: recordSets[%d] identity is not canonical", ErrInvalidReadback, index)
		}
		for valueIndex, value := range recordSet.Values {
			canonicalValue, err := canonicalRecordValue(recordSet.Type, value)
			if err != nil || canonicalValue != value {
				return fmt.Errorf("%w: recordSets[%d].values[%d] is not canonical", ErrInvalidReadback, index, valueIndex)
			}
		}
	}
	if _, err := canonicalRecordSets(canonicalZone, readback.RecordSets); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidReadback, err)
	}
	return nil
}

func validateReadbackSerialEvidence(zoneName string, readback Readback) error {
	_, err := ReadbackSOASerial(zoneName, readback)
	return err
}

func readbackWithSerialEvidence(zoneName string, readback Readback) (Readback, error) {
	serial, err := ReadbackSOASerial(zoneName, readback)
	if err != nil {
		return Readback{}, err
	}
	readback.SOASerial = serial
	return readback, nil
}

func ReadbackSOASerial(zoneName string, readback Readback) (uint32, error) {
	if err := validateReadbackForZone(zoneName, readback); err != nil {
		return 0, err
	}
	serial, present, err := readbackApexSOASerial(zoneName, readback.RecordSets)
	if err != nil {
		return 0, err
	}
	if !present {
		return 0, fmt.Errorf("%w: readback requires an apex SOA RRset", ErrInvalidReadback)
	}
	if readback.SOASerial != 0 && readback.SOASerial != serial {
		return 0, fmt.Errorf("%w: readback SOA serial field differs from the apex SOA RRset", ErrInvalidReadback)
	}
	return serial, nil
}

func readbackApexSOASerial(zoneName string, recordSets []RecordSet) (uint32, bool, error) {
	canonicalZone := strings.ToLower(zoneName)
	var serial uint32
	for _, recordSet := range recordSets {
		if strings.ToLower(recordSet.Name) != canonicalZone || strings.ToUpper(recordSet.Type) != "SOA" {
			continue
		}
		if len(recordSet.Values) != 1 {
			return 0, false, fmt.Errorf("%w: readback requires exactly one apex SOA value", ErrInvalidReadback)
		}
		parsed, err := soaSerial(recordSet.Values[0])
		if err != nil || parsed == 0 {
			return 0, false, fmt.Errorf("%w: readback apex SOA serial is invalid", ErrInvalidReadback)
		}
		if serial != 0 {
			return 0, false, fmt.Errorf("%w: readback contains duplicate apex SOA RRsets", ErrInvalidReadback)
		}
		serial = parsed
	}
	return serial, serial != 0, nil
}

// VerifyReadback requires exact zone identity, complete RRset equality, and
// consistent SOA serial evidence. Any extra, missing, reordered, or changed
// value is a mismatch.
func VerifyReadback(request Request, readback Readback) error {
	canonical, err := request.Canonicalize()
	if err != nil {
		return err
	}
	if err := validateReadbackForZone(canonical.ZoneName, readback); err != nil {
		return err
	}
	observed, err := canonicalRecordSets(canonical.ZoneName, readback.RecordSets)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidReadback, err)
	}
	if _, err := ReadbackSOASerial(canonical.ZoneName, readback); err != nil {
		return err
	}
	if !recordSetsEqual(canonical.RecordSets, observed) {
		return fmt.Errorf("%w: RRset content differs", ErrReadbackMismatch)
	}
	return nil
}

func canonicalDesiredRecordSets(zoneName string, recordSets []RecordSet) ([]RecordSet, error) {
	zoneName, err := canonicalDesiredZoneName(zoneName)
	if err != nil {
		return nil, err
	}
	sets := make([]RecordSet, 0, len(recordSets))
	seenSets := make(map[string]struct{}, len(recordSets))
	ownerTypes := make(map[string]map[string]struct{}, len(recordSets))
	for index, set := range recordSets {
		canonical, _, err := canonicalDesiredRecordSet(zoneName, set)
		if err != nil {
			return nil, fmt.Errorf("recordSets[%d] is invalid: %w", index, err)
		}
		key := canonical.Name + "\x00" + canonical.Type
		if _, exists := seenSets[key]; exists {
			return nil, fmt.Errorf("recordSets[%d] duplicates owner/type %s", index, key)
		}
		seenSets[key] = struct{}{}
		if ownerTypes[canonical.Name] == nil {
			ownerTypes[canonical.Name] = map[string]struct{}{}
		}
		ownerTypes[canonical.Name][canonical.Type] = struct{}{}
		sets = append(sets, canonical)
	}
	for name, types := range ownerTypes {
		if _, hasCNAME := types["CNAME"]; hasCNAME && len(types) != 1 {
			return nil, fmt.Errorf("recordSets for %s cannot mix CNAME with other types", name)
		}
	}
	sort.Slice(sets, func(i, j int) bool {
		if sets[i].Name != sets[j].Name {
			return sets[i].Name < sets[j].Name
		}
		return sets[i].Type < sets[j].Type
	})
	return sets, nil
}

func canonicalDesiredRecordSet(zoneName string, set RecordSet) (RecordSet, RecordSet, error) {
	return canonicalDesiredRecordSetWithOptions(zoneName, set, false)
}

func canonicalDesiredRecordSetForWriter(zoneName string, set RecordSet) (RecordSet, RecordSet, error) {
	return canonicalDesiredRecordSetWithOptions(zoneName, set, true)
}

func canonicalDesiredRecordSetWithOptions(zoneName string, set RecordSet, rejectDuplicateValues bool) (RecordSet, RecordSet, error) {
	zoneName, err := canonicalDesiredZoneName(zoneName)
	if err != nil {
		return RecordSet{}, RecordSet{}, err
	}
	name, writerName, err := canonicalDesiredRecordName(zoneName, set.Name)
	if err != nil {
		return RecordSet{}, RecordSet{}, err
	}
	typ := strings.ToUpper(strings.TrimSpace(set.Type))
	if !validRecordType(typ) {
		return RecordSet{}, RecordSet{}, fmt.Errorf("record type is unsupported")
	}
	if set.TTL <= 0 || set.TTL > MaxRecordSetTTL {
		return RecordSet{}, RecordSet{}, fmt.Errorf("ttl is outside 1..%d", MaxRecordSetTTL)
	}
	if len(set.Values) == 0 || len(set.Values) > MaxValuesPerRecordSet {
		return RecordSet{}, RecordSet{}, fmt.Errorf("values must contain 1..%d entries", MaxValuesPerRecordSet)
	}
	if typ == "CNAME" && len(set.Values) != 1 {
		return RecordSet{}, RecordSet{}, fmt.Errorf("values must contain exactly one CNAME target")
	}
	values := append([]string(nil), set.Values...)
	seenValues := make(map[string]struct{}, len(values))
	for valueIndex, value := range values {
		canonicalValue, err := canonicalRecordValue(typ, value)
		if err != nil {
			return RecordSet{}, RecordSet{}, fmt.Errorf("values[%d] is invalid", valueIndex)
		}
		values[valueIndex] = canonicalValue
		if _, exists := seenValues[canonicalValue]; exists && rejectDuplicateValues {
			return RecordSet{}, RecordSet{}, fmt.Errorf("values contains duplicate entries")
		}
		seenValues[canonicalValue] = struct{}{}
	}
	values = values[:0]
	for value := range seenValues {
		values = append(values, value)
	}
	sort.Strings(values)
	return RecordSet{Name: name, Type: typ, TTL: set.TTL, Values: values},
		RecordSet{Name: writerName, Type: typ, TTL: set.TTL, Values: append([]string(nil), values...)}, nil
}

func canonicalDesiredZoneName(zoneName string) (string, error) {
	zoneName = strings.ToLower(strings.TrimSpace(zoneName))
	if zoneName != "" && !strings.HasSuffix(zoneName, ".") {
		zoneName += "."
	}
	if !validZoneIdentityName(zoneName) {
		return "", errors.New("zoneName is invalid")
	}
	return zoneName, nil
}

func canonicalDesiredRecordName(zoneName string, name string) (string, string, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return "", "", errors.New("record name is required")
	}
	if name == "." || name == "@" || name == zoneName {
		return "@", zoneName, nil
	}
	if strings.HasSuffix(name, ".") {
		if validOwnerName(name, zoneName) {
			relative := strings.TrimSuffix(name, "."+zoneName)
			if !validRelativeRecordName(relative) {
				return "", "", errors.New("record name is invalid")
			}
			return relative, name, nil
		}
		relative := strings.TrimSuffix(name, ".")
		if !validRelativeRecordName(relative) {
			return "", "", errors.New("record name is invalid")
		}
		return relative, relative + "." + zoneName, nil
	}
	if !validRelativeRecordName(name) {
		return "", "", errors.New("record name is invalid")
	}
	return name, name + "." + zoneName, nil
}

func canonicalRecordSets(zoneName string, recordSets []RecordSet) ([]RecordSet, error) {
	zoneName = strings.ToLower(zoneName)
	if !validZoneName(zoneName) {
		return nil, errors.New("zoneName is invalid")
	}
	sets := make([]RecordSet, 0, len(recordSets))
	seenSets := make(map[string]struct{}, len(recordSets))
	ownerTypes := make(map[string]map[string]struct{}, len(recordSets))
	for index, set := range recordSets {
		name := strings.ToLower(set.Name)
		typ := strings.ToUpper(set.Type)
		if !validOwnerName(name, zoneName) {
			return nil, fmt.Errorf("recordSets[%d].name is outside the zone or invalid", index)
		}
		if !validRecordType(typ) {
			return nil, fmt.Errorf("recordSets[%d].type is unsupported", index)
		}
		if set.TTL <= 0 || set.TTL > MaxRecordSetTTL {
			return nil, fmt.Errorf("recordSets[%d].ttl is outside 1..%d", index, MaxRecordSetTTL)
		}
		if len(set.Values) == 0 || len(set.Values) > MaxValuesPerRecordSet {
			return nil, fmt.Errorf("recordSets[%d].values must contain 1..%d entries", index, MaxValuesPerRecordSet)
		}
		if typ == "CNAME" && len(set.Values) != 1 {
			return nil, fmt.Errorf("recordSets[%d].values must contain exactly one CNAME target", index)
		}
		key := name + "\x00" + typ
		if _, exists := seenSets[key]; exists {
			return nil, fmt.Errorf("recordSets[%d] duplicates owner/type %s", index, key)
		}
		seenSets[key] = struct{}{}
		if ownerTypes[name] == nil {
			ownerTypes[name] = map[string]struct{}{}
		}
		ownerTypes[name][typ] = struct{}{}
		values := append([]string(nil), set.Values...)
		seenValues := make(map[string]struct{}, len(values))
		for valueIndex, value := range values {
			canonicalValue, err := canonicalRecordValue(typ, value)
			if err != nil {
				return nil, fmt.Errorf("recordSets[%d].values[%d] is invalid", index, valueIndex)
			}
			values[valueIndex] = canonicalValue
			if _, exists := seenValues[canonicalValue]; exists {
				return nil, fmt.Errorf("recordSets[%d] contains duplicate values", index)
			}
			seenValues[canonicalValue] = struct{}{}
		}
		sort.Strings(values)
		sets = append(sets, RecordSet{Name: name, Type: typ, TTL: set.TTL, Values: values})
	}
	for name, types := range ownerTypes {
		if _, hasCNAME := types["CNAME"]; hasCNAME && len(types) != 1 {
			return nil, fmt.Errorf("recordSets for %s cannot mix CNAME with other types", name)
		}
	}
	sort.Slice(sets, func(i, j int) bool {
		if sets[i].Name != sets[j].Name {
			return sets[i].Name < sets[j].Name
		}
		return sets[i].Type < sets[j].Type
	})
	return sets, nil
}

func recordSetsEqual(left, right []RecordSet) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index].Name != right[index].Name || left[index].Type != right[index].Type || left[index].TTL != right[index].TTL || len(left[index].Values) != len(right[index].Values) {
			return false
		}
		for valueIndex := range left[index].Values {
			if left[index].Values[valueIndex] != right[index].Values[valueIndex] {
				return false
			}
		}
	}
	return true
}

func validateCompleteZoneApexSOA(zoneName string, recordSets []RecordSet) error {
	canonicalZone := strings.ToLower(zoneName)
	apexSOA := 0
	for _, recordSet := range recordSets {
		if recordSet.Name != canonicalZone || recordSet.Type != "SOA" {
			continue
		}
		apexSOA++
		if len(recordSet.Values) != 1 {
			return errors.New("complete zone replacement requires exactly one apex SOA value")
		}
		serial, err := soaSerial(recordSet.Values[0])
		if err != nil || serial == 0 {
			return errors.New("complete zone replacement requires a positive apex SOA serial")
		}
	}
	if apexSOA != 1 {
		return errors.New("complete zone replacement requires exactly one apex SOA RRset")
	}
	return nil
}

func hashCanonicalWriterDocument(document any) (string, error) {
	var payload bytes.Buffer
	encoder := json.NewEncoder(&payload)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(document); err != nil {
		return "", err
	}
	digest := sha256.Sum256(bytes.TrimSuffix(payload.Bytes(), []byte("\n")))
	return hex.EncodeToString(digest[:]), nil
}

func validRecordType(value string) bool {
	switch value {
	case "A", "AAAA", "CAA", "CNAME", "DS", "DNSKEY", "HTTPS", "MX", "NAPTR", "NS", "PTR", "SOA", "SRV", "SVCB", "TLSA", "TXT":
		return true
	default:
		return false
	}
}

func canonicalRecordValue(recordType string, value string) (string, error) {
	if value == "" || !utf8.ValidString(value) || hasReplacementRune(value) || value != strings.TrimSpace(value) || len(value) > MaxRecordValueBytes || hasControl(value) {
		return "", errors.New("record value is invalid")
	}
	switch recordType {
	case "A":
		addr, err := netip.ParseAddr(value)
		if err != nil || !addr.Is4() {
			return "", errors.New("record value is invalid")
		}
		return addr.String(), nil
	case "AAAA":
		addr, err := netip.ParseAddr(value)
		if err != nil || !addr.Is6() {
			return "", errors.New("record value is invalid")
		}
		return addr.String(), nil
	case "CNAME", "NS", "PTR":
		return canonicalRecordTarget(value)
	case "TXT":
		return canonicalTXTValue(value)
	case "MX":
		parts := strings.Fields(value)
		if len(parts) != 2 {
			return "", errors.New("record value is invalid")
		}
		preference, err := strconv.ParseUint(parts[0], 10, 16)
		if err != nil {
			return "", errors.New("record value is invalid")
		}
		target, err := canonicalRecordTarget(parts[1])
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%d %s", preference, target), nil
	case "SRV":
		parts := strings.Fields(value)
		if len(parts) != 4 {
			return "", errors.New("record value is invalid")
		}
		numbers := make([]string, 3)
		for index := range numbers {
			number, err := strconv.ParseUint(parts[index], 10, 16)
			if err != nil {
				return "", errors.New("record value is invalid")
			}
			numbers[index] = strconv.FormatUint(number, 10)
		}
		target, err := canonicalRecordTarget(parts[3])
		if err != nil {
			return "", err
		}
		return strings.Join(append(numbers, target), " "), nil
	case "CAA":
		parts := strings.Fields(value)
		if len(parts) < 3 {
			return "", errors.New("record value is invalid")
		}
		flags, err := strconv.ParseUint(parts[0], 10, 8)
		if err != nil {
			return "", errors.New("record value is invalid")
		}
		if !validCAATag(parts[1]) {
			return "", errors.New("record value is invalid")
		}
		return fmt.Sprintf("%d %s %s", flags, strings.ToLower(parts[1]), strings.Join(parts[2:], " ")), nil
	case "SOA":
		parts := strings.Fields(value)
		if len(parts) != 7 {
			return "", errors.New("record value is invalid")
		}
		mname, err := canonicalRecordTarget(parts[0])
		if err != nil {
			return "", err
		}
		rname, err := canonicalRecordTarget(parts[1])
		if err != nil {
			return "", err
		}
		numbers := make([]string, 5)
		for index := range numbers {
			number, err := strconv.ParseUint(parts[index+2], 10, 32)
			if err != nil {
				return "", errors.New("record value is invalid")
			}
			numbers[index] = strconv.FormatUint(number, 10)
		}
		return fmt.Sprintf("%s %s %s", mname, rname, strings.Join(numbers, " ")), nil
	default:
		return value, nil
	}
}

func canonicalRecordTarget(value string) (string, error) {
	target := strings.ToLower(strings.TrimSpace(value))
	if value != strings.TrimSpace(value) || target == "" {
		return "", errors.New("record value is invalid")
	}
	if !strings.HasSuffix(target, ".") {
		target += "."
	}
	if !validZoneName(target) {
		return "", errors.New("record value is invalid")
	}
	return target, nil
}

func canonicalTXTValue(value string) (string, error) {
	normalized, err := normalizeTXTCharacterStrings(value)
	if err != nil {
		return "", errors.New("record value is invalid")
	}
	if normalized == "" || len(normalized) > MaxRecordValueBytes || hasControl(normalized) {
		return "", errors.New("record value is invalid")
	}
	return normalized, nil
}

func normalizeTXTCharacterStrings(value string) (string, error) {
	if !strings.HasPrefix(value, `"`) {
		return value, nil
	}
	var normalized strings.Builder
	remaining := value
	for strings.TrimSpace(remaining) != "" {
		remaining = strings.TrimSpace(remaining)
		if !strings.HasPrefix(remaining, `"`) {
			return "", errors.New("TXT value contains trailing non-string data")
		}
		chunk, tail, ok := consumeQuotedTXTCharacterString(remaining)
		if !ok {
			return "", errors.New("TXT value is not a valid quoted string")
		}
		normalized.WriteString(chunk)
		if normalized.Len() > MaxRecordValueBytes {
			return "", errors.New("TXT value exceeds size limit")
		}
		remaining = tail
	}
	return normalized.String(), nil
}

func consumeQuotedTXTCharacterString(value string) (string, string, bool) {
	escaped := false
	for index := 1; index < len(value); index++ {
		switch {
		case escaped:
			escaped = false
		case value[index] == '\\':
			escaped = true
		case value[index] == '"':
			unquoted, err := strconv.Unquote(value[:index+1])
			if err != nil {
				return "", "", false
			}
			return unquoted, value[index+1:], true
		}
	}
	return "", "", false
}

func validCAATag(value string) bool {
	if value == "" {
		return false
	}
	for index, char := range value {
		if (char >= 'A' && char <= 'Z') || (char >= 'a' && char <= 'z') {
			continue
		}
		if index > 0 && ((char >= '0' && char <= '9') || char == '-') {
			continue
		}
		return false
	}
	return true
}

func validOwnerName(value, zoneName string) bool {
	if !validZoneName(value) {
		return false
	}
	zoneWithoutDot := strings.TrimSuffix(zoneName, ".")
	return value == zoneName || strings.HasSuffix(value, "."+zoneWithoutDot+".")
}

func validZoneName(value string) bool {
	if value == "" || value != strings.TrimSpace(value) || value != strings.ToLower(value) || len(value) > MaxCanonicalNameBytes || !strings.HasSuffix(value, ".") || value == "." {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(value, "."), ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' && char != '_' {
				return false
			}
		}
	}
	return true
}

func validZoneIdentityName(value string) bool {
	if !validZoneName(value) {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(value, "."), ".") {
		if strings.Contains(label, "_") {
			return false
		}
	}
	return true
}

func validRelativeRecordName(value string) bool {
	if value == "@" {
		return true
	}
	if value == "" || value != strings.TrimSpace(value) || value != strings.ToLower(value) || len(value) > MaxCanonicalNameBytes || strings.HasSuffix(value, ".") || strings.Contains(value, "..") {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label == "*" {
			continue
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		start := label[0]
		if (start < 'a' || start > 'z') && (start < '0' || start > '9') && start != '_' {
			return false
		}
		for index := 1; index < len(label); index++ {
			char := label[index]
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return false
			}
		}
	}
	return true
}

func validWindow(notBefore, expiresAt string) bool {
	if notBefore == "" || notBefore != strings.TrimSpace(notBefore) || expiresAt == "" || expiresAt != strings.TrimSpace(expiresAt) {
		return false
	}
	start, err := time.Parse(time.RFC3339Nano, notBefore)
	if err != nil {
		return false
	}
	end, err := time.Parse(time.RFC3339Nano, expiresAt)
	if err != nil {
		return false
	}
	if start.UTC().Format(time.RFC3339Nano) != notBefore || end.UTC().Format(time.RFC3339Nano) != expiresAt {
		return false
	}
	return end.After(start) && end.Sub(start) <= maxWriterWindow
}

func validIdentity(value string, limit int) bool {
	if value == "" || value == "." || value == ".." || len(value) > limit || value != strings.TrimSpace(value) {
		return false
	}
	for _, char := range value {
		if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && (char < '0' || char > '9') && char != '-' && char != '_' && char != '.' {
			return false
		}
	}
	return true
}

func hasControl(value string) bool {
	for _, char := range value {
		if unicode.IsControl(char) {
			return true
		}
	}
	return false
}

func hasReplacementRune(value string) bool {
	return strings.ContainsRune(value, utf8.RuneError)
}
