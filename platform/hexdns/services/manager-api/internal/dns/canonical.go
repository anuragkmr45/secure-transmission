package dns

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/validation"
)

// CanonicalizerVersion is part of every RRset and zone hash. Any change to the
// canonical byte representation requires a new version rather than silently
// changing hashes for an existing desired generation.
const CanonicalizerVersion = "hexdns-dns-v1"

// ResolverCacheCanonicalizerVersion identifies resolver observations. Cache
// response TTLs decrease while an answer is resident, so this representation
// deliberately binds owner, type, presence, and values while serial fencing
// independently proves that the resolver observed the intended zone version.
const ResolverCacheCanonicalizerVersion = "hexdns-resolver-cache-v1"

// DNSSECStateSchemaVersion identifies the public provider-state document used
// to fence DNSSEC enable/disable mutations. It deliberately excludes key
// material; provider identity and Manager zone metadata are bound separately
// by the durable zone-provider mutation attempt.
const DNSSECStateSchemaVersion = "hexdns-dnssec-state-v1"

var canonicalRecordLabelPattern = regexp.MustCompile(`^(\*|_[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?|[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)$`)

type canonicalRecordSetDocument struct {
	CanonicalizerVersion string            `json:"canonicalizerVersion"`
	Name                 string            `json:"name"`
	Type                 models.RecordType `json:"type"`
	TTL                  int               `json:"ttl"`
	Values               []string          `json:"values"`
}

type canonicalZoneRecordSetDigest struct {
	Name string            `json:"name"`
	Type models.RecordType `json:"type"`
	TTL  int               `json:"ttl"`
	Hash string            `json:"hash"`
}

type canonicalZoneDocument struct {
	CanonicalizerVersion string                         `json:"canonicalizerVersion"`
	Zone                 string                         `json:"zone"`
	RecordSets           []canonicalZoneRecordSetDigest `json:"recordSets"`
}

type canonicalRecordSetStateDocument struct {
	CanonicalizerVersion string            `json:"canonicalizerVersion"`
	Zone                 string            `json:"zone"`
	Present              bool              `json:"present"`
	Name                 string            `json:"name"`
	Type                 models.RecordType `json:"type"`
	TTL                  int               `json:"ttl,omitempty"`
	Values               []string          `json:"values,omitempty"`
}

type canonicalResolverCacheRecordSetStateDocument struct {
	CanonicalizerVersion string            `json:"canonicalizerVersion"`
	Zone                 string            `json:"zone"`
	Present              bool              `json:"present"`
	Name                 string            `json:"name"`
	Type                 models.RecordType `json:"type"`
	Values               []string          `json:"values,omitempty"`
}

type canonicalResolverCacheZoneAbsenceDocument struct {
	CanonicalizerVersion string `json:"canonicalizerVersion"`
	Name                 string `json:"name"`
	Present              bool   `json:"present"`
}

type canonicalRecordSetConflictDocument struct {
	CanonicalizerVersion string                       `json:"canonicalizerVersion"`
	Zone                 string                       `json:"zone"`
	Name                 string                       `json:"name"`
	Type                 models.RecordType            `json:"type"`
	Conflict             string                       `json:"conflict"`
	RecordSets           []canonicalRecordSetDocument `json:"recordSets"`
}

type canonicalRecordSetMetadataMismatchDocument struct {
	CanonicalizerVersion string            `json:"canonicalizerVersion"`
	Zone                 string            `json:"zone"`
	Name                 string            `json:"name"`
	Type                 models.RecordType `json:"type"`
	Mismatch             string            `json:"mismatch"`
	ObservedZoneName     string            `json:"observedZoneName"`
	ObservedZoneKind     models.ZoneType   `json:"observedZoneKind"`
	Present              bool              `json:"present"`
	TTL                  int               `json:"ttl,omitempty"`
	Values               []string          `json:"values,omitempty"`
}

type canonicalZoneMetadataDocument struct {
	CanonicalizerVersion string          `json:"canonicalizerVersion"`
	Name                 string          `json:"name"`
	Kind                 models.ZoneType `json:"kind"`
}

type canonicalZoneAbsenceDocument struct {
	CanonicalizerVersion string `json:"canonicalizerVersion"`
	Name                 string `json:"name"`
	Present              bool   `json:"present"`
}

type canonicalDNSSECStateDocument struct {
	SchemaVersion string `json:"schemaVersion"`
	Zone          string `json:"zone"`
	Enabled       bool   `json:"enabled"`
	Signed        bool   `json:"signed"`
}

// CanonicalizeRecordSet returns the complete deterministic RRset used for
// hashing and desired-state comparison. An empty Values slice is valid here so
// an explicit delete target can have a before/after hash. A complete zone
// snapshot rejects empty RRsets and represents deletion by omission.
func CanonicalizeRecordSet(recordSet RecordSet) (RecordSet, error) {
	name, err := canonicalRecordName(recordSet.Name)
	if err != nil {
		return RecordSet{}, err
	}
	recordType, err := canonicalRecordType(recordSet.Type)
	if err != nil {
		return RecordSet{}, err
	}
	if recordSet.TTL <= 0 {
		return RecordSet{}, fmt.Errorf("record set %s|%s has non-positive TTL", name, recordType)
	}

	values := make(map[string]struct{}, len(recordSet.Values))
	for _, value := range recordSet.Values {
		canonical, err := CanonicalRecordValue(recordType, value)
		if err != nil {
			return RecordSet{}, fmt.Errorf("record set %s|%s: %w", name, recordType, err)
		}
		values[canonical] = struct{}{}
	}

	canonicalValues := make([]string, 0, len(values))
	for value := range values {
		canonicalValues = append(canonicalValues, value)
	}
	sort.Strings(canonicalValues)

	return RecordSet{
		Name:   name,
		Type:   recordType,
		TTL:    recordSet.TTL,
		Values: canonicalValues,
	}, nil
}

// CanonicalizeReadbackRecordSet normalizes the logical RRset contract shared
// by provider read-back implementations. In particular, a single quoted TXT
// presentation and its unquoted logical value are equivalent because the
// PowerDNS adapter accepts either form and renders one quoted wire value.
func CanonicalizeReadbackRecordSet(recordSet RecordSet) (RecordSet, error) {
	if models.RecordType(strings.ToUpper(strings.TrimSpace(string(recordSet.Type)))) == models.RecordTypeTXT {
		values := make([]string, 0, len(recordSet.Values))
		for _, value := range recordSet.Values {
			value = strings.TrimSpace(value)
			if strings.HasPrefix(value, `"`) && strings.HasSuffix(value, `"`) && len(value) >= 2 {
				if unquoted, err := strconv.Unquote(value); err == nil {
					value = unquoted
				}
			}
			values = append(values, value)
		}
		recordSet.Values = values
	}
	return CanonicalizeRecordSet(recordSet)
}

// CanonicalRecordValue normalizes one validated DNS value without mutating the
// value stored by the compatibility APIs. Hash consumers therefore compare
// semantic DNS content while existing response and provider behavior remains
// backward compatible.
func CanonicalRecordValue(recordType models.RecordType, value string) (string, error) {
	recordType, err := canonicalRecordType(recordType)
	if err != nil {
		return "", err
	}
	value = strings.TrimSpace(value)
	if err := validation.ValidateRecordValue(recordType, value); err != nil {
		return "", err
	}

	switch recordType {
	case models.RecordTypeA:
		addr, _ := netip.ParseAddr(value)
		return addr.String(), nil
	case models.RecordTypeAAAA:
		addr, _ := netip.ParseAddr(value)
		return addr.String(), nil
	case models.RecordTypeCNAME, models.RecordTypeNS, models.RecordTypePTR:
		return canonicalTarget(value)
	case models.RecordTypeTXT:
		return value, nil
	case models.RecordTypeMX:
		parts := strings.Fields(value)
		preference, _ := strconv.ParseUint(parts[0], 10, 16)
		target, err := canonicalTarget(parts[1])
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%d %s", preference, target), nil
	case models.RecordTypeSRV:
		parts := strings.Fields(value)
		priority, _ := strconv.ParseUint(parts[0], 10, 16)
		weight, _ := strconv.ParseUint(parts[1], 10, 16)
		port, _ := strconv.ParseUint(parts[2], 10, 16)
		target, err := canonicalTarget(parts[3])
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%d %d %d %s", priority, weight, port, target), nil
	case models.RecordTypeCAA:
		parts := strings.Fields(value)
		flags, _ := strconv.ParseUint(parts[0], 10, 8)
		return fmt.Sprintf("%d %s %s", flags, strings.ToLower(parts[1]), strings.Join(parts[2:], " ")), nil
	case models.RecordTypeSOA:
		parts := strings.Fields(value)
		mname, err := canonicalTarget(parts[0])
		if err != nil {
			return "", err
		}
		rname, err := canonicalTarget(parts[1])
		if err != nil {
			return "", err
		}
		numbers := make([]string, 5)
		for index := range numbers {
			number, _ := strconv.ParseUint(parts[index+2], 10, 64)
			numbers[index] = strconv.FormatUint(number, 10)
		}
		return fmt.Sprintf("%s %s %s", mname, rname, strings.Join(numbers, " ")), nil
	default:
		return "", fmt.Errorf("unsupported record type %q", recordType)
	}
}

// CanonicalRecordSetHash returns a lowercase SHA-256 digest over a versioned,
// field-delimited JSON document. Struct-backed JSON avoids delimiter ambiguity;
// values and fields must never be concatenated ad hoc by another component.
func CanonicalRecordSetHash(recordSet RecordSet) (string, error) {
	canonical, err := CanonicalizeRecordSet(recordSet)
	if err != nil {
		return "", err
	}
	document := canonicalRecordSetDocument{
		CanonicalizerVersion: CanonicalizerVersion,
		Name:                 canonical.Name,
		Type:                 canonical.Type,
		TTL:                  canonical.TTL,
		Values:               canonical.Values,
	}
	return hashCanonicalDocument(document)
}

// CanonicalRecordSetStateHash binds a present or absent complete RRset state
// to its zone. It is used for provider read-back evidence, not as a substitute
// for the independently versioned complete-zone desired hash.
func CanonicalRecordSetStateHash(zoneName string, name string, recordType models.RecordType, recordSet *RecordSet) (string, error) {
	zone, err := validation.NormalizeZoneName(zoneName)
	if err != nil {
		return "", fmt.Errorf("invalid zone name: %w", err)
	}
	canonicalName, err := canonicalRecordName(name)
	if err != nil {
		return "", err
	}
	canonicalType, err := canonicalRecordType(recordType)
	if err != nil {
		return "", err
	}
	document := canonicalRecordSetStateDocument{
		CanonicalizerVersion: CanonicalizerVersion,
		Zone:                 zone.Name,
		Name:                 canonicalName,
		Type:                 canonicalType,
	}
	if recordSet != nil {
		canonical, err := CanonicalizeRecordSet(*recordSet)
		if err != nil {
			return "", err
		}
		if RecordSetKey(canonical.Name, canonical.Type) != RecordSetKey(canonicalName, canonicalType) {
			return "", fmt.Errorf("record set identity does not match read-back target")
		}
		document.Present = true
		document.TTL = canonical.TTL
		document.Values = canonical.Values
	}
	return hashCanonicalDocument(document)
}

// CanonicalResolverCacheRecordSetStateHash hashes resolver-visible RRset
// content without the response TTL. Unbound decrements cached TTLs over time;
// including that remaining lifetime would make an otherwise exact cache proof
// nondeterministic. The invalidation event carries the expected SOA serial and
// client-cache deadline separately.
func CanonicalResolverCacheRecordSetStateHash(zoneName string, name string, recordType models.RecordType, recordSet *RecordSet) (string, error) {
	zone, err := validation.NormalizeZoneName(zoneName)
	if err != nil {
		return "", fmt.Errorf("invalid zone name: %w", err)
	}
	canonicalName, err := canonicalRecordName(name)
	if err != nil {
		return "", err
	}
	canonicalType, err := canonicalRecordType(recordType)
	if err != nil {
		return "", err
	}
	document := canonicalResolverCacheRecordSetStateDocument{
		CanonicalizerVersion: ResolverCacheCanonicalizerVersion,
		Zone:                 zone.Name,
		Name:                 canonicalName,
		Type:                 canonicalType,
	}
	if recordSet != nil {
		canonical, err := CanonicalizeReadbackRecordSet(*recordSet)
		if err != nil {
			return "", err
		}
		if RecordSetKey(canonical.Name, canonical.Type) != RecordSetKey(canonicalName, canonicalType) {
			return "", fmt.Errorf("record set identity does not match resolver proof target")
		}
		document.Present = true
		document.Values = canonical.Values
	}
	return hashCanonicalDocument(document)
}

// CanonicalRecordSetConflictHash binds structurally ambiguous provider
// read-back evidence, such as duplicate RRsets for one owner/type, to a
// deterministic digest without pretending the provider returned one exact
// present or absent RRset state.
func CanonicalRecordSetConflictHash(zoneName string, name string, recordType models.RecordType, recordSets []RecordSet) (string, error) {
	if len(recordSets) == 0 {
		return "", fmt.Errorf("record set conflict requires at least one observed record set")
	}
	zone, err := validation.NormalizeZoneName(zoneName)
	if err != nil {
		return "", fmt.Errorf("invalid zone name: %w", err)
	}
	canonicalName, err := canonicalRecordName(name)
	if err != nil {
		return "", err
	}
	canonicalType, err := canonicalRecordType(recordType)
	if err != nil {
		return "", err
	}
	document := canonicalRecordSetConflictDocument{
		CanonicalizerVersion: CanonicalizerVersion,
		Zone:                 zone.Name,
		Name:                 canonicalName,
		Type:                 canonicalType,
		Conflict:             "duplicate_rrset",
		RecordSets:           make([]canonicalRecordSetDocument, 0, len(recordSets)),
	}
	for _, recordSet := range recordSets {
		canonical, err := CanonicalizeRecordSet(recordSet)
		if err != nil {
			return "", err
		}
		if RecordSetKey(canonical.Name, canonical.Type) != RecordSetKey(canonicalName, canonicalType) {
			return "", fmt.Errorf("record set identity does not match read-back target")
		}
		document.RecordSets = append(document.RecordSets, canonicalRecordSetDocument{
			CanonicalizerVersion: CanonicalizerVersion,
			Name:                 canonical.Name,
			Type:                 canonical.Type,
			TTL:                  canonical.TTL,
			Values:               canonical.Values,
		})
	}
	sort.Slice(document.RecordSets, func(i, j int) bool {
		left := document.RecordSets[i]
		right := document.RecordSets[j]
		if left.TTL != right.TTL {
			return left.TTL < right.TTL
		}
		return strings.Join(left.Values, "\x00") < strings.Join(right.Values, "\x00")
	})
	return hashCanonicalDocument(document)
}

// CanonicalRecordSetMetadataMismatchHash binds an otherwise parseable RRset
// read-back to provider-reported zone metadata that failed exact custody checks.
func CanonicalRecordSetMetadataMismatchHash(zoneName string, name string, recordType models.RecordType, observedZone Zone, recordSet *RecordSet) (string, error) {
	zone, err := validation.NormalizeZoneName(zoneName)
	if err != nil {
		return "", fmt.Errorf("invalid zone name: %w", err)
	}
	canonicalName, err := canonicalRecordName(name)
	if err != nil {
		return "", err
	}
	canonicalType, err := canonicalRecordType(recordType)
	if err != nil {
		return "", err
	}
	document := canonicalRecordSetMetadataMismatchDocument{
		CanonicalizerVersion: CanonicalizerVersion,
		Zone:                 zone.Name,
		Name:                 canonicalName,
		Type:                 canonicalType,
		Mismatch:             "zone_metadata",
		ObservedZoneName:     observedZone.Name,
		ObservedZoneKind:     observedZone.Kind,
	}
	if recordSet != nil {
		canonical, err := CanonicalizeRecordSet(*recordSet)
		if err != nil {
			return "", err
		}
		if RecordSetKey(canonical.Name, canonical.Type) != RecordSetKey(canonicalName, canonicalType) {
			return "", fmt.Errorf("record set identity does not match read-back target")
		}
		document.Present = true
		document.TTL = canonical.TTL
		document.Values = canonical.Values
	}
	return hashCanonicalDocument(document)
}

func CanonicalZoneMetadataHash(zone Zone) (string, error) {
	name, err := validation.NormalizeZoneName(zone.Name)
	if err != nil {
		return "", fmt.Errorf("invalid zone name: %w", err)
	}
	if zone.Kind != models.ZoneTypePrimary && zone.Kind != models.ZoneTypeSecondary {
		return "", fmt.Errorf("unsupported zone kind %q", zone.Kind)
	}
	return hashCanonicalDocument(canonicalZoneMetadataDocument{
		CanonicalizerVersion: CanonicalizerVersion,
		Name:                 name.Name,
		Kind:                 zone.Kind,
	})
}

func CanonicalZoneAbsenceHash(zoneName string) (string, error) {
	name, err := validation.NormalizeZoneName(zoneName)
	if err != nil {
		return "", fmt.Errorf("invalid zone name: %w", err)
	}
	return hashCanonicalDocument(canonicalZoneAbsenceDocument{
		CanonicalizerVersion: CanonicalizerVersion,
		Name:                 name.Name,
		Present:              false,
	})
}

// CanonicalResolverCacheZoneAbsenceHash represents a resolver-confirmed absent
// managed zone without reusing provider-ledger hash semantics.
func CanonicalResolverCacheZoneAbsenceHash(zoneName string) (string, error) {
	name, err := validation.NormalizeZoneName(zoneName)
	if err != nil {
		return "", fmt.Errorf("invalid zone name: %w", err)
	}
	return hashCanonicalDocument(canonicalResolverCacheZoneAbsenceDocument{
		CanonicalizerVersion: ResolverCacheCanonicalizerVersion,
		Name:                 name.Name,
		Present:              false,
	})
}

// CanonicalDNSSECStateHash binds the externally observable DNSSEC activation
// state to one canonical zone name. A signed-but-disabled state is rejected as
// internally contradictory. Public keys and trust anchors remain separate
// evidence and are never copied into the provider-mutation ledger.
func CanonicalDNSSECStateHash(zoneName string, enabled bool, signed bool) (string, error) {
	name, err := validation.NormalizeZoneName(zoneName)
	if err != nil {
		return "", fmt.Errorf("invalid zone name: %w", err)
	}
	if signed && !enabled {
		return "", fmt.Errorf("DNSSEC state cannot be signed while disabled")
	}
	return hashCanonicalDocument(canonicalDNSSECStateDocument{
		SchemaVersion: DNSSECStateSchemaVersion,
		Zone:          name.Name,
		Enabled:       enabled,
		Signed:        signed,
	})
}

// CanonicalZoneHash hashes one complete desired zone snapshot. RRsets are
// sorted by canonical owner/type and represented by their identity, TTL and
// versioned content hash. Duplicate identities and empty RRsets are rejected so
// different structural representations cannot produce an ambiguous snapshot.
func CanonicalZoneHash(zone Zone) (string, error) {
	zoneResult, err := validation.NormalizeZoneName(zone.Name)
	if err != nil {
		return "", fmt.Errorf("invalid zone name: %w", err)
	}

	digests := make([]canonicalZoneRecordSetDigest, 0, len(zone.Records))
	seen := make(map[string]struct{}, len(zone.Records))
	for _, recordSet := range zone.Records {
		canonical, err := CanonicalizeRecordSet(recordSet)
		if err != nil {
			return "", err
		}
		if len(canonical.Values) == 0 {
			return "", fmt.Errorf("zone snapshot contains empty record set %s|%s", canonical.Name, canonical.Type)
		}
		key := RecordSetKey(canonical.Name, canonical.Type)
		if _, exists := seen[key]; exists {
			return "", fmt.Errorf("zone snapshot contains duplicate record set %s", key)
		}
		seen[key] = struct{}{}
		hash, err := CanonicalRecordSetHash(canonical)
		if err != nil {
			return "", err
		}
		digests = append(digests, canonicalZoneRecordSetDigest{
			Name: canonical.Name,
			Type: canonical.Type,
			TTL:  canonical.TTL,
			Hash: hash,
		})
	}
	sort.Slice(digests, func(i, j int) bool {
		left := RecordSetKey(digests[i].Name, digests[i].Type)
		right := RecordSetKey(digests[j].Name, digests[j].Type)
		return left < right
	})

	document := canonicalZoneDocument{
		CanonicalizerVersion: CanonicalizerVersion,
		Zone:                 zoneResult.Name,
		RecordSets:           digests,
	}
	return hashCanonicalDocument(document)
}

func canonicalRecordName(name string) (string, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return "", fmt.Errorf("record name is required")
	}
	if name == "." || name == "@" {
		return "@", nil
	}
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > 253 || strings.Contains(name, "..") {
		return "", fmt.Errorf("record name %q contains an empty label", name)
	}
	for _, label := range strings.Split(name, ".") {
		if !canonicalRecordLabelPattern.MatchString(label) {
			return "", fmt.Errorf("record name %q contains an invalid label", name)
		}
	}
	return name, nil
}

func canonicalRecordType(recordType models.RecordType) (models.RecordType, error) {
	recordType = models.RecordType(strings.ToUpper(strings.TrimSpace(string(recordType))))
	switch recordType {
	case models.RecordTypeA,
		models.RecordTypeAAAA,
		models.RecordTypeCNAME,
		models.RecordTypeTXT,
		models.RecordTypeMX,
		models.RecordTypeSRV,
		models.RecordTypePTR,
		models.RecordTypeCAA,
		models.RecordTypeNS,
		models.RecordTypeSOA:
		return recordType, nil
	default:
		return "", fmt.Errorf("unsupported record type %q", recordType)
	}
}

func canonicalTarget(value string) (string, error) {
	target, err := validation.NormalizeTargetFQDN(value)
	if err != nil {
		return "", err
	}
	return CanonicalZoneName(target), nil
}

func hashCanonicalDocument(document any) (string, error) {
	var payload bytes.Buffer
	encoder := json.NewEncoder(&payload)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(document); err != nil {
		return "", err
	}
	canonicalBytes := bytes.TrimSuffix(payload.Bytes(), []byte("\n"))
	digest := sha256.Sum256(canonicalBytes)
	return hex.EncodeToString(digest[:]), nil
}
