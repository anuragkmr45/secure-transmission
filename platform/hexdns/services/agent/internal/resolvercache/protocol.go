package resolvercache

import (
	"bytes"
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
)

const (
	SchemaVersion             = "hexdns-resolver-cache-control-v1"
	ResolverCacheProofVersion = "hexdns-resolver-cache-v1"
	MaxRequestBytes           = 16 * 1024
	MaxResponseBytes          = 16 * 1024
)

type Request struct {
	SchemaVersion     string   `json:"schemaVersion"`
	Action            string   `json:"action"`
	ZoneName          string   `json:"zoneName"`
	OwnerName         string   `json:"ownerName,omitempty"`
	RecordType        string   `json:"recordType,omitempty"`
	ExpectedStateHash string   `json:"expectedStateHash"`
	ExpectedSOASerial int64    `json:"expectedSoaSerial"`
	NodeRoles         []string `json:"nodeRoles"`
}

type Response struct {
	SchemaVersion     string `json:"schemaVersion"`
	Status            string `json:"status"`
	ObservedStateHash string `json:"observedStateHash,omitempty"`
	ObservedSOASerial int64  `json:"observedSoaSerial,omitempty"`
	RCode             string `json:"rcode,omitempty"`
	ErrorCode         string `json:"errorCode,omitempty"`
	StartedAt         string `json:"startedAt"`
	FinishedAt        string `json:"finishedAt"`
}

func (request Request) Validate() error {
	if request.SchemaVersion != SchemaVersion || !hasRole(request.NodeRoles, "resolver") || !validHash(request.ExpectedStateHash) || request.ExpectedSOASerial < 0 {
		return errors.New("invalid resolver cache request envelope")
	}
	zone := canonicalDNSName(request.ZoneName)
	if zone == "" || request.ZoneName != zone {
		return errors.New("invalid canonical zone name")
	}
	switch request.Action {
	case "flush_type":
		if resolverQueryName(request.OwnerName, zone) == "" || !validRecordType(request.RecordType) {
			return errors.New("invalid flush_type scope")
		}
	case "flush_zone":
		if request.OwnerName != "" || request.RecordType != "" {
			return errors.New("invalid flush_zone scope")
		}
	case "status":
		if request.OwnerName != "" || request.RecordType != "" {
			return errors.New("invalid status scope")
		}
	case "probe":
		if resolverQueryName(request.OwnerName, zone) == "" || !validRecordType(request.RecordType) {
			return errors.New("invalid probe scope")
		}
	default:
		return errors.New("operation is not allowlisted")
	}
	return nil
}

func (response Response) Validate() error {
	if response.SchemaVersion != SchemaVersion || (response.Status != "succeeded" && response.Status != "failed") {
		return errors.New("invalid resolver cache response envelope")
	}
	if _, err := time.Parse(time.RFC3339Nano, response.StartedAt); err != nil {
		return errors.New("invalid resolver cache response start time")
	}
	if _, err := time.Parse(time.RFC3339Nano, response.FinishedAt); err != nil {
		return errors.New("invalid resolver cache response finish time")
	}
	if response.Status == "succeeded" {
		if !validHash(response.ObservedStateHash) || response.ErrorCode != "" {
			return errors.New("successful resolver cache response lacks proof")
		}
	} else if response.ErrorCode == "" || len(response.ErrorCode) > 128 {
		return errors.New("failed resolver cache response lacks bounded error code")
	}
	return nil
}

func RecordSetStateHash(zone string, owner string, recordType string, values []string, present bool) (string, error) {
	canonicalType := strings.ToUpper(strings.TrimSpace(recordType))
	canonicalValues := make([]string, 0, len(values))
	if present {
		unique := make(map[string]struct{}, len(values))
		for _, value := range values {
			canonical, err := canonicalRecordValue(canonicalType, value)
			if err != nil {
				return "", err
			}
			unique[canonical] = struct{}{}
		}
		for value := range unique {
			canonicalValues = append(canonicalValues, value)
		}
		sort.Strings(canonicalValues)
	}
	document := struct {
		CanonicalizerVersion string   `json:"canonicalizerVersion"`
		Zone                 string   `json:"zone"`
		Present              bool     `json:"present"`
		Name                 string   `json:"name"`
		Type                 string   `json:"type"`
		Values               []string `json:"values,omitempty"`
	}{
		CanonicalizerVersion: ResolverCacheProofVersion,
		Zone:                 canonicalDNSName(zone),
		Present:              present,
		Name:                 canonicalOwnerName(owner),
		Type:                 canonicalType,
	}
	if present {
		document.Values = canonicalValues
	}
	return hashDocument(document)
}

func ZoneAbsenceHash(zone string) (string, error) {
	document := struct {
		CanonicalizerVersion string `json:"canonicalizerVersion"`
		Name                 string `json:"name"`
		Present              bool   `json:"present"`
	}{CanonicalizerVersion: ResolverCacheProofVersion, Name: canonicalDNSName(zone), Present: false}
	return hashDocument(document)
}

func hashDocument(value any) (string, error) {
	var payload bytes.Buffer
	encoder := json.NewEncoder(&payload)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return "", err
	}
	digest := sha256.Sum256(bytes.TrimSuffix(payload.Bytes(), []byte("\n")))
	return hex.EncodeToString(digest[:]), nil
}

func canonicalRecordValue(recordType string, value string) (string, error) {
	value = strings.TrimSpace(value)
	switch recordType {
	case "A", "AAAA":
		address, err := netip.ParseAddr(value)
		if err != nil || recordType == "A" && !address.Is4() || recordType == "AAAA" && !address.Is6() {
			return "", errors.New("invalid address RR value")
		}
		return address.String(), nil
	case "CNAME", "NS", "PTR":
		return canonicalTarget(value)
	case "TXT":
		return value, nil
	case "MX":
		parts := strings.Fields(value)
		if len(parts) != 2 {
			return "", errors.New("invalid MX RR value")
		}
		preference, err := strconv.ParseUint(parts[0], 10, 16)
		if err != nil {
			return "", errors.New("invalid MX preference")
		}
		target, err := canonicalTarget(parts[1])
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%d %s", preference, target), nil
	case "SRV":
		parts := strings.Fields(value)
		if len(parts) != 4 {
			return "", errors.New("invalid SRV RR value")
		}
		numbers := make([]uint64, 3)
		for index := range numbers {
			number, err := strconv.ParseUint(parts[index], 10, 16)
			if err != nil {
				return "", errors.New("invalid SRV numeric field")
			}
			numbers[index] = number
		}
		target, err := canonicalTarget(parts[3])
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%d %d %d %s", numbers[0], numbers[1], numbers[2], target), nil
	case "CAA":
		parts := strings.Fields(value)
		if len(parts) < 3 {
			return "", errors.New("invalid CAA RR value")
		}
		flags, err := strconv.ParseUint(parts[0], 10, 8)
		if err != nil {
			return "", errors.New("invalid CAA flags")
		}
		return fmt.Sprintf("%d %s %s", flags, strings.ToLower(parts[1]), strings.Join(parts[2:], " ")), nil
	case "SOA":
		parts := strings.Fields(value)
		if len(parts) != 7 {
			return "", errors.New("invalid SOA RR value")
		}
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
			number, err := strconv.ParseUint(parts[index+2], 10, 64)
			if err != nil {
				return "", errors.New("invalid SOA numeric field")
			}
			numbers[index] = strconv.FormatUint(number, 10)
		}
		return fmt.Sprintf("%s %s %s", mname, rname, strings.Join(numbers, " ")), nil
	default:
		return "", errors.New("unsupported RR type")
	}
}

func canonicalTarget(value string) (string, error) {
	name := canonicalDNSName(value)
	if name == "" {
		return "", errors.New("invalid DNS target")
	}
	return name, nil
}

func validHash(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func canonicalDNSName(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" || strings.Contains(value, "..") || len(value) > 254 {
		return ""
	}
	if !strings.HasSuffix(value, ".") {
		value += "."
	}
	return value
}

func canonicalOwnerName(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "." || value == "@" {
		return "@"
	}
	return strings.TrimSuffix(value, ".")
}

func resolverQueryName(owner string, zone string) string {
	owner = strings.ToLower(strings.TrimSpace(owner))
	if owner == "@" {
		return zone
	}
	if owner == "" || strings.Contains(owner, "..") {
		return ""
	}
	if strings.HasSuffix(owner, ".") {
		name := canonicalDNSName(owner)
		if name == zone || strings.HasSuffix(name, "."+zone) {
			return name
		}
		return ""
	}
	return canonicalDNSName(owner + "." + zone)
}

func validRecordType(value string) bool {
	switch value {
	case "A", "AAAA", "CNAME", "TXT", "MX", "SRV", "PTR", "CAA", "NS", "SOA":
		return true
	default:
		return false
	}
}

func hasRole(roles []string, wanted string) bool {
	for _, role := range roles {
		if role == wanted {
			return true
		}
	}
	return false
}
