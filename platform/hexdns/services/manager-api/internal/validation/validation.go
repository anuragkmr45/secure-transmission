package validation

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"hexdns.local/manager-api/internal/models"
)

const (
	DefaultMinTTL = 30
	DefaultMaxTTL = 604800
)

type Warning struct {
	Code    string
	Message string
}

type ZoneNameResult struct {
	Name     string
	Warnings []Warning
}

var (
	hostnameLabelPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	recordLabelPattern   = regexp.MustCompile(`^(\*|_[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?|[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)$`)
	caaTagPattern        = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*$`)
)

func NormalizeZoneName(input string) (ZoneNameResult, error) {
	name := strings.ToLower(strings.TrimSpace(input))
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return ZoneNameResult{}, errors.New("zone name is required")
	}

	labels := strings.Split(name, ".")
	for _, label := range labels {
		if err := validateDNSLabel(label); err != nil {
			return ZoneNameResult{}, err
		}
	}

	normalized := name + "."
	result := ZoneNameResult{Name: normalized}
	if strings.HasSuffix(normalized, ".local.") {
		result.Warnings = append(result.Warnings, Warning{
			Code:    "ZONE_LOCAL_TLD",
			Message: ".local is commonly used by multicast DNS and should be avoided for new private namespaces",
		})
	}

	return result, nil
}

func NormalizeRecordName(input string, zoneName string) (string, error) {
	name := strings.ToLower(strings.TrimSpace(input))
	if name == "" {
		return "", errors.New("record name is required")
	}
	if name == "@" {
		return "@", nil
	}

	zoneResult, err := NormalizeZoneName(zoneName)
	if err != nil {
		return "", fmt.Errorf("invalid zone name: %w", err)
	}
	zone := strings.TrimSuffix(zoneResult.Name, ".")

	absoluteInput := strings.HasSuffix(name, ".")
	name = strings.TrimSuffix(name, ".")
	if name == zone {
		return "@", nil
	}

	if strings.HasSuffix(name, "."+zone) {
		name = strings.TrimSuffix(name, "."+zone)
	} else if absoluteInput {
		return "", fmt.Errorf("absolute record name %q is outside zone %q", input, zone)
	}
	if strings.Contains(name, "..") {
		return "", errors.New("record name contains an empty label")
	}

	labels := strings.Split(name, ".")
	for _, label := range labels {
		if err := validateRecordLabel(label); err != nil {
			return "", err
		}
	}

	return name, nil
}

func NormalizeTargetFQDN(input string) (string, error) {
	result, err := NormalizeZoneName(input)
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(result.Name, "."), nil
}

func IsInternalZoneAllowed(name string) bool {
	result, err := NormalizeZoneName(name)
	if err != nil {
		return false
	}
	return strings.HasSuffix(result.Name, ".internal.")
}

func ValidateIPv4(value string) error {
	addr, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil || !addr.Is4() {
		return fmt.Errorf("%q is not a valid IPv4 address", value)
	}
	return nil
}

func ValidateIPv6(value string) error {
	addr, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil || !addr.Is6() || addr.Is4() {
		return fmt.Errorf("%q is not a valid IPv6 address", value)
	}
	return nil
}

func ValidateTTL(ttl int) error {
	return ValidateTTLRange(ttl, DefaultMinTTL, DefaultMaxTTL)
}

func ValidateTTLRange(ttl int, minTTL int, maxTTL int) error {
	if minTTL <= 0 || maxTTL < minTTL {
		return errors.New("invalid TTL policy range")
	}
	if ttl < minTTL || ttl > maxTTL {
		return fmt.Errorf("ttl must be between %d and %d seconds", minTTL, maxTTL)
	}
	return nil
}

func ValidateRecordValue(recordType models.RecordType, value string) error {
	v := strings.TrimSpace(value)
	if v == "" {
		return errors.New("record value is required")
	}

	switch recordType {
	case models.RecordTypeA:
		return ValidateIPv4(v)
	case models.RecordTypeAAAA:
		return ValidateIPv6(v)
	case models.RecordTypeCNAME, models.RecordTypeNS, models.RecordTypePTR:
		_, err := NormalizeTargetFQDN(v)
		return err
	case models.RecordTypeTXT:
		if len(v) > 512 {
			return errors.New("TXT value must be 512 characters or fewer")
		}
		return nil
	case models.RecordTypeMX:
		return validateMX(v)
	case models.RecordTypeSRV:
		return validateSRV(v)
	case models.RecordTypeCAA:
		return validateCAA(v)
	case models.RecordTypeSOA:
		return validateSOA(v)
	default:
		return fmt.Errorf("unsupported record type %q", recordType)
	}
}

func CNAMEExclusivityConflict(proposed models.RecordType, existingAtOwnerName []models.RecordType) bool {
	if proposed == models.RecordTypeCNAME {
		return len(existingAtOwnerName) > 0
	}

	for _, existing := range existingAtOwnerName {
		if existing == models.RecordTypeCNAME {
			return true
		}
	}
	return false
}

func validateDNSLabel(label string) error {
	if label == "" {
		return errors.New("zone name contains an empty label")
	}
	if len(label) > 63 {
		return fmt.Errorf("zone label %q is longer than 63 octets", label)
	}
	if !hostnameLabelPattern.MatchString(label) {
		return fmt.Errorf("zone label %q is not a valid DNS label", label)
	}
	return nil
}

func validateRecordLabel(label string) error {
	if label == "" {
		return errors.New("record name contains an empty label")
	}
	if len(label) > 63 {
		return fmt.Errorf("record label %q is longer than 63 octets", label)
	}
	if !recordLabelPattern.MatchString(label) {
		return fmt.Errorf("record label %q is not valid", label)
	}
	return nil
}

func validateMX(value string) error {
	parts := strings.Fields(value)
	if len(parts) != 2 {
		return errors.New("MX value format must be: <preference> <hostname>")
	}
	pref, err := strconv.Atoi(parts[0])
	if err != nil || pref < 0 || pref > 65535 {
		return errors.New("MX preference must be between 0 and 65535")
	}
	_, err = NormalizeTargetFQDN(parts[1])
	return err
}

func validateSRV(value string) error {
	parts := strings.Fields(value)
	if len(parts) != 4 {
		return errors.New("SRV value format must be: <priority> <weight> <port> <target>")
	}
	for i, label := range []string{"priority", "weight", "port"} {
		n, err := strconv.Atoi(parts[i])
		if err != nil {
			return fmt.Errorf("SRV %s must be numeric", label)
		}
		if label == "port" {
			if n < 0 || n > 65535 {
				return errors.New("SRV port must be between 0 and 65535")
			}
			continue
		}
		if n < 0 || n > 65535 {
			return fmt.Errorf("SRV %s must be between 0 and 65535", label)
		}
	}
	_, err := NormalizeTargetFQDN(parts[3])
	return err
}

func validateCAA(value string) error {
	parts := strings.Fields(value)
	if len(parts) < 3 {
		return errors.New("CAA value format must be: <flags> <tag> <value>")
	}
	flags, err := strconv.Atoi(parts[0])
	if err != nil || flags < 0 || flags > 255 {
		return errors.New("CAA flags must be between 0 and 255")
	}
	if !caaTagPattern.MatchString(parts[1]) {
		return errors.New("CAA tag is invalid")
	}
	return nil
}

func validateSOA(value string) error {
	parts := strings.Fields(value)
	if len(parts) != 7 {
		return errors.New("SOA value format must be: <mname> <rname> <serial> <refresh> <retry> <expire> <minimum>")
	}
	if _, err := NormalizeTargetFQDN(parts[0]); err != nil {
		return fmt.Errorf("SOA mname is invalid: %w", err)
	}
	if _, err := NormalizeTargetFQDN(parts[1]); err != nil {
		return fmt.Errorf("SOA rname is invalid: %w", err)
	}
	for i, label := range []string{"serial", "refresh", "retry", "expire", "minimum"} {
		n, err := strconv.ParseInt(parts[i+2], 10, 64)
		if err != nil || n < 0 {
			return fmt.Errorf("SOA %s must be a non-negative integer", label)
		}
	}
	return nil
}
