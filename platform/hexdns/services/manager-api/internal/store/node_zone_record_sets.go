package store

import (
	"fmt"
	"strconv"
	"strings"

	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/validation"
)

func validateNodeDesiredStateZoneRecordSetsForStorage(input NodeDesiredStateSet) error {
	if len(input.ZoneRecordSets) == 0 {
		if len(input.ZoneDigests) > 0 || len(input.RecordSetDigests) > 0 {
			return ErrConflict
		}
		return nil
	}
	if len(input.ZoneDigests) != len(input.ZoneRecordSets) {
		return ErrConflict
	}
	expectedRecordSetDigests := 0
	for _, zone := range input.ZoneRecordSets {
		expectedRecordSetDigests += len(zone.RecordSets)
	}
	if len(input.RecordSetDigests) != expectedRecordSetDigests {
		return ErrConflict
	}
	recordSetDigestIndex := 0
	seenZoneIDs := make(map[string]struct{}, len(input.ZoneRecordSets))
	seenZoneNames := make(map[string]struct{}, len(input.ZoneRecordSets))
	for zoneIndex, zone := range input.ZoneRecordSets {
		if strings.TrimSpace(zone.ZoneID) == "" || zone.ZoneID != strings.TrimSpace(zone.ZoneID) || len(zone.ZoneID) > 128 ||
			zone.ZoneGeneration <= 0 || !validDesiredZoneHash(zone.DesiredZoneHash) || len(zone.RecordSets) == 0 {
			return fmt.Errorf("invalid zone envelope for %q: %w", zone.ZoneID, ErrConflict)
		}
		zoneDigest := input.ZoneDigests[zoneIndex]
		if zoneDigest.ZoneID != zone.ZoneID || zoneDigest.ZoneName != zone.ZoneName ||
			zoneDigest.ZoneGeneration != zone.ZoneGeneration || zoneDigest.DesiredZoneHash != zone.DesiredZoneHash {
			return ErrConflict
		}
		normalized, err := validation.NormalizeZoneName(zone.ZoneName)
		if err != nil || normalized.Name != zone.ZoneName {
			return fmt.Errorf("invalid zone name %q: %w", zone.ZoneName, ErrConflict)
		}
		if _, exists := seenZoneIDs[zone.ZoneID]; exists {
			return fmt.Errorf("duplicate zone ID %q: %w", zone.ZoneID, ErrConflict)
		}
		seenZoneIDs[zone.ZoneID] = struct{}{}
		if _, exists := seenZoneNames[zone.ZoneName]; exists {
			return fmt.Errorf("duplicate zone name %q: %w", zone.ZoneName, ErrConflict)
		}
		seenZoneNames[zone.ZoneName] = struct{}{}
		if _, ok := nodeDesiredStateZoneSOASerial(zone); !ok {
			return fmt.Errorf("invalid SOA serial for zone %q: %w", zone.ZoneName, ErrConflict)
		}
		if err := validateNodeDesiredStateZoneRecordSets(zone); err != nil {
			return fmt.Errorf("invalid record sets for zone %q: %w", zone.ZoneName, err)
		}
		for _, recordSet := range zone.RecordSets {
			recordSetDigest := input.RecordSetDigests[recordSetDigestIndex]
			if recordSetDigest.ZoneID != zone.ZoneID || recordSetDigest.ZoneName != zone.ZoneName ||
				recordSetDigest.ZoneGeneration != zone.ZoneGeneration || recordSetDigest.Name != recordSet.Name ||
				recordSetDigest.Type != recordSet.Type || recordSetDigest.RecordSetHash != recordSet.RecordSetHash ||
				recordSetDigest.DesiredZoneHash != zone.DesiredZoneHash {
				return ErrConflict
			}
			recordSetDigestIndex++
		}
	}
	return nil
}

func nodeDesiredStateAuditValue(desired models.NodeDesiredState) models.NodeDesiredState {
	out := desired
	out.ZoneEpochs = append([]models.DesiredStateZoneEpoch(nil), desired.ZoneEpochs...)
	out.RecoveryEpochs = append([]models.DesiredStateRecoveryEpoch(nil), desired.RecoveryEpochs...)
	out.FencingTokens = append([]models.DesiredStateFencingToken(nil), desired.FencingTokens...)
	out.ZoneDigests = append([]models.DesiredStateZoneDigest(nil), desired.ZoneDigests...)
	out.RecordSetDigests = append([]models.DesiredStateRecordSetDigest(nil), desired.RecordSetDigests...)
	out.ZoneRecordSets = make([]models.NodeDesiredStateZone, len(desired.ZoneRecordSets))
	for zoneIndex, zone := range desired.ZoneRecordSets {
		out.ZoneRecordSets[zoneIndex] = zone
		out.ZoneRecordSets[zoneIndex].RecordSets = make([]models.ZoneDesiredRecordSet, len(zone.RecordSets))
		for setIndex, recordSet := range zone.RecordSets {
			out.ZoneRecordSets[zoneIndex].RecordSets[setIndex] = recordSet
			out.ZoneRecordSets[zoneIndex].RecordSets[setIndex].Values = append([]string(nil), recordSet.Values...)
			if recordSet.Type != models.RecordTypeTXT || !validACMEDNS01Name(recordSet.Name) {
				continue
			}
			for valueIndex, value := range recordSet.Values {
				if validACMEDNS01Value(value) {
					out.ZoneRecordSets[zoneIndex].RecordSets[setIndex].Values[valueIndex] = "[REDACTED]"
				}
			}
		}
	}
	return out
}

func normalizeNodeDesiredStateZoneDigestsFromRecordSets(zones []models.NodeDesiredStateZone) []models.DesiredStateZoneDigest {
	if len(zones) == 0 {
		return nil
	}
	digests := make([]models.DesiredStateZoneDigest, len(zones))
	for index, zone := range zones {
		digests[index] = models.DesiredStateZoneDigest{
			ZoneID:          zone.ZoneID,
			ZoneName:        zone.ZoneName,
			ZoneGeneration:  zone.ZoneGeneration,
			DesiredZoneHash: zone.DesiredZoneHash,
		}
	}
	return digests
}

func normalizeNodeDesiredStateRecordSetDigestsFromRecordSets(zones []models.NodeDesiredStateZone) []models.DesiredStateRecordSetDigest {
	if len(zones) == 0 {
		return nil
	}
	total := 0
	for _, zone := range zones {
		total += len(zone.RecordSets)
	}
	digests := make([]models.DesiredStateRecordSetDigest, 0, total)
	for _, zone := range zones {
		for _, recordSet := range zone.RecordSets {
			digests = append(digests, models.DesiredStateRecordSetDigest{
				ZoneID:          zone.ZoneID,
				ZoneName:        zone.ZoneName,
				ZoneGeneration:  zone.ZoneGeneration,
				Name:            recordSet.Name,
				Type:            recordSet.Type,
				RecordSetHash:   recordSet.RecordSetHash,
				DesiredZoneHash: zone.DesiredZoneHash,
			})
		}
	}
	return digests
}

func validateNodeDesiredStateZoneRecordSets(zone models.NodeDesiredStateZone) error {
	seen := make(map[string]struct{}, len(zone.RecordSets))
	recordSets := make([]dns.RecordSet, 0, len(zone.RecordSets))
	for _, recordSet := range zone.RecordSets {
		input := dns.RecordSet{
			Name: recordSet.Name, Type: recordSet.Type, TTL: recordSet.TTL, Values: recordSet.Values,
		}
		canonical, err := dns.CanonicalizeRecordSet(input)
		if err != nil || len(canonical.Values) == 0 {
			return fmt.Errorf("invalid record set %s|%s: %w", recordSet.Name, recordSet.Type, ErrConflict)
		}
		key := dns.RecordSetKey(canonical.Name, canonical.Type)
		if _, exists := seen[key]; exists {
			return fmt.Errorf("duplicate record set %s: %w", key, ErrConflict)
		}
		seen[key] = struct{}{}
		if len(canonical.Values) != len(recordSet.Values) {
			return fmt.Errorf("non-canonical values for %s: %w", key, ErrConflict)
		}
		for valueIndex, value := range canonical.Values {
			if value != recordSet.Values[valueIndex] {
				return fmt.Errorf("non-canonical value order for %s: %w", key, ErrConflict)
			}
		}
		recordSetHash, err := dns.CanonicalRecordSetHash(input)
		if err != nil || recordSet.RecordSetHash != recordSetHash {
			return fmt.Errorf("record set hash mismatch for %s: %w", key, ErrConflict)
		}
		recordSets = append(recordSets, input)
	}
	zoneHash, err := dns.CanonicalZoneHash(dns.Zone{Name: zone.ZoneName, Records: recordSets})
	if err != nil || zone.DesiredZoneHash != zoneHash {
		return fmt.Errorf("zone hash mismatch for %s: %w", zone.ZoneName, ErrConflict)
	}
	return nil
}

func nodeDesiredStateZoneSOASerial(zone models.NodeDesiredStateZone) (uint32, bool) {
	apexSOA := 0
	var serial uint32
	for _, recordSet := range zone.RecordSets {
		if recordSet.Type != models.RecordTypeSOA {
			continue
		}
		if (recordSet.Name != "@" && recordSet.Name != zone.ZoneName) || len(recordSet.Values) != 1 {
			return 0, false
		}
		parsed, ok := parseNodeDesiredStateSOASerial(recordSet.Values[0])
		if !ok {
			return 0, false
		}
		serial = parsed
		apexSOA++
	}
	return serial, apexSOA == 1
}

func parseNodeDesiredStateSOASerial(value string) (uint32, bool) {
	fields := strings.Fields(value)
	if len(fields) < 3 {
		return 0, false
	}
	serial, err := strconv.ParseUint(fields[2], 10, 32)
	if err != nil || serial == 0 {
		return 0, false
	}
	return uint32(serial), true
}
