package store

import (
	"errors"
	"slices"

	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
)

var ErrRemovalOwnerConflict = errors.New("application record ownership changed")

func removalRecordKey(input ZoneChangeSetApply) (string, bool) {
	if input.IntegrationKind != "hexshield_application_record_removal" {
		return "", false
	}
	return dns.RecordSetKey(hexStringFromMetadata(input.IntegrationMetadata, "recordName"),
		models.RecordType(hexStringFromMetadata(input.IntegrationMetadata, "recordType"))), true
}

func matchesRemovalOwner(input ZoneChangeSetApply, kind string, prior map[string]any) bool {
	if kind != "hexshield_application_record" {
		return false
	}
	next := input.IntegrationMetadata
	for _, field := range []string{"applicationId", "applicationGeneration", "applicationOwner", "serviceIdentity", "environment", "site", "namespace", "zoneId", "fqdn", "recordName", "recordType", "gatewayClusterId"} {
		value := hexStringFromMetadata(next, field)
		if (field != "namespace" && value == "") || value != hexStringFromMetadata(prior, field) {
			return false
		}
	}
	values := integrationMetadataStringSlice(next, "expectedValues")
	return len(values) > 0 && slices.Equal(values, integrationMetadataStringSlice(prior, "values")) &&
		integrationMetadataInt(next, "expectedTtl") == integrationMetadataInt(prior, "ttl")
}
