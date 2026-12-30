package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/models"
)

func recordIntegrationApplicationRecordTombstoneTx(ctx context.Context, tx *sql.Tx, observed models.ZoneObservedState, sourceGeneration int64) error {
	if sourceGeneration <= 0 {
		return nil
	}
	changes, err := listIntegrationApplicationRecordChangeSetsTx(ctx, tx, "hexdns")
	if err != nil {
		return err
	}
	var removal models.ZoneChangeSetResult
	for index := len(changes) - 1; index >= 0; index-- {
		candidate := changes[index]
		if candidate.ZoneID == observed.ZoneID && candidate.IntegrationKind == "hexshield_application_record_removal" &&
			hexStringFromMetadata(candidate.IntegrationMetadata, "fqdn") == observed.FQDN &&
			hexStringFromMetadata(candidate.IntegrationMetadata, "recordType") == observed.RecordType {
			removal = candidate
			break
		}
	}
	if removal.ChangeSetID == "" || !integrationRemovalObservationEligible(removal, observed) {
		return nil
	}
	expectedValues := integrationMetadataStringSlice(removal.IntegrationMetadata, "expectedValues")
	expectedValuesJSON, err := json.Marshal(expectedValues)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO integration_application_record_tombstones (
		  change_set_id, source, source_generation, application_id, application_generation,
		  zone_id, zone_name, fqdn, record_type, expected_values, expected_ttl,
		  observed_state_id, observed_at, evidence_reference
		)
		VALUES ($1, 'hexdns', $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10, $11, $12::timestamptz, $13)
		ON CONFLICT (change_set_id) DO NOTHING`,
		removal.ChangeSetID, sourceGeneration,
		hexStringFromMetadata(removal.IntegrationMetadata, "applicationId"),
		hexStringFromMetadata(removal.IntegrationMetadata, "applicationGeneration"),
		removal.ZoneID, removal.ZoneName, observed.FQDN, observed.RecordType,
		string(expectedValuesJSON), integrationMetadataInt(removal.IntegrationMetadata, "expectedTtl"),
		observed.ID, observed.ObservationTimestamp, "zone_observed_state:"+observed.ID)
	return err
}

func integrationRemovalObservationEligible(removal models.ZoneChangeSetResult, observed models.ZoneObservedState) bool {
	if len(observed.Artifact.ExpectedRRSet) != 0 || len(observed.Artifact.FailedObservations) != 0 || !integrationObservedGenerationMatches(removal, observed) {
		return false
	}
	requestedAt, err := time.Parse("2006-01-02T15:04:05.000Z", hexStringFromMetadata(removal.IntegrationMetadata, "removalRequestedAt"))
	if err != nil {
		return false
	}
	observedAt, err := time.Parse(time.RFC3339Nano, observed.ObservationTimestamp)
	if err != nil || observedAt.Before(requestedAt.Add(time.Duration(integrationMetadataInt(removal.IntegrationMetadata, "expectedTtl"))*time.Second)) {
		return false
	}
	if !integrationStateOneOf(observed.ConvergenceState, "converged", "matched", "rrset_converged") ||
		!integrationStateOneOf(observed.DriftState, "in_sync", "none", "no_drift") ||
		!integrationStateOneOf(observed.SecondaryTransferState, "secondaries_converged", "converged", "matched") ||
		!integrationStateOneOf(observed.DNSDistVIPResult, "dnsdist_vip_ok", "converged", "matched", "match") ||
		!integrationStateOneOf(observed.ResolverResult, "resolvers_converged", "resolver_ok", "converged", "matched") {
		return false
	}
	resolverObserved := false
	for _, observation := range observed.Artifact.Observations {
		if len(observation.CompleteObservedRRSet) != 0 || (observation.RCode != "NOERROR" && observation.RCode != "NXDOMAIN") {
			return false
		}
		if strings.Contains(strings.ToLower(observation.Role), "resolver") {
			resolverObserved = true
		}
	}
	return resolverObserved
}

func integrationObservedGenerationMatches(removal models.ZoneChangeSetResult, observed models.ZoneObservedState) bool {
	expected := strconv.FormatInt(removal.ZoneGeneration, 10)
	if observed.DesiredGeneration == expected && (observed.BestKnownObservedGeneration == "" || observed.BestKnownObservedGeneration == expected) {
		return true
	}
	soa := integrationDesiredSOAGeneration(removal.RecordSets)
	return soa != "" && observed.DesiredGeneration == soa && (observed.BestKnownObservedGeneration == "" || observed.BestKnownObservedGeneration == soa)
}

func integrationDesiredSOAGeneration(recordSets []models.ZoneDesiredRecordSet) string {
	for _, recordSet := range recordSets {
		if recordSet.Type != models.RecordTypeSOA || len(recordSet.Values) != 1 {
			continue
		}
		fields := strings.Fields(recordSet.Values[0])
		if len(fields) >= 3 {
			if _, err := strconv.ParseUint(fields[2], 10, 32); err == nil {
				return "soa:" + fields[2]
			}
		}
	}
	return ""
}

func integrationStateOneOf(value string, allowed ...string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}

func integrationMetadataInt(metadata map[string]any, key string) int {
	switch value := metadata[key].(type) {
	case int:
		return value
	case int64:
		return int(value)
	case float64:
		return int(value)
	case json.Number:
		result, _ := strconv.Atoi(value.String())
		return result
	default:
		return 0
	}
}

func integrationMetadataStringSlice(metadata map[string]any, key string) []string {
	values, ok := metadata[key].([]any)
	if !ok {
		if typed, ok := metadata[key].([]string); ok {
			return append([]string(nil), typed...)
		}
		return nil
	}
	result := make([]string, 0, len(values))
	for _, value := range values {
		if text, ok := value.(string); ok {
			result = append(result, text)
		}
	}
	return result
}
