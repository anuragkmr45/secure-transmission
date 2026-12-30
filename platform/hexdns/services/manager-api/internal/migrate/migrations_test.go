package migrate

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func TestMigrationSequenceAndCertificateOverlapSchema(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("..", "..", "migrations", "[0-9][0-9][0-9]_*.sql"))
	if err != nil {
		t.Fatalf("glob migrations: %v", err)
	}
	sort.Strings(paths)
	if len(paths) == 0 {
		t.Fatal("no migrations found")
	}
	var overlapMigration string
	var schedulerMigration string
	var oidcBindingMigration string
	var workflowOutboxMigration string
	var desiredDeliveryMigration string
	var desiredGenerationMigration string
	var desiredDeliveryTaskMigration string
	var desiredDeliveryDispositionMigration string
	var desiredActivationProbeMigration string
	var zoneChangeSetMigration string
	var zoneProviderMutationMigration string
	var zoneProviderReconciliationMigration string
	var zoneProviderMetadataRepairMigration string
	var zoneProviderIdempotencyMigration string
	var zoneDeliveryFenceMigration string
	var bffSessionStateMigration string
	var bffRateLimitMigration string
	var bffAccountRateLimitMigration string
	var bffOidcIdentityHashMigration string
	var desiredZoneRecordSetsMigration string
	var zoneProviderOperationScopeMigration string
	var zoneProviderAttemptActorMigration string
	var zoneProviderFailedEvidenceMigration string
	var zoneProviderFailedEvidencePreflightMigration string
	var zoneProviderSuccessSerialMigration string
	var zoneProviderAmbiguousPartialEvidenceMigration string
	var zoneProviderSerialRangeMigration string
	var acmeDNS01ChallengeIntentMigration string
	var acmeDNS01IntentDesiredGuardMigration string
	var acmeDNS01IntentQueuedGuardMigration string
	var acmeDNS01IntentProtectedValueMigration string
	var acmeDNS01IntentObservationPendingGuardMigration string
	var acmeDNS01IntentObservedGuardMigration string
	var acmeDNS01IntentCleanupRequestedGuardMigration string
	var acmeDNS01IntentCleanupDesiredGuardMigration string
	var acmeDNS01IntentCleanupDeliveredGuardMigration string
	var acmeDNS01IntentCleanedGuardMigration string
	var zoneProviderOperatorClearMigration string
	var acmeDNS01ActiveValueUniquenessMigration string
	var zoneDeliveryFenceLeaseExpiryMigration string
	for index, path := range paths {
		expectedPrefix := fmt.Sprintf("%03d_", index+1)
		if !strings.HasPrefix(filepath.Base(path), expectedPrefix) {
			t.Fatalf("migration sequence gap at %s: expected prefix %s", filepath.Base(path), expectedPrefix)
		}
		if strings.HasPrefix(filepath.Base(path), "021_") {
			overlapMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "022_") {
			schedulerMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "023_") {
			oidcBindingMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "024_") {
			workflowOutboxMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "027_") {
			desiredDeliveryMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "028_") {
			desiredGenerationMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "029_") {
			desiredDeliveryTaskMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "030_") {
			desiredDeliveryDispositionMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "031_") {
			desiredActivationProbeMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "032_") {
			zoneChangeSetMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "033_") {
			zoneProviderMutationMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "034_") {
			zoneProviderReconciliationMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "035_") {
			zoneProviderMetadataRepairMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "036_") {
			zoneProviderIdempotencyMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "037_") {
			zoneDeliveryFenceMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "038_") {
			bffSessionStateMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "039_") {
			bffRateLimitMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "040_") {
			bffAccountRateLimitMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "041_") {
			bffOidcIdentityHashMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "043_") {
			desiredZoneRecordSetsMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "044_") {
			zoneProviderOperationScopeMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "060_") {
			zoneProviderAttemptActorMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "061_") {
			zoneProviderFailedEvidenceMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "062_") {
			zoneProviderFailedEvidencePreflightMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "063_") {
			zoneProviderSuccessSerialMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "064_") {
			zoneProviderAmbiguousPartialEvidenceMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "065_") {
			zoneProviderSerialRangeMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "066_") {
			acmeDNS01ChallengeIntentMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "067_") {
			acmeDNS01IntentDesiredGuardMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "068_") {
			acmeDNS01IntentQueuedGuardMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "069_") {
			acmeDNS01IntentProtectedValueMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "070_") {
			acmeDNS01IntentObservationPendingGuardMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "071_") {
			acmeDNS01IntentObservedGuardMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "072_") {
			acmeDNS01IntentCleanupRequestedGuardMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "073_") {
			acmeDNS01IntentCleanupDesiredGuardMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "074_") {
			acmeDNS01IntentCleanupDeliveredGuardMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "075_") {
			acmeDNS01IntentCleanedGuardMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "076_") {
			zoneProviderOperatorClearMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "077_") {
			acmeDNS01ActiveValueUniquenessMigration = path
		}
		if strings.HasPrefix(filepath.Base(path), "078_") {
			zoneDeliveryFenceLeaseExpiryMigration = path
		}
	}
	if overlapMigration == "" {
		t.Fatal("migration 021 certificate overlap schema is missing")
	}
	body, err := os.ReadFile(overlapMigration)
	if err != nil {
		t.Fatalf("read overlap migration: %v", err)
	}
	text := string(body)
	for _, required := range []string{
		"CREATE TABLE IF NOT EXISTS node_certificate_overlaps",
		"node_id uuid NOT NULL REFERENCES nodes(id) ON DELETE CASCADE",
		"cert_fingerprint text NOT NULL",
		"valid_until timestamptz NOT NULL",
		"revoked_at timestamptz",
		"CHECK (valid_until > created_at)",
		"WHERE revoked_at IS NULL",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 021 missing %q", required)
		}
	}
	if schedulerMigration == "" {
		t.Fatal("migration 022 durable workflow scheduler schema is missing")
	}
	body, err = os.ReadFile(schedulerMigration)
	if err != nil {
		t.Fatalf("read durable scheduler migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"CREATE TABLE IF NOT EXISTS workflow_schedule_jobs",
		"change_request_id uuid NOT NULL UNIQUE REFERENCES change_requests(id) ON DELETE CASCADE",
		"execution_key text NOT NULL UNIQUE",
		"WHERE status = 'claimed' AND zone_id IS NOT NULL",
		"FROM change_requests",
		"WHERE status = 'scheduled'",
		"ON CONFLICT (change_request_id) DO NOTHING",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 022 missing %q", required)
		}
	}
	if oidcBindingMigration == "" {
		t.Fatal("migration 023 OIDC identity binding schema is missing")
	}
	body, err = os.ReadFile(oidcBindingMigration)
	if err != nil {
		t.Fatalf("read OIDC identity binding migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"CREATE TABLE IF NOT EXISTS oidc_identity_bindings",
		"user_id uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT",
		"UNIQUE (issuer, subject)",
		"UNIQUE (issuer, user_id)",
		"status IN ('active', 'revoked')",
		"WHERE status = 'active'",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 023 missing %q", required)
		}
	}
	if workflowOutboxMigration == "" {
		t.Fatal("migration 024 workflow execution outbox schema is missing")
	}
	body, err = os.ReadFile(workflowOutboxMigration)
	if err != nil {
		t.Fatalf("read workflow execution outbox migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"CREATE TABLE IF NOT EXISTS workflow_execution_outbox",
		"workflow_execution_id uuid NOT NULL UNIQUE REFERENCES workflow_executions(id) ON DELETE CASCADE",
		"change_request_id uuid NOT NULL UNIQUE REFERENCES change_requests(id) ON DELETE CASCADE",
		"status IN ('pending', 'dispatching', 'succeeded', 'failed', 'ambiguous')",
		"idempotency_key text NOT NULL UNIQUE",
		"desired_state jsonb NOT NULL",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 024 missing %q", required)
		}
	}
	if desiredDeliveryMigration == "" {
		t.Fatal("migration 027 desired-state delivery ledger schema is missing")
	}
	body, err = os.ReadFile(desiredDeliveryMigration)
	if err != nil {
		t.Fatalf("read desired-state delivery migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"CREATE TABLE IF NOT EXISTS node_desired_state_deliveries",
		"node_id uuid NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT",
		"delivery_id text NOT NULL",
		"desired_state jsonb NOT NULL",
		"UNIQUE (node_id, delivery_id)",
		"node_desired_state_deliveries is append-only",
		"BEFORE UPDATE ON node_desired_state_deliveries",
		"BEFORE DELETE ON node_desired_state_deliveries",
		"FROM node_desired_states",
		"ON CONFLICT (node_id, delivery_id) DO NOTHING",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 027 missing %q", required)
		}
	}
	if desiredGenerationMigration == "" {
		t.Fatal("migration 028 desired-state generation schema is missing")
	}
	body, err = os.ReadFile(desiredGenerationMigration)
	if err != nil {
		t.Fatalf("read desired-state generation migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"ADD COLUMN IF NOT EXISTS generation bigint",
		"CREATE TABLE IF NOT EXISTS node_desired_state_generations",
		"last_generation bigint NOT NULL",
		"CHECK (last_generation >= 0)",
		"row_number() OVER (PARTITION BY node_id ORDER BY created_at, id)",
		"jsonb_set(desired_state, '{generation}'",
		"UNIQUE (node_id, generation)",
		"CHECK (generation > 0)",
		"node_desired_state_deliveries is append-only",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 028 missing %q", required)
		}
	}
	if desiredDeliveryTaskMigration == "" {
		t.Fatal("migration 029 desired-state delivery task schema is missing")
	}
	body, err = os.ReadFile(desiredDeliveryTaskMigration)
	if err != nil {
		t.Fatalf("read desired-state delivery task migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"CREATE TABLE IF NOT EXISTS node_desired_state_delivery_tasks",
		"FOREIGN KEY (node_id, delivery_id)",
		"REFERENCES node_desired_state_deliveries(node_id, delivery_id)",
		"status IN ('pending', 'claimed', 'retry_wait', 'delivered', 'dead_letter', 'superseded')",
		"claim_token_hash text",
		"claim_expires_at timestamptz",
		"max_attempts integer NOT NULL",
		"UNIQUE (node_id, delivery_id)",
		"WHERE status = 'claimed'",
		"FROM node_desired_state_deliveries",
		"LEFT JOIN node_config_applies",
		"ON CONFLICT (node_id, delivery_id) DO NOTHING",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 029 missing %q", required)
		}
	}
	if desiredDeliveryDispositionMigration == "" {
		t.Fatal("migration 030 desired-state delivery disposition schema is missing")
	}
	body, err = os.ReadFile(desiredDeliveryDispositionMigration)
	if err != nil {
		t.Fatalf("read desired-state delivery disposition migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"CREATE TABLE IF NOT EXISTS node_desired_state_delivery_dispositions",
		"CREATE UNIQUE INDEX IF NOT EXISTS node_desired_state_delivery_tasks_id_node_idx",
		"FOREIGN KEY (task_id, node_id)",
		"REFERENCES node_desired_state_delivery_tasks(id, node_id) ON DELETE RESTRICT",
		"node_id uuid NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT",
		"action IN ('retry', 'supersede')",
		"previous_status = 'dead_letter'",
		"resulting_status IN ('pending', 'superseded')",
		"UNIQUE (task_id, idempotency_key)",
		"node_desired_state_delivery_dispositions is append-only",
		"BEFORE UPDATE ON node_desired_state_delivery_dispositions",
		"BEFORE DELETE ON node_desired_state_delivery_dispositions",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 030 missing %q", required)
		}
	}
	if desiredActivationProbeMigration == "" {
		t.Fatal("migration 031 desired-state activation probes schema is missing")
	}
	body, err = os.ReadFile(desiredActivationProbeMigration)
	if err != nil {
		t.Fatalf("read desired-state activation probes migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"ADD COLUMN IF NOT EXISTS activation_probes jsonb",
		"activation_probes jsonb NOT NULL DEFAULT '[]'::jsonb",
		"jsonb_typeof(activation_probes) = 'array'",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 031 missing %q", required)
		}
	}
	if zoneChangeSetMigration == "" {
		t.Fatal("migration 032 zone change-set schema is missing")
	}
	body, err = os.ReadFile(zoneChangeSetMigration)
	if err != nil {
		t.Fatalf("read zone change-set migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"CREATE TABLE IF NOT EXISTS zone_desired_states",
		"zone_id uuid PRIMARY KEY REFERENCES zones(id) ON DELETE RESTRICT",
		"zone_generation bigint NOT NULL",
		"desired_zone_hash text NOT NULL",
		"canonicalizer_version text NOT NULL",
		"record_sets jsonb NOT NULL",
		"CREATE TABLE IF NOT EXISTS zone_change_sets",
		"idempotency_key text NOT NULL",
		"request_hash text NOT NULL",
		"expected_zone_generation bigint NOT NULL",
		"expected_desired_zone_hash text NOT NULL",
		"result_zone_generation bigint NOT NULL",
		"result_desired_zone_hash text NOT NULL",
		"result_state jsonb NOT NULL",
		"UNIQUE (zone_id, idempotency_key)",
		"WHERE no_op = false",
		"zone_change_sets is append-only",
		"BEFORE UPDATE ON zone_change_sets",
		"BEFORE DELETE ON zone_change_sets",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 032 missing %q", required)
		}
	}
	if zoneProviderMutationMigration == "" {
		t.Fatal("migration 033 zone provider-mutation fence schema is missing")
	}
	body, err = os.ReadFile(zoneProviderMutationMigration)
	if err != nil {
		t.Fatalf("read zone provider-mutation migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"CREATE TABLE IF NOT EXISTS zone_provider_mutation_attempts",
		"zone_id uuid NOT NULL REFERENCES zones(id) ON DELETE RESTRICT",
		"manager_state_hash text NOT NULL",
		"manager_zone_metadata_hash text NOT NULL",
		"expected_state_hash text NOT NULL",
		"status IN ('dispatching', 'succeeded', 'failed', 'ambiguous')",
		"status IN ('dispatching', 'ambiguous')",
		"CREATE UNIQUE INDEX IF NOT EXISTS zone_provider_mutation_attempts_unresolved_idx",
		"dispatch_started_at timestamptz NOT NULL",
		"finished_at timestamptz",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 033 missing %q", required)
		}
	}
	if zoneProviderReconciliationMigration == "" {
		t.Fatal("migration 034 zone provider-mutation reconciliation schema is missing")
	}
	body, err = os.ReadFile(zoneProviderReconciliationMigration)
	if err != nil {
		t.Fatalf("read zone provider-mutation reconciliation migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"CREATE TABLE IF NOT EXISTS zone_provider_mutation_reconciliations",
		"FOREIGN KEY (attempt_id, zone_id)",
		"REFERENCES zone_provider_mutation_attempts(id, zone_id) ON DELETE RESTRICT",
		"action text NOT NULL CHECK (action = 'verified_success')",
		"previous_status text NOT NULL CHECK (previous_status = 'ambiguous')",
		"resulting_status text NOT NULL CHECK (resulting_status = 'succeeded')",
		"observed_state_hash text NOT NULL",
		"observed_serial bigint NOT NULL CHECK (observed_serial >= 0)",
		"actor_id text NOT NULL CHECK (btrim(actor_id) <> '')",
		"actor_type text NOT NULL CHECK (btrim(actor_type) <> '')",
		"UNIQUE (attempt_id)",
		"UNIQUE (attempt_id, idempotency_key)",
		"zone_provider_mutation_reconciliations is append-only",
		"BEFORE UPDATE ON zone_provider_mutation_reconciliations",
		"BEFORE DELETE ON zone_provider_mutation_reconciliations",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 034 missing %q", required)
		}
	}
	if zoneProviderMetadataRepairMigration == "" {
		t.Fatal("migration 035 zone provider-mutation metadata repair is missing")
	}
	body, err = os.ReadFile(zoneProviderMetadataRepairMigration)
	if err != nil {
		t.Fatalf("read zone provider-mutation metadata repair migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"ADD COLUMN IF NOT EXISTS manager_zone_metadata_hash text",
		"canonicalizerVersion",
		"hexdns-dns-v1",
		"digest(",
		"WHERE zone.id = attempt.zone_id",
		"manager_zone_metadata_hash IS NULL",
		"ALTER COLUMN manager_zone_metadata_hash SET NOT NULL",
		"zone_provider_mutation_attempts_manager_zone_metadata_hash_check",
		"VALIDATE CONSTRAINT zone_provider_mutation_attempts_manager_zone_metadata_hash_check",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 035 missing %q", required)
		}
	}
	if zoneProviderIdempotencyMigration == "" {
		t.Fatal("migration 036 zone provider-mutation idempotency schema is missing")
	}
	body, err = os.ReadFile(zoneProviderIdempotencyMigration)
	if err != nil {
		t.Fatalf("read zone provider-mutation idempotency migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"ADD COLUMN IF NOT EXISTS idempotency_key text",
		"char_length(idempotency_key) BETWEEN 8 AND 512",
		"btrim(idempotency_key) = idempotency_key",
		"idempotency_key !~ '[[:cntrl:]]'",
		"CREATE UNIQUE INDEX IF NOT EXISTS zone_provider_mutation_attempts_zone_idempotency_idx",
		"ON zone_provider_mutation_attempts(zone_id, idempotency_key)",
		"WHERE idempotency_key IS NOT NULL",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 036 missing %q", required)
		}
	}
	if zoneDeliveryFenceMigration == "" {
		t.Fatal("migration 037 zone desired-state delivery fence schema is missing")
	}
	body, err = os.ReadFile(zoneDeliveryFenceMigration)
	if err != nil {
		t.Fatalf("read zone desired-state delivery fence migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"CREATE TABLE IF NOT EXISTS zone_desired_state_delivery_fence_sequences",
		"zone_id uuid PRIMARY KEY REFERENCES zones(id) ON DELETE RESTRICT",
		"assigned_node_id uuid NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT",
		"zone_epoch bigint NOT NULL",
		"recovery_epoch bigint NOT NULL",
		"last_fencing_token bigint NOT NULL",
		"ADD COLUMN IF NOT EXISTS zone_delivery_fences jsonb NOT NULL DEFAULT '[]'::jsonb",
		"jsonb_typeof(zone_delivery_fences) = 'array'",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 037 missing %q", required)
		}
	}
	if bffSessionStateMigration == "" {
		t.Fatal("migration 038 encrypted BFF session state schema is missing")
	}
	body, err = os.ReadFile(bffSessionStateMigration)
	if err != nil {
		t.Fatalf("read encrypted BFF session state migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"CREATE TABLE IF NOT EXISTS bff_session_state",
		"key_hash text PRIMARY KEY",
		"kind IN ('session', 'oidc_transaction', 'login_reservation')",
		"encryption_key_id text NOT NULL",
		"nonce bytea NOT NULL",
		"ciphertext bytea NOT NULL",
		"auth_tag bytea NOT NULL",
		"absolute_expires_at timestamptz NOT NULL",
		"idle_expires_at timestamptz",
		"octet_length(nonce) = 12",
		"octet_length(auth_tag) = 16",
		"REVOKE ALL ON TABLE bff_session_state FROM PUBLIC",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 038 missing %q", required)
		}
	}
	if bffRateLimitMigration == "" {
		t.Fatal("migration 039 shared BFF rate-limit schema is missing")
	}
	body, err = os.ReadFile(bffRateLimitMigration)
	if err != nil {
		t.Fatalf("read shared BFF rate-limit migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"CREATE TABLE IF NOT EXISTS bff_rate_limit_state",
		"scope IN ('login', 'api')",
		"key_hash text NOT NULL",
		"request_count bigint NOT NULL",
		"window_expires_at timestamptz NOT NULL",
		"PRIMARY KEY (scope, key_hash)",
		"bff_rate_limit_state_expiry_idx",
		"REVOKE ALL ON TABLE bff_rate_limit_state FROM PUBLIC",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 039 missing %q", required)
		}
	}
	if bffAccountRateLimitMigration == "" {
		t.Fatal("migration 040 account-scoped BFF rate-limit expansion is missing")
	}
	body, err = os.ReadFile(bffAccountRateLimitMigration)
	if err != nil {
		t.Fatalf("read account-scoped BFF rate-limit migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"DROP CONSTRAINT IF EXISTS bff_rate_limit_state_scope_check",
		"scope IN ('login', 'login_account', 'api')",
		"VALIDATE CONSTRAINT bff_rate_limit_state_scope_check",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 040 missing %q", required)
		}
	}
	if bffOidcIdentityHashMigration == "" {
		t.Fatal("migration 041 BFF OIDC identity containment projection is missing")
	}
	body, err = os.ReadFile(bffOidcIdentityHashMigration)
	if err != nil {
		t.Fatalf("read BFF OIDC identity containment migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"ADD COLUMN IF NOT EXISTS oidc_identity_hash text",
		"oidc_identity_hash ~ '^[0-9a-f]{64}$'",
		"auth_mode <> 'oidc' AND oidc_identity_hash IS NULL",
		"bff_session_state_oidc_identity_hash_idx",
		"WHERE kind = 'session' AND auth_mode = 'oidc'",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 041 missing %q", required)
		}
	}
	if desiredZoneRecordSetsMigration == "" {
		t.Fatal("migration 043 desired-state zone record-set transport schema is missing")
	}
	body, err = os.ReadFile(desiredZoneRecordSetsMigration)
	if err != nil {
		t.Fatalf("read desired-state zone record-set migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"ALTER TABLE node_desired_states",
		"ADD COLUMN IF NOT EXISTS zone_record_sets jsonb NOT NULL DEFAULT '[]'::jsonb",
		"jsonb_typeof(zone_record_sets) = 'array'",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 043 missing %q", required)
		}
	}
	if zoneProviderOperationScopeMigration == "" {
		t.Fatal("migration 044 zone provider-mutation operation scope schema is missing")
	}
	body, err = os.ReadFile(zoneProviderOperationScopeMigration)
	if err != nil {
		t.Fatalf("read zone provider-mutation operation scope migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"zone_provider_mutation_attempts_operation_scope_check",
		"scope = 'zone'",
		"operation IN ('create_zone', 'update_zone', 'delete_zone', 'enable_dnssec', 'disable_dnssec')",
		"scope = 'rrset'",
		"operation IN ('upsert_record_set', 'delete_record_set')",
		"VALIDATE CONSTRAINT zone_provider_mutation_attempts_operation_scope_check",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 044 missing %q", required)
		}
	}
	if zoneProviderAttemptActorMigration == "" {
		t.Fatal("migration 060 zone provider-mutation attempt actor identity schema is missing")
	}
	body, err = os.ReadFile(zoneProviderAttemptActorMigration)
	if err != nil {
		t.Fatalf("read zone provider-mutation attempt actor identity migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"ADD COLUMN IF NOT EXISTS actor_id text NOT NULL DEFAULT 'legacy-provider-mutation'",
		"ADD COLUMN IF NOT EXISTS actor_type text NOT NULL DEFAULT 'legacy'",
		"ALTER COLUMN actor_id DROP DEFAULT",
		"ALTER COLUMN actor_type DROP DEFAULT",
		"zone_provider_mutation_attempts_actor_identity_shape_check",
		"char_length(actor_id) BETWEEN 1 AND 256",
		"actor_id !~ '[[:cntrl:]]'",
		"char_length(actor_type) BETWEEN 1 AND 256",
		"actor_type !~ '[[:cntrl:]]'",
		"VALIDATE CONSTRAINT zone_provider_mutation_attempts_actor_identity_shape_check",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 060 missing %q", required)
		}
	}
	if zoneProviderFailedEvidenceMigration == "" {
		t.Fatal("migration 061 zone provider-mutation failed evidence guard is missing")
	}
	body, err = os.ReadFile(zoneProviderFailedEvidenceMigration)
	if err != nil {
		t.Fatalf("read zone provider-mutation failed evidence guard migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"reject_zone_provider_mutation_failed_evidence",
		"NEW.status = 'failed'",
		"NEW.observed_state_hash IS NOT NULL",
		"COALESCE(NEW.observed_serial, 0) <> 0",
		"zone_provider_mutation_attempts_failed_evidence_guard",
		"BEFORE INSERT OR UPDATE OF status, observed_state_hash, observed_serial",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 061 missing %q", required)
		}
	}
	if zoneProviderFailedEvidencePreflightMigration == "" {
		t.Fatal("migration 062 zone provider-mutation failed evidence preflight is missing")
	}
	body, err = os.ReadFile(zoneProviderFailedEvidencePreflightMigration)
	if err != nil {
		t.Fatalf("read zone provider-mutation failed evidence preflight migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"zone_provider_mutation_attempts contains failed rows with observed serving-state evidence",
		"status = 'failed'",
		"(observed_state_hash IS NOT NULL OR COALESCE(observed_serial, 0) <> 0)",
		"RAISE EXCEPTION",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 062 missing %q", required)
		}
	}
	if zoneProviderSuccessSerialMigration == "" {
		t.Fatal("migration 063 zone provider-mutation success serial guard is missing")
	}
	body, err = os.ReadFile(zoneProviderSuccessSerialMigration)
	if err != nil {
		t.Fatalf("read zone provider-mutation success serial guard migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"zone_provider_mutation_attempts contains succeeded non-delete rows without positive serial evidence",
		"status = 'succeeded'",
		"operation <> 'delete_zone'",
		"COALESCE(observed_serial, 0) <= 0",
		"zone_provider_mutation_attempts_success_serial_check",
		"CHECK (status <> 'succeeded' OR operation = 'delete_zone' OR observed_serial > 0)",
		"VALIDATE CONSTRAINT zone_provider_mutation_attempts_success_serial_check",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 063 missing %q", required)
		}
	}
	if zoneProviderAmbiguousPartialEvidenceMigration == "" {
		t.Fatal("migration 064 zone provider-mutation ambiguous partial evidence guard is missing")
	}
	body, err = os.ReadFile(zoneProviderAmbiguousPartialEvidenceMigration)
	if err != nil {
		t.Fatalf("read zone provider-mutation ambiguous partial evidence guard migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"zone_provider_mutation_attempts contains ambiguous rows with partial observed serving-state evidence",
		"status = 'ambiguous'",
		"observed_state_hash IS NULL AND observed_serial IS NOT NULL",
		"observed_state_hash IS NOT NULL AND operation <> 'delete_zone' AND COALESCE(observed_serial, 0) <= 0",
		"zone_provider_mutation_attempts_ambiguous_observed_evidence_check",
		"CHECK (status <> 'ambiguous'",
		"(observed_state_hash IS NULL AND observed_serial IS NULL)",
		"(observed_state_hash IS NOT NULL AND (operation = 'delete_zone' OR observed_serial > 0))",
		"VALIDATE CONSTRAINT zone_provider_mutation_attempts_ambiguous_observed_evidence_check",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 064 missing %q", required)
		}
	}
	if zoneProviderSerialRangeMigration == "" {
		t.Fatal("migration 065 zone provider-mutation serial range guard is missing")
	}
	body, err = os.ReadFile(zoneProviderSerialRangeMigration)
	if err != nil {
		t.Fatalf("read zone provider-mutation serial range guard migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"zone_provider_mutation_attempts contains observed serial evidence outside the DNS SOA serial range",
		"zone_provider_mutation_reconciliations contains observed serial evidence outside the DNS SOA serial range",
		"observed_serial > 4294967295",
		"zone_provider_mutation_attempts_observed_serial_check",
		"CHECK (observed_serial IS NULL OR (observed_serial >= 0 AND observed_serial <= 4294967295))",
		"zone_provider_mutation_reconciliations_observed_serial_check",
		"CHECK (observed_serial >= 0 AND observed_serial <= 4294967295)",
		"VALIDATE CONSTRAINT zone_provider_mutation_attempts_observed_serial_check",
		"VALIDATE CONSTRAINT zone_provider_mutation_reconciliations_observed_serial_check",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 065 missing %q", required)
		}
	}
	if acmeDNS01ChallengeIntentMigration == "" {
		t.Fatal("migration 066 ACME DNS-01 challenge intent schema is missing")
	}
	body, err = os.ReadFile(acmeDNS01ChallengeIntentMigration)
	if err != nil {
		t.Fatalf("read ACME DNS-01 challenge intent migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"CREATE TABLE IF NOT EXISTS acme_dns01_challenge_intents",
		"zone_id uuid NOT NULL REFERENCES zones(id) ON DELETE RESTRICT",
		"challenge_fqdn text NOT NULL",
		"value_fingerprint text NOT NULL CHECK (value_fingerprint ~ '^[0-9a-f]{64}$')",
		"owner text NOT NULL CHECK (owner = 'securecomm_acme_dns01_writer')",
		"status IN (",
		"'requested'",
		"'observation_pending'",
		"'cleanup_requested'",
		"'ambiguous'",
		"ttl integer NOT NULL CHECK (ttl BETWEEN 30 AND 300)",
		"expires_at timestamptz NOT NULL CHECK (expires_at > present_requested_at)",
		"idempotency_key text NOT NULL",
		"UNIQUE (zone_id, idempotency_key)",
		"acme_dns01_challenge_intents_zone_status_idx",
		"acme_dns01_challenge_intents_expiry_idx",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 066 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"challenge_value",
		"raw_value",
		"txt_value",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("migration 066 must not store raw ACME DNS-01 value field %q", forbidden)
		}
	}
	if acmeDNS01IntentDesiredGuardMigration == "" {
		t.Fatal("migration 067 ACME DNS-01 desired-state guard is missing")
	}
	body, err = os.ReadFile(acmeDNS01IntentDesiredGuardMigration)
	if err != nil {
		t.Fatalf("read ACME DNS-01 desired-state guard migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"acme_dns01_challenge_intents_requested_desired_state_check",
		"status <> 'requested'",
		"desired_generation IS NULL",
		"delivery_id IS NULL",
		"status <> 'desired'",
		"desired_generation IS NOT NULL",
		"desired_generation > 0",
		"delivery_id IS NOT NULL",
		"char_length(delivery_id) BETWEEN 1 AND 128",
		"delivery_id !~ '[[:cntrl:]]'",
		"VALIDATE CONSTRAINT acme_dns01_challenge_intents_requested_desired_state_check",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 067 missing %q", required)
		}
	}
	if acmeDNS01IntentQueuedGuardMigration == "" {
		t.Fatal("migration 068 ACME DNS-01 queued-state guard is missing")
	}
	body, err = os.ReadFile(acmeDNS01IntentQueuedGuardMigration)
	if err != nil {
		t.Fatalf("read ACME DNS-01 queued-state guard migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"acme_dns01_challenge_intents_requested_desired_state_check",
		"status NOT IN ('desired', 'queued')",
		"desired_generation IS NOT NULL",
		"desired_generation > 0",
		"delivery_id IS NOT NULL",
		"char_length(delivery_id) BETWEEN 1 AND 128",
		"delivery_id !~ '[[:cntrl:]]'",
		"VALIDATE CONSTRAINT acme_dns01_challenge_intents_requested_desired_state_check",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 068 missing %q", required)
		}
	}
	if acmeDNS01IntentProtectedValueMigration == "" {
		t.Fatal("migration 069 ACME DNS-01 protected value custody is missing")
	}
	body, err = os.ReadFile(acmeDNS01IntentProtectedValueMigration)
	if err != nil {
		t.Fatalf("read ACME DNS-01 protected value custody migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"ADD COLUMN IF NOT EXISTS protected_value jsonb",
		"ADD COLUMN IF NOT EXISTS protected_value_key_id text",
		"acme_dns01_challenge_intents_protected_value_check",
		"protected_value->>'algorithm' = 'AES-256-GCM'",
		"protected_value ? 'keyId'",
		"protected_value ? 'nonce'",
		"protected_value ? 'ciphertext'",
		"protected_value->>'keyId' = protected_value_key_id",
		"char_length(protected_value::text) <= 8192",
		"VALIDATE CONSTRAINT acme_dns01_challenge_intents_protected_value_check",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 069 missing %q", required)
		}
	}
	if acmeDNS01IntentObservationPendingGuardMigration == "" {
		t.Fatal("migration 070 ACME DNS-01 observation-pending guard is missing")
	}
	body, err = os.ReadFile(acmeDNS01IntentObservationPendingGuardMigration)
	if err != nil {
		t.Fatalf("read ACME DNS-01 observation-pending guard migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"acme_dns01_challenge_intents_requested_desired_state_check",
		"status <> 'agent_acknowledged'",
		"agent_acknowledged_at IS NOT NULL",
		"observation_pending_at IS NULL",
		"status <> 'observation_pending'",
		"observation_pending_at IS NOT NULL",
		"observed_at IS NULL",
		"cleanup_requested_at IS NULL",
		"VALIDATE CONSTRAINT acme_dns01_challenge_intents_requested_desired_state_check",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 070 missing %q", required)
		}
	}
	if acmeDNS01IntentObservedGuardMigration == "" {
		t.Fatal("migration 071 ACME DNS-01 observed guard is missing")
	}
	body, err = os.ReadFile(acmeDNS01IntentObservedGuardMigration)
	if err != nil {
		t.Fatalf("read ACME DNS-01 observed guard migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"acme_dns01_challenge_intents_requested_desired_state_check",
		"status <> 'observed'",
		"agent_acknowledged_at IS NOT NULL",
		"observation_pending_at IS NOT NULL",
		"observed_at IS NOT NULL",
		"cleanup_requested_at IS NULL",
		"failure_code IS NULL",
		"VALIDATE CONSTRAINT acme_dns01_challenge_intents_requested_desired_state_check",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 071 missing %q", required)
		}
	}
	if acmeDNS01IntentCleanupRequestedGuardMigration == "" {
		t.Fatal("migration 072 ACME DNS-01 cleanup-requested guard is missing")
	}
	body, err = os.ReadFile(acmeDNS01IntentCleanupRequestedGuardMigration)
	if err != nil {
		t.Fatalf("read ACME DNS-01 cleanup-requested guard migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"acme_dns01_challenge_intents_requested_desired_state_check",
		"status <> 'cleanup_requested'",
		"agent_acknowledged_at IS NOT NULL",
		"observation_pending_at IS NOT NULL",
		"observed_at IS NOT NULL",
		"cleanup_requested_at IS NOT NULL",
		"cleanup_generation IS NULL",
		"cleanup_delivered_at IS NULL",
		"cleaned_at IS NULL",
		"failure_code IS NULL",
		"VALIDATE CONSTRAINT acme_dns01_challenge_intents_requested_desired_state_check",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 072 missing %q", required)
		}
	}
	if acmeDNS01IntentCleanupDesiredGuardMigration == "" {
		t.Fatal("migration 073 ACME DNS-01 cleanup-desired guard is missing")
	}
	body, err = os.ReadFile(acmeDNS01IntentCleanupDesiredGuardMigration)
	if err != nil {
		t.Fatalf("read ACME DNS-01 cleanup-desired guard migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"acme_dns01_challenge_intents_requested_desired_state_check",
		"status <> 'cleanup_desired'",
		"agent_acknowledged_at IS NOT NULL",
		"observation_pending_at IS NOT NULL",
		"observed_at IS NOT NULL",
		"cleanup_requested_at IS NOT NULL",
		"cleanup_generation IS NOT NULL",
		"cleanup_generation > 0",
		"cleanup_delivered_at IS NULL",
		"cleaned_at IS NULL",
		"failure_code IS NULL",
		"VALIDATE CONSTRAINT acme_dns01_challenge_intents_requested_desired_state_check",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 073 missing %q", required)
		}
	}
	if acmeDNS01IntentCleanupDeliveredGuardMigration == "" {
		t.Fatal("migration 074 ACME DNS-01 cleanup-delivered guard is missing")
	}
	body, err = os.ReadFile(acmeDNS01IntentCleanupDeliveredGuardMigration)
	if err != nil {
		t.Fatalf("read ACME DNS-01 cleanup-delivered guard migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"acme_dns01_challenge_intents_requested_desired_state_check",
		"status <> 'cleanup_delivered'",
		"agent_acknowledged_at IS NOT NULL",
		"observation_pending_at IS NOT NULL",
		"observed_at IS NOT NULL",
		"cleanup_requested_at IS NOT NULL",
		"cleanup_generation IS NOT NULL",
		"cleanup_generation > 0",
		"cleanup_delivered_at IS NOT NULL",
		"cleaned_at IS NULL",
		"failure_code IS NULL",
		"VALIDATE CONSTRAINT acme_dns01_challenge_intents_requested_desired_state_check",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 074 missing %q", required)
		}
	}
	if acmeDNS01IntentCleanedGuardMigration == "" {
		t.Fatal("migration 075 ACME DNS-01 cleaned guard is missing")
	}
	body, err = os.ReadFile(acmeDNS01IntentCleanedGuardMigration)
	if err != nil {
		t.Fatalf("read ACME DNS-01 cleaned guard migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"acme_dns01_challenge_intents_requested_desired_state_check",
		"status <> 'cleaned'",
		"agent_acknowledged_at IS NOT NULL",
		"observation_pending_at IS NOT NULL",
		"observed_at IS NOT NULL",
		"cleanup_requested_at IS NOT NULL",
		"cleanup_generation IS NOT NULL",
		"cleanup_generation > 0",
		"cleanup_delivered_at IS NOT NULL",
		"cleaned_at IS NOT NULL",
		"failure_code IS NULL",
		"VALIDATE CONSTRAINT acme_dns01_challenge_intents_requested_desired_state_check",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 075 missing %q", required)
		}
	}
	if zoneProviderOperatorClearMigration == "" {
		t.Fatal("migration 076 zone provider-mutation operator clear schema is missing")
	}
	body, err = os.ReadFile(zoneProviderOperatorClearMigration)
	if err != nil {
		t.Fatalf("read zone provider-mutation operator clear migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"operator_clear_failed",
		"ALTER COLUMN observed_state_hash DROP NOT NULL",
		"resulting_status = 'failed'",
		"observed_state_hash IS NULL",
		"observed_serial = 0",
		"NEW.status = 'failed'",
		"NEW.error_code = 'OPERATOR_CLEARED_PROVIDER_MUTATION'",
		"zone_provider_mutation_attempts operator clear update lacks append-only ledger",
		"VALIDATE CONSTRAINT zone_provider_mutation_reconciliations_action_check",
		"VALIDATE CONSTRAINT zone_provider_mutation_reconciliations_result_shape_check",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 076 missing %q", required)
		}
	}
	if acmeDNS01ActiveValueUniquenessMigration == "" {
		t.Fatal("migration 077 ACME DNS-01 active value uniqueness schema is missing")
	}
	body, err = os.ReadFile(acmeDNS01ActiveValueUniquenessMigration)
	if err != nil {
		t.Fatalf("read ACME DNS-01 active value uniqueness migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"CREATE UNIQUE INDEX IF NOT EXISTS acme_dns01_challenge_intents_active_value_uidx",
		"ON acme_dns01_challenge_intents(zone_id, challenge_fqdn, value_fingerprint)",
		"WHERE status IN",
		"'requested'",
		"'desired'",
		"'queued'",
		"'delivered'",
		"'agent_acknowledged'",
		"'observation_pending'",
		"'observed'",
		"'cleanup_requested'",
		"'cleanup_desired'",
		"'cleanup_delivered'",
		"'ambiguous'",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 077 missing %q", required)
		}
	}
	if zoneDeliveryFenceLeaseExpiryMigration == "" {
		t.Fatal("migration 078 zone delivery-fence lease expiry schema is missing")
	}
	body, err = os.ReadFile(zoneDeliveryFenceLeaseExpiryMigration)
	if err != nil {
		t.Fatalf("read zone delivery-fence lease expiry migration: %v", err)
	}
	text = string(body)
	for _, required := range []string{
		"ADD COLUMN IF NOT EXISTS lease_expires_at timestamptz",
		"ALTER COLUMN lease_expires_at SET NOT NULL",
		"zone_desired_state_delivery_fence_sequences_lease_expires_after_epoch",
		"CREATE INDEX IF NOT EXISTS zone_desired_state_delivery_fence_sequences_lease_idx",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("migration 078 missing %q", required)
		}
	}
}
