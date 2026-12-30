package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/migrate"
	"hexdns.local/manager-api/internal/models"
)

func TestPostgresACMEDNS01ChallengeIntentStaleCleanupRejectsFutureCutoffBeforeTransaction(t *testing.T) {
	ctx := context.Background()
	st := NewPostgresStore(nil)
	requested, err := st.MarkStaleACMEDNS01ChallengeIntentsCleanupRequested(ctx, "zone-001", time.Now().UTC().Add(time.Minute), acmeDNS01ChallengeIntentCleanupRequestedTestEvent())
	if !errors.Is(err, ErrConflict) || len(requested) != 0 {
		t.Fatalf("future stale cleanup cutoff result=%#v err=%v, want ErrConflict before database transaction", requested, err)
	}
}

func TestPostgresACMEDNS01ChallengeIntentProtectedValueListsRejectFutureNowBeforeDatabaseUse(t *testing.T) {
	ctx := context.Background()
	st := NewPostgresStore(nil)
	futureNow := time.Now().UTC().Add(time.Minute)
	requested, err := st.ListRequestedACMEDNS01ChallengeIntentProtectedValues(ctx, "zone-001", futureNow)
	if !errors.Is(err, ErrConflict) || len(requested) != 0 {
		t.Fatalf("future requested-list now result=%#v err=%v, want ErrConflict before database use", requested, err)
	}
	cleanupRequested, err := st.ListCleanupRequestedACMEDNS01ChallengeIntentProtectedValues(ctx, "zone-001", futureNow)
	if !errors.Is(err, ErrConflict) || len(cleanupRequested) != 0 {
		t.Fatalf("future cleanup-list now result=%#v err=%v, want ErrConflict before database use", cleanupRequested, err)
	}
}

func TestPostgresACMEDNS01ChallengeIntentTimestampTransitionSQLRequiresStrictProofOrder(t *testing.T) {
	source, err := os.ReadFile("acme_dns01_intent_postgres.go")
	if err != nil {
		t.Fatalf("read postgres ACME DNS-01 store source: %v", err)
	}
	sql := string(source)
	for _, proof := range []string{
		"AND $4 > present_requested_at",
		"AND $4 > agent_acknowledged_at",
		"AND now() > observation_pending_at",
		"AND now() > observed_at",
		"AND $4 > cleanup_requested_at",
		"AND now() > cleanup_delivered_at",
	} {
		if !strings.Contains(sql, proof) {
			t.Fatalf("Postgres ACME DNS-01 timestamp transition SQL missing strict proof guard %q", proof)
		}
	}
	for _, stableClockProof := range []string{
		"agent_acknowledged_at = now()",
		"observation_pending_at = now()",
		"cleanup_delivered_at = now()",
	} {
		if strings.Contains(sql, stableClockProof) {
			t.Fatalf("Postgres ACME DNS-01 transition uses transaction-stable clock proof %q", stableClockProof)
		}
	}
	for _, explicitProofAssignment := range []string{
		"agent_acknowledged_at = $4",
		"observation_pending_at = $4",
		"cleanup_delivered_at = $4",
	} {
		if !strings.Contains(sql, explicitProofAssignment) {
			t.Fatalf("Postgres ACME DNS-01 transition missing explicit proof assignment %q", explicitProofAssignment)
		}
	}
	for _, explicitCoverage := range []string{
		"agent_acknowledged_at = $4,\n\t\t\t\t       updated_at = $4",
		"observation_pending_at = $4,\n\t\t\t\t       updated_at = $4",
		"cleanup_delivered_at = $4,\n\t\t\t\t       updated_at = $4",
	} {
		if !strings.Contains(sql, explicitCoverage) {
			t.Fatalf("Postgres ACME DNS-01 transition missing explicit updated_at proof coverage %q", explicitCoverage)
		}
	}
	if count := strings.Count(sql, "AND now() > observed_at"); count < 2 {
		t.Fatalf("Postgres ACME DNS-01 cleanup-request SQL has %d observed_at strict guards, want direct and stale cleanup paths", count)
	}

	migration, err := os.ReadFile("../../migrations/094_acme_dns01_intent_proof_updated_at.sql")
	if err != nil {
		t.Fatalf("read ACME DNS-01 updated_at trigger migration: %v", err)
	}
	migrationSQL := string(migration)
	for _, required := range []string{
		"touch_updated_at_preserve_explicit_forward",
		"NEW.updated_at = GREATEST(NEW.updated_at, now())",
		"DROP TRIGGER IF EXISTS acme_dns01_challenge_intents_touch_updated_at",
		"FOR EACH ROW EXECUTE FUNCTION touch_updated_at_preserve_explicit_forward()",
	} {
		if !strings.Contains(migrationSQL, required) {
			t.Fatalf("ACME DNS-01 updated_at trigger migration missing %q", required)
		}
	}
}

func TestPostgresACMEDNS01ChallengeIntentRejectsDuplicateLiveValue(t *testing.T) {
	databaseURL := os.Getenv("HEXDNS_POSTGRES_INTEGRATION_URL")
	if databaseURL == "" {
		t.Skip("HEXDNS_POSTGRES_INTEGRATION_URL is not set")
	}
	migrationsDir := os.Getenv("HEXDNS_MIGRATIONS_DIR")
	if migrationsDir == "" {
		migrationsDir = "migrations"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	st, err := OpenPostgres(ctx, databaseURL)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	defer st.Close()
	if _, err := migrate.Up(ctx, st.DB(), migrationsDir); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	zoneName := fmt.Sprintf("acme-live-value-%d.internal.", time.Now().UnixNano())
	zone, err := st.CreateZone(ctx, ZoneCreate{
		Name: zoneName, Type: models.ZoneTypePrimary, Status: models.ZoneStatusActive,
		DefaultTTL: 300, Owner: "acme-dns01-postgres-test",
	}, postgresZoneChangeSetEvent("zone.create", "zone", "acme-live-value-zone"))
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}

	input := validACMEDNS01ChallengeIntentInput()
	input.ZoneID = zone.ID
	input.ChallengeFQDN = "_acme-challenge.api." + dns.CanonicalZoneName(zone.Name)
	input.IdempotencyKey = "acme-live-value-intent-1"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}

	duplicate := input
	duplicate.IdempotencyKey = "acme-live-value-intent-2"
	if _, err := st.CreateACMEDNS01ChallengeIntent(ctx, duplicate, acmeDNS01ChallengeIntentCreateTestEvent()); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate live value create error=%v, want ErrConflict", err)
	}

	_, err = st.DB().ExecContext(ctx, `
		INSERT INTO acme_dns01_challenge_intents (
			zone_id, challenge_fqdn, value_fingerprint, protected_value, protected_value_key_id,
			owner, requester_identity, status, ttl, expires_at, idempotency_key
		)
		VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7, 'requested', $8, $9, $10)`,
		zone.ID, input.ChallengeFQDN, input.ValueFingerprint, input.ProtectedValue, input.ProtectedValueKeyID,
		input.Owner, input.RequesterIdentity, input.TTL, time.Now().UTC().Add(15*time.Minute), "acme-live-value-raw-duplicate")
	if err == nil || !strings.Contains(err.Error(), "acme_dns01_challenge_intents_active_value_uidx") {
		t.Fatalf("raw duplicate live value insert error=%v, want active-value unique index rejection", err)
	}

	read, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || read.Status != ACMEDNS01ChallengeIntentRequested || read.IdempotencyKey != input.IdempotencyKey {
		t.Fatalf("retained original intent = %#v err=%v", read, err)
	}
}

func TestPostgresACMEDNS01ChallengeIntentCompileRequestedNullGeneration(t *testing.T) {
	databaseURL := os.Getenv("HEXDNS_POSTGRES_INTEGRATION_URL")
	if databaseURL == "" {
		t.Skip("HEXDNS_POSTGRES_INTEGRATION_URL is not set")
	}
	migrationsDir := os.Getenv("HEXDNS_MIGRATIONS_DIR")
	if migrationsDir == "" {
		migrationsDir = "migrations"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	st, err := OpenPostgres(ctx, databaseURL)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	defer st.Close()
	if _, err := migrate.Up(ctx, st.DB(), migrationsDir); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	zoneName := fmt.Sprintf("acme-compile-%d.internal.", time.Now().UnixNano())
	zone, err := st.CreateZone(ctx, ZoneCreate{
		Name: zoneName, Type: models.ZoneTypePrimary, Status: models.ZoneStatusActive,
		DefaultTTL: 300, Owner: "acme-dns01-postgres-test",
	}, postgresZoneChangeSetEvent("zone.create", "zone", "acme-compile-zone"))
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	baseline, err := st.GetZoneDesiredState(ctx, zone.ID)
	if err != nil {
		t.Fatalf("GetZoneDesiredState baseline: %v", err)
	}
	keySuffix := strings.TrimSuffix(zone.Name, ".")
	managed, err := st.ApplyZoneChangeSet(ctx, zone.ID, ZoneChangeSetApply{
		SchemaVersion: models.ZoneChangeSetSchemaVersion, CanonicalizerVersion: dns.CanonicalizerVersion,
		ExpectedZoneGeneration: baseline.ZoneGeneration, ExpectedDesiredZoneHash: baseline.DesiredZoneHash,
		Operations: []models.ZoneChangeSetOperation{{
			Action: models.ZoneChangeSetReplace,
			Name:   "@",
			Type:   models.RecordTypeNS,
			TTL:    300,
			Values: []string{"ns1." + dns.CanonicalZoneName(zone.Name)},
		}, {
			Action: models.ZoneChangeSetReplace,
			Name:   "@",
			Type:   models.RecordTypeSOA,
			TTL:    300,
			Values: []string{"ns1." + dns.CanonicalZoneName(zone.Name) + " hostmaster." + dns.CanonicalZoneName(zone.Name) + " 2026072500 3600 600 86400 300"},
		}, {
			Action: models.ZoneChangeSetReplace,
			Name:   "www",
			Type:   models.RecordTypeA,
			TTL:    300,
			Values: []string{"10.20.30.50"},
		}},
		IdempotencyKey: "acme-postgres-compile-baseline-" + keySuffix, RequestHash: strings.Repeat("a", 64),
	}, postgresZoneChangeSetEvent("zone.change_set.apply", "zone", "acme-compile-baseline"))
	if err != nil {
		t.Fatalf("ApplyZoneChangeSet baseline: %v", err)
	}

	const rawValue = "AcCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	input := validACMEDNS01ChallengeIntentInput()
	input.ZoneID = zone.ID
	input.ChallengeFQDN = "_acme-challenge.app." + dns.CanonicalZoneName(zone.Name)
	input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue(rawValue)
	input.IdempotencyKey = "acme-postgres-compile-intent-" + keySuffix
	input.TTL = 60
	if _, err := normalizeACMEDNS01ChallengeIntentCreate(input, zone.Name, time.Now().UTC()); err != nil {
		t.Fatalf("normalize ACME DNS-01 intent input: %v", err)
	}
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}

	var desiredGenerationNil, cleanupGenerationNil bool
	if err := st.DB().QueryRowContext(ctx, `
		SELECT desired_generation IS NULL, cleanup_generation IS NULL
		FROM acme_dns01_challenge_intents
		WHERE id = $1`, intent.ID).Scan(&desiredGenerationNil, &cleanupGenerationNil); err != nil {
		t.Fatalf("read raw generation nullability: %v", err)
	}
	if !desiredGenerationNil || !cleanupGenerationNil {
		t.Fatalf("new Postgres intent generation nullability desired=%v cleanup=%v, want both null", desiredGenerationNil, cleanupGenerationNil)
	}

	listed, err := st.ListRequestedACMEDNS01ChallengeIntentProtectedValues(ctx, zone.ID, time.Now().UTC())
	if err != nil || len(listed) != 1 || listed[0].ID != intent.ID || listed[0].ProtectedValue == "" {
		t.Fatalf("ListRequestedACMEDNS01ChallengeIntentProtectedValues = %#v err=%v", listed, err)
	}
	next, intents, err := st.CompileACMEDNS01ChallengeIntentDesiredState(ctx, zone.ID, ACMEDNS01ChallengeIntentDesiredStateCompile{
		DesiredGeneration: 7,
		DeliveryID:        "acme-postgres-delivery-007",
		Values: []ACMEDNS01ChallengeIntentDesiredValue{{
			ID:               intent.ID,
			ChallengeFQDN:    intent.ChallengeFQDN,
			ValueFingerprint: intent.ValueFingerprint,
			Value:            rawValue,
			TTL:              60,
		}},
	}, acmeDNS01ChallengeIntentDesiredTestEvent())
	if err != nil {
		t.Fatalf("CompileACMEDNS01ChallengeIntentDesiredState: %v", err)
	}
	if next.ZoneGeneration != managed.ZoneGeneration+1 {
		t.Fatalf("compiled zone generation = %d, want %d", next.ZoneGeneration, managed.ZoneGeneration+1)
	}
	if len(intents) != 1 || intents[0].Status != ACMEDNS01ChallengeIntentDesired || intents[0].DesiredGeneration != 7 {
		t.Fatalf("compiled intents = %#v, want desired generation binding", intents)
	}
}

func TestPostgresACMEDNS01ChallengeIntentCompileCleanupAllowsExpiredObservedIntent(t *testing.T) {
	databaseURL := os.Getenv("HEXDNS_POSTGRES_INTEGRATION_URL")
	if databaseURL == "" {
		t.Skip("HEXDNS_POSTGRES_INTEGRATION_URL is not set")
	}
	migrationsDir := os.Getenv("HEXDNS_MIGRATIONS_DIR")
	if migrationsDir == "" {
		migrationsDir = "migrations"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	st, err := OpenPostgres(ctx, databaseURL)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	defer st.Close()
	if _, err := migrate.Up(ctx, st.DB(), migrationsDir); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	zoneName := fmt.Sprintf("acme-cleanup-expired-%d.internal.", time.Now().UnixNano())
	zone, err := st.CreateZone(ctx, ZoneCreate{
		Name: zoneName, Type: models.ZoneTypePrimary, Status: models.ZoneStatusActive,
		DefaultTTL: 300, Owner: "acme-dns01-postgres-test",
	}, postgresZoneChangeSetEvent("zone.create", "zone", "acme-cleanup-expired-zone"))
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	baseline, err := st.GetZoneDesiredState(ctx, zone.ID)
	if err != nil {
		t.Fatalf("GetZoneDesiredState baseline: %v", err)
	}
	keySuffix := strings.TrimSuffix(zone.Name, ".")
	managed, err := st.ApplyZoneChangeSet(ctx, zone.ID, ZoneChangeSetApply{
		SchemaVersion:           models.ZoneChangeSetSchemaVersion,
		CanonicalizerVersion:    dns.CanonicalizerVersion,
		ExpectedZoneGeneration:  baseline.ZoneGeneration,
		ExpectedDesiredZoneHash: baseline.DesiredZoneHash,
		Operations: []models.ZoneChangeSetOperation{{
			Action: models.ZoneChangeSetReplace,
			Name:   "@",
			Type:   models.RecordTypeNS,
			TTL:    300,
			Values: []string{"ns1." + dns.CanonicalZoneName(zone.Name)},
		}, {
			Action: models.ZoneChangeSetReplace,
			Name:   "@",
			Type:   models.RecordTypeSOA,
			TTL:    300,
			Values: []string{"ns1." + dns.CanonicalZoneName(zone.Name) + " hostmaster." + dns.CanonicalZoneName(zone.Name) + " 2026072901 3600 600 86400 300"},
		}, {
			Action: models.ZoneChangeSetReplace,
			Name:   "_acme-challenge.app",
			Type:   models.RecordTypeTXT,
			TTL:    300,
			Values: []string{"manual-proof-sibling"},
		}},
		IdempotencyKey: "acme-postgres-cleanup-expired-baseline-" + keySuffix,
		RequestHash:    strings.Repeat("b", 64),
	}, postgresZoneChangeSetEvent("zone.change_set.apply", "zone", "acme-cleanup-expired-baseline"))
	if err != nil {
		t.Fatalf("ApplyZoneChangeSet baseline: %v", err)
	}

	const cleanupValue = "PcCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	input := validACMEDNS01ChallengeIntentInput()
	input.ZoneID = zone.ID
	input.ChallengeFQDN = "_acme-challenge.app." + dns.CanonicalZoneName(zone.Name)
	input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue(cleanupValue)
	input.IdempotencyKey = "acme-postgres-cleanup-expired-intent-" + keySuffix
	input.TTL = 60
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	published, intents, err := st.CompileACMEDNS01ChallengeIntentDesiredState(ctx, zone.ID, ACMEDNS01ChallengeIntentDesiredStateCompile{
		DesiredGeneration: 9,
		DeliveryID:        "acme-postgres-cleanup-expired-delivery-009",
		Values: []ACMEDNS01ChallengeIntentDesiredValue{{
			ID:               intent.ID,
			ChallengeFQDN:    intent.ChallengeFQDN,
			ValueFingerprint: intent.ValueFingerprint,
			Value:            cleanupValue,
			TTL:              60,
		}},
	}, acmeDNS01ChallengeIntentDesiredTestEvent())
	if err != nil || len(intents) != 1 {
		t.Fatalf("CompileACMEDNS01ChallengeIntentDesiredState intents=%#v err=%v", intents, err)
	}
	if published.ZoneGeneration != managed.ZoneGeneration+1 {
		t.Fatalf("published generation=%d, want %d", published.ZoneGeneration, managed.ZoneGeneration+1)
	}

	proofBase := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Microsecond)
	createdAt := proofBase.Add(-time.Second)
	presentRequestedAt := proofBase
	acknowledgedAt := proofBase.Add(time.Second)
	observationPendingAt := proofBase.Add(2 * time.Second)
	observedAt := proofBase.Add(3 * time.Second)
	expiredAt := proofBase.Add(4 * time.Second)
	if _, err := st.DB().ExecContext(ctx, `
		UPDATE acme_dns01_challenge_intents
		   SET status = 'observed',
		       created_at = $2,
		       present_requested_at = $3,
		       agent_acknowledged_at = $4,
		       observation_pending_at = $5,
		       observed_at = $6,
		       expires_at = $7
		 WHERE id = $1`,
		intent.ID, createdAt, presentRequestedAt, acknowledgedAt, observationPendingAt, observedAt, expiredAt); err != nil {
		t.Fatalf("mark retained intent observed and expired: %v", err)
	}

	requested, err := st.MarkACMEDNS01ChallengeIntentsCleanupRequested(ctx, zone.ID, intent.ChallengeFQDN, intent.ValueFingerprint, acmeDNS01ChallengeIntentCleanupRequestedTestEvent())
	if err != nil || len(requested) != 1 || requested[0].ID != intent.ID {
		t.Fatalf("MarkACMEDNS01ChallengeIntentsCleanupRequested expired observed intent = %#v err=%v", requested, err)
	}
	listed, err := st.ListCleanupRequestedACMEDNS01ChallengeIntentProtectedValues(ctx, zone.ID, time.Now().UTC())
	if err != nil || len(listed) != 1 || listed[0].ID != intent.ID {
		t.Fatalf("ListCleanupRequestedACMEDNS01ChallengeIntentProtectedValues for expired cleanup = %#v err=%v", listed, err)
	}
	retainedCleanup, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil {
		t.Fatalf("GetACMEDNS01ChallengeIntent cleanup-requested: %v", err)
	}
	currentDesired, err := st.GetZoneDesiredState(ctx, zone.ID)
	if err != nil {
		t.Fatalf("GetZoneDesiredState cleanup-requested: %v", err)
	}
	if _, _, err := compileACMEDNS01ChallengeIntentCleanupDesiredState(currentDesired, []ACMEDNS01ChallengeIntentDesiredValue{{
		ID:               intent.ID,
		ChallengeFQDN:    intent.ChallengeFQDN,
		ValueFingerprint: intent.ValueFingerprint,
		Value:            cleanupValue,
		TTL:              60,
	}}, []ACMEDNS01ChallengeIntent{retainedCleanup}, time.Now().UTC(), ACMEDNS01ChallengeIntentDesiredInput{
		DesiredGeneration: 10,
		DeliveryID:        "acme-postgres-cleanup-expired-delivery-010",
	}); err != nil {
		t.Fatalf("shared cleanup desired compiler rejected expired observed intent: %v", err)
	}
	cleanup, updated, err := st.CompileACMEDNS01ChallengeIntentCleanupDesiredState(ctx, zone.ID, ACMEDNS01ChallengeIntentDesiredStateCompile{
		DesiredGeneration: 10,
		DeliveryID:        "acme-postgres-cleanup-expired-delivery-010",
		Values: []ACMEDNS01ChallengeIntentDesiredValue{{
			ID:               intent.ID,
			ChallengeFQDN:    intent.ChallengeFQDN,
			ValueFingerprint: intent.ValueFingerprint,
			Value:            cleanupValue,
			TTL:              60,
		}},
	}, acmeDNS01ChallengeIntentCleanupDesiredTestEvent())
	if err != nil {
		t.Fatalf("CompileACMEDNS01ChallengeIntentCleanupDesiredState expired observed intent: %v", err)
	}
	if cleanup.ZoneGeneration != published.ZoneGeneration+1 {
		t.Fatalf("cleanup generation=%d, want %d", cleanup.ZoneGeneration, published.ZoneGeneration+1)
	}
	compiled := zoneDesiredRecordSetByKey(t, cleanup, "_acme-challenge.app", models.RecordTypeTXT)
	if len(compiled.Values) != 1 || compiled.Values[0] != "manual-proof-sibling" {
		t.Fatalf("cleanup compiled ACME TXT RRset = %#v, want manual sibling only", compiled)
	}
	if len(updated) != 1 || updated[0].ID != intent.ID || updated[0].Status != ACMEDNS01ChallengeIntentCleanupDesired {
		t.Fatalf("cleanup desired intents = %#v, want expired observed cleanup binding", updated)
	}
}

func TestPostgresACMEDNS01ChallengeIntentDBClockCoversPublicationProofs(t *testing.T) {
	databaseURL := os.Getenv("HEXDNS_POSTGRES_INTEGRATION_URL")
	if databaseURL == "" {
		t.Skip("HEXDNS_POSTGRES_INTEGRATION_URL is not set")
	}
	migrationsDir := os.Getenv("HEXDNS_MIGRATIONS_DIR")
	if migrationsDir == "" {
		migrationsDir = "migrations"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	st, err := OpenPostgres(ctx, databaseURL)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	defer st.Close()
	if _, err := migrate.Up(ctx, st.DB(), migrationsDir); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	zoneName := fmt.Sprintf("acme-proof-clock-%d.internal.", time.Now().UnixNano())
	zone, err := st.CreateZone(ctx, ZoneCreate{
		Name:       zoneName,
		Type:       models.ZoneTypePrimary,
		Status:     models.ZoneStatusActive,
		DefaultTTL: 300,
		Owner:      "acme-dns01-postgres-test",
	}, postgresZoneChangeSetEvent("zone.create", "zone", "acme-proof-clock-zone"))
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	baseline, err := st.GetZoneDesiredState(ctx, zone.ID)
	if err != nil {
		t.Fatalf("GetZoneDesiredState baseline: %v", err)
	}
	keySuffix := strings.TrimSuffix(zone.Name, ".")
	managed, err := st.ApplyZoneChangeSet(ctx, zone.ID, ZoneChangeSetApply{
		SchemaVersion:           models.ZoneChangeSetSchemaVersion,
		CanonicalizerVersion:    dns.CanonicalizerVersion,
		ExpectedZoneGeneration:  baseline.ZoneGeneration,
		ExpectedDesiredZoneHash: baseline.DesiredZoneHash,
		Operations: []models.ZoneChangeSetOperation{{
			Action: models.ZoneChangeSetReplace,
			Name:   "@",
			Type:   models.RecordTypeNS,
			TTL:    300,
			Values: []string{"ns1." + dns.CanonicalZoneName(zone.Name)},
		}, {
			Action: models.ZoneChangeSetReplace,
			Name:   "@",
			Type:   models.RecordTypeSOA,
			TTL:    300,
			Values: []string{"ns1." + dns.CanonicalZoneName(zone.Name) + " hostmaster." + dns.CanonicalZoneName(zone.Name) + " 2026072902 3600 600 86400 300"},
		}},
		IdempotencyKey: "acme-proof-clock-baseline-" + keySuffix,
		RequestHash:    strings.Repeat("c", 64),
	}, postgresZoneChangeSetEvent("zone.change_set.apply", "zone", "acme-proof-clock-baseline"))
	if err != nil {
		t.Fatalf("ApplyZoneChangeSet baseline: %v", err)
	}

	const rawValue = "QcCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	input := validACMEDNS01ChallengeIntentInput()
	input.ZoneID = zone.ID
	input.ChallengeFQDN = "_acme-challenge.clock." + dns.CanonicalZoneName(zone.Name)
	input.ValueFingerprint = fingerprintACMEDNS01ChallengeValue(rawValue)
	input.IdempotencyKey = "acme-proof-clock-intent-" + keySuffix
	input.TTL = 60
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}

	desiredGeneration := int64(21)
	deliveryID := "acme-proof-clock-delivery-" + keySuffix
	published, intents, err := st.CompileACMEDNS01ChallengeIntentDesiredState(ctx, zone.ID, ACMEDNS01ChallengeIntentDesiredStateCompile{
		DesiredGeneration: desiredGeneration,
		DeliveryID:        deliveryID,
		Values: []ACMEDNS01ChallengeIntentDesiredValue{{
			ID:               intent.ID,
			ChallengeFQDN:    intent.ChallengeFQDN,
			ValueFingerprint: intent.ValueFingerprint,
			Value:            rawValue,
			TTL:              60,
		}},
	}, acmeDNS01ChallengeIntentDesiredTestEvent())
	if err != nil || len(intents) != 1 {
		t.Fatalf("CompileACMEDNS01ChallengeIntentDesiredState intents=%#v err=%v", intents, err)
	}
	if published.ZoneGeneration != managed.ZoneGeneration+1 {
		t.Fatalf("published generation=%d, want %d", published.ZoneGeneration, managed.ZoneGeneration+1)
	}
	storedDesired, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil {
		t.Fatalf("GetACMEDNS01ChallengeIntent desired: %v", err)
	}
	if intents[0].UpdatedAt != storedDesired.UpdatedAt ||
		intents[0].Status != storedDesired.Status ||
		intents[0].DesiredGeneration != storedDesired.DesiredGeneration ||
		intents[0].DeliveryID != storedDesired.DeliveryID {
		t.Fatalf("compiled desired returned stale projection: returned=%#v stored=%#v", intents[0], storedDesired)
	}
	if _, err := st.MarkACMEDNS01ChallengeIntentQueued(ctx, intent.ID, acmeDNS01ChallengeIntentQueuedTestEvent()); err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentQueued: %v", err)
	}

	tx, err := st.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin Agent apply tx: %v", err)
	}
	proofTime := time.Now().UTC()
	if count, err := markACMEDNS01ChallengeIntentsAgentAcknowledgedForDeliveryTx(ctx, tx, deliveryID, desiredGeneration, proofTime, acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil || count != 1 {
		_ = tx.Rollback()
		t.Fatalf("mark acknowledgement count=%d err=%v", count, err)
	}
	acknowledgedInTx, err := scanACMEDNS01ChallengeIntent(tx.QueryRowContext(ctx, acmeDNS01ChallengeIntentSelect+` WHERE id = $1`, intent.ID))
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("read acknowledged intent in Agent apply tx: %v", err)
	}
	retainedInTx, retainedErr := acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProofTx(ctx, tx, acknowledgedInTx)
	if retainedErr != nil {
		_ = tx.Rollback()
		t.Fatalf("check retained publication identity proof in Agent apply tx: %v", retainedErr)
	}
	pendingProofTime := proofTime.Add(time.Microsecond)
	if !retainedInTx ||
		!acmeDNS01ChallengeIntentHasCleanAgentAcknowledgedProof(acknowledgedInTx) ||
		!acmeDNS01ChallengeIntentCanAdvanceAt(acknowledgedInTx, pendingProofTime) {
		_ = tx.Rollback()
		t.Fatalf("acknowledged intent in Agent apply tx is not observation-pending eligible: intent=%#v retained=%t clean=%t can_advance=%t",
			acknowledgedInTx,
			retainedInTx,
			acmeDNS01ChallengeIntentHasCleanAgentAcknowledgedProof(acknowledgedInTx),
			acmeDNS01ChallengeIntentCanAdvanceAt(acknowledgedInTx, pendingProofTime))
	}
	var selectablePending int
	if err := tx.QueryRowContext(ctx, `
		SELECT count(*)
		FROM acme_dns01_challenge_intents
		WHERE status = 'agent_acknowledged'
		  AND desired_generation = $1
		  AND delivery_id = $2
		  AND agent_acknowledged_at IS NOT NULL
		  AND expires_at > $3`, desiredGeneration, deliveryID, pendingProofTime).Scan(&selectablePending); err != nil {
		_ = tx.Rollback()
		t.Fatalf("count observation-pending selectable intents: %v", err)
	}
	if selectablePending != 1 {
		_ = tx.Rollback()
		t.Fatalf("observation-pending selectable intents=%d, want 1 for intent=%#v", selectablePending, acknowledgedInTx)
	}
	if count, err := markACMEDNS01ChallengeIntentsObservationPendingForDeliveryTx(ctx, tx, deliveryID, desiredGeneration, pendingProofTime, acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil || count != 1 {
		_ = tx.Rollback()
		t.Fatalf("mark observation pending count=%d err=%v", count, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit Agent apply tx: %v", err)
	}
	pending, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || !acmeDNS01ChallengeIntentHasCleanObservationPendingProof(pending) {
		t.Fatalf("observation-pending proof = %#v err=%v", pending, err)
	}

	observed, err := st.MarkACMEDNS01ChallengeIntentsObserved(ctx, zone.ID, intent.ChallengeFQDN, intent.ValueFingerprint, acmeDNS01ChallengeIntentObservedTestEvent())
	if err != nil || len(observed) != 1 || !acmeDNS01ChallengeIntentHasCleanObservedProof(observed[0]) {
		t.Fatalf("observed proof = %#v err=%v", observed, err)
	}
	requested, err := st.MarkACMEDNS01ChallengeIntentsCleanupRequested(ctx, zone.ID, intent.ChallengeFQDN, intent.ValueFingerprint, acmeDNS01ChallengeIntentCleanupRequestedTestEvent())
	if err != nil || len(requested) != 1 || !acmeDNS01ChallengeIntentHasCleanCleanupRequestedProof(requested[0]) {
		t.Fatalf("cleanup-requested proof = %#v err=%v", requested, err)
	}

	cleanupGeneration := int64(22)
	cleanupDeliveryID := "acme-proof-clock-cleanup-" + keySuffix
	cleanup, updated, err := st.CompileACMEDNS01ChallengeIntentCleanupDesiredState(ctx, zone.ID, ACMEDNS01ChallengeIntentDesiredStateCompile{
		DesiredGeneration: cleanupGeneration,
		DeliveryID:        cleanupDeliveryID,
		Values: []ACMEDNS01ChallengeIntentDesiredValue{{
			ID:               intent.ID,
			ChallengeFQDN:    intent.ChallengeFQDN,
			ValueFingerprint: intent.ValueFingerprint,
			Value:            rawValue,
			TTL:              60,
		}},
	}, acmeDNS01ChallengeIntentCleanupDesiredTestEvent())
	if err != nil || len(updated) != 1 || !acmeDNS01ChallengeIntentHasCleanCleanupDesiredProof(updated[0]) {
		t.Fatalf("cleanup desired proof = %#v cleanup=%#v err=%v", updated, cleanup, err)
	}
	storedCleanupDesired, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil {
		t.Fatalf("GetACMEDNS01ChallengeIntent cleanup desired: %v", err)
	}
	if updated[0].UpdatedAt != storedCleanupDesired.UpdatedAt ||
		updated[0].Status != storedCleanupDesired.Status ||
		updated[0].CleanupGeneration != storedCleanupDesired.CleanupGeneration ||
		updated[0].DeliveryID != storedCleanupDesired.DeliveryID {
		t.Fatalf("compiled cleanup desired returned stale projection: returned=%#v stored=%#v", updated[0], storedCleanupDesired)
	}

	tx, err = st.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin cleanup-delivered tx: %v", err)
	}
	if count, err := markACMEDNS01ChallengeIntentsCleanupDeliveredForDeliveryTx(ctx, tx, cleanupDeliveryID, cleanupGeneration, time.Now().UTC(), acmeDNS01ChallengeIntentNodeApplyTestEvent()); err != nil || count != 1 {
		_ = tx.Rollback()
		t.Fatalf("mark cleanup delivered count=%d err=%v", count, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit cleanup-delivered tx: %v", err)
	}
	delivered, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || !acmeDNS01ChallengeIntentHasCleanCleanupDeliveredProof(delivered) {
		t.Fatalf("cleanup-delivered proof = %#v err=%v", delivered, err)
	}

	cleaned, err := st.MarkACMEDNS01ChallengeIntentsCleaned(ctx, zone.ID, intent.ChallengeFQDN, intent.ValueFingerprint, acmeDNS01ChallengeIntentCleanedTestEvent())
	if err != nil || len(cleaned) != 1 || !acmeDNS01ChallengeIntentHasCleanedReplayProof(cleaned[0]) {
		t.Fatalf("cleaned proof = %#v err=%v", cleaned, err)
	}
}

func TestPostgresACMEDNS01ChallengeIntentRejectsBackwardUpdatedAtTransition(t *testing.T) {
	databaseURL := os.Getenv("HEXDNS_POSTGRES_INTEGRATION_URL")
	if databaseURL == "" {
		t.Skip("HEXDNS_POSTGRES_INTEGRATION_URL is not set")
	}
	migrationsDir := os.Getenv("HEXDNS_MIGRATIONS_DIR")
	if migrationsDir == "" {
		migrationsDir = "migrations"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	st, err := OpenPostgres(ctx, databaseURL)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	defer st.Close()
	if _, err := migrate.Up(ctx, st.DB(), migrationsDir); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	zoneName := fmt.Sprintf("acme-backward-updated-at-%d.internal.", time.Now().UnixNano())
	zone, err := st.CreateZone(ctx, ZoneCreate{
		Name: zoneName, Type: models.ZoneTypePrimary, Status: models.ZoneStatusActive,
		DefaultTTL: 300, Owner: "acme-dns01-postgres-test",
	}, postgresZoneChangeSetEvent("zone.create", "zone", "acme-backward-updated-at-zone"))
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}

	input := validACMEDNS01ChallengeIntentInput()
	input.ZoneID = zone.ID
	input.ChallengeFQDN = "_acme-challenge.backward." + dns.CanonicalZoneName(zone.Name)
	input.IdempotencyKey = "acme-backward-updated-at-intent-" + strings.TrimSuffix(zone.Name, ".")
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}

	futureUpdatedAt := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Microsecond)
	setPostgresACMEDNS01ChallengeIntentUpdatedAtForTest(t, ctx, st, intent.ID, futureUpdatedAt)

	if _, err := st.MarkACMEDNS01ChallengeIntentDesired(ctx, intent.ID, ACMEDNS01ChallengeIntentDesiredInput{
		DesiredGeneration: 3,
		DeliveryID:        "acme-backward-updated-at-delivery",
	}, acmeDNS01ChallengeIntentDesiredTestEvent()); !errors.Is(err, ErrConflict) {
		t.Fatalf("MarkACMEDNS01ChallengeIntentDesired error=%v, want ErrConflict", err)
	}

	retained, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil {
		t.Fatalf("GetACMEDNS01ChallengeIntent: %v", err)
	}
	if retained.Status != ACMEDNS01ChallengeIntentRequested ||
		retained.DesiredGeneration != 0 ||
		retained.DeliveryID != "" ||
		!acmeDNS01ChallengeIntentProofTimestampNotBefore(futureUpdatedAt.UTC().Format(time.RFC3339Nano), retained.UpdatedAt) {
		t.Fatalf("retained intent after backward transition = %#v, want requested with future updatedAt preserved", retained)
	}
}

func setPostgresACMEDNS01ChallengeIntentUpdatedAtForTest(t *testing.T, ctx context.Context, st *PostgresStore, id string, updatedAt time.Time) {
	t.Helper()
	if _, err := st.DB().ExecContext(ctx, `ALTER TABLE acme_dns01_challenge_intents DISABLE TRIGGER acme_dns01_challenge_intents_touch_updated_at`); err != nil {
		t.Fatalf("disable updated_at trigger: %v", err)
	}
	defer func() {
		if _, err := st.DB().ExecContext(ctx, `ALTER TABLE acme_dns01_challenge_intents ENABLE TRIGGER acme_dns01_challenge_intents_touch_updated_at`); err != nil {
			t.Fatalf("enable updated_at trigger: %v", err)
		}
	}()
	result, err := st.DB().ExecContext(ctx, `UPDATE acme_dns01_challenge_intents SET updated_at = $2 WHERE id = $1`, id, updatedAt.UTC())
	if err != nil {
		t.Fatalf("set future updated_at: %v", err)
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		t.Fatalf("set future updated_at affected=%d err=%v, want 1 nil", affected, err)
	}
}

func TestPostgresACMEDNS01ChallengeIntentExpiresStaleValueBeforeReplacement(t *testing.T) {
	databaseURL := os.Getenv("HEXDNS_POSTGRES_INTEGRATION_URL")
	if databaseURL == "" {
		t.Skip("HEXDNS_POSTGRES_INTEGRATION_URL is not set")
	}
	migrationsDir := os.Getenv("HEXDNS_MIGRATIONS_DIR")
	if migrationsDir == "" {
		migrationsDir = "migrations"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	st, err := OpenPostgres(ctx, databaseURL)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	defer st.Close()
	if _, err := migrate.Up(ctx, st.DB(), migrationsDir); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	zoneName := fmt.Sprintf("acme-stale-value-%d.internal.", time.Now().UnixNano())
	zone, err := st.CreateZone(ctx, ZoneCreate{
		Name: zoneName, Type: models.ZoneTypePrimary, Status: models.ZoneStatusActive,
		DefaultTTL: 300, Owner: "acme-dns01-postgres-test",
	}, postgresZoneChangeSetEvent("zone.create", "zone", "acme-stale-value-zone"))
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}

	input := validACMEDNS01ChallengeIntentInput()
	input.ZoneID = zone.ID
	input.ChallengeFQDN = "_acme-challenge.api." + dns.CanonicalZoneName(zone.Name)
	input.IdempotencyKey = "acme-stale-value-intent-1"
	intent, err := st.CreateACMEDNS01ChallengeIntent(ctx, input, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent: %v", err)
	}
	proofBase := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Microsecond)
	if _, err := st.DB().ExecContext(ctx, `
		UPDATE acme_dns01_challenge_intents
		   SET created_at = $1,
		       present_requested_at = $2,
		       expires_at = $3
		 WHERE id = $4`, proofBase.Add(-time.Second), proofBase, proofBase.Add(time.Second), intent.ID); err != nil {
		t.Fatalf("expire retained intent: %v", err)
	}

	expired, err := st.MarkACMEDNS01ChallengeIntentsExpired(ctx, zone.ID, input.ChallengeFQDN, input.ValueFingerprint, acmeDNS01ChallengeIntentExpiredTestEvent())
	if err != nil {
		t.Fatalf("MarkACMEDNS01ChallengeIntentsExpired: %v", err)
	}
	if len(expired) != 1 || expired[0].ID != intent.ID || expired[0].Status != ACMEDNS01ChallengeIntentExpired ||
		expired[0].FailureCode != "ACME_DNS01_INTENT_EXPIRED" {
		t.Fatalf("expired intents = %#v, want prior requested intent expired", expired)
	}

	replacement := input
	replacement.IdempotencyKey = "acme-stale-value-intent-2"
	created, err := st.CreateACMEDNS01ChallengeIntent(ctx, replacement, acmeDNS01ChallengeIntentCreateTestEvent())
	if err != nil {
		t.Fatalf("CreateACMEDNS01ChallengeIntent replacement: %v", err)
	}
	if created.ID == intent.ID || created.Status != ACMEDNS01ChallengeIntentRequested ||
		created.ValueFingerprint != intent.ValueFingerprint || created.IdempotencyKey != replacement.IdempotencyKey {
		t.Fatalf("replacement intent = %#v, want fresh same-value requested intent", created)
	}

	read, err := st.GetACMEDNS01ChallengeIntent(ctx, intent.ID)
	if err != nil || read.Status != ACMEDNS01ChallengeIntentExpired || read.FailureCode != "ACME_DNS01_INTENT_EXPIRED" {
		t.Fatalf("retained expired intent = %#v err=%v", read, err)
	}
}
