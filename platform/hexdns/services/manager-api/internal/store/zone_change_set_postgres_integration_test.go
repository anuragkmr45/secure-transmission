package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/migrate"
	"hexdns.local/manager-api/internal/models"
)

func TestPostgresZoneChangeSetContract(t *testing.T) {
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
	applyMigrationsBeforeZoneChangeSets(t, ctx, st.DB(), migrationsDir)

	zone, err := st.CreateZone(ctx, ZoneCreate{
		Name: "qa-zone.internal.", Type: models.ZoneTypePrimary, Status: models.ZoneStatusActive,
		DefaultTTL: 300, Owner: "zone-change-set-qa",
	}, postgresZoneChangeSetEvent("zone.create", "zone", "qa-zone-create"))
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	var legacyRecordSetID string
	if err := st.DB().QueryRowContext(ctx, `
		INSERT INTO record_sets (zone_id, name, record_type, ttl, status)
		VALUES ($1, 'api', 'A', 300, 'active') RETURNING id::text`, zone.ID).Scan(&legacyRecordSetID); err != nil {
		t.Fatalf("seed pre-032 legacy record set: %v", err)
	}
	for _, value := range []string{"10.20.30.41", "10.20.30.40"} {
		if _, err := st.DB().ExecContext(ctx, `
			INSERT INTO record_values (record_set_id, content, metadata)
			VALUES ($1, $2, '{"owner":"zone-change-set-qa"}'::jsonb)`, legacyRecordSetID, value); err != nil {
			t.Fatalf("seed pre-032 legacy value %q: %v", value, err)
		}
	}
	applyOneMigrationForTest(t, ctx, st.DB(), migrationsDir, "032_zone_change_sets.sql")
	preRepairState, err := st.GetZoneDesiredState(ctx, zone.ID)
	if err != nil {
		t.Fatalf("GetZoneDesiredState before metadata repair: %v", err)
	}
	legacyAttemptID := createLegacyProviderMutationSchemaForRepair(t, ctx, st.DB(), zone, preRepairState)
	applied, err := migrate.Up(ctx, st.DB(), migrationsDir)
	if err != nil {
		t.Fatalf("apply current migrations to populated legacy database: %v", err)
	}
	wantMigrations := currentMigrationVersionsAfter(t, migrationsDir, "033_")
	if len(applied) != len(wantMigrations) {
		t.Fatalf("populated legacy upgrade applied=%#v, want current migrations after 033=%#v", applied, wantMigrations)
	}
	for i, want := range wantMigrations {
		if applied[i].Version != want {
			t.Fatalf("populated legacy upgrade applied=%#v, want current migrations after 033=%#v", applied, wantMigrations)
		}
	}
	repairedAttempt, err := st.GetZoneProviderMutation(ctx, legacyAttemptID)
	if err != nil {
		t.Fatalf("GetZoneProviderMutation after metadata repair: %v", err)
	}
	if repairedAttempt.Lane != ZoneProviderMutationLaneLegacy {
		t.Fatalf("legacy provider mutation lane=%q, want %q", repairedAttempt.Lane, ZoneProviderMutationLaneLegacy)
	}
	wantMetadataHash := zoneProviderMutationMetadataHashForTest(t, preRepairState.ZoneName, models.ZoneTypePrimary)
	if repairedAttempt.ManagerZoneMetadataHash != wantMetadataHash {
		t.Fatalf("repaired metadata hash=%q, want %q", repairedAttempt.ManagerZoneMetadataHash, wantMetadataHash)
	}

	baseline, err := st.GetZoneDesiredState(ctx, zone.ID)
	if err != nil {
		t.Fatalf("GetZoneDesiredState baseline: %v", err)
	}
	if baseline.Managed || baseline.ZoneGeneration != 0 || len(baseline.RecordSets) != 1 {
		t.Fatalf("baseline=%#v, want unmanaged generation zero with one complete RRset", baseline)
	}
	if got := strings.Join(baseline.RecordSets[0].Values, ","); got != "10.20.30.40,10.20.30.41" {
		t.Fatalf("baseline sibling values=%q, want canonical complete RRset", got)
	}

	firstInput := postgresZoneChangeSetInput(baseline, "qa-change-first", "1", []models.ZoneChangeSetOperation{{
		Action: models.ZoneChangeSetReplace, Name: "api", Type: models.RecordTypeA,
		TTL: 600, Values: []string{"10.20.30.43", "10.20.30.42"},
	}})
	first, err := st.ApplyZoneChangeSet(ctx, zone.ID, firstInput, postgresZoneChangeSetEvent("zone.change_set.apply", "zone", firstInput.IdempotencyKey))
	if err != nil {
		t.Fatalf("ApplyZoneChangeSet first: %v", err)
	}
	if !first.Managed || first.NoOp || first.Replayed || first.ZoneGeneration != 1 {
		t.Fatalf("first result=%#v, want managed generation one", first)
	}
	assertPostgresZoneChangeSetScalar(t, st.DB(), `
		SELECT zds.zone_generation || '|' || zcs.result_zone_generation || '|' || zcs.no_op || '|' ||
			(SELECT count(*) FROM record_values rv JOIN record_sets rs ON rs.id = rv.record_set_id
			 WHERE rs.zone_id = $1 AND rs.name = 'api' AND rs.record_type = 'A' AND rv.disabled = false)
		FROM zone_desired_states zds
		JOIN zone_change_sets zcs ON zcs.zone_id = zds.zone_id
		WHERE zds.zone_id = $1`, zone.ID, "1|1|false|2", "first projection/ledger/complete RRset")

	var primaryNodeID string
	if err := st.DB().QueryRowContext(ctx, `
		INSERT INTO nodes (hostname, roles, status)
		VALUES ('qa-zone-fence-primary', ARRAY['auth-primary']::text[], 'healthy')
		RETURNING id::text`).Scan(&primaryNodeID); err != nil {
		t.Fatalf("create primary node for zone delivery fence: %v", err)
	}
	var competingNodeID string
	if err := st.DB().QueryRowContext(ctx, `
		INSERT INTO nodes (hostname, roles, status)
		VALUES ('qa-zone-fence-competing', ARRAY['auth-primary']::text[], 'healthy')
		RETURNING id::text`).Scan(&competingNodeID); err != nil {
		t.Fatalf("create competing primary node for zone delivery fence: %v", err)
	}
	fenceRequest := NodeDesiredStateZoneDeliveryFenceRequest{
		ZoneID: first.ZoneID, ZoneName: first.ZoneName,
		ZoneGeneration: first.ZoneGeneration, DesiredZoneHash: first.DesiredZoneHash,
	}
	fenceStart := time.Now().UTC().Truncate(time.Microsecond)
	firstFences, err := st.AllocateNodeDesiredStateZoneDeliveryFences(ctx, primaryNodeID, []NodeDesiredStateZoneDeliveryFenceRequest{fenceRequest}, fenceStart, fenceStart.Add(5*time.Minute))
	if err != nil || len(firstFences) != 1 || firstFences[0].FencingToken != 1 {
		t.Fatalf("first PostgreSQL zone delivery fence = %#v, error %v", firstFences, err)
	}
	secondFences, err := st.AllocateNodeDesiredStateZoneDeliveryFences(ctx, primaryNodeID, []NodeDesiredStateZoneDeliveryFenceRequest{fenceRequest}, fenceStart.Add(time.Minute), fenceStart.Add(6*time.Minute))
	if err != nil || len(secondFences) != 1 || secondFences[0].FencingToken != 2 {
		t.Fatalf("second PostgreSQL zone delivery fence = %#v, error %v", secondFences, err)
	}
	if _, err := st.AllocateNodeDesiredStateZoneDeliveryFences(ctx, competingNodeID, []NodeDesiredStateZoneDeliveryFenceRequest{fenceRequest}, fenceStart.Add(2*time.Minute), fenceStart.Add(7*time.Minute)); !errors.Is(err, ErrZoneDeliveryFenceOwnership) {
		t.Fatalf("competing PostgreSQL zone fence error=%v, want ErrZoneDeliveryFenceOwnership", err)
	}
	staleFenceRequest := fenceRequest
	staleFenceRequest.ZoneGeneration++
	if _, err := st.AllocateNodeDesiredStateZoneDeliveryFences(ctx, primaryNodeID, []NodeDesiredStateZoneDeliveryFenceRequest{staleFenceRequest}, fenceStart.Add(2*time.Minute), fenceStart.Add(7*time.Minute)); !errors.Is(err, ErrZoneDeliveryFenceStale) {
		t.Fatalf("stale PostgreSQL zone fence error=%v, want ErrZoneDeliveryFenceStale", err)
	}
	assertPostgresZoneChangeSetScalar(t, st.DB(), `
		SELECT assigned_node_id::text || '|' || zone_epoch || '|' || recovery_epoch || '|' || last_fencing_token
		FROM zone_desired_state_delivery_fence_sequences WHERE zone_id = $1`, zone.ID, primaryNodeID+"|1|1|2", "zone delivery fence sequence")

	staleTokenGeneration, err := st.AllocateNodeDesiredStateGeneration(ctx, primaryNodeID)
	if err != nil {
		t.Fatalf("allocate stale-token fenced desired-state generation: %v", err)
	}
	const staleTokenDeliveryID = "qa-zone-fence-stale-token-delivery"
	_, err = st.SetNodeDesiredState(ctx, primaryNodeID, NodeDesiredStateSet{
		ConfigVersion: "qa-zone-fence-stale-token", Generation: staleTokenGeneration,
		Roles: []models.NodeRole{models.NodeRoleAuthPrimary}, InternalZones: []string{first.ZoneName},
		ZoneDeliveryFences: firstFences, IssuedAt: firstFences[0].NotBefore,
		ExpiresAt: firstFences[0].ExpiresAt, Nonce: staleTokenDeliveryID,
	}, postgresZoneChangeSetEvent("node.desired_state.set", "node", staleTokenDeliveryID))
	if !errors.Is(err, ErrZoneDeliveryFenceStale) {
		t.Fatalf("stale PostgreSQL zone fence token commit error = %v, want ErrZoneDeliveryFenceStale", err)
	}
	var staleTokenDeliveryCount int
	if err := st.DB().QueryRowContext(ctx, `
		SELECT count(*) FROM node_desired_state_deliveries
		WHERE node_id = $1 AND delivery_id = $2`, primaryNodeID, staleTokenDeliveryID).Scan(&staleTokenDeliveryCount); err != nil {
		t.Fatalf("count stale-token PostgreSQL delivery side effects: %v", err)
	}
	if staleTokenDeliveryCount != 0 {
		t.Fatalf("stale PostgreSQL zone fence token persisted %d deliveries, want zero", staleTokenDeliveryCount)
	}

	desiredGeneration, err := st.AllocateNodeDesiredStateGeneration(ctx, primaryNodeID)
	if err != nil {
		t.Fatalf("allocate fenced desired-state generation: %v", err)
	}
	storedDesired, err := st.SetNodeDesiredState(ctx, primaryNodeID, NodeDesiredStateSet{
		Environment: models.NodeDesiredStateEnvironmentStaging, ConfigVersion: "qa-zone-fence-v1", Generation: desiredGeneration,
		Roles: []models.NodeRole{models.NodeRoleAuthPrimary}, InternalZones: []string{first.ZoneName},
		ZoneDeliveryFences: secondFences, IssuedAt: secondFences[0].NotBefore,
		ExpiresAt: secondFences[0].ExpiresAt, Nonce: "qa-zone-fence-delivery-v1",
	}, postgresZoneChangeSetEvent("node.desired_state.set", "node", "qa-zone-fence-delivery-v1"))
	if err != nil || len(storedDesired.ZoneDeliveryFences) != 1 || storedDesired.ZoneDeliveryFences[0].FencingToken != 2 {
		t.Fatalf("persist fenced desired state = %#v, error %v", storedDesired, err)
	}
	assertPostgresZoneChangeSetScalar(t, st.DB(), `
			SELECT (zone_delivery_fences->0->>'fencingToken') || '|' ||
			       (SELECT desired_state->'zoneDeliveryFences'->0->>'fencingToken'
			          FROM node_desired_state_deliveries
			         WHERE node_id = $1 AND delivery_id = 'qa-zone-fence-delivery-v1')
			FROM node_desired_states WHERE node_id = $1`, primaryNodeID, "2|2", "mutable and immutable zone delivery fence")
	assertPostgresZoneChangeSetScalar(t, st.DB(), `
			SELECT (zone_epochs->0->>'zoneEpoch') || '|' ||
			       (SELECT desired_state->'zoneEpochs'->0->>'zoneEpoch'
			          FROM node_desired_state_deliveries
			         WHERE node_id = $1 AND delivery_id = 'qa-zone-fence-delivery-v1')
			FROM node_desired_states WHERE node_id = $1`, primaryNodeID, "1|1", "mutable and immutable desired-state zone epoch")
	assertPostgresZoneChangeSetScalar(t, st.DB(), `
			SELECT (recovery_epochs->0->>'recoveryEpoch') || '|' ||
			       (SELECT desired_state->'recoveryEpochs'->0->>'recoveryEpoch'
			          FROM node_desired_state_deliveries
			         WHERE node_id = $1 AND delivery_id = 'qa-zone-fence-delivery-v1')
			FROM node_desired_states WHERE node_id = $1`, primaryNodeID, "1|1", "mutable and immutable desired-state recovery epoch")
	assertPostgresZoneChangeSetScalar(t, st.DB(), `
			SELECT (fencing_tokens->0->>'fencingToken') || '|' ||
			       (SELECT desired_state->'fencingTokens'->0->>'fencingToken'
			          FROM node_desired_state_deliveries
			         WHERE node_id = $1 AND delivery_id = 'qa-zone-fence-delivery-v1')
			FROM node_desired_states WHERE node_id = $1`, primaryNodeID, "2|2", "mutable and immutable desired-state fencing token")
	digestGeneration, err := st.AllocateNodeDesiredStateGeneration(ctx, competingNodeID)
	if err != nil {
		t.Fatalf("allocate digest desired-state generation: %v", err)
	}
	digestZones := testNodeDesiredStateZoneRecordSets(t, "zone-digest", "digest-zone.internal.")
	digestDesired, err := st.SetNodeDesiredState(ctx, competingNodeID, NodeDesiredStateSet{
		ConfigVersion: "qa-zone-digest-v1", Generation: digestGeneration, Nonce: "qa-zone-digest-delivery-v1",
		ZoneRecordSets: digestZones,
	}, postgresZoneChangeSetEvent("node.desired_state.set", "node", "qa-zone-digest-delivery-v1"))
	if err != nil || len(digestDesired.ZoneDigests) != 1 || len(digestDesired.RecordSetDigests) != len(digestZones[0].RecordSets) {
		t.Fatalf("persist digest-bound desired state = %#v, error %v", digestDesired, err)
	}
	assertPostgresZoneChangeSetScalar(t, st.DB(), `
			SELECT (zone_digests->0->>'desiredZoneHash') || '|' ||
			       (SELECT desired_state->'zoneDigests'->0->>'desiredZoneHash'
			          FROM node_desired_state_deliveries
			         WHERE node_id = $1 AND delivery_id = 'qa-zone-digest-delivery-v1')
			FROM node_desired_states WHERE node_id = $1`, competingNodeID, digestZones[0].DesiredZoneHash+"|"+digestZones[0].DesiredZoneHash, "mutable and immutable desired-state zone digest")
	assertPostgresZoneChangeSetScalar(t, st.DB(), `
			SELECT (record_set_digests->0->>'recordSetHash') || '|' ||
			       (SELECT desired_state->'recordSetDigests'->0->>'recordSetHash'
			          FROM node_desired_state_deliveries
			         WHERE node_id = $1 AND delivery_id = 'qa-zone-digest-delivery-v1')
			FROM node_desired_states WHERE node_id = $1`, competingNodeID, digestZones[0].RecordSets[0].RecordSetHash+"|"+digestZones[0].RecordSets[0].RecordSetHash, "mutable and immutable desired-state record-set digest")
	assertPostgresZoneChangeSetScalar(t, st.DB(), `
			SELECT environment || '|' ||
			       (SELECT desired_state->>'environment'
			          FROM node_desired_state_deliveries
			         WHERE node_id = $1 AND delivery_id = 'qa-zone-fence-delivery-v1')
			FROM node_desired_states WHERE node_id = $1`, primaryNodeID, "staging|staging", "desired-state environment")
	assertPostgresZoneChangeSetScalar(t, st.DB(), `
			SELECT (not_before = (
			          SELECT (desired_state->>'notBefore')::timestamptz
			            FROM node_desired_state_deliveries
			           WHERE node_id = $1 AND delivery_id = 'qa-zone-fence-delivery-v1'
			       ))::text || '|' ||
			       (SELECT desired_state->>'notBefore'
			          FROM node_desired_state_deliveries
			         WHERE node_id = $1 AND delivery_id = 'qa-zone-fence-delivery-v1')
			FROM node_desired_states WHERE node_id = $1`, primaryNodeID, "true|"+secondFences[0].NotBefore, "desired-state not-before")
	assertPostgresZoneFenceRejectsAdvancedZone(t, ctx, st, primaryNodeID, fenceStart.Add(3*time.Minute))
	recoveredFences, err := st.AllocateNodeDesiredStateZoneDeliveryFences(ctx, primaryNodeID, []NodeDesiredStateZoneDeliveryFenceRequest{fenceRequest}, fenceStart.Add(6*time.Minute+time.Nanosecond), fenceStart.Add(7*time.Minute))
	if err != nil || len(recoveredFences) != 1 ||
		recoveredFences[0].ZoneEpoch != 1 || recoveredFences[0].RecoveryEpoch != 2 || recoveredFences[0].FencingToken != 3 {
		t.Fatalf("expired PostgreSQL same-node recovery renewal = %#v, error %v", recoveredFences, err)
	}
	promotedFences, err := st.AllocateNodeDesiredStateZoneDeliveryFences(ctx, competingNodeID, []NodeDesiredStateZoneDeliveryFenceRequest{fenceRequest}, fenceStart.Add(7*time.Minute+time.Nanosecond), fenceStart.Add(12*time.Minute))
	if err != nil || len(promotedFences) != 1 ||
		promotedFences[0].ZoneEpoch != 2 || promotedFences[0].RecoveryEpoch != 3 || promotedFences[0].FencingToken != 4 {
		t.Fatalf("expired PostgreSQL zone lease promotion = %#v, error %v", promotedFences, err)
	}
	if _, err := st.AllocateNodeDesiredStateZoneDeliveryFences(ctx, primaryNodeID, []NodeDesiredStateZoneDeliveryFenceRequest{fenceRequest}, fenceStart.Add(8*time.Minute), fenceStart.Add(13*time.Minute)); !errors.Is(err, ErrZoneDeliveryFenceOwnership) {
		t.Fatalf("previous PostgreSQL writer reacquired live promoted lease error=%v, want ErrZoneDeliveryFenceOwnership", err)
	}
	assertPostgresZoneChangeSetScalar(t, st.DB(), `
		SELECT assigned_node_id::text || '|' || zone_epoch || '|' || recovery_epoch || '|' || last_fencing_token
		FROM zone_desired_state_delivery_fence_sequences WHERE zone_id = $1`, zone.ID, competingNodeID+"|2|3|4", "promoted zone delivery fence sequence")
	if _, err := st.DB().ExecContext(ctx, `UPDATE node_desired_states SET zone_delivery_fences = '{}'::jsonb WHERE node_id = $1`, primaryNodeID); err == nil {
		t.Fatal("node desired state accepted non-array zone delivery fences")
	}
	if _, err := st.DB().ExecContext(ctx, `UPDATE zone_desired_state_delivery_fence_sequences SET last_fencing_token = 0 WHERE zone_id = $1`, zone.ID); err == nil {
		t.Fatal("zone delivery fence sequence accepted a non-positive token")
	}

	stale := postgresZoneChangeSetInput(baseline, "qa-change-stale", "2", []models.ZoneChangeSetOperation{{
		Action: models.ZoneChangeSetReplace, Name: "_stale-proof", Type: models.RecordTypeTXT,
		TTL: 60, Values: []string{"stale-secret-must-not-persist"},
	}})
	_, err = st.ApplyZoneChangeSet(ctx, zone.ID, stale, postgresZoneChangeSetEvent("zone.change_set.apply", "zone", stale.IdempotencyKey))
	var staleErr *ZoneDesiredStateConflictError
	if !errors.As(err, &staleErr) || staleErr.Current.ZoneGeneration != 1 || staleErr.Current.DesiredZoneHash != first.DesiredZoneHash {
		t.Fatalf("stale error=%#v, want current generation/hash conflict", err)
	}
	assertPostgresZoneChangeSetScalar(t, st.DB(), `
		SELECT (SELECT count(*) FROM zone_change_sets WHERE zone_id = $1) || '|' ||
			(SELECT count(*) FROM audit_events WHERE idempotency_key = 'qa-change-stale') || '|' ||
			(SELECT count(*) FROM record_values WHERE content = 'stale-secret-must-not-persist')`, zone.ID, "1|0|0", "stale no-side-effect")

	noOpInput := postgresZoneChangeSetInput(first.ZoneDesiredState, "qa-change-noop", "3", []models.ZoneChangeSetOperation{{
		Action: models.ZoneChangeSetReplace, Name: "api", Type: models.RecordTypeA,
		TTL: 600, Values: []string{"10.20.30.42", "10.20.30.43"},
	}})
	noOp, err := st.ApplyZoneChangeSet(ctx, zone.ID, noOpInput, postgresZoneChangeSetEvent("zone.change_set.apply", "zone", noOpInput.IdempotencyKey))
	if err != nil || !noOp.NoOp || noOp.ZoneGeneration != 1 {
		t.Fatalf("no-op result/error=%#v/%v, want retained generation one", noOp, err)
	}
	replay, err := st.ApplyZoneChangeSet(ctx, zone.ID, noOpInput, postgresZoneChangeSetEvent("zone.change_set.apply", "zone", noOpInput.IdempotencyKey))
	if err != nil || !replay.Replayed || replay.ChangeSetID != noOp.ChangeSetID {
		t.Fatalf("replay result/error=%#v/%v, want exact retained result", replay, err)
	}
	changedReuse := noOpInput
	changedReuse.RequestHash = strings.Repeat("e", 64)
	if _, err := st.ApplyZoneChangeSet(ctx, zone.ID, changedReuse, audit.Event{}); !errors.Is(err, ErrZoneChangeSetIdempotency) {
		t.Fatalf("changed idempotency reuse error=%v, want ErrZoneChangeSetIdempotency", err)
	}
	assertPostgresZoneChangeSetScalar(t, st.DB(), `
		SELECT (SELECT count(*) FROM zone_change_sets WHERE zone_id = $1) || '|' ||
			(SELECT count(*) FROM audit_events WHERE action = 'zone.change_set.apply' AND object_id = $1::text)`, zone.ID, "2|2", "no-op/replay ledger and audit counts")

	if _, err := st.CreateRecord(ctx, zone.ID, RecordCreate{
		Name: "legacy", Type: models.RecordTypeA, TTL: 300, Value: "10.20.30.50",
		Status: models.RecordStatusActive,
	}, audit.Event{}); !errors.Is(err, ErrZoneChangeSetManaged) {
		t.Fatalf("legacy record create error=%v, want ErrZoneChangeSetManaged", err)
	}
	if _, err := st.DB().ExecContext(ctx, `UPDATE zone_change_sets SET no_op = no_op WHERE zone_id = $1`, zone.ID); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("ledger update error=%v, want append-only rejection", err)
	}
	if _, err := st.DB().ExecContext(ctx, `DELETE FROM zone_change_sets WHERE zone_id = $1`, zone.ID); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("ledger delete error=%v, want append-only rejection", err)
	}

	current, err := st.GetZoneDesiredState(ctx, zone.ID)
	if err != nil {
		t.Fatalf("GetZoneDesiredState before race: %v", err)
	}
	inputs := []ZoneChangeSetApply{
		postgresZoneChangeSetInput(current, "qa-change-race-a", "4", []models.ZoneChangeSetOperation{{Action: models.ZoneChangeSetReplace, Name: "race-a", Type: models.RecordTypeA, TTL: 300, Values: []string{"10.20.30.60"}}}),
		postgresZoneChangeSetInput(current, "qa-change-race-b", "5", []models.ZoneChangeSetOperation{{Action: models.ZoneChangeSetReplace, Name: "race-b", Type: models.RecordTypeA, TTL: 300, Values: []string{"10.20.30.61"}}}),
	}
	blocker, err := st.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin race blocker: %v", err)
	}
	if _, err := blocker.ExecContext(ctx, `SELECT id FROM zones WHERE id = $1 FOR UPDATE`, zone.ID); err != nil {
		_ = blocker.Rollback()
		t.Fatalf("lock race blocker: %v", err)
	}
	start := make(chan struct{})
	results := make([]error, len(inputs))
	var wg sync.WaitGroup
	for index := range inputs {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			<-start
			_, results[index] = st.ApplyZoneChangeSet(ctx, zone.ID, inputs[index], postgresZoneChangeSetEvent("zone.change_set.apply", "zone", inputs[index].IdempotencyKey))
		}(index)
	}
	close(start)
	deadline := time.Now().Add(5 * time.Second)
	for {
		var waiters int
		if err := st.DB().QueryRowContext(ctx, `
			SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database()
			  AND wait_event_type = 'Lock'
			  AND query LIKE '%FROM zones WHERE id = $1%FOR UPDATE%'`).Scan(&waiters); err != nil {
			_ = blocker.Rollback()
			t.Fatalf("inspect race waiters: %v", err)
		}
		if waiters == len(inputs) {
			break
		}
		if time.Now().After(deadline) {
			_ = blocker.Rollback()
			t.Fatalf("race waiters=%d, want %d transactions blocked on the zone fence", waiters, len(inputs))
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := blocker.Commit(); err != nil {
		t.Fatalf("release race blocker: %v", err)
	}
	wg.Wait()
	successes, staleConflicts := 0, 0
	for _, resultErr := range results {
		if resultErr == nil {
			successes++
			continue
		}
		var conflict *ZoneDesiredStateConflictError
		if errors.As(resultErr, &conflict) {
			staleConflicts++
			continue
		}
		t.Fatalf("concurrent result exposed non-contract error: %v", resultErr)
	}
	if successes != 1 || staleConflicts != 1 {
		t.Fatalf("concurrent results success/stale=%d/%d, want 1/1", successes, staleConflicts)
	}
	assertPostgresZoneChangeSetScalar(t, st.DB(), `
		SELECT (SELECT zone_generation FROM zone_desired_states WHERE zone_id = $1) || '|' ||
			(SELECT count(*) FROM zone_change_sets WHERE zone_id = $1) || '|' ||
			(SELECT count(*) FROM audit_events WHERE action = 'zone.change_set.apply' AND object_id = $1::text)`, zone.ID, "2|3|3", "concurrent single-winner state")
	assertPostgresZoneChangeSetScalar(t, st.DB(), `
		SELECT count(*) FROM audit_events
		WHERE action = 'zone.change_set.apply'
		  AND object_id = $1::text
		  AND (COALESCE(before_value::text, '') || COALESCE(after_value::text, '')) ~ '10\\.20\\.30\\.|stale-secret'`, zone.ID, "0", "change-set audit value redaction")

	finalState, err := st.GetZoneDesiredState(ctx, zone.ID)
	if err != nil {
		t.Fatalf("GetZoneDesiredState before projection tamper: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx, `UPDATE zone_desired_states SET record_sets = '[]'::jsonb WHERE zone_id = $1`, zone.ID); err != nil {
		t.Fatalf("tamper stored projection fixture: %v", err)
	}
	if _, err := st.GetZoneDesiredState(ctx, zone.ID); !errors.Is(err, ErrZoneDesiredStateDrift) {
		t.Fatalf("GetZoneDesiredState projection-tamper error=%v, want ErrZoneDesiredStateDrift", err)
	}
	restoredProjection, err := json.Marshal(finalState.RecordSets)
	if err != nil {
		t.Fatalf("marshal restored projection: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx, `UPDATE zone_desired_states SET record_sets = $2::jsonb WHERE zone_id = $1`, zone.ID, string(restoredProjection)); err != nil {
		t.Fatalf("restore stored projection fixture: %v", err)
	}

	if _, err := st.DB().ExecContext(ctx, `
		INSERT INTO record_sets (zone_id, name, record_type, ttl, status) VALUES ($1, 'drift', 'A', 300, 'active')`, zone.ID); err != nil {
		t.Fatalf("insert drift fixture: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx, `
		INSERT INTO record_values (record_set_id, content)
		SELECT id, '10.20.30.99' FROM record_sets WHERE zone_id = $1 AND name = 'drift' AND record_type = 'A'`, zone.ID); err != nil {
		t.Fatalf("insert drift value fixture: %v", err)
	}
	if _, err := st.GetZoneDesiredState(ctx, zone.ID); !errors.Is(err, ErrZoneDesiredStateDrift) {
		t.Fatalf("GetZoneDesiredState drift error=%v, want ErrZoneDesiredStateDrift", err)
	}
}

func assertPostgresZoneFenceRejectsAdvancedZone(t *testing.T, ctx context.Context, st *PostgresStore, nodeID string, fenceStart time.Time) {
	t.Helper()
	zone, err := st.CreateZone(ctx, ZoneCreate{
		Name: "qa-zone-fence-race.internal.", Type: models.ZoneTypePrimary, Status: models.ZoneStatusActive,
		DefaultTTL: 300, Owner: "zone-change-set-qa",
	}, postgresZoneChangeSetEvent("zone.create", "zone", "qa-zone-fence-race-create"))
	if err != nil {
		t.Fatalf("create zone fence race fixture: %v", err)
	}
	baseline, err := st.GetZoneDesiredState(ctx, zone.ID)
	if err != nil {
		t.Fatalf("get zone fence race baseline: %v", err)
	}
	firstInput := postgresZoneChangeSetInput(baseline, "qa-zone-fence-race-first", "6", []models.ZoneChangeSetOperation{{
		Action: models.ZoneChangeSetReplace, Name: "api", Type: models.RecordTypeA,
		TTL: 300, Values: []string{"10.20.30.80"},
	}})
	first, err := st.ApplyZoneChangeSet(ctx, zone.ID, firstInput, postgresZoneChangeSetEvent("zone.change_set.apply", "zone", firstInput.IdempotencyKey))
	if err != nil {
		t.Fatalf("manage zone fence race fixture: %v", err)
	}
	fences, err := st.AllocateNodeDesiredStateZoneDeliveryFences(ctx, nodeID, []NodeDesiredStateZoneDeliveryFenceRequest{{
		ZoneID: first.ZoneID, ZoneName: first.ZoneName,
		ZoneGeneration: first.ZoneGeneration, DesiredZoneHash: first.DesiredZoneHash,
	}}, fenceStart, fenceStart.Add(5*time.Minute))
	if err != nil || len(fences) != 1 {
		t.Fatalf("allocate pre-race PostgreSQL zone fence = %#v, error %v", fences, err)
	}
	advancedInput := postgresZoneChangeSetInput(first.ZoneDesiredState, "qa-zone-fence-race-advanced", "7", []models.ZoneChangeSetOperation{{
		Action: models.ZoneChangeSetReplace, Name: "api", Type: models.RecordTypeA,
		TTL: 300, Values: []string{"10.20.30.81"},
	}})
	advanced, err := st.ApplyZoneChangeSet(ctx, zone.ID, advancedInput, postgresZoneChangeSetEvent("zone.change_set.apply", "zone", advancedInput.IdempotencyKey))
	if err != nil || advanced.ZoneGeneration != first.ZoneGeneration+1 {
		t.Fatalf("advance zone after PostgreSQL fence allocation = %#v, error %v", advanced, err)
	}
	generation, err := st.AllocateNodeDesiredStateGeneration(ctx, nodeID)
	if err != nil {
		t.Fatalf("allocate stale PostgreSQL desired-state generation: %v", err)
	}
	const deliveryID = "qa-zone-fence-race-stale-delivery"
	_, err = st.SetNodeDesiredState(ctx, nodeID, NodeDesiredStateSet{
		ConfigVersion: "qa-zone-fence-race-stale", Generation: generation,
		Roles: []models.NodeRole{models.NodeRoleAuthPrimary}, InternalZones: []string{first.ZoneName},
		ZoneDeliveryFences: fences, IssuedAt: fences[0].NotBefore,
		ExpiresAt: fences[0].ExpiresAt, Nonce: deliveryID,
	}, postgresZoneChangeSetEvent("node.desired_state.set", "node", deliveryID))
	if !errors.Is(err, ErrZoneDeliveryFenceStale) {
		t.Fatalf("zone change between PostgreSQL fence allocation and commit error = %v, want ErrZoneDeliveryFenceStale", err)
	}
	var staleDeliveryCount int
	if err := st.DB().QueryRowContext(ctx, `
		SELECT count(*) FROM node_desired_state_deliveries
		WHERE node_id = $1 AND delivery_id = $2`, nodeID, deliveryID).Scan(&staleDeliveryCount); err != nil {
		t.Fatalf("count stale PostgreSQL delivery side effects: %v", err)
	}
	if staleDeliveryCount != 0 {
		t.Fatalf("stale PostgreSQL zone fence persisted %d deliveries, want zero", staleDeliveryCount)
	}
	stored, err := st.GetNodeDesiredState(ctx, nodeID)
	if err != nil || stored.ConfigVersion != "qa-zone-fence-v1" || stored.Generation >= generation {
		t.Fatalf("stale PostgreSQL zone fence replaced desired state: desired=%#v error=%v", stored, err)
	}
}

func applyMigrationsBeforeZoneChangeSets(t *testing.T, ctx context.Context, db *sql.DB, migrationsDir string) {
	t.Helper()
	preChangeSetDir := t.TempDir()
	entries, err := os.ReadDir(migrationsDir)
	if err != nil {
		t.Fatalf("read migrations: %v", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".sql" || entry.Name() >= "032_" {
			continue
		}
		content, err := os.ReadFile(filepath.Join(migrationsDir, entry.Name()))
		if err != nil {
			t.Fatalf("read migration %s: %v", entry.Name(), err)
		}
		if err := os.WriteFile(filepath.Join(preChangeSetDir, entry.Name()), content, 0o600); err != nil {
			t.Fatalf("stage migration %s: %v", entry.Name(), err)
		}
	}
	if _, err := migrate.Up(ctx, db, preChangeSetDir); err != nil {
		t.Fatalf("apply migrations through 031: %v", err)
	}
	var present sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('public.zone_desired_states')::text`).Scan(&present); err != nil {
		t.Fatalf("inspect pre-032 schema: %v", err)
	}
	if present.Valid {
		t.Fatalf("pre-032 schema unexpectedly contains %s", present.String)
	}
}

func applyOneMigrationForTest(t *testing.T, ctx context.Context, db *sql.DB, migrationsDir string, name string) {
	t.Helper()
	directory := t.TempDir()
	content, err := os.ReadFile(filepath.Join(migrationsDir, name))
	if err != nil {
		t.Fatalf("read migration %s: %v", name, err)
	}
	if err := os.WriteFile(filepath.Join(directory, name), content, 0o600); err != nil {
		t.Fatalf("stage migration %s: %v", name, err)
	}
	applied, err := migrate.Up(ctx, db, directory)
	if err != nil {
		t.Fatalf("apply migration %s: %v", name, err)
	}
	if len(applied) != 1 || applied[0].Version != strings.TrimSuffix(name, filepath.Ext(name)) {
		t.Fatalf("applied migration=%#v, want %s", applied, name)
	}
}

func currentMigrationVersionsAfter(t *testing.T, migrationsDir string, versionPrefix string) []string {
	t.Helper()
	entries, err := os.ReadDir(migrationsDir)
	if err != nil {
		t.Fatalf("read migrations: %v", err)
	}
	var versions []string
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".sql" || entry.Name() <= versionPrefix || strings.HasPrefix(entry.Name(), versionPrefix) {
			continue
		}
		versions = append(versions, strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name())))
	}
	sort.Strings(versions)
	return versions
}

func createLegacyProviderMutationSchemaForRepair(t *testing.T, ctx context.Context, db *sql.DB, zone models.Zone, state models.ZoneDesiredState) string {
	t.Helper()
	if _, err := db.ExecContext(ctx, `
		CREATE TABLE zone_provider_mutation_attempts (
			id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
			zone_id uuid NOT NULL REFERENCES zones(id) ON DELETE RESTRICT,
			zone_name text NOT NULL,
			provider text NOT NULL,
			operation text NOT NULL,
			scope text NOT NULL CHECK (scope IN ('zone', 'rrset')),
			record_name text,
			record_type text,
			manager_state_hash text NOT NULL CHECK (manager_state_hash ~ '^[0-9a-f]{64}$'),
			expected_state_hash text NOT NULL CHECK (expected_state_hash ~ '^[0-9a-f]{64}$'),
			observed_state_hash text CHECK (observed_state_hash IS NULL OR observed_state_hash ~ '^[0-9a-f]{64}$'),
			observed_serial bigint,
			status text NOT NULL CHECK (status IN ('dispatching', 'succeeded', 'failed', 'ambiguous')),
			error_code text,
			dispatch_started_at timestamptz NOT NULL DEFAULT now(),
			finished_at timestamptz,
			created_at timestamptz NOT NULL DEFAULT now(),
			updated_at timestamptz NOT NULL DEFAULT now(),
			CHECK ((scope = 'zone' AND record_name IS NULL AND record_type IS NULL) OR (scope = 'rrset' AND record_name IS NOT NULL AND record_type IS NOT NULL)),
			CHECK (
				(status = 'dispatching' AND finished_at IS NULL AND observed_state_hash IS NULL AND observed_serial IS NULL AND error_code IS NULL)
				OR (status = 'succeeded' AND finished_at IS NOT NULL AND observed_state_hash = expected_state_hash AND observed_serial IS NOT NULL AND error_code IS NULL)
				OR (status IN ('failed', 'ambiguous') AND finished_at IS NOT NULL AND error_code IS NOT NULL)
			)
		);
		CREATE UNIQUE INDEX zone_provider_mutation_attempts_unresolved_idx
			ON zone_provider_mutation_attempts(zone_id) WHERE status IN ('dispatching', 'ambiguous');
		CREATE INDEX zone_provider_mutation_attempts_status_started_idx
			ON zone_provider_mutation_attempts(status, dispatch_started_at);
		CREATE INDEX zone_provider_mutation_attempts_zone_created_idx
			ON zone_provider_mutation_attempts(zone_id, created_at DESC, id DESC);
		CREATE TRIGGER zone_provider_mutation_attempts_touch_updated_at
			BEFORE UPDATE ON zone_provider_mutation_attempts FOR EACH ROW EXECUTE FUNCTION touch_updated_at();
		INSERT INTO schema_migrations (version) VALUES ('033_zone_provider_mutation_fence');
	`); err != nil {
		t.Fatalf("create legacy migration-033 provider table: %v", err)
	}
	var attemptID string
	if err := db.QueryRowContext(ctx, `
		INSERT INTO zone_provider_mutation_attempts (
			zone_id, zone_name, provider, operation, scope, manager_state_hash,
			expected_state_hash, status, error_code, finished_at
		) VALUES ($1, $2, 'powerdns', 'update_zone', 'zone', $3, $4, 'failed', 'LEGACY_TERMINAL', now())
		RETURNING id::text`, zone.ID, state.ZoneName, state.DesiredZoneHash, strings.Repeat("7", 64)).Scan(&attemptID); err != nil {
		t.Fatalf("insert legacy provider mutation attempt: %v", err)
	}
	return attemptID
}

func postgresZoneChangeSetEvent(action string, objectType string, idempotencyKey string) audit.Event {
	return audit.Event{
		EventType: "qa", Action: action, ObjectType: objectType, Result: "success",
		ActorID: "zone-change-set-qa", ActorType: "test", IdempotencyKey: idempotencyKey,
	}
}

func postgresZoneChangeSetInput(state models.ZoneDesiredState, key string, hashByte string, operations []models.ZoneChangeSetOperation) ZoneChangeSetApply {
	return ZoneChangeSetApply{
		SchemaVersion: models.ZoneChangeSetSchemaVersion, CanonicalizerVersion: dns.CanonicalizerVersion,
		ExpectedZoneGeneration: state.ZoneGeneration, ExpectedDesiredZoneHash: state.DesiredZoneHash,
		Operations: operations, IdempotencyKey: key, RequestHash: strings.Repeat(hashByte, 64),
	}
}

func assertPostgresZoneChangeSetScalar(t *testing.T, db *sql.DB, query string, zoneID string, want string, label string) {
	t.Helper()
	var got string
	if err := db.QueryRow(query, zoneID).Scan(&got); err != nil {
		t.Fatalf("%s query: %v", label, err)
	}
	if got != want {
		t.Fatalf("%s=%q, want %q", label, got, want)
	}
}

func TestPostgresRemovalOwnership(t *testing.T) {
	databaseURL := os.Getenv("HEXDNS_POSTGRES_INTEGRATION_URL")
	if databaseURL == "" {
		t.Skip("HEXDNS_POSTGRES_INTEGRATION_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	// Do not share tables with another product using the same disposable database.
	u, err := url.Parse(databaseURL)
	if err != nil || u.Host == "" && u.Scheme == "" {
		t.Fatal("expected PostgreSQL test URL")
	}
	admin, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	schema := "removal_" + time.Now().UTC().Format("20060102150405.000000000")
	schema = strings.ReplaceAll(schema, ".", "")
	if _, err := admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if _, err := admin.ExecContext(cleanup, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
	}()
	query := u.Query()
	query.Set("options", "-c search_path="+schema)
	u.RawQuery = query.Encode()
	st, err := OpenPostgres(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	migrations := os.Getenv("HEXDNS_MIGRATIONS_DIR")
	if migrations == "" {
		migrations = "migrations"
	}
	if _, err := migrate.Up(ctx, st.DB(), migrations); err != nil {
		t.Fatal(err)
	}
	zone, err := st.CreateZone(ctx, ZoneCreate{Name: "retirement.internal.", Type: models.ZoneTypePrimary, Status: models.ZoneStatusActive, DefaultTTL: 60, Owner: "qa"}, postgresZoneChangeSetEvent("zone.create", "zone", "retirement-create"))
	if err != nil {
		t.Fatal(err)
	}
	apply := func(key, kind, name, value string) (models.ZoneChangeSetResult, error) {
		state, err := st.GetZoneDesiredState(ctx, zone.ID)
		if err != nil {
			t.Fatal(err)
		}
		op := models.ZoneChangeSetOperation{Action: models.ZoneChangeSetReplace, Name: name, Type: models.RecordTypeA, TTL: 60, Values: []string{value}}
		if value == "" {
			op = models.ZoneChangeSetOperation{Action: models.ZoneChangeSetDelete, Name: name, Type: models.RecordTypeA}
		}
		input := postgresZoneChangeSetInput(state, key, "a", []models.ZoneChangeSetOperation{op})
		input.IntegrationKind = kind
		if kind != "" {
			input.IntegrationMetadata = map[string]any{"applicationId": "erp", "applicationGeneration": "1", "applicationOwner": "ops", "serviceIdentity": "writer", "environment": "qa", "site": "a", "zoneId": zone.ID, "fqdn": name + "." + zone.Name, "recordName": name, "recordType": "A", "gatewayClusterId": "gateway-a", "values": []string{"192.0.2.1"}, "ttl": 60, "expectedValues": []string{"192.0.2.1"}, "expectedTtl": 60}
		}
		return st.ApplyZoneChangeSet(ctx, zone.ID, input, postgresZoneChangeSetEvent("zone.change_set.apply", "zone", key))
	}
	var removed models.ZoneChangeSetResult
	for _, step := range []struct{ key, kind, name, value string }{
		{"publish", "hexshield_application_record", "erp", "192.0.2.1"},
		{"sibling", "", "other", "192.0.2.2"},
		{"remove", "hexshield_application_record_removal", "erp", ""},
		{"restore", "hexshield_application_record", "erp", "192.0.2.1"},
		{"edit", "", "erp", "192.0.2.3"},
		{"manual-restore", "", "erp", "192.0.2.1"},
	} {
		result, err := apply(step.key, step.kind, step.name, step.value)
		if err != nil {
			t.Fatalf("%s: %v", step.key, err)
		}
		if step.key == "remove" && (len(result.RecordSets) != 1 || result.RecordSets[0].Name != "other" || result.RecordSets[0].Values[0] != "192.0.2.2") {
			t.Fatal("sibling changed")
		}
		if step.key == "remove" {
			removed = result
			for _, name := range []string{"erp", "other"} {
				input := models.ZoneObservedStateArtifact{
					ZoneID: zone.ID, Zone: zone.Name, FQDN: name + "." + zone.Name, RecordType: "A",
					RRSetDigest: strings.Repeat("a", 64), ZoneDigest: strings.Repeat("b", 64),
					ObservationTimestamp: time.Now().UTC().Add(-time.Second).Format(time.RFC3339Nano),
				}
				if _, err := st.RecordZoneObservedState(ctx, zone.ID, input, postgresZoneChangeSetEvent("zone.observed", "zone", "read-"+name)); err != nil {
					t.Fatal(err)
				}
			}
			observation, err := st.GetRemovalObservation(ctx, removed)
			if err != nil || observation.FQDN != "erp."+zone.Name {
				t.Fatalf("lost the matching observation: %v", err)
			}
		}
		if step.key == "restore" {
			if _, err := st.GetRemovalObservation(ctx, removed); !errors.Is(err, ErrNotFound) {
				t.Fatalf("old removal still visible after restore: %v", err)
			}
		}
	}
	if _, err := apply("stale-removal", "hexshield_application_record_removal", "erp", ""); !errors.Is(err, ErrRemovalOwnerConflict) {
		t.Fatalf("manual restore must break ownership: %v", err)
	}
}
