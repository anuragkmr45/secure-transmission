package migrate

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

const providerMutationSuccessSerialPreflight = "zone_provider_mutation_attempts contains succeeded non-delete rows without positive serial evidence"
const providerMutationAmbiguousPartialEvidencePreflight = "zone_provider_mutation_attempts contains ambiguous rows with partial observed serving-state evidence"

func TestPostgresMigration063ProviderMutationSuccessSerialGuard(t *testing.T) {
	databaseURL := os.Getenv("HEXDNS_POSTGRES_INTEGRATION_URL")
	if databaseURL == "" {
		t.Skip("HEXDNS_POSTGRES_INTEGRATION_URL is not set")
	}
	migrationsDir := os.Getenv("HEXDNS_MIGRATIONS_DIR")
	if migrationsDir == "" {
		migrationsDir = filepath.Join("..", "..", "migrations")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	t.Run("rejects_historical_non_delete_success_without_positive_serial", func(t *testing.T) {
		db := openIsolatedPostgresMigrationDB(t, ctx, databaseURL)
		defer db.Close()

		through062 := copyPostgresMigrationsThrough(t, migrationsDir, 62)
		if _, err := Up(ctx, db, through062); err != nil {
			t.Fatalf("apply migrations through 062: %v", err)
		}
		seedProviderMutationAttempt(t, ctx, db, "migration-063-zero.internal.", "upsert_record_set", "rrset", "api", "A", 0)

		through063 := copyPostgresMigrationsThrough(t, migrationsDir, 63)
		if _, err := Up(ctx, db, through063); err == nil || !strings.Contains(err.Error(), providerMutationSuccessSerialPreflight) {
			t.Fatalf("migration 063 error = %v, want %q", err, providerMutationSuccessSerialPreflight)
		}
	})

	t.Run("allows_delete_success_zero_serial_and_guards_future_non_delete_success", func(t *testing.T) {
		db := openIsolatedPostgresMigrationDB(t, ctx, databaseURL)
		defer db.Close()

		through062 := copyPostgresMigrationsThrough(t, migrationsDir, 62)
		if _, err := Up(ctx, db, through062); err != nil {
			t.Fatalf("apply migrations through 062: %v", err)
		}
		seedProviderMutationAttempt(t, ctx, db, "migration-063-delete.internal.", "delete_zone", "zone", "", "", 0)
		seedProviderMutationAttempt(t, ctx, db, "migration-063-positive.internal.", "upsert_record_set", "rrset", "api", "A", 7)

		through063 := copyPostgresMigrationsThrough(t, migrationsDir, 63)
		if _, err := Up(ctx, db, through063); err != nil {
			t.Fatalf("apply migration 063 with allowed historical rows: %v", err)
		}

		if err := finishProviderMutationAttemptWithSerial(t, ctx, db, "migration-063-guard.internal.", "upsert_record_set", "rrset", "api", "A", 0); err == nil {
			t.Fatal("migration 063 constraint accepted future non-delete success without positive serial")
		} else if !strings.Contains(err.Error(), "zone_provider_mutation_attempts_success_serial_check") {
			t.Fatalf("future zero serial success error = %v, want success serial check", err)
		}
	})
}

func TestPostgresMigration064ProviderMutationAmbiguousEvidenceGuard(t *testing.T) {
	databaseURL := os.Getenv("HEXDNS_POSTGRES_INTEGRATION_URL")
	if databaseURL == "" {
		t.Skip("HEXDNS_POSTGRES_INTEGRATION_URL is not set")
	}
	migrationsDir := os.Getenv("HEXDNS_MIGRATIONS_DIR")
	if migrationsDir == "" {
		migrationsDir = filepath.Join("..", "..", "migrations")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	t.Run("rejects_historical_ambiguous_hash_without_required_serial", func(t *testing.T) {
		db := openIsolatedPostgresMigrationDB(t, ctx, databaseURL)
		defer db.Close()

		through063 := copyPostgresMigrationsThrough(t, migrationsDir, 63)
		if _, err := Up(ctx, db, through063); err != nil {
			t.Fatalf("apply migrations through 063: %v", err)
		}
		if err := finishProviderMutationAttemptAmbiguous(t, ctx, db, "migration-064-hash-only.internal.", "upsert_record_set", "rrset", "api", "A", true, nil); err != nil {
			t.Fatalf("seed partial ambiguous hash evidence: %v", err)
		}

		through064 := copyPostgresMigrationsThrough(t, migrationsDir, 64)
		if _, err := Up(ctx, db, through064); err == nil || !strings.Contains(err.Error(), providerMutationAmbiguousPartialEvidencePreflight) {
			t.Fatalf("migration 064 error = %v, want %q", err, providerMutationAmbiguousPartialEvidencePreflight)
		}
	})

	t.Run("allows_complete_and_absent_ambiguous_evidence_and_guards_future_partial", func(t *testing.T) {
		db := openIsolatedPostgresMigrationDB(t, ctx, databaseURL)
		defer db.Close()

		through063 := copyPostgresMigrationsThrough(t, migrationsDir, 63)
		if _, err := Up(ctx, db, through063); err != nil {
			t.Fatalf("apply migrations through 063: %v", err)
		}
		serial := int64(8)
		zeroSerial := int64(0)
		if err := finishProviderMutationAttemptAmbiguous(t, ctx, db, "migration-064-absent.internal.", "upsert_record_set", "rrset", "api", "A", false, nil); err != nil {
			t.Fatalf("seed absent ambiguous evidence: %v", err)
		}
		if err := finishProviderMutationAttemptAmbiguous(t, ctx, db, "migration-064-complete.internal.", "upsert_record_set", "rrset", "api", "A", true, &serial); err != nil {
			t.Fatalf("seed complete ambiguous evidence: %v", err)
		}
		if err := finishProviderMutationAttemptAmbiguous(t, ctx, db, "migration-064-delete.internal.", "delete_zone", "zone", "", "", true, &zeroSerial); err != nil {
			t.Fatalf("seed delete-zone ambiguous absence evidence: %v", err)
		}

		through064 := copyPostgresMigrationsThrough(t, migrationsDir, 64)
		if _, err := Up(ctx, db, through064); err != nil {
			t.Fatalf("apply migration 064 with allowed historical rows: %v", err)
		}

		if err := finishProviderMutationAttemptAmbiguous(t, ctx, db, "migration-064-future-hash.internal.", "upsert_record_set", "rrset", "api", "A", true, nil); err == nil {
			t.Fatal("migration 064 constraint accepted future ambiguous hash without serial")
		} else if !strings.Contains(err.Error(), "zone_provider_mutation_attempts_ambiguous_observed_evidence_check") {
			t.Fatalf("future partial ambiguous evidence error = %v, want ambiguous evidence check", err)
		}
		if err := finishProviderMutationAttemptAmbiguous(t, ctx, db, "migration-064-future-serial.internal.", "upsert_record_set", "rrset", "api", "A", false, &serial); err == nil {
			t.Fatal("migration 064 constraint accepted future ambiguous serial without hash")
		} else if !strings.Contains(err.Error(), "zone_provider_mutation_attempts_ambiguous_observed_evidence_check") {
			t.Fatalf("future serial-only ambiguous evidence error = %v, want ambiguous evidence check", err)
		}
	})
}

func openIsolatedPostgresMigrationDB(t *testing.T, ctx context.Context, databaseURL string) *sql.DB {
	t.Helper()

	schema := fmt.Sprintf("migration_063_%d", time.Now().UnixNano())
	adminDB, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatalf("open admin postgres: %v", err)
	}
	if _, err := adminDB.ExecContext(ctx, `CREATE SCHEMA `+quotePostgresIdentifier(schema)); err != nil {
		_ = adminDB.Close()
		t.Fatalf("create schema %s: %v", schema, err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, _ = adminDB.ExecContext(cleanupCtx, `DROP SCHEMA IF EXISTS `+quotePostgresIdentifier(schema)+` CASCADE`)
		_ = adminDB.Close()
	})

	db, err := sql.Open("pgx", postgresURLWithSearchPath(t, databaseURL, schema))
	if err != nil {
		t.Fatalf("open isolated postgres: %v", err)
	}
	db.SetMaxOpenConns(2)
	db.SetMaxIdleConns(2)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		t.Fatalf("ping isolated postgres: %v", err)
	}
	return db
}

func postgresURLWithSearchPath(t *testing.T, databaseURL, schema string) string {
	t.Helper()

	parsed, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatalf("parse postgres URL: %v", err)
	}
	query := parsed.Query()
	query.Set("options", "-c search_path="+schema+",public")
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

func quotePostgresIdentifier(identifier string) string {
	return `"` + strings.ReplaceAll(identifier, `"`, `""`) + `"`
}

func copyPostgresMigrationsThrough(t *testing.T, migrationsDir string, maxVersion int) string {
	t.Helper()

	entries, err := os.ReadDir(migrationsDir)
	if err != nil {
		t.Fatalf("read migrations dir: %v", err)
	}
	var names []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		version, err := strconv.Atoi(strings.SplitN(entry.Name(), "_", 2)[0])
		if err != nil {
			t.Fatalf("parse migration version %s: %v", entry.Name(), err)
		}
		if version <= maxVersion {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)

	targetDir := t.TempDir()
	for _, name := range names {
		content, err := os.ReadFile(filepath.Join(migrationsDir, name))
		if err != nil {
			t.Fatalf("read migration %s: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(targetDir, name), content, 0o600); err != nil {
			t.Fatalf("write migration %s: %v", name, err)
		}
	}
	return targetDir
}

func seedProviderMutationAttempt(t *testing.T, ctx context.Context, db *sql.DB, zoneName, operation, scope, recordName, recordType string, observedSerial int64) {
	t.Helper()

	if err := finishProviderMutationAttemptWithSerial(t, ctx, db, zoneName, operation, scope, recordName, recordType, observedSerial); err != nil {
		t.Fatalf("seed provider mutation attempt %s/%s serial=%d: %v", zoneName, operation, observedSerial, err)
	}
}

func finishProviderMutationAttemptAmbiguous(t *testing.T, ctx context.Context, db *sql.DB, zoneName, operation, scope, recordName, recordType string, includeHash bool, observedSerial *int64) error {
	t.Helper()

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var zoneID string
	if err := tx.QueryRowContext(ctx, `
		INSERT INTO zones (name, kind, status, default_ttl)
		VALUES ($1, 'primary', 'active', 300)
		RETURNING id`, zoneName).Scan(&zoneID); err != nil {
		return err
	}

	hashA := strings.Repeat("a", 64)
	hashB := strings.Repeat("b", 64)
	var attemptID string
	if err := tx.QueryRowContext(ctx, `
		INSERT INTO zone_provider_mutation_attempts (
			zone_id, zone_name, provider, actor_id, actor_type, operation, scope, record_name, record_type,
			manager_state_hash, manager_zone_metadata_hash, expected_state_hash, status
		) VALUES ($1, $2, 'powerdns', 'migration-064-test', 'test', $3, $4, NULLIF($5, ''), NULLIF($6, ''), $7, $8, $8, 'dispatching')
		RETURNING id`, zoneID, zoneName, operation, scope, recordName, recordType, hashA, hashB).Scan(&attemptID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO audit_events (
			event_type, actor_id, actor_type, action, object_type, object_id, after_value, result, error_code
		) VALUES (
			'zone.provider_mutation.finished', 'migration-064-test', 'test', 'provider_mutation.finished',
			'zone', $1, jsonb_build_object('attemptId', $2::text, 'status', 'ambiguous'), 'failure', 'TEST_OUTCOME_UNKNOWN'
		)`, zoneID, attemptID); err != nil {
		return err
	}
	var observedHash any
	if includeHash {
		observedHash = hashB
	}
	var serial any
	if observedSerial != nil {
		serial = *observedSerial
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE zone_provider_mutation_attempts
		SET observed_state_hash = $2,
		    observed_serial = $3,
		    error_code = 'TEST_OUTCOME_UNKNOWN',
		    status = 'ambiguous',
		    finished_at = now()
		WHERE id = $1`, attemptID, observedHash, serial); err != nil {
		return err
	}

	return tx.Commit()
}

func TestPostgresIntegrationHistories(t *testing.T) {
	databaseURL := os.Getenv("HEXDNS_POSTGRES_INTEGRATION_URL")
	if databaseURL == "" {
		t.Skip("HEXDNS_POSTGRES_INTEGRATION_URL is not set")
	}
	root := filepath.Join("..", "..", "migrations")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	for _, history := range []string{"fresh", "resolver095", "projection095"} {
		t.Run(history, func(t *testing.T) {
			db := openIsolatedPostgresMigrationDB(t, ctx, databaseURL)
			defer db.Close()
			if history != "fresh" {
				version := 95
				if history == "projection095" {
					version = 94
				}
				prior := copyPostgresMigrationsThrough(t, root, version)
				if history == "projection095" {
					// The imported projection migration was renumbered, not rewritten.
					sql, err := os.ReadFile(filepath.Join(root, "096_secure_transmission_coherent_projection.sql"))
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(prior, "095_secure_transmission_coherent_projection.sql"), sql, 0600); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := Up(ctx, db, prior); err != nil {
					t.Fatal(err)
				}
				if _, err := db.ExecContext(ctx, "UPDATE integration_source_generations SET source_generation = 37 WHERE source = 'hexdns'"); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := Up(ctx, db, root); err != nil {
				t.Fatal(err)
			}
			if applied, err := Up(ctx, db, root); err != nil || len(applied) != 0 {
				t.Fatalf("repeat migration applied %d files: %v", len(applied), err)
			}
			var generation int64
			var complete bool
			err := db.QueryRowContext(ctx, `SELECT source_generation,
				to_regclass('resolver_cache_invalidation_events') IS NOT NULL AND
				to_regclass('integration_application_record_tombstones') IS NOT NULL
				FROM integration_source_generations WHERE source = 'hexdns'`).Scan(&generation, &complete)
			if err != nil || !complete || (history != "fresh" && generation != 37) {
				t.Fatalf("missing projection or changed generation: %d %v %v", generation, complete, err)
			}
			if history != "fresh" {
				if _, err := db.ExecContext(ctx, "UPDATE integration_source_generations SET source_generation = 36 WHERE source = 'hexdns'"); err == nil || !strings.Contains(err.Error(), "cannot decrease") {
					t.Fatalf("missing generation rollback protection: %v", err)
				}
			}
		})
	}
}

func finishProviderMutationAttemptWithSerial(t *testing.T, ctx context.Context, db *sql.DB, zoneName, operation, scope, recordName, recordType string, observedSerial int64) error {
	t.Helper()

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var zoneID string
	if err := tx.QueryRowContext(ctx, `
		INSERT INTO zones (name, kind, status, default_ttl)
		VALUES ($1, 'primary', 'active', 300)
		RETURNING id`, zoneName).Scan(&zoneID); err != nil {
		return err
	}

	hashA := strings.Repeat("a", 64)
	hashB := strings.Repeat("b", 64)
	var attemptID string
	if err := tx.QueryRowContext(ctx, `
		INSERT INTO zone_provider_mutation_attempts (
			zone_id, zone_name, provider, actor_id, actor_type, operation, scope, record_name, record_type,
			manager_state_hash, manager_zone_metadata_hash, expected_state_hash, status
		) VALUES ($1, $2, 'powerdns', 'migration-063-test', 'test', $3, $4, NULLIF($5, ''), NULLIF($6, ''), $7, $8, $8, 'dispatching')
		RETURNING id`, zoneID, zoneName, operation, scope, recordName, recordType, hashA, hashB).Scan(&attemptID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO audit_events (
			event_type, actor_id, actor_type, action, object_type, object_id, after_value, result
		) VALUES (
			'zone.provider_mutation.finished', 'migration-063-test', 'test', 'provider_mutation.finished',
			'zone', $1, jsonb_build_object('attemptId', $2::text, 'status', 'succeeded'), 'success'
		)`, zoneID, attemptID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE zone_provider_mutation_attempts
		SET observed_state_hash = expected_state_hash,
		    observed_serial = $2,
		    status = 'succeeded',
		    finished_at = now()
		WHERE id = $1`, attemptID, observedSerial); err != nil {
		return err
	}

	return tx.Commit()
}
