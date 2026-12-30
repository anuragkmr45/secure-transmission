package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/migrate"
	"hexdns.local/manager-api/internal/models"
)

func TestPostgresResolverCacheInvalidationContract(t *testing.T) {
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
	st, err := OpenPostgres(ctx, databaseURL)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	defer st.Close()
	if _, err := migrate.Up(ctx, st.DB(), migrationsDir); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	suffix := time.Now().UTC().Format("20060102150405000000000")
	zone, err := st.CreateZone(ctx, ZoneCreate{
		Name: "resolver-cache-" + suffix + ".internal.", Type: models.ZoneTypePrimary,
		Status: models.ZoneStatusActive, DefaultTTL: 300, Owner: "resolver-cache-integration",
	}, resolverCachePostgresAudit("zone.create"))
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	tokenHash := strings.Repeat("1", 64)
	if _, err := st.CreateNodeEnrollmentToken(ctx, NodeEnrollmentTokenCreate{
		TokenHash: tokenHash, TokenPrefix: "resolver-cache-test", AllowedRoles: []models.NodeRole{models.NodeRoleResolver},
		AllowedSite: "integration", CreatedBy: "integration-test",
	}, resolverCachePostgresAudit("node.enrollment_token.create")); err != nil {
		t.Fatalf("CreateNodeEnrollmentToken: %v", err)
	}
	node, _, err := st.EnrollNode(ctx, NodeEnroll{
		TokenHash: tokenHash, CredentialHash: strings.Repeat("2", 64), CredentialPrefix: "resolver-cache-credential",
		Hostname: "resolver-cache-" + suffix, Site: "integration", Roles: []models.NodeRole{models.NodeRoleResolver},
		Capabilities: []string{ResolverCacheInvalidationCapability}, AgentVersion: "integration-test",
	}, resolverCachePostgresAudit("node.enroll"))
	if err != nil {
		t.Fatalf("EnrollNode: %v", err)
	}

	expectedHash := strings.Repeat("a", 64)
	created, err := st.CreateResolverCacheInvalidation(ctx, ResolverCacheInvalidationCreate{
		ZoneID: zone.ID, ZoneName: zone.Name, Scope: ResolverCacheInvalidationScopeRRSet,
		Action: ResolverCacheInvalidationFlushType, OwnerName: "www", RecordType: "A",
		ExpectedStateHash: expectedHash, ExpectedSOASerial: 42, SourceDeliveryID: "resolver-cache-delivery-" + suffix,
	}, resolverCachePostgresAudit("resolver_cache.invalidation.created"))
	if err != nil || created.AggregateState != ResolverCacheInvalidationPending || created.TargetCount != 1 {
		t.Fatalf("CreateResolverCacheInvalidation = %#v, error %v", created, err)
	}
	replayed, err := st.CreateResolverCacheInvalidation(ctx, ResolverCacheInvalidationCreate{
		ZoneID: zone.ID, ZoneName: zone.Name, Scope: ResolverCacheInvalidationScopeRRSet,
		Action: ResolverCacheInvalidationFlushType, OwnerName: "www", RecordType: "A",
		ExpectedStateHash: expectedHash, ExpectedSOASerial: 42, SourceDeliveryID: "resolver-cache-delivery-" + suffix,
	}, resolverCachePostgresAudit("resolver_cache.invalidation.replayed"))
	if err != nil || replayed.ID != created.ID {
		t.Fatalf("idempotent create = %#v, error %v", replayed, err)
	}

	now := time.Now().UTC()
	claim, err := st.ClaimResolverCacheInvalidation(ctx, node.ID, now, 30*time.Second, resolverCachePostgresAudit("resolver_cache.invalidation.claimed"))
	if err != nil || claim.Event.ExpectedStateHash != expectedHash || claim.ClaimToken == "" {
		t.Fatalf("ClaimResolverCacheInvalidation = %#v, error %v", claim, err)
	}
	resultInput := ResolverCacheInvalidationResult{
		ClaimToken: claim.ClaimToken, Status: "succeeded", ObservedStateHash: expectedHash,
		ObservedSOASerial: 42, RCode: "NOERROR",
	}
	result, err := st.RecordResolverCacheInvalidationResult(ctx, node.ID, claim.TaskID, resultInput, now.Add(time.Second), resolverCachePostgresAudit("resolver_cache.invalidation.result"))
	if err != nil || result.Status != ResolverCacheInvalidationTaskSucceeded {
		t.Fatalf("RecordResolverCacheInvalidationResult = %#v, error %v", result, err)
	}
	replayResult, err := st.RecordResolverCacheInvalidationResult(ctx, node.ID, claim.TaskID, resultInput, now.Add(2*time.Second), resolverCachePostgresAudit("resolver_cache.invalidation.result_replay"))
	if err != nil || replayResult.Status != ResolverCacheInvalidationTaskSucceeded {
		t.Fatalf("result replay = %#v, error %v", replayResult, err)
	}
	items, err := st.ListZoneResolverCacheInvalidations(ctx, zone.ID, 10)
	if err != nil || len(items) != 1 || items[0].AggregateState != ResolverCacheInvalidationConverged || items[0].SucceededCount != 1 {
		t.Fatalf("ListZoneResolverCacheInvalidations = %#v, error %v", items, err)
	}
}

func resolverCachePostgresAudit(action string) audit.Event {
	return audit.Event{EventType: "resolver_cache_integration", Action: action, ObjectType: "zone", Result: "success"}
}
