package store

import (
	"context"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/models"
)

func TestSeedPurgeExpiredSupportBundles(t *testing.T) {
	now := time.Now().UTC()
	store := &SeedStore{
		supportBundles: []models.SupportBundle{
			{ID: "expired", BundleNumber: "SUP-EXPIRED", ExpiresAt: now.Add(-time.Minute).Format(time.RFC3339Nano)},
			{ID: "active", BundleNumber: "SUP-ACTIVE", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339Nano)},
		},
	}
	purged, err := store.PurgeExpiredSupportBundles(context.Background(), now)
	if err != nil {
		t.Fatalf("purge support bundles: %v", err)
	}
	if purged != 1 {
		t.Fatalf("purged=%d, want 1", purged)
	}
	if len(store.supportBundles) != 1 || store.supportBundles[0].BundleNumber != "SUP-ACTIVE" {
		t.Fatalf("expired bundle was not removed: %#v", store.supportBundles)
	}
}

func TestSeedPurgeExpiredSupportBundlesSkipsMalformedExpiration(t *testing.T) {
	now := time.Now().UTC()
	store := &SeedStore{
		supportBundles: []models.SupportBundle{
			{ID: "expired", BundleNumber: "SUP-EXPIRED", ExpiresAt: now.Add(-time.Minute).Format(time.RFC3339Nano)},
			{ID: "malformed", BundleNumber: "SUP-MALFORMED", ExpiresAt: "not-a-timestamp"},
		},
	}
	purged, err := store.PurgeExpiredSupportBundles(context.Background(), now)
	if err != nil {
		t.Fatalf("purge support bundles: %v", err)
	}
	if purged != 1 {
		t.Fatalf("purged=%d, want 1", purged)
	}
	if len(store.supportBundles) != 1 || store.supportBundles[0].BundleNumber != "SUP-MALFORMED" {
		t.Fatalf("malformed expiration was not preserved: %#v", store.supportBundles)
	}
}
