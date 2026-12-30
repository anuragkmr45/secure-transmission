package store

import (
	"context"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/models"
)

func TestSeedNodeCredentialRejectsNonCanonicalExpiry(t *testing.T) {
	now := time.Now().UTC()
	store := &SeedStore{
		nodes: []models.Node{
			{ID: "node-empty", Hostname: "empty", Status: models.NodeStatusHealthy},
			{ID: "node-valid", Hostname: "valid", Status: models.NodeStatusHealthy},
			{ID: "node-offset", Hostname: "offset", Status: models.NodeStatusHealthy},
			{ID: "node-padded", Hostname: "padded", Status: models.NodeStatusHealthy},
			{ID: "node-malformed", Hostname: "malformed", Status: models.NodeStatusHealthy},
		},
		nodeCredentials: []NodeCredential{
			{ID: "cred-empty", NodeID: "node-empty", TokenHash: "hash-empty"},
			{ID: "cred-valid", NodeID: "node-valid", TokenHash: "hash-valid", ExpiresAt: now.Add(time.Minute).Format(time.RFC3339Nano)},
			{ID: "cred-offset", NodeID: "node-offset", TokenHash: "hash-offset", ExpiresAt: now.Add(time.Minute).In(time.FixedZone("offset", 5*60*60+30*60)).Format(time.RFC3339Nano)},
			{ID: "cred-padded", NodeID: "node-padded", TokenHash: "hash-padded", ExpiresAt: now.Add(time.Minute).Truncate(time.Second).Format("2006-01-02T15:04:05.000Z")},
			{ID: "cred-malformed", NodeID: "node-malformed", TokenHash: "hash-malformed", ExpiresAt: "not-a-time"},
		},
	}
	for _, test := range []struct {
		hash string
		node string
	}{
		{hash: "hash-empty", node: "node-empty"},
		{hash: "hash-valid", node: "node-valid"},
	} {
		credential, err := store.GetNodeCredentialByHash(context.Background(), test.hash)
		if err != nil || credential.NodeID != test.node {
			t.Fatalf("valid credential %q node=%q err=%v, want %q", test.hash, credential.NodeID, err, test.node)
		}
	}
	for _, hash := range []string{"hash-offset", "hash-padded", "hash-malformed"} {
		if _, err := store.GetNodeCredentialByHash(context.Background(), hash); err != ErrNotFound {
			t.Fatalf("non-canonical credential %q error=%v, want ErrNotFound", hash, err)
		}
	}
}
