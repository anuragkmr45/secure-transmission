package apply

import (
	"os"
	"path/filepath"
	"testing"

	"hexdns.local/agent/internal/renderer"
)

func TestValidateStagedPasses(t *testing.T) {
	dir := t.TempDir()
	if _, err := renderer.WriteStaged(dir, renderer.RenderInput{NodeID: "node-1", ConfigVersion: "v1", Roles: []string{"resolver"}}); err != nil {
		t.Fatalf("WriteStaged returned error: %v", err)
	}
	result := ValidateStaged(dir, "v1", []string{"resolver"}, true)
	if result.Status != "passed" {
		t.Fatalf("expected validation pass, got %#v", result)
	}
}

func TestValidateStagedManifestMissingFails(t *testing.T) {
	result := ValidateStaged(t.TempDir(), "missing", []string{"resolver"}, true)
	if result.Status != "failed" {
		t.Fatalf("expected validation failure, got %#v", result)
	}
}

func TestValidateStagedChecksumMismatchFails(t *testing.T) {
	dir := t.TempDir()
	if _, err := renderer.WriteStaged(dir, renderer.RenderInput{NodeID: "node-1", ConfigVersion: "v1", Roles: []string{"resolver"}}); err != nil {
		t.Fatalf("WriteStaged returned error: %v", err)
	}
	path := filepath.Join(dir, "staged", "v1", "unbound", "unbound.conf")
	if err := os.WriteFile(path, []byte("tampered\n"), 0o600); err != nil {
		t.Fatalf("tamper file: %v", err)
	}
	result := ValidateStaged(dir, "v1", []string{"resolver"}, true)
	if result.Status != "failed" {
		t.Fatalf("expected checksum failure, got %#v", result)
	}
}

func TestValidateStagedRoleFileMissingFails(t *testing.T) {
	dir := t.TempDir()
	if _, err := renderer.WriteStaged(dir, renderer.RenderInput{NodeID: "node-1", ConfigVersion: "v1", Roles: []string{"resolver"}}); err != nil {
		t.Fatalf("WriteStaged returned error: %v", err)
	}
	result := ValidateStaged(dir, "v1", []string{"edge"}, true)
	if result.Status != "failed" {
		t.Fatalf("expected missing role file failure, got %#v", result)
	}
}
