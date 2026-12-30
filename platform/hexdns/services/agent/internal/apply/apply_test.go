package apply

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hexdns.local/agent/internal/renderer"
)

func TestPromoteDryRunDoesNotCreateActiveConfig(t *testing.T) {
	dir := t.TempDir()
	if _, err := renderer.WriteStaged(dir, renderer.RenderInput{NodeID: "node-1", ConfigVersion: "v1", Roles: []string{"resolver"}}); err != nil {
		t.Fatalf("WriteStaged returned error: %v", err)
	}
	result, err := Promote(dir, "v1", false)
	if err != nil {
		t.Fatalf("Promote returned error: %v", err)
	}
	if result.Status != "dry_run" || !result.DryRun {
		t.Fatalf("unexpected dry-run result: %#v", result)
	}
	if _, err := os.Stat(filepath.Join(dir, "active")); !os.IsNotExist(err) {
		t.Fatalf("dry-run should not create active config")
	}
}

func TestPromoteAndRollback(t *testing.T) {
	dir := t.TempDir()
	if _, err := renderer.WriteStaged(dir, renderer.RenderInput{NodeID: "node-1", ConfigVersion: "v1", Roles: []string{"resolver"}}); err != nil {
		t.Fatalf("WriteStaged v1 returned error: %v", err)
	}
	if result, err := Promote(dir, "v1", true); err != nil || result.Status != "succeeded" {
		t.Fatalf("Promote v1 = %#v, %v", result, err)
	}
	if _, err := renderer.WriteStaged(dir, renderer.RenderInput{NodeID: "node-1", ConfigVersion: "v2", Roles: []string{"edge"}}); err != nil {
		t.Fatalf("WriteStaged v2 returned error: %v", err)
	}
	if result, err := Promote(dir, "v2", true); err != nil || result.Status != "succeeded" {
		t.Fatalf("Promote v2 = %#v, %v", result, err)
	}
	result, err := Rollback(dir)
	if err != nil {
		t.Fatalf("Rollback returned error: %v", err)
	}
	if result.ConfigVersion != "v1" || result.Status != "succeeded" {
		t.Fatalf("unexpected rollback result: %#v", result)
	}
	data, err := os.ReadFile(filepath.Join(dir, "last-known-good"))
	if err != nil {
		t.Fatalf("read last-known-good: %v", err)
	}
	if string(data) != "v1\n" {
		t.Fatalf("unexpected last-known-good marker: %q", string(data))
	}
	activeVersion, err := ActiveConfigVersion(dir)
	if err != nil {
		t.Fatalf("ActiveConfigVersion returned error: %v", err)
	}
	lastKnownGoodVersion, err := LastKnownGoodVersion(dir)
	if err != nil {
		t.Fatalf("LastKnownGoodVersion returned error: %v", err)
	}
	if activeVersion != "v1" || lastKnownGoodVersion != "v1" {
		t.Fatalf("disk versions = active %q, LKG %q; want v1/v1", activeVersion, lastKnownGoodVersion)
	}
}

func TestDiskVersionsAreEmptyBeforeFirstPromotion(t *testing.T) {
	dir := t.TempDir()
	activeVersion, err := ActiveConfigVersion(dir)
	if err != nil {
		t.Fatalf("ActiveConfigVersion returned error: %v", err)
	}
	lastKnownGoodVersion, err := LastKnownGoodVersion(dir)
	if err != nil {
		t.Fatalf("LastKnownGoodVersion returned error: %v", err)
	}
	if activeVersion != "" || lastKnownGoodVersion != "" {
		t.Fatalf("disk versions = active %q, LKG %q; want empty", activeVersion, lastKnownGoodVersion)
	}
}

func TestPromoteRejectsUnsafeConfigVersionBeforeFilesystemAccess(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside")
	if _, err := Promote(dir, "../outside", true); err == nil {
		t.Fatal("Promote accepted a config version that escapes the staged directory")
	}
	if _, err := os.Stat(outside); !os.IsNotExist(err) {
		t.Fatalf("unsafe config version touched an outside path: %v", err)
	}
}

func TestPromoteRejectsAmbiguousManifestFields(t *testing.T) {
	tests := []struct {
		name string
		edit func(string) string
	}{
		{
			name: "case-variant config version",
			edit: func(data string) string {
				return strings.Replace(data, `"configVersion": "v1"`, `"ConfigVersion": "attacker", "configVersion": "v1"`, 1)
			},
		},
		{
			name: "case-variant file path",
			edit: func(data string) string {
				return strings.Replace(data, `"path": "unbound/unbound.conf"`, `"Path": "../outside", "path": "unbound/unbound.conf"`, 1)
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			if _, err := renderer.WriteStaged(dir, renderer.RenderInput{NodeID: "node-1", ConfigVersion: "v1", Roles: []string{"resolver"}}); err != nil {
				t.Fatalf("WriteStaged returned error: %v", err)
			}
			manifestPath := filepath.Join(dir, "staged", "v1", "manifest.json")
			data, err := os.ReadFile(manifestPath)
			if err != nil {
				t.Fatalf("read manifest: %v", err)
			}
			tampered := test.edit(string(data))
			if tampered == string(data) {
				t.Fatalf("test did not tamper manifest: %s", test.name)
			}
			if err := os.WriteFile(manifestPath, []byte(tampered), 0o600); err != nil {
				t.Fatalf("write tampered manifest: %v", err)
			}
			if _, err := Promote(dir, "v1", true); err == nil {
				t.Fatal("Promote accepted ambiguous manifest fields")
			}
			if _, err := os.Stat(filepath.Join(dir, "active")); !os.IsNotExist(err) {
				t.Fatalf("failed promotion created active configuration: %v", err)
			}
		})
	}
}

func TestPromoteRejectsSymlinkedStagedConfigTree(t *testing.T) {
	dir := t.TempDir()
	if _, err := renderer.WriteStaged(dir, renderer.RenderInput{NodeID: "node-1", ConfigVersion: "v1", Roles: []string{"resolver"}}); err != nil {
		t.Fatalf("WriteStaged returned error: %v", err)
	}
	stage := filepath.Join(dir, "staged", "v1")
	outside := filepath.Join(t.TempDir(), "outside-config")
	if err := os.WriteFile(outside, []byte("must-not-read"), 0o600); err != nil {
		t.Fatalf("write outside config: %v", err)
	}
	configPath := filepath.Join(stage, "unbound", "unbound.conf")
	if err := os.Remove(configPath); err != nil {
		t.Fatalf("remove staged config: %v", err)
	}
	if err := os.Symlink(outside, configPath); err != nil {
		t.Fatalf("create staged config symlink: %v", err)
	}
	if _, err := Promote(dir, "v1", true); err == nil {
		t.Fatal("Promote followed a symlink in the staged configuration tree")
	}
	if _, err := os.Stat(filepath.Join(dir, "active")); !os.IsNotExist(err) {
		t.Fatalf("failed promotion created active configuration: %v", err)
	}
}

func TestPromoteRestoresPreviousActiveConfigAfterCopyFailure(t *testing.T) {
	dir := t.TempDir()
	if _, err := renderer.WriteStaged(dir, renderer.RenderInput{NodeID: "node-1", ConfigVersion: "v1", Roles: []string{"resolver"}}); err != nil {
		t.Fatalf("WriteStaged v1 returned error: %v", err)
	}
	if result, err := Promote(dir, "v1", true); err != nil || result.Status != "succeeded" {
		t.Fatalf("Promote v1 = %#v, %v", result, err)
	}
	if _, err := renderer.WriteStaged(dir, renderer.RenderInput{NodeID: "node-1", ConfigVersion: "v2", Roles: []string{"resolver"}}); err != nil {
		t.Fatalf("WriteStaged v2 returned error: %v", err)
	}
	stage := filepath.Join(dir, "staged", "v2", "unbound", "unbound.conf")
	outside := filepath.Join(t.TempDir(), "outside-config")
	if err := os.WriteFile(outside, []byte("must-not-read"), 0o600); err != nil {
		t.Fatalf("write outside config: %v", err)
	}
	if err := os.Remove(stage); err != nil {
		t.Fatalf("remove v2 config: %v", err)
	}
	if err := os.Symlink(outside, stage); err != nil {
		t.Fatalf("create v2 config symlink: %v", err)
	}
	if _, err := Promote(dir, "v2", true); err == nil {
		t.Fatal("Promote accepted a symlinked v2 configuration")
	}
	version, err := ActiveConfigVersion(dir)
	if err != nil {
		t.Fatalf("ActiveConfigVersion after failed promotion: %v", err)
	}
	if version != "v1" {
		t.Fatalf("active version after failed promotion = %q, want v1", version)
	}
	if _, err := os.Stat(filepath.Join(dir, ".activation-v2")); !os.IsNotExist(err) {
		t.Fatalf("temporary activation tree remained after failed promotion: %v", err)
	}
}

func TestPromoteRemovesTemporaryActivationTreeAfterSuccess(t *testing.T) {
	dir := t.TempDir()
	if _, err := renderer.WriteStaged(dir, renderer.RenderInput{NodeID: "node-1", ConfigVersion: "v1", Roles: []string{"resolver"}}); err != nil {
		t.Fatalf("WriteStaged returned error: %v", err)
	}
	if result, err := Promote(dir, "v1", true); err != nil || result.Status != "succeeded" {
		t.Fatalf("Promote = %#v, %v", result, err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".activation-v1")); !os.IsNotExist(err) {
		t.Fatalf("temporary activation tree remained after successful promotion: %v", err)
	}
}

func TestSyncManagedTreeRejectsSymlinkedEntries(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(target, []byte("must-not-follow"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "escaped")); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	if err := syncManagedTree(dir); err == nil {
		t.Fatal("syncManagedTree followed a symlink")
	}
}

func TestPromoteRejectsSymlinkedApplyRoot(t *testing.T) {
	parent := t.TempDir()
	outside := t.TempDir()
	root := filepath.Join(parent, "agent-state")
	if err := os.Symlink(outside, root); err != nil {
		t.Fatalf("create apply root symlink: %v", err)
	}
	if _, err := Promote(root, "v1", true); err == nil {
		t.Fatal("Promote followed a symlinked apply root")
	}
	if _, err := os.Stat(filepath.Join(outside, "active")); !os.IsNotExist(err) {
		t.Fatalf("Promote wrote through apply root symlink: %v", err)
	}
}
