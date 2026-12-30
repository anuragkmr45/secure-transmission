package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestVersionCommandUsesInjectedBuildIdentity(t *testing.T) {
	const version = "9.8.7-test.1"
	binary := buildVersionedManager(t, version, true)

	stdout, stderr, err := runManagerVersion(t, binary, "")
	if err != nil {
		t.Fatalf("version command failed: %v stderr=%s", err, stderr)
	}
	if got := strings.TrimSpace(stdout); got != version {
		t.Fatalf("version output=%q, want %q", got, version)
	}

	stdout, stderr, err = runManagerVersion(t, binary, version)
	if err != nil || strings.TrimSpace(stdout) != version {
		t.Fatalf("matching override failed: err=%v stdout=%q stderr=%q", err, stdout, stderr)
	}

	_, _, err = runManagerVersion(t, binary, "9.8.7-other")
	if err == nil {
		t.Fatal("conflicting runtime version override unexpectedly succeeded")
	}
}

func TestVersionCommandRejectsMalformedInjectedIdentity(t *testing.T) {
	for _, version := range []string{"", "v9.8.7-test.1", "9.8", "9.8.7-01", "9.8.7+local"} {
		binary := buildVersionedManager(t, version, true)
		if _, _, err := runManagerVersion(t, binary, ""); err == nil {
			t.Errorf("malformed injected identity %q unexpectedly succeeded", version)
		}
	}
}

func TestDirectBuildReportsDevelopmentIdentity(t *testing.T) {
	binary := buildVersionedManager(t, "", false)
	stdout, stderr, err := runManagerVersion(t, binary, "")
	if err != nil {
		t.Fatalf("development version command failed: %v stderr=%s", err, stderr)
	}
	if got := strings.TrimSpace(stdout); got != "development" {
		t.Fatalf("direct-build version output=%q, want development", got)
	}
}

func buildVersionedManager(t *testing.T, version string, inject bool) string {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "hexdns-manager")
	args := []string{"build", "-trimpath", "-o", binary}
	if inject {
		args = append(args, "-ldflags", "-X main.buildVersion="+version)
	}
	args = append(args, ".")
	cmd := exec.Command("go", args...)
	cmd.Env = withoutEnv(os.Environ(), "HEXDNS_MANAGER_VERSION")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build Manager: %v\n%s", err, output)
	}
	return binary
}

func runManagerVersion(t *testing.T, binary, override string) (string, string, error) {
	t.Helper()
	cmd := exec.Command(binary, "version")
	cmd.Dir = t.TempDir()
	cmd.Env = withoutEnv(os.Environ(), "HEXDNS_MANAGER_VERSION")
	if override != "" {
		cmd.Env = append(cmd.Env, "HEXDNS_MANAGER_VERSION="+override)
	}
	var stdout strings.Builder
	var stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

func withoutEnv(environment []string, key string) []string {
	prefix := key + "="
	filtered := make([]string, 0, len(environment))
	for _, item := range environment {
		if !strings.HasPrefix(item, prefix) {
			filtered = append(filtered, item)
		}
	}
	return filtered
}
