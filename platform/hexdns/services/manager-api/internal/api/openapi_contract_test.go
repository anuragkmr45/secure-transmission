package api

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFrontendContractArtifacts(t *testing.T) {
	versionBytes, err := os.ReadFile("../../../../VERSION")
	if err != nil {
		t.Fatalf("read VERSION: %v", err)
	}
	version := strings.TrimSpace(string(versionBytes))
	openapi, err := os.ReadFile("../../openapi/openapi.yaml")
	if err != nil {
		t.Fatalf("read OpenAPI: %v", err)
	}
	openapiText := string(openapi)
	for _, needle := range []string{
		"version: " + version,
		"/api/v1/auth/login:",
		"/api/v1/auth/me:",
		"/api/v1/ops/status:",
		"/api/v1/zones:",
		"/api/v1/change-requests:",
		"/api/v1/nodes:",
		"/api/v1/topology:",
		"/api/v1/topology/replication-status:",
		"/api/v1/topology/observed-state:",
		"/api/v1/zones/{id}/observed-state/history:",
		"/api/v1/topology/tsig-keys/custody-status:",
		"/api/v1/backups:",
		"/api/v1/support-bundles:",
		"/api/v1/audit/integrity/status:",
		"/api/v1/security/compliance/summary:",
		"/api/v1/ops/metrics-summary:",
		"/api/v1/ops/dns/query-volume:",
		"/api/v1/ops/dns/response-codes:",
		"/api/v1/ops/dns/cache:",
		"/api/v1/ops/dns/data-quality:",
		"/api/v1/zones/{id}/dnssec:",
		"/api/v1/secure-dns/status:",
		"/api/v1/integrations/acme-dns01/present:",
	} {
		if !strings.Contains(openapiText, needle) {
			t.Fatalf("OpenAPI missing frontend contract marker %q", needle)
		}
	}

	fixtureDir := "../../../../docs/release/api-fixtures"
	requiredFixtures := []string{
		"manifest.json",
		"auth-login.json",
		"auth-me.json",
		"ops-status.json",
		"zones-list.json",
		"records-list.json",
		"workflows-list.json",
		"nodes-list.json",
		"topology-summary.json",
		"replication-status.json",
		"tsig-custody-status.json",
		"backups-list.json",
		"support-bundles-list.json",
		"audit-integrity-status.json",
		"security-compliance-summary.json",
		"observability-metrics-summary.json",
		"dnssec-status.json",
		"secure-dns-status.json",
	}
	for _, name := range requiredFixtures {
		body, err := os.ReadFile(filepath.Join(fixtureDir, name))
		if err != nil {
			t.Fatalf("read fixture %s: %v", name, err)
		}
		if containsForbiddenContractSecret(string(body)) {
			t.Fatalf("fixture %s contains forbidden secret marker", name)
		}
		var parsed map[string]any
		if err := json.Unmarshal(body, &parsed); err != nil {
			t.Fatalf("fixture %s is not valid JSON: %v", name, err)
		}
		if name != "manifest.json" {
			for _, key := range []string{"data", "meta", "errors"} {
				if _, ok := parsed[key]; !ok {
					t.Fatalf("fixture %s missing envelope key %q", name, key)
				}
			}
		}
	}
}

func containsForbiddenContractSecret(text string) bool {
	for _, marker := range []string{
		"BEGIN PRIVATE KEY",
		"BEGIN RSA PRIVATE KEY",
		"BEGIN EC PRIVATE KEY",
		"hexdns_tok_",
		"hexdns_node_",
		"hexdns_enroll_",
		"hexdns-lab-admin-change-me",
		"lab-api-key",
		"pdns-lab-only",
		"hexdns-lab-only",
		"tsig-secret",
		"node_credential",
		"enrollment_token",
	} {
		if strings.Contains(strings.ToLower(text), strings.ToLower(marker)) {
			return true
		}
	}
	return false
}
