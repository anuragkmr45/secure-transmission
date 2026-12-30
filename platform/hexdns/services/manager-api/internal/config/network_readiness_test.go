package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadNetworkBindAndTLSSettings(t *testing.T) {
	t.Setenv("HEXDNS_MANAGER_ADDR", "0.0.0.0:8080")
	t.Setenv("HEXDNS_TLS_ENABLED", "true")
	t.Setenv("HEXDNS_TLS_ADDR", "0.0.0.0:8443")
	t.Setenv("HEXDNS_TLS_CERT_FILE", "/etc/hexdns/tls/manager.crt")
	t.Setenv("HEXDNS_TLS_KEY_FILE", "/etc/hexdns/tls/manager.key")
	t.Setenv("HEXDNS_TLS_CLIENT_CA_FILE", "/etc/hexdns/tls/client-ca.crt")
	t.Setenv("HEXDNS_TLS_REQUIRE_CLIENT_CERT_FOR_AGENT", "true")

	cfg, err := Load("development")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ListenAddr != "0.0.0.0:8080" {
		t.Fatalf("ListenAddr=%q", cfg.ListenAddr)
	}
	if !cfg.TLSEnabled || cfg.TLSAddr != "0.0.0.0:8443" {
		t.Fatalf("TLS config not loaded: enabled=%v addr=%q", cfg.TLSEnabled, cfg.TLSAddr)
	}
	if cfg.TLSCertFile == "" || cfg.TLSKeyFile == "" || cfg.TLSClientCAFile == "" {
		t.Fatalf("TLS file config incomplete: %#v", cfg)
	}
	if !cfg.TLSRequireClientCertForAgent {
		t.Fatal("TLS client certificate requirement was not loaded")
	}
}

func TestLoadMetricsBindLocalOnlyDefaultAndOverride(t *testing.T) {
	cfg, err := Load("development")
	if err != nil {
		t.Fatalf("Load default metrics config: %v", err)
	}
	if !cfg.MetricsBindLocalOnly {
		t.Fatal("metrics endpoint should bind to local clients by default")
	}

	t.Setenv("HEXDNS_METRICS_BIND_LOCAL_ONLY", "false")
	cfg, err = Load("development")
	if err != nil {
		t.Fatalf("Load metrics override config: %v", err)
	}
	if cfg.MetricsBindLocalOnly {
		t.Fatal("metrics endpoint local-only binding override was not honored")
	}
}

func TestLoadMetricsBindLocalOnlyRejectsMalformedBoolean(t *testing.T) {
	for _, value := range []string{"FALSE", " false ", "\t", "0", "disable"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("HEXDNS_METRICS_BIND_LOCAL_ONLY", value)
			if _, err := Load("development"); err == nil {
				t.Fatal("Load accepted a malformed metrics local-only boolean")
			}
		})
	}
}

func TestLoadBoundsNodeCertificateRotationOverlap(t *testing.T) {
	for _, value := range []string{"0", "not-a-number", "1441"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("HEXDNS_NODE_CERT_ROTATION_OVERLAP_MINUTES", value)
			if _, err := Load("development"); err == nil {
				t.Fatal("Load accepted an unsafe node certificate overlap window")
			}
		})
	}
	t.Setenv("HEXDNS_NODE_CERT_ROTATION_OVERLAP_MINUTES", "30")
	cfg, err := Load("development")
	if err != nil {
		t.Fatalf("Load valid overlap: %v", err)
	}
	if cfg.NodeCertRotationOverlapMinutes != 30 {
		t.Fatalf("overlap minutes=%d, want 30", cfg.NodeCertRotationOverlapMinutes)
	}
}

func TestLoadBoundsNodeCertificateOverlapCleanupInterval(t *testing.T) {
	for _, value := range []string{"59", "not-a-number", "86401"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("HEXDNS_NODE_CERT_OVERLAP_CLEANUP_INTERVAL_SECONDS", value)
			if _, err := Load("development"); err == nil {
				t.Fatal("Load accepted an unsafe certificate-overlap cleanup interval")
			}
		})
	}
	t.Setenv("HEXDNS_NODE_CERT_OVERLAP_CLEANUP_INTERVAL_SECONDS", "120")
	cfg, err := Load("development")
	if err != nil {
		t.Fatalf("Load valid cleanup interval: %v", err)
	}
	if cfg.NodeCertOverlapCleanupIntervalSeconds != 120 {
		t.Fatalf("cleanup interval=%d, want 120", cfg.NodeCertOverlapCleanupIntervalSeconds)
	}
}

func TestLoadBoundsSupportBundleRetention(t *testing.T) {
	for _, value := range []string{"0", "not-a-number", "3651"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("HEXDNS_SUPPORT_BUNDLE_RETENTION_DAYS", value)
			if _, err := Load("development"); err == nil {
				t.Fatal("Load accepted an unsafe support bundle retention")
			}
		})
	}
	t.Setenv("HEXDNS_SUPPORT_BUNDLE_RETENTION_DAYS", "14")
	cfg, err := Load("development")
	if err != nil {
		t.Fatalf("Load valid support bundle retention: %v", err)
	}
	if cfg.SupportBundleRetentionDays != 14 {
		t.Fatalf("support bundle retention days=%d, want 14", cfg.SupportBundleRetentionDays)
	}
}

func TestLoadBoundsBackupCleanupInterval(t *testing.T) {
	for _, value := range []string{"59", "not-a-number", "86401"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("HEXDNS_BACKUP_CLEANUP_INTERVAL_SECONDS", value)
			if _, err := Load("development"); err == nil {
				t.Fatal("Load accepted an unsafe backup cleanup interval")
			}
		})
	}
	t.Setenv("HEXDNS_BACKUP_CLEANUP_INTERVAL_SECONDS", "120")
	cfg, err := Load("development")
	if err != nil {
		t.Fatalf("Load valid backup cleanup interval: %v", err)
	}
	if cfg.BackupCleanupIntervalSeconds != 120 {
		t.Fatalf("backup cleanup interval=%d, want 120", cfg.BackupCleanupIntervalSeconds)
	}
}

func TestLoadBoundsSupportBundleCleanupInterval(t *testing.T) {
	for _, value := range []string{"59", "not-a-number", "86401"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("HEXDNS_SUPPORT_BUNDLE_CLEANUP_INTERVAL_SECONDS", value)
			if _, err := Load("development"); err == nil {
				t.Fatal("Load accepted an unsafe support bundle cleanup interval")
			}
		})
	}
	t.Setenv("HEXDNS_SUPPORT_BUNDLE_CLEANUP_INTERVAL_SECONDS", "120")
	cfg, err := Load("development")
	if err != nil {
		t.Fatalf("Load valid support bundle cleanup interval: %v", err)
	}
	if cfg.SupportBundleCleanupIntervalSeconds != 120 {
		t.Fatalf("support bundle cleanup interval=%d, want 120", cfg.SupportBundleCleanupIntervalSeconds)
	}
}

func TestLoadBoundsNodeCredentialTTL(t *testing.T) {
	for _, value := range []string{"0", "not-a-number", "8761"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("HEXDNS_NODE_CREDENTIAL_TTL_HOURS", value)
			if _, err := Load("development"); err == nil {
				t.Fatal("Load accepted an unsafe node credential TTL")
			}
		})
	}
	t.Setenv("HEXDNS_NODE_CREDENTIAL_TTL_HOURS", "720")
	cfg, err := Load("development")
	if err != nil {
		t.Fatalf("Load valid node credential TTL: %v", err)
	}
	if cfg.NodeCredentialTTLHours != 720 {
		t.Fatalf("node credential TTL hours=%d, want 720", cfg.NodeCredentialTTLHours)
	}
}

func TestLoadBoundsNodeCredentialRotationOverlap(t *testing.T) {
	for _, value := range []string{"0", "not-a-number", "1441"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("HEXDNS_NODE_CREDENTIAL_ROTATION_OVERLAP_MINUTES", value)
			if _, err := Load("development"); err == nil {
				t.Fatal("Load accepted an unsafe node credential rotation overlap")
			}
		})
	}
	t.Setenv("HEXDNS_NODE_CREDENTIAL_ROTATION_OVERLAP_MINUTES", "30")
	cfg, err := Load("development")
	if err != nil {
		t.Fatalf("Load valid node credential rotation overlap: %v", err)
	}
	if cfg.NodeCredentialRotationOverlapMinutes != 30 {
		t.Fatalf("node credential rotation overlap minutes=%d, want 30", cfg.NodeCredentialRotationOverlapMinutes)
	}
}

func TestLoadBoundsNodeCertificateTTL(t *testing.T) {
	for _, value := range []string{"0", "not-a-number", "8761"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("HEXDNS_NODE_CERT_TTL_HOURS", value)
			if _, err := Load("development"); err == nil {
				t.Fatal("Load accepted an unsafe node certificate TTL")
			}
		})
	}
	t.Setenv("HEXDNS_NODE_CERT_TTL_HOURS", "720")
	t.Setenv("HEXDNS_NODE_CERT_RENEW_BEFORE_HOURS", "168")
	cfg, err := Load("development")
	if err != nil {
		t.Fatalf("Load valid node certificate TTL: %v", err)
	}
	if cfg.NodeCertTTLHours != 720 || cfg.NodeCertRenewBeforeHours != 168 {
		t.Fatalf("node certificate TTL=%d renewBefore=%d, want 720/168", cfg.NodeCertTTLHours, cfg.NodeCertRenewBeforeHours)
	}
}

func TestLoadBoundsNodeCertificateRenewBefore(t *testing.T) {
	for _, value := range []string{"0", "not-a-number", "8761"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("HEXDNS_NODE_CERT_RENEW_BEFORE_HOURS", value)
			if _, err := Load("development"); err == nil {
				t.Fatal("Load accepted an unsafe node certificate renew-before window")
			}
		})
	}
	t.Run("not less than ttl", func(t *testing.T) {
		t.Setenv("HEXDNS_NODE_CERT_TTL_HOURS", "24")
		t.Setenv("HEXDNS_NODE_CERT_RENEW_BEFORE_HOURS", "24")
		if _, err := Load("development"); err == nil {
			t.Fatal("Load accepted node certificate renew-before equal to TTL")
		}
	})
}

func TestLoadBoundsDesiredStateMaxAge(t *testing.T) {
	for _, value := range []string{"0", "not-a-number", "86401"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("HEXDNS_DESIRED_STATE_MAX_AGE_SECONDS", value)
			if _, err := Load("development"); err == nil {
				t.Fatal("Load accepted an unsafe desired-state maximum age")
			}
		})
	}
	t.Setenv("HEXDNS_DESIRED_STATE_MAX_AGE_SECONDS", "3600")
	cfg, err := Load("development")
	if err != nil {
		t.Fatalf("Load valid desired-state maximum age: %v", err)
	}
	if cfg.DesiredStateMaxAgeSeconds != 3600 {
		t.Fatalf("desired-state max age=%d, want 3600", cfg.DesiredStateMaxAgeSeconds)
	}
}

func TestNetworkReadinessDocsAndScripts(t *testing.T) {
	root := findRepoRoot(t)
	checks := []struct {
		path string
		want []string
	}{
		{
			path: "docs/operations/NETWORK_READINESS.md",
			want: []string{
				"L0",
				"L1",
				"L2",
				"L3",
				"L4",
				"Plain HTTP over a production or shared on-prem network is forbidden",
				"hexdns-manager.lab.internal",
				"HTTPS or mTLS",
			},
		},
		{
			path: "deploy/lab/docker-compose.network.yml",
			want: []string{
				"hexdns-manager.lab.internal",
				"hexdns-dns.lab.internal",
				"Lab-only network-readiness overlay",
			},
		},
		{
			path: "scripts/dev/hexdns-network-smoke.sh",
			want: []string{
				"HEXDNS_MANAGER_API_URL",
				"HEXDNS_DNS01_TOKEN_FILE",
				"HEXDNS_TRANSPORT_PROFILE",
				"token_printed: false",
				"raw_txt_value_logged: false",
				"localhost URL is only allowed",
			},
		},
		{
			path: "docs/integrations/SECURECOMMKIT_ACME_DNS01.md",
			want: []string{
				"Manager API",
				"Production SecureCommKit configuration must use an internal DNS name",
				"NETWORK_READINESS.md",
			},
		},
	}
	for _, check := range checks {
		body, err := os.ReadFile(filepath.Join(root, check.path))
		if err != nil {
			t.Fatalf("read %s: %v", check.path, err)
		}
		text := string(body)
		for _, want := range check.want {
			if !strings.Contains(text, want) {
				t.Fatalf("%s missing %q", check.path, want)
			}
		}
	}
}

func findRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "VERSION")); err == nil {
			if _, err := os.Stat(filepath.Join(dir, "docs")); err == nil {
				return dir
			}
		}
		next := filepath.Dir(dir)
		if next == dir {
			t.Fatal("repo root not found")
		}
		dir = next
	}
}
