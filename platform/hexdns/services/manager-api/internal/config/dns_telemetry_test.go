package config

import "testing"

func TestLoadDNSTelemetryDefaultsAndOverrides(t *testing.T) {
	cfg, err := Load("development")
	if err != nil {
		t.Fatalf("Load defaults: %v", err)
	}
	if cfg.DNSTelemetryEnabled || cfg.DNSTelemetryTimeoutSeconds != 5 || cfg.DNSTelemetryRetentionHours != 720 || cfg.DNSTelemetryMaxConcurrent != 10 {
		t.Fatalf("unexpected defaults: %#v", cfg)
	}
	t.Setenv("HEXDNS_DNS_TELEMETRY_ENABLED", "true")
	t.Setenv("HEXDNS_DNS_TELEMETRY_PROMETHEUS_URL", "https://prometheus.internal:9090")
	t.Setenv("HEXDNS_DNS_TELEMETRY_TIMEOUT_SECONDS", "7")
	t.Setenv("HEXDNS_DNS_TELEMETRY_RETENTION_HOURS", "168")
	t.Setenv("HEXDNS_DNS_TELEMETRY_MAX_CONCURRENT", "4")
	cfg, err = Load("development")
	if err != nil {
		t.Fatalf("Load overrides: %v", err)
	}
	if !cfg.DNSTelemetryEnabled || cfg.DNSTelemetryPrometheusURL != "https://prometheus.internal:9090" || cfg.DNSTelemetryTimeoutSeconds != 7 || cfg.DNSTelemetryRetentionHours != 168 || cfg.DNSTelemetryMaxConcurrent != 4 {
		t.Fatalf("overrides not loaded: %#v", cfg)
	}
}

func TestLoadDNSTelemetryRejectsUnsafeBounds(t *testing.T) {
	for key, value := range map[string]string{"HEXDNS_DNS_TELEMETRY_TIMEOUT_SECONDS": "31", "HEXDNS_DNS_TELEMETRY_RETENTION_HOURS": "0", "HEXDNS_DNS_TELEMETRY_CACHE_TTL_SECONDS": "301", "HEXDNS_DNS_TELEMETRY_MAX_CONCURRENT": "101"} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, value)
			if _, err := Load("development"); err == nil {
				t.Fatalf("%s=%s was accepted", key, value)
			}
		})
	}
}
