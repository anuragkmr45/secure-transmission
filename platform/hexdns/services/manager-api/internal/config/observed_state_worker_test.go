package config

import "testing"

func TestLoadObservedStateWorkerDefaultsDisabled(t *testing.T) {
	cfg, err := Load("development")
	if err != nil {
		t.Fatalf("Load default config: %v", err)
	}
	if cfg.EnableObservedStateWorker {
		t.Fatalf("observed state worker should default disabled: %#v", cfg)
	}
	if cfg.ObservedStatePollIntervalMS != 60000 || cfg.ObservedStateTimeoutMS != 2000 {
		t.Fatalf("unexpected observed state worker defaults: %#v", cfg)
	}
}

func TestLoadObservedStateWorkerConfiguration(t *testing.T) {
	t.Setenv("HEXDNS_ENABLE_OBSERVED_STATE_WORKER", "true")
	t.Setenv("HEXDNS_OBSERVED_STATE_POLL_INTERVAL_MS", "5000")
	t.Setenv("HEXDNS_OBSERVED_STATE_TIMEOUT_MS", "750")
	t.Setenv("HEXDNS_OBSERVED_STATE_ZONE_ID", "z1")
	t.Setenv("HEXDNS_OBSERVED_STATE_ZONE_NAME", "corp.internal.")
	t.Setenv("HEXDNS_OBSERVED_STATE_FQDN", "repo.corp.internal.")
	t.Setenv("HEXDNS_OBSERVED_STATE_RECORD_TYPE", "A")
	t.Setenv("HEXDNS_OBSERVED_STATE_EXPECTED_RRSET", "10.20.4.11,10.20.4.12")
	t.Setenv("HEXDNS_OBSERVED_STATE_EXPECTED_TTL", "300")
	t.Setenv("HEXDNS_OBSERVED_STATE_PROBE_TARGETS", "hidden-primary,hidden-primary,127.0.0.1,5301,udp")

	cfg, err := Load("development")
	if err != nil {
		t.Fatalf("Load observed state worker config: %v", err)
	}
	if !cfg.EnableObservedStateWorker || cfg.ObservedStatePollIntervalMS != 5000 || cfg.ObservedStateTimeoutMS != 750 ||
		cfg.ObservedStateZoneID != "z1" || cfg.ObservedStateFQDN != "repo.corp.internal." ||
		cfg.ObservedStateExpectedTTL != 300 || cfg.ObservedStateProbeTargets == "" {
		t.Fatalf("observed state worker config did not load exactly: %#v", cfg)
	}
}

func TestLoadObservedStateWorkerWatchSetConfiguration(t *testing.T) {
	t.Setenv("HEXDNS_ENABLE_OBSERVED_STATE_WORKER", "true")
	t.Setenv("HEXDNS_OBSERVED_STATE_PROBE_TARGETS", "hidden-primary,hidden-primary,127.0.0.1,5301,udp")
	t.Setenv("HEXDNS_OBSERVED_STATE_WATCHES", "z1|corp.internal.|repo.corp.internal.|A|10.20.4.11,10.20.4.12|300;z1|corp.internal.|api.corp.internal.|AAAA|2001:db8::1|600")

	cfg, err := Load("development")
	if err != nil {
		t.Fatalf("Load observed state worker watch config: %v", err)
	}
	if !cfg.EnableObservedStateWorker || cfg.ObservedStateZoneID != "" || cfg.ObservedStateFQDN != "" {
		t.Fatalf("observed state worker watch config should not require legacy zone/FQDN: %#v", cfg)
	}
	if cfg.ObservedStateWatches != "z1|corp.internal.|repo.corp.internal.|A|10.20.4.11,10.20.4.12|300;z1|corp.internal.|api.corp.internal.|AAAA|2001:db8::1|600" {
		t.Fatalf("observed state watches did not load exactly: %#v", cfg)
	}
}

func TestLoadObservedStateWorkerHexShieldApplicationRecordsConfiguration(t *testing.T) {
	t.Setenv("HEXDNS_ENABLE_OBSERVED_STATE_WORKER", "true")
	t.Setenv("HEXDNS_OBSERVED_STATE_HEXSHIELD_APPLICATION_RECORDS", "true")
	t.Setenv("HEXDNS_OBSERVED_STATE_PROBE_TARGETS", "hidden-primary,hidden-primary,127.0.0.1,5301,udp")

	cfg, err := Load("development")
	if err != nil {
		t.Fatalf("Load observed state worker HexShield app-record config: %v", err)
	}
	if !cfg.EnableObservedStateWorker || !cfg.ObservedStateHexShieldApplicationRecords || cfg.ObservedStateWatches != "" {
		t.Fatalf("observed state worker HexShield app-record config did not load exactly: %#v", cfg)
	}
}

func TestLoadObservedStateWorkerRequiresExplicitTargetScope(t *testing.T) {
	t.Setenv("HEXDNS_ENABLE_OBSERVED_STATE_WORKER", "true")
	t.Setenv("HEXDNS_OBSERVED_STATE_ZONE_ID", "z1")
	t.Setenv("HEXDNS_OBSERVED_STATE_FQDN", "repo.corp.internal.")
	if _, err := Load("development"); err == nil {
		t.Fatal("Load accepted observed state worker without probe targets")
	}
}

func TestLoadObservedStateWorkerRequiresWatchOrLegacyZoneScope(t *testing.T) {
	t.Setenv("HEXDNS_ENABLE_OBSERVED_STATE_WORKER", "true")
	t.Setenv("HEXDNS_OBSERVED_STATE_PROBE_TARGETS", "hidden-primary,hidden-primary,127.0.0.1,5301,udp")
	if _, err := Load("development"); err == nil {
		t.Fatal("Load accepted observed state worker without watch set or legacy zone/FQDN")
	}
}

func TestLoadObservedStateWorkerRejectsUnsafeBounds(t *testing.T) {
	tests := []struct {
		name  string
		key   string
		value string
	}{
		{name: "poll below minimum", key: "HEXDNS_OBSERVED_STATE_POLL_INTERVAL_MS", value: "999"},
		{name: "poll malformed", key: "HEXDNS_OBSERVED_STATE_POLL_INTERVAL_MS", value: "fast"},
		{name: "timeout below minimum", key: "HEXDNS_OBSERVED_STATE_TIMEOUT_MS", value: "499"},
		{name: "timeout above maximum", key: "HEXDNS_OBSERVED_STATE_TIMEOUT_MS", value: "10001"},
		{name: "expected ttl negative", key: "HEXDNS_OBSERVED_STATE_EXPECTED_TTL", value: "-1"},
		{name: "expected ttl oversized", key: "HEXDNS_OBSERVED_STATE_EXPECTED_TTL", value: "86401"},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			t.Setenv(testCase.key, testCase.value)
			if _, err := Load("development"); err == nil {
				t.Fatalf("Load accepted unsafe %s=%q", testCase.key, testCase.value)
			}
		})
	}
}
