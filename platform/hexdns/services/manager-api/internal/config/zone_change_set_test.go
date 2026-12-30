package config

import "testing"

func TestZoneChangeSetsAreDisabledByDefaultAndExplicitlyEnabled(t *testing.T) {
	t.Setenv("HEXDNS_ENABLE_ZONE_CHANGE_SETS", "false")
	cfg, err := Load("0.0.0-test")
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.EnableZoneChangeSets {
		t.Fatal("zone change sets must be disabled by default")
	}

	t.Setenv("HEXDNS_ENABLE_ZONE_CHANGE_SETS", "true")
	cfg, err = Load("0.0.0-test")
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if !cfg.EnableZoneChangeSets {
		t.Fatal("explicit zone change-set enablement was ignored")
	}
}
