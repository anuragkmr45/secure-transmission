package config

import (
	"strings"
	"testing"
)

func TestLoadManagerActionAuthenticationAge(t *testing.T) {
	t.Setenv("HEXDNS_ACTION_AUTH_MAX_AGE_SECONDS", "120")
	cfg, err := Load("development")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.ActionAuthenticationMaxAgeSeconds != 120 {
		t.Fatalf("ActionAuthenticationMaxAgeSeconds = %d, want 120", cfg.ActionAuthenticationMaxAgeSeconds)
	}
}

func TestLoadManagerActionAuthenticationAgeDefaultsAndBounds(t *testing.T) {
	t.Run("secure default", func(t *testing.T) {
		cfg, err := Load("development")
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.ActionAuthenticationMaxAgeSeconds != 300 {
			t.Fatalf("ActionAuthenticationMaxAgeSeconds = %d, want 300", cfg.ActionAuthenticationMaxAgeSeconds)
		}
	})

	for _, value := range []string{"0", "86401", "not-a-number"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("HEXDNS_ACTION_AUTH_MAX_AGE_SECONDS", value)
			_, err := Load("development")
			if err == nil || !strings.Contains(err.Error(), "HEXDNS_ACTION_AUTH_MAX_AGE_SECONDS") {
				t.Fatalf("Load() error = %v, want bounded action-authentication error", err)
			}
		})
	}
}
