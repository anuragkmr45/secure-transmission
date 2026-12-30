package config

import "testing"

func TestLoadDurableWorkflowSchedulerConfiguration(t *testing.T) {
	t.Setenv("HEXDNS_ENABLE_WORKFLOW_SCHEDULER", "true")
	t.Setenv("HEXDNS_ENABLE_WORKFLOW_DNS_EXECUTION", "true")
	t.Setenv("HEXDNS_ENABLE_WORKFLOW_SCHEDULER_WORKER", "true")
	t.Setenv("HEXDNS_WORKFLOW_SCHEDULER_POLL_INTERVAL_MS", "750")
	t.Setenv("HEXDNS_WORKFLOW_SCHEDULER_CLAIM_TTL_SECONDS", "45")
	t.Setenv("HEXDNS_WORKFLOW_SCHEDULER_BATCH_SIZE", "4")
	t.Setenv("HEXDNS_WORKFLOW_SCHEDULER_RETRY_BASE_SECONDS", "3")
	t.Setenv("HEXDNS_WORKFLOW_DISPATCH_RECOVERY_AFTER_SECONDS", "90")

	cfg, err := Load("development")
	if err != nil {
		t.Fatalf("Load durable workflow scheduler config: %v", err)
	}
	if !cfg.EnableWorkflowSchedulerWorker || cfg.WorkflowSchedulerPollIntervalMS != 750 ||
		cfg.WorkflowSchedulerClaimTTLSeconds != 45 || cfg.WorkflowSchedulerBatchSize != 4 ||
		cfg.WorkflowSchedulerRetryBaseSeconds != 3 || cfg.WorkflowDispatchRecoveryAfterSeconds != 90 {
		t.Fatalf("durable workflow scheduler config did not load exactly: %#v", cfg)
	}
}

func TestLoadDurableWorkflowSchedulerRequiresExecutionGuards(t *testing.T) {
	tests := []struct {
		name      string
		scheduler string
		execution string
	}{
		{name: "scheduler disabled", scheduler: "false", execution: "true"},
		{name: "execution disabled", scheduler: "true", execution: "false"},
		{name: "both disabled", scheduler: "false", execution: "false"},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			t.Setenv("HEXDNS_ENABLE_WORKFLOW_SCHEDULER_WORKER", "true")
			t.Setenv("HEXDNS_ENABLE_WORKFLOW_SCHEDULER", testCase.scheduler)
			t.Setenv("HEXDNS_ENABLE_WORKFLOW_DNS_EXECUTION", testCase.execution)
			if _, err := Load("development"); err == nil {
				t.Fatal("Load accepted a durable scheduler worker without both execution guards")
			}
		})
	}
}

func TestLoadDurableWorkflowSchedulerRejectsUnsafeBounds(t *testing.T) {
	tests := []struct {
		name  string
		key   string
		value string
	}{
		{name: "poll below minimum", key: "HEXDNS_WORKFLOW_SCHEDULER_POLL_INTERVAL_MS", value: "99"},
		{name: "poll malformed", key: "HEXDNS_WORKFLOW_SCHEDULER_POLL_INTERVAL_MS", value: "fast"},
		{name: "lease below minimum", key: "HEXDNS_WORKFLOW_SCHEDULER_CLAIM_TTL_SECONDS", value: "4"},
		{name: "lease above maximum", key: "HEXDNS_WORKFLOW_SCHEDULER_CLAIM_TTL_SECONDS", value: "901"},
		{name: "empty batch", key: "HEXDNS_WORKFLOW_SCHEDULER_BATCH_SIZE", value: "0"},
		{name: "oversized batch", key: "HEXDNS_WORKFLOW_SCHEDULER_BATCH_SIZE", value: "51"},
		{name: "empty retry base", key: "HEXDNS_WORKFLOW_SCHEDULER_RETRY_BASE_SECONDS", value: "0"},
		{name: "oversized retry base", key: "HEXDNS_WORKFLOW_SCHEDULER_RETRY_BASE_SECONDS", value: "301"},
		{name: "recovery below minimum", key: "HEXDNS_WORKFLOW_DISPATCH_RECOVERY_AFTER_SECONDS", value: "9"},
		{name: "recovery above maximum", key: "HEXDNS_WORKFLOW_DISPATCH_RECOVERY_AFTER_SECONDS", value: "3601"},
		{name: "provider recovery below minimum", key: "HEXDNS_PROVIDER_MUTATION_RECOVERY_AFTER_SECONDS", value: "9"},
		{name: "provider recovery above maximum", key: "HEXDNS_PROVIDER_MUTATION_RECOVERY_AFTER_SECONDS", value: "3601"},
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

func TestLoadProviderMutationRecoveryExceedsPowerDNSTimeout(t *testing.T) {
	t.Setenv("HEXDNS_DNS_PROVIDER", "powerdns")
	t.Setenv("HEXDNS_POWERDNS_HTTP_TIMEOUT", "30s")
	t.Setenv("HEXDNS_PROVIDER_MUTATION_RECOVERY_AFTER_SECONDS", "35")
	if _, err := Load("development"); err == nil {
		t.Fatal("Load accepted a provider mutation recovery deadline without a PowerDNS timeout margin")
	}
}

func TestLoadWorkflowDispatchRecoveryExceedsPowerDNSTimeout(t *testing.T) {
	t.Setenv("HEXDNS_DNS_PROVIDER", "powerdns")
	t.Setenv("HEXDNS_ENABLE_WORKFLOW_DNS_EXECUTION", "true")
	t.Setenv("HEXDNS_POWERDNS_HTTP_TIMEOUT", "30s")
	t.Setenv("HEXDNS_WORKFLOW_DISPATCH_RECOVERY_AFTER_SECONDS", "35")
	if _, err := Load("development"); err == nil {
		t.Fatal("Load accepted a workflow dispatch recovery deadline without a PowerDNS timeout margin")
	}
}

func TestLoadPowerDNSTLSSettings(t *testing.T) {
	t.Setenv("HEXDNS_DNS_PROVIDER", "powerdns")
	t.Setenv("HEXDNS_POWERDNS_CA_FILE", "/run/secrets/powerdns-ca.pem")
	t.Setenv("HEXDNS_POWERDNS_CLIENT_CERT_FILE", "/run/secrets/powerdns-client.crt")
	t.Setenv("HEXDNS_POWERDNS_CLIENT_KEY_FILE", "/run/secrets/powerdns-client.key")
	t.Setenv("HEXDNS_POWERDNS_TLS_SERVER_NAME", "pdns.internal")

	cfg, err := Load("development")
	if err != nil {
		t.Fatalf("Load PowerDNS TLS settings: %v", err)
	}
	if cfg.PowerDNSCAFile != "/run/secrets/powerdns-ca.pem" ||
		cfg.PowerDNSClientCertFile != "/run/secrets/powerdns-client.crt" ||
		cfg.PowerDNSClientKeyFile != "/run/secrets/powerdns-client.key" ||
		cfg.PowerDNSTLSServerName != "pdns.internal" {
		t.Fatalf("PowerDNS TLS settings did not load exactly: %#v", cfg)
	}
}
