export const HEXDNS_CONTRACT_BASE_PATH = "/api/v1/integrations/acme-dns01";
export const HEXDNS_PINNED_COMMIT = "cbff86c13fddcbdec984b8e45172c1048288d17e";
export const HEXDNS_PINNED_BRANCH = "work/coding-dev";
export const HEXDNS_PINNED_VERSION = "0.22.0-rc3";
export const HEXDNS_CONTRACT_CLASSIFICATION = "TEST_FIXTURE_ONLY";
export const HEXDNS_TEST_FIXTURE_DNS01_VALUE = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcXY";
export const HEXDNS_TEST_FIXTURE_TOKEN = "[REDACTED]";

export const HEXDNS_CONTRACT_REQUIRED_SCOPES = Object.freeze([
  "dns01:read",
  "dns01:present",
  "dns01:cleanup",
  "dns01:check",
  "dns01:zone:example.test",
]);

export const HEXDNS_CONTRACT_OPERATIONS = Object.freeze([
  "capabilities",
  "present",
  "check",
  "cleanup",
  "cleanup-stale",
]);

export const HEXDNS_CONTRACT_ROUTES = Object.freeze([
  { method: "GET", path: "/capabilities", operation: "capabilities", idempotency: false },
  { method: "POST", path: "/present", operation: "present", idempotency: true },
  { method: "POST", path: "/check", operation: "check", idempotency: true },
  { method: "POST", path: "/cleanup", operation: "cleanup", idempotency: true },
  { method: "POST", path: "/cleanup-stale", operation: "cleanupStale", idempotency: true },
]);

export const HEXDNS_CONTRACT_CONFIG = Object.freeze({
  provider: "hexdns",
  manager_api_url: "https://hexdns-manager.example.test",
  auth: {
    type: "service_account_token",
    token_file: "/hexshield/secrets/hexdns-dns01-token",
  },
  zones: ["example.test."],
  acme_dns01: {
    ttl_seconds: 60,
    propagation_timeout_seconds: 120,
    cleanup_stale_older_than_seconds: 3600,
  },
});

export const HEXDNS_CONTRACT_CAPABILITIES_RESPONSE = Object.freeze({
  integration: "acme-dns01",
  status: "ready_with_adapter",
  provider: "hexdns",
  permissions: [
    "dns01:read",
    "dns01:present",
    "dns01:cleanup",
    "dns01:check",
  ],
  allowedZoneScopes: ["dns01:zone:example.test"],
  allowedRecordType: "TXT",
  allowedNamePrefix: "_acme-challenge",
  ttl: {
    min: 30,
    max: 300,
    default: 60,
  },
  propagationVerification: {
    providerExport: "required",
    authoritativeDNSQuery: true,
    authoritativeDNSQueryConfigured: true,
    authoritativeDNSQueryValid: true,
    authoritativeDNSQueryRequired: true,
  },
  mutationPath: "manager-provider-compatibility",
  mutationModes: ["manager-provider-compatibility"],
  blockingRequirements: [],
  agentPublication: {
    required: false,
    status: "not_required",
    zoneRecordSetsEnabled: false,
    desiredStateSigningEnabled: false,
    desiredStateExpiryEnforced: false,
    publicationLaneImplemented: false,
    hexDNSCertificateRole: "acme-dns01-txt-proof-only",
    certificateLifecycleOwner: "securecommkit-or-site-pki",
    remainingImplementationWork: "fenced Agent DNS-01 TXT publication dispatch and acceptance evidence",
  },
  supports_cleanup_stale: true,
});

export const HEXDNS_CONTRACT_AGENT_REQUIRED_CAPABILITIES_RESPONSE = Object.freeze({
  ...HEXDNS_CONTRACT_CAPABILITIES_RESPONSE,
  status: "agent_delivery_required",
  mutationPath: "fenced-agent-required",
  mutationModes: ["fenced-agent-required"],
  blockingRequirements: [
    "fenced_agent_dns01_publication",
    "agent_zone_record_sets_configuration",
    "signed_expiring_desired_state",
  ],
  agentPublication: {
    required: true,
    status: "blocked",
    zoneRecordSetsEnabled: false,
    desiredStateSigningEnabled: false,
    desiredStateExpiryEnforced: false,
    publicationLaneImplemented: false,
    hexDNSCertificateRole: "acme-dns01-txt-proof-only",
    certificateLifecycleOwner: "securecommkit-or-site-pki",
    remainingImplementationWork: "fenced Agent DNS-01 TXT publication dispatch and acceptance evidence",
  },
});

export const HEXDNS_CONTRACT_REQUESTS = Object.freeze({
  present: Object.freeze({
    zone: "example.test",
    fqdn: "service.example.test",
    challengeFqdn: "_acme-challenge.service.example.test",
    value: HEXDNS_TEST_FIXTURE_DNS01_VALUE,
    ttl: 60,
    idempotencyKey: "contract-present-request",
  }),
  check: Object.freeze({
    zone: "example.test",
    challengeFqdn: "_acme-challenge.service.example.test",
    expectedValue: HEXDNS_TEST_FIXTURE_DNS01_VALUE,
    timeoutSeconds: 120,
    idempotencyKey: "contract-check-request",
  }),
  cleanup: Object.freeze({
    zone: "example.test",
    challengeFqdn: "_acme-challenge.service.example.test",
    value: HEXDNS_TEST_FIXTURE_DNS01_VALUE,
    idempotencyKey: "contract-cleanup-request",
  }),
  cleanupStale: Object.freeze({
    zone: "example.test",
    olderThanSeconds: 3600,
    idempotencyKey: "contract-cleanup-stale-request",
  }),
});

export const HEXDNS_CONTRACT_ERROR_CASES = Object.freeze([
  { status: 401, expectedCode: "hexdns_unauthorized", retryable: false },
  { status: 403, expectedCode: "hexdns_forbidden", retryable: false },
  { status: 404, expectedCode: "hexdns_not_found", retryable: false },
  { status: 409, expectedCode: "hexdns_conflict", retryable: false },
  { status: 500, expectedCode: "hexdns_http_error", retryable: true },
]);

export const HEXDNS_PINNED_CONTRACT_SCENARIOS = Object.freeze([
  "capabilities_success",
  "contract_version_mismatch",
  "auth_failure",
  "missing_scope",
  "unauthorized_zone",
  "invalid_challenge_name",
  "invalid_ttl",
  "present_success",
  "present_agent_intent_recorded",
  "present_agent_delivery_required",
  "present_idempotent_replay",
  "propagation_pending",
  "authoritative_success",
  "authoritative_mismatch",
  "cleanup_success",
  "cleanup_exact_value_sibling_preservation",
  "cleanup_failure",
  "cleanup_agent_delivery_required",
  "cleanup_stale_success",
  "cleanup_stale_agent_delivery_required",
  "timeout",
  "malformed_response",
  "unexpected_field",
  "missing_mandatory_field",
  "retryable_server_failure",
  "terminal_validation_failure",
]);
