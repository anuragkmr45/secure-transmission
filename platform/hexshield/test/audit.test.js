import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "node:tls";
import { test } from "node:test";
import assert from "node:assert/strict";

import { runSecurityAudit } from "../internal/audit/audit.js";
import {
  createAuditEventCheckpoint,
  verifyAuditEventCheckpoint,
} from "../internal/audit/checkpoint.js";
import { buildRuntimeAuditExport, normalizeAuditExportQuery } from "../internal/audit/export.js";
import { createOfflineBundle } from "../internal/packaging/offline.js";

const cli = new URL("../cmd/hexshield/hexshield.js", import.meta.url).pathname;
const repoRoot = new URL("../", import.meta.url).pathname;
const validConfig = new URL("../examples/config/hexshield.prod-mtls.yaml", import.meta.url).pathname;
const invalidHttpConfig = new URL("../examples/config/hexshield.prod-unsafe-http.yaml", import.meta.url).pathname;

test("audit passes production mTLS config with redacted CI evidence", async () => {
  const result = await runSecurityAudit({
    configPath: validConfig,
    failOn: "critical",
    now: "2026-06-19T04:30:00.000Z",
  });

  assert.equal(result.ok, true);
  assert.equal(result.status, "PASS");
  assert.equal(result.ciGate.ok, true);
  assert.equal(result.security.evidenceRedacted, true);
  assert.equal(result.checks.config.valid, true);
  assert.doesNotMatch(JSON.stringify(result), /Authorization:\s*Bearer\s+\S+/i);
  assert.doesNotMatch(JSON.stringify(result), /-----BEGIN [A-Z ]*PRIVATE KEY-----/);
});

test("audit CLI fails unsafe production HTTP config with actionable evidence", () => {
  const result = spawnSync(process.execPath, [
    cli,
    "audit",
    "--config",
    invalidHttpConfig,
    "--json",
  ], { encoding: "utf8" });
  const output = JSON.parse(result.stdout);
  const codes = output.result.findings.map((finding) => finding.code);

  assert.equal(result.status, 1);
  assert.equal(output.ok, false);
  assert.equal(output.result.status, "FAIL");
  assert.ok(codes.includes("config_production_http_forbidden"));
  assert.ok(codes.includes("config_http_url_forbidden"));
  assert.doesNotMatch(result.stdout, /http:\/\/service\.prod\.infra\.local/);
  assert.doesNotMatch(result.stdout, /Authorization:\s*Bearer\s+\S+/i);
});

test("audit detects unsafe generated configuration files", () => {
  const dir = mkdtempSync(join(tmpdir(), "hexshield-audit-generated-"));
  try {
    const generatedFile = join(dir, "postgres.conf");
    writeFileSync(generatedFile, "sslmode=disable\n", "utf8");

    const result = spawnSync(process.execPath, [
      cli,
      "audit",
      "--config",
      validConfig,
      "--generated-file",
      generatedFile,
      "--json",
    ], { encoding: "utf8" });
    const output = JSON.parse(result.stdout);
    const finding = output.result.findings.find((entry) => entry.code === "generated_sslmode_disable");

    assert.equal(result.status, 1);
    assert.equal(output.result.status, "FAIL");
    assert.equal(finding.severity, "critical");
    assert.match(finding.remediation, /Regenerate/);
  } finally {
    rmSync(dir, { force: true, recursive: true });
  }
});

test("audit rejects generated default application routing", () => {
  const dir = mkdtempSync(join(tmpdir(), "hexshield-audit-generated-"));
  try {
    const generatedFile = join(dir, "proxy.yaml");
    writeFileSync(generatedFile, [
      "filter_chains:",
      "  - transport_socket:",
      "      name: envoy.transport_sockets.tls",
      "virtual_hosts:",
      "  - domains: [\"*\"]",
      "    routes: []",
      "default_backend app_backend",
      "failure_mode_allow: true",
    ].join("\n"), "utf8");

    const result = spawnSync(process.execPath, [
      cli,
      "audit",
      "--config",
      validConfig,
      "--generated-file",
      generatedFile,
      "--json",
    ], { encoding: "utf8" });
    const output = JSON.parse(result.stdout);
    const codes = new Set(output.result.findings.map((finding) => finding.code));

    assert.equal(result.status, 1);
    assert.equal(output.result.status, "FAIL");
    assert.ok(codes.has("generated_default_application_backend"));
    assert.ok(codes.has("generated_wildcard_application_route"));
    assert.ok(codes.has("generated_default_envoy_filter_chain"));
    assert.ok(codes.has("generated_failure_mode_allow"));
  } finally {
    rmSync(dir, { force: true, recursive: true });
  }
});

test("audit rejects block-style wildcard application route domains", () => {
  const dir = mkdtempSync(join(tmpdir(), "hexshield-audit-generated-"));
  try {
    const generatedFile = join(dir, "routes.yaml");
    writeFileSync(generatedFile, [
      "virtual_hosts:",
      "  - name: unsafe_default",
      "    domains:",
      "      - \"*\"",
      "    routes:",
      "      - match: { prefix: \"/\" }",
    ].join("\n"), "utf8");

    const result = spawnSync(process.execPath, [
      cli,
      "audit",
      "--config",
      validConfig,
      "--generated-file",
      generatedFile,
      "--json",
    ], { encoding: "utf8" });
    const output = JSON.parse(result.stdout);
    const codes = new Set(output.result.findings.map((finding) => finding.code));

    assert.equal(result.status, 1);
    assert.equal(output.result.status, "FAIL");
    assert.ok(codes.has("generated_wildcard_application_route"));
  } finally {
    rmSync(dir, { force: true, recursive: true });
  }
});

test("audit runtime target policy rejects production plaintext HTTP", async () => {
  const result = await runSecurityAudit({
    configPath: validConfig,
    runtimeTargets: ["http://runtime.prod.infra.local:8080"],
    failOn: "critical",
    now: "2026-06-19T04:30:00.000Z",
  });
  const finding = result.findings.find((entry) => entry.code === "runtime_plain_http");

  assert.equal(result.ok, false);
  assert.equal(finding.severity, "critical");
  assert.equal(result.checks.runtimeTargets[0].liveProbeAttempted, false);
});

test("audit can live-probe an approved loopback TLS 1.3 endpoint", async (t) => {
  const openssl = spawnSync("openssl", ["version"], { encoding: "utf8" });
  if (openssl.status !== 0) {
    t.skip("openssl is unavailable for temporary loopback certificate generation");
    return;
  }

  const dir = mkdtempSync(join(tmpdir(), "hexshield-audit-tls-"));
  t.after(() => rmSync(dir, { force: true, recursive: true }));
  const keyFile = join(dir, "localhost.key");
  const certFile = join(dir, "localhost.crt");
  execFileSync("openssl", [
    "req",
    "-x509",
    "-newkey",
    "rsa:2048",
    "-nodes",
    "-keyout",
    keyFile,
    "-out",
    certFile,
    "-days",
    "1",
    "-subj",
    "/CN=localhost",
    "-addext",
    "subjectAltName=DNS:localhost,IP:127.0.0.1",
  ], { stdio: "ignore" });

  const server = createServer({
    key: readFileSync(keyFile),
    cert: readFileSync(certFile),
    minVersion: "TLSv1.3",
  }, (socket) => {
    socket.end("ok\n");
  });
  const listened = await new Promise((resolve, reject) => {
    server.once("error", (error) => {
      if (error.code === "EPERM") {
        resolve(false);
        return;
      }

      reject(error);
    });
    server.listen(0, "127.0.0.1", () => resolve(true));
  });
  if (!listened) {
    t.skip("loopback TLS listener is blocked by the sandbox");
    return;
  }

  t.after(() => server.close());

  const port = server.address().port;
  const result = await runSecurityAudit({
    configPath: validConfig,
    runtimeTargets: [{
      url: `https://localhost:${port}`,
      caFile: certFile,
      serverName: "localhost",
      liveProbe: true,
    }],
    failOn: "critical",
    now: "2026-06-19T04:30:00.000Z",
  });

  assert.equal(result.ok, true);
  assert.equal(result.checks.runtimeTargets[0].liveProbeAttempted, true);
  assert.equal(result.checks.runtimeTargets[0].tls.protocol, "TLSv1.3");
  assert.equal(result.checks.runtimeTargets[0].tls.authorized, true);
  assert.doesNotMatch(JSON.stringify(result), /-----BEGIN [A-Z ]*PRIVATE KEY-----/);
});

test("audit includes offline bundle supply-chain verification", async (t) => {
  const bundleDir = mkdtempSync(join(tmpdir(), "hexshield-audit-bundle-"));
  t.after(() => rmSync(bundleDir, { force: true, recursive: true }));
  createOfflineBundle({
    sourceRoot: repoRoot,
    bundleDir,
    bundleName: "hexshield-audit-test",
    now: "2026-06-19T04:30:00.000Z",
  });

  const result = await runSecurityAudit({
    configPath: validConfig,
    bundleDir,
    failOn: "critical",
    now: "2026-06-19T04:30:00.000Z",
  });

  assert.equal(result.ok, true);
  assert.equal(result.checks.supplyChain.secretScanScript, true);
  assert.equal(result.checks.supplyChain.offlineBundle.ok, true);
  assert.equal(result.checks.supplyChain.offlineBundle.externalNetworkRequired, false);
});

test("audit includes passing entropy evidence from offline fixtures", async (t) => {
  const fixture = createEntropyFixture(t);
  const configPath = join(fixture.dir, "hexshield.yaml");
  writeFileSync(configPath, entropyConfigText("prod"), "utf8");

  const result = await runSecurityAudit({
    configPath,
    entropyEvidenceDir: fixture.evidenceDir,
    entropyHwrngDevicePath: fixture.hwrngDevicePath,
    entropySysfsRoot: fixture.sysfsRoot,
    failOn: "critical",
    now: "2026-06-19T04:30:00.000Z",
  });

  assert.equal(result.ok, true);
  assert.equal(result.checks.entropy.status, "PASS");
  assert.equal(result.checks.entropy.rawRandomBytesRead, false);
  assert.equal(result.checks.entropy.hexShieldGeneratedKeys, false);
  assert.doesNotMatch(JSON.stringify(result), /DO_NOT_READ_HWRNG_BYTES|vendor-secret-token/);
});

test("audit event checkpoints detect mutation truncation and reorder without raw details", () => {
  const exportDocument = auditEventExport();
  const checkpoint = createAuditEventCheckpoint({
    exportDocument,
    generatedAt: "2026-08-06T02:00:00.000Z",
  });

  assert.equal(checkpoint.event_count, 3);
  assert.equal(checkpoint.source_counts.audit_events, 2);
  assert.equal(checkpoint.source_counts.bff_session_events, 1);
  assert.equal(checkpoint.raw_event_details_included, false);
  assert.doesNotMatch(JSON.stringify(checkpoint), /operator-ip-marker|browser-marker/);
  assert.equal(verifyAuditEventCheckpoint({ exportDocument, checkpoint }).ok, true);

  const mutated = structuredClone(exportDocument);
  mutated.audit_events[0].details.outcome = "changed";
  const mutationResult = verifyAuditEventCheckpoint({ exportDocument: mutated, checkpoint });
  assert.equal(mutationResult.ok, false);
  assert.ok(mutationResult.mismatch_fields.includes("chain_digest"));

  const truncated = structuredClone(exportDocument);
  truncated.audit_events.pop();
  const truncationResult = verifyAuditEventCheckpoint({ exportDocument: truncated, checkpoint });
  assert.equal(truncationResult.ok, false);
  assert.ok(truncationResult.mismatch_fields.includes("event_count"));

  const reordered = structuredClone(exportDocument);
  reordered.audit_events.reverse();
  const reorderResult = verifyAuditEventCheckpoint({ exportDocument: reordered, checkpoint });
  assert.equal(reorderResult.ok, false);
  assert.equal(reorderResult.reason, "audit_export_order_invalid");
});

test("audit event checkpointing enforces bounded export size", () => {
  assert.throws(
    () => createAuditEventCheckpoint({
      exportDocument: auditEventExport(),
      maxEvents: 2,
      generatedAt: "2026-08-06T02:00:00.000Z",
    }),
    { code: "audit_export_event_limit_exceeded" },
  );
});

test("runtime audit export enforces retention limit and redacts row details", async () => {
  const exportDocument = await buildRuntimeAuditExport(createAuditExportFakePool(auditEventExport()), {
    searchParams: new URLSearchParams("since=2026-08-06T01:00:00.000Z&until=2026-08-06T01:00:02.000Z&limit=3"),
    env: {
      HEXSHIELD_AUDIT_EXPORT_RETENTION_DAYS: "30",
      HEXSHIELD_AUDIT_EXPORT_MAX_EVENTS: "10",
    },
    now: new Date("2026-08-06T02:00:00.000Z"),
  });

  assert.equal(exportDocument.event_count, 3);
  assert.equal(exportDocument.source_counts.audit_events, 2);
  assert.equal(exportDocument.source_counts.bff_session_events, 1);
  assert.equal(exportDocument.raw_event_details_included, false);
  assert.equal(exportDocument.redacted, true);
  assert.equal(exportDocument.audit_events[0].details.token, "[REDACTED]");
  assert.equal(exportDocument.bff_session_events[0].details.browser_token, "[REDACTED]");
  assert.equal(exportDocument.bff_session_events[0].details.oidc_subject, "[REDACTED]");
  assert.equal(exportDocument.bff_session_events[0].details.user_id, "[REDACTED]");
  assert.equal(exportDocument.bff_session_events[0].details.actor, "[REDACTED]");
  assert.equal(exportDocument.bff_session_events[0].details.nested.oidc_sid, "[REDACTED]");
  assert.doesNotMatch(JSON.stringify(exportDocument), /secret-token|browser-secret|keycloak:operator|realm-session-001/);
  assert.doesNotMatch(JSON.stringify(exportDocument.bff_session_events), /operator@example\.test/);
});

test("runtime audit export normalizes injected metadata and bounded detail values", async () => {
  const fixture = auditEventExport();
  fixture.audit_events[0] = {
    ...fixture.audit_events[0],
    action: "application.registered\r\naudit.injected",
    actor: `${"Authorization"}: ${"Bearer"} auditmetadatasecret`,
    correlation_id: "corr-001\u0000",
    details: {
      note: "line one\r\nline two",
      inline_secret: `${"Authorization"}: ${"Bearer"} detailsecretvalue`,
      long_note: "x".repeat(2105),
      "bad\nkey": "value",
      many: Array.from({ length: 55 }, (_entry, index) => `entry-${index}`),
    },
  };
  fixture.bff_session_events[0] = {
    ...fixture.bff_session_events[0],
    event_type: "SESSION_CREATED\r\nSESSION_REVOKED",
  };

  const exportDocument = await buildRuntimeAuditExport(createAuditExportFakePool(fixture), {
    searchParams: new URLSearchParams("since=2026-08-06T01:00:00.000Z&until=2026-08-06T01:00:02.000Z&limit=3"),
    env: {
      HEXSHIELD_AUDIT_EXPORT_RETENTION_DAYS: "30",
      HEXSHIELD_AUDIT_EXPORT_MAX_EVENTS: "10",
    },
    now: new Date("2026-08-06T02:00:00.000Z"),
  });

  const auditEvent = exportDocument.audit_events[0];
  const sessionEvent = exportDocument.bff_session_events[0];
  assert.equal(auditEvent.action, "application.registered audit.injected");
  assert.equal(auditEvent.actor, "[REDACTED]");
  assert.equal(auditEvent.correlation_id, "corr-001");
  assert.equal(auditEvent.details.note, "line one line two");
  assert.equal(auditEvent.details.inline_secret, "[REDACTED]");
  assert.equal(auditEvent.details["bad key"], "value");
  assert.equal(auditEvent.details.long_note.length, 2000);
  assert.match(auditEvent.details.long_note, /\[TRUNCATED\]$/);
  assert.equal(auditEvent.details.many.length, 51);
  assert.equal(auditEvent.details.many.at(-1), "[TRUNCATED]");
  assert.equal(sessionEvent.event_type, "SESSION_CREATED SESSION_REVOKED");
  assert.doesNotMatch(JSON.stringify(exportDocument), /auditmetadatasecret|detailsecretvalue|Authorization|Bearer|\r|\n|\u0000/);
});

test("runtime audit export rejects unbounded query parameters", () => {
  assert.throws(
    () => normalizeAuditExportQuery({
      searchParams: new URLSearchParams("since=2026-01-01T00:00:00.000Z"),
      env: { HEXSHIELD_AUDIT_EXPORT_RETENTION_DAYS: "30" },
      now: new Date("2026-08-06T02:00:00.000Z"),
    }),
    { code: "audit_export_since_outside_retention" },
  );

  assert.throws(
    () => normalizeAuditExportQuery({
      searchParams: new URLSearchParams("limit=11"),
      env: { HEXSHIELD_AUDIT_EXPORT_MAX_EVENTS: "10" },
      now: new Date("2026-08-06T02:00:00.000Z"),
    }),
    { code: "audit_export_limit_exceeded" },
  );
});

test("runtime audit export fails closed when selected rows exceed requested limit", async () => {
  await assert.rejects(
    () => buildRuntimeAuditExport(createAuditExportFakePool(auditEventExport()), {
      searchParams: new URLSearchParams("since=2026-08-06T01:00:00.000Z&until=2026-08-06T01:00:02.000Z&limit=2"),
      env: { HEXSHIELD_AUDIT_EXPORT_MAX_EVENTS: "10" },
      now: new Date("2026-08-06T02:00:00.000Z"),
    }),
    { code: "audit_export_event_limit_exceeded" },
  );
});

test("audit CLI verifies audit event checkpoint evidence and fails on mismatch", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "hexshield-audit-events-"));
  t.after(() => rmSync(dir, { force: true, recursive: true }));
  const exportFile = join(dir, "audit-events.json");
  const checkpointFile = join(dir, "audit-checkpoint.json");
  const exportDocument = auditEventExport();
  writeFileSync(exportFile, JSON.stringify(exportDocument), "utf8");
  writeFileSync(
    checkpointFile,
    JSON.stringify(createAuditEventCheckpoint({
      exportDocument,
      generatedAt: "2026-08-06T02:00:00.000Z",
    })),
    "utf8",
  );

  const valid = spawnSync(process.execPath, [
    cli,
    "audit",
    "--audit-events-file",
    exportFile,
    "--audit-checkpoint-file",
    checkpointFile,
    "--json",
  ], { encoding: "utf8" });
  const validOutput = JSON.parse(valid.stdout);
  assert.equal(valid.status, 0);
  assert.equal(validOutput.result.checks.auditEvidence.verification.ok, true);
  assert.doesNotMatch(valid.stdout, /operator-ip-marker|browser-marker/);

  const tamperedExportFile = join(dir, "audit-events-tampered.json");
  const tampered = structuredClone(exportDocument);
  tampered.bff_session_events[0].event_type = "SESSION_CHANGED";
  writeFileSync(tamperedExportFile, JSON.stringify(tampered), "utf8");

  const invalid = spawnSync(process.execPath, [
    cli,
    "audit",
    "--audit-events-file",
    tamperedExportFile,
    "--audit-checkpoint-file",
    checkpointFile,
    "--json",
  ], { encoding: "utf8" });
  const invalidOutput = JSON.parse(invalid.stdout);
  assert.equal(invalid.status, 1);
  assert.ok(invalidOutput.result.findings.some((entry) => entry.code === "audit_checkpoint_mismatch"));
  assert.doesNotMatch(invalid.stdout, /operator-ip-marker|browser-marker/);
});

test("audit fails strict production entropy policy when evidence is missing", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "hexshield-audit-entropy-missing-"));
  t.after(() => rmSync(dir, { force: true, recursive: true }));
  const configPath = join(dir, "hexshield.yaml");
  writeFileSync(configPath, entropyConfigText("prod"), "utf8");

  const result = await runSecurityAudit({
    configPath,
    entropyEvidenceDir: join(dir, "missing-evidence"),
    entropyHwrngDevicePath: join(dir, "missing-hwrng"),
    entropySysfsRoot: join(dir, "missing-sysfs"),
    failOn: "critical",
    now: "2026-06-19T04:30:00.000Z",
  });

  assert.equal(result.ok, false);
  assert.equal(result.checks.entropy.status, "FAIL");
  assert.ok(result.findings.some((entry) => entry.code === "entropy_hwrng_device_missing"));
});

test("audit fails strict PQC require-hybrid without runtime and negotiated group evidence", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "hexshield-audit-pqc-"));
  t.after(() => rmSync(dir, { force: true, recursive: true }));
  const configPath = join(dir, "hexshield.yaml");
  writeFileSync(configPath, pqStrictConfigText(), "utf8");

  const result = await runSecurityAudit({
    configPath,
    failOn: "critical",
    now: "2026-06-19T04:30:00.000Z",
  });

  assert.equal(result.ok, false);
  assert.equal(result.checks.pqTls.status, "FAIL");
  assert.ok(result.findings.some((entry) => entry.code === "pq_negotiated_group_missing"));
});

function createEntropyFixture(t) {
  const dir = mkdtempSync(join(tmpdir(), "hexshield-audit-entropy-"));
  t.after(() => rmSync(dir, { force: true, recursive: true }));
  const hwrngDevicePath = join(dir, "hwrng");
  const sysfsRoot = join(dir, "sysfs");
  const evidenceDir = join(dir, "evidence");
  writeFileSync(hwrngDevicePath, "DO_NOT_READ_HWRNG_BYTES\n", "utf8");
  mkdirSync(sysfsRoot, { recursive: true });
  mkdirSync(evidenceDir, { recursive: true });
  writeFileSync(join(sysfsRoot, "rng_available"), "supernet_qrng virtio_rng\n", "utf8");
  writeFileSync(join(sysfsRoot, "rng_current"), "supernet_qrng\n", "utf8");
  writeFileSync(join(evidenceDir, "rngd-status.txt"), "rngd active running\n", "utf8");
	  writeFileSync(join(evidenceDir, "vendor-health-redacted.json"), JSON.stringify({
	    status: "PASS",
	    vendorHealthToken: "[REDACTED]",
	  }), "utf8");
  writeFileSync(join(evidenceDir, "keygen-runtime.json"), JSON.stringify({
    externalOnly: true,
    hexShieldGeneratedKeys: false,
    tool: "openssl",
    version: "3.5.0",
  }), "utf8");

  return { dir, hwrngDevicePath, sysfsRoot, evidenceDir };
}

function auditEventExport() {
  return {
    audit_events: [
      {
        id: "11111111-1111-4111-8111-111111111111",
        action: "application.registered",
        actor: "operator@example.test",
        correlation_id: "corr-001",
        application_id: "22222222-2222-4222-8222-222222222222",
        details: {
          outcome: "allowed",
          marker: "operator-ip-marker",
          token: "secret-token",
        },
        created_at: "2026-08-06T01:00:00.000Z",
      },
      {
        id: "33333333-3333-4333-8333-333333333333",
        action: "policy.decision",
        actor: "operator@example.test",
        correlation_id: "corr-002",
        application_id: "22222222-2222-4222-8222-222222222222",
        details: {
          outcome: "denied",
          resource: "applications:other",
        },
        created_at: "2026-08-06T01:00:01.000Z",
      },
    ],
    bff_session_events: [
      {
        id: "44444444-4444-4444-8444-444444444444",
        session_id: "55555555-5555-4555-8555-555555555555",
        event_type: "SESSION_CREATED",
        actor: "system",
        details: {
          marker: "browser-marker",
          browser_token: "browser-secret",
          actor: "operator@example.test",
          oidc_subject: "keycloak:operator",
          user_id: "operator@example.test",
          nested: {
            oidc_sid: "realm-session-001",
          },
          role_count: 1,
        },
        created_at: "2026-08-06T01:00:02.000Z",
      },
    ],
  };
}

function createAuditExportFakePool(exportDocument) {
  return {
    async query(sql, params = []) {
      const [since, until, limit] = params;
      if (sql.includes("FROM audit_events")) {
        return {
          rows: filterRows(exportDocument.audit_events, since, until).slice(0, limit),
        };
      }
      if (sql.includes("FROM bff_session_events")) {
        return {
          rows: filterRows(exportDocument.bff_session_events, since, until).slice(0, limit),
        };
      }
      return { rows: [] };
    },
  };
}

function filterRows(rows, since, until) {
  return rows
    .filter((row) => row.created_at >= since && row.created_at <= until)
    .sort((left, right) => {
      const timeComparison = left.created_at.localeCompare(right.created_at);
      return timeComparison !== 0 ? timeComparison : left.id.localeCompare(right.id);
    });
}

function entropyConfigText(environment) {
  return `
hex_shield:
  version: v1alpha1
  app_id: qrng-api
  environment: ${environment}
  profile: tls-server
  tls_policy:
    min_version: TLS1.3
  entropy:
    mode: os-hwrng
    device: /dev/hwrng
    require_kernel_entropy_pool: true
    expected_driver: supernet_qrng
    expected_available_driver: supernet_qrng
    require_rngd: true
    require_vendor_health: true
    allow_raw_seed_in_config: false
`;
}

function pqStrictConfigText() {
  return `
hex_shield:
  version: v1alpha1
  app_id: pq-api
  environment: lab
  profile: pq-tls-experimental
  tls_policy:
    min_version: TLS1.3
  pq_tls:
    enabled: true
    experimental: true
    mode: require-hybrid
    provider: openssl
    min_tls_version: TLSv1.3
    preferred_groups:
      - X25519MLKEM768
    allow_classical_fallback: false
    require_runtime_capability: true
    require_negotiated_group_evidence: true
`;
}
