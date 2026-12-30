import assert from "node:assert/strict";
import test from "node:test";
import { readFile } from "node:fs/promises";
import { listApplications } from "../internal/control-plane/application-registry.js";
import { percentile, summarizeBenchmark } from "../internal/observability/benchmark-result.js";

test("benchmark result records deterministic percentiles and maturity boundaries", () => {
  assert.equal(percentile([4, 1, 3, 2], 0.5), 2);
  assert.equal(percentile([4, 1, 3, 2], 0.95), 4);
  const result = summarizeBenchmark({
    name: "api",
    classification: "PASSED",
    environment: { endpoint: "https://user:password@example.test", token: "not-evidence" },
    workload: { requests: 4 },
    durationsMs: [1, 2, 3, 4],
    errors: 0,
    elapsedMs: 10,
  });
  assert.equal(result.result.p50_ms, 2);
  assert.equal(result.environment.token, undefined);
  assert.doesNotMatch(JSON.stringify(result), /user:password|not-evidence/);
  assert.equal(result.contains_live_hexdns_evidence, false);
  assert.equal(result.production_gate_eligible, false);
});

test("blocked benchmark is not represented as passed", () => {
  const result = summarizeBenchmark({
    name: "envoy",
    classification: "BLOCKED",
    blocker: "local runtime unavailable",
  });
  assert.equal(result.classification, "BLOCKED");
  assert.equal(result.result.requests, 0);
  assert.equal(result.result.error_rate, null);
});

test("application listing uses bounded stable cursor pagination", async () => {
  const rows = Array.from({ length: 3 }, (_, index) => ({
    id: `00000000-0000-4000-8000-00000000000${index}`,
    domain: `app-${index}.hexshield.test`,
    environment: "test",
    site: "lab",
    gateway_cluster: "gateway-a",
    backend_identity: "backend.hexshield.test",
    backend_url: "https://backend.hexshield.test",
    status: "VALIDATED",
    current_generation: 1,
    last_probe_summary: {},
    created_at: new Date(2026, 0, 3 - index).toISOString(),
    updated_at: new Date(2026, 0, 3 - index).toISOString(),
  }));
  const calls = [];
  const pool = {
    query: async (sql, params) => {
      calls.push({ sql, params });
      return { rows };
    },
  };
  const first = await listApplications(pool, { limit: 2 });
  assert.equal(first.applications.length, 2);
  assert.equal(first.pagination.has_more, true);
  assert.ok(first.pagination.next_cursor);
  assert.match(calls[0].sql, /ORDER BY created_at DESC, id DESC/);
  assert.deepEqual(calls[0].params, [3]);

  await listApplications(pool, { limit: 2, cursor: first.pagination.next_cursor });
  assert.match(calls[1].sql, /WHERE \(created_at, id\) </);
  assert.equal(calls[1].params.length, 3);
  await assert.rejects(() => listApplications(pool, { limit: 201 }), /between 1 and 200/);
  await assert.rejects(() => listApplications(pool, { cursor: "invalid" }), /cursor is invalid/);
});

test("control-plane benchmark is project-scoped resource-aware and defaults to a 30 minute soak", async () => {
  const script = await readFile(
    new URL("../scripts/performance/control-plane-runtime.mjs", import.meta.url),
    "utf8",
  );
  assert.match(script, /30 \* 60/);
  assert.match(script, /rss_growth_percent/);
  assert.match(script, /file_descriptor_growth_percent/);
  assert.match(script, /database_connection_growth_percent/);
  assert.match(script, /pending_queue_growth_percent/);
  assert.match(script, /"pg_isready",\s+"-h",\s+"127\.0\.0\.1",\s+"-p",\s+"5432"/);
  assert.match(script, /docker", \["rm", "-f", containerName/);
  assert.match(script, /production_gate_eligible: false/);
  assert.doesNotMatch(script, /docker system prune|docker volume prune/);
});

test("dashboard overview uses summarized gateway inventory for bounded page cost", async () => {
  const server = await readFile(new URL("../services/api/server.js", import.meta.url), "utf8");
  const overviewRoute = server.slice(
    server.indexOf('requestUrl.pathname === "/dashboard"'),
    server.indexOf("dashboardHtml(applications", server.indexOf('requestUrl.pathname === "/dashboard"')),
  );

  assert.match(overviewRoute, /listGatewayInventory\(pool,\s*\{\s*includeApplications:\s*false,\s*\}/);
});
