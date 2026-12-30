#!/usr/bin/env node
import dgram from "node:dgram";
import http from "node:http";

const httpPort = Number(process.env.HEXDNS_FIXTURE_HTTP_PORT ?? 8081);
const dnsPort = Number(process.env.HEXDNS_FIXTURE_DNS_PORT ?? 53);
const zone = normalizeName(process.env.HEXDNS_FIXTURE_ZONE ?? "hexshield.test");
const records = new Map();
const responses = new Map();

const httpServer = http.createServer(async (request, response) => {
  try {
    if (request.method === "GET" && request.url === "/healthz") {
      return sendJson(response, 200, { ok: true, fixture: "hexdns-dns01" });
    }
    if (request.method === "GET" && request.url === "/api/v1/integrations/acme-dns01/capabilities") {
      return sendJson(response, 200, {
        provider: "hexdns",
        scopes: ["dns01", "dns01:present", "dns01:check", "dns01:cleanup"],
        operations: ["capabilities", "present", "check", "cleanup", "cleanupStale"],
        record_types: ["TXT"],
        ttl_range: { min: 30, max: 300, default: 60 },
        supports_cleanup_stale: true,
        fixture: true,
      });
    }
    if (request.method === "GET" && request.url === "/api/v1/integrations/acme-dns01/snapshot") {
      return sendJson(response, 200, { records: snapshot() });
    }
    if (request.method === "POST" && request.url.startsWith("/api/v1/integrations/acme-dns01/")) {
      const operation = request.url.slice("/api/v1/integrations/acme-dns01/".length);
      const body = await readJson(request);
      const requestId = request.headers["idempotency-key"] ?? body.request_id ?? `${operation}-no-idempotency`;
      const existing = responses.get(`${operation}:${requestId}`);
      if (existing) {
        return sendJson(response, 200, existing);
      }
      const result = mutate(operation, body, requestId);
      responses.set(`${operation}:${requestId}`, result);
      return sendJson(response, 200, result);
    }
    return sendJson(response, 404, { error: "not found" });
  } catch (error) {
    return sendJson(response, error.statusCode ?? 400, { error: error.code ?? "fixture_error" });
  }
});

const dnsServer = dgram.createSocket("udp4");
dnsServer.on("message", (message, remote) => {
  const response = buildDnsResponse(message);
  dnsServer.send(response, remote.port, remote.address);
});

httpServer.listen(httpPort, "0.0.0.0");
dnsServer.bind(dnsPort, "0.0.0.0");

function mutate(operation, body, requestId) {
  const challengeFqdn = normalizeName(body.challenge_fqdn);
  const value = body.value ?? body.expected_value;
  const ttl = Number(body.ttl ?? 60);
  if (!challengeFqdn.startsWith("_acme-challenge.") || !challengeFqdn.endsWith(zone)) {
    throw Object.assign(new Error("challenge outside fixture zone"), { statusCode: 400, code: "challenge_zone_invalid" });
  }
  if (operation === "present") {
    const entries = records.get(challengeFqdn) ?? [];
    if (!entries.some((entry) => entry.value === value)) {
      entries.push({ value, ttl, automationOwned: true, createdAt: new Date().toISOString() });
    }
    records.set(challengeFqdn, entries);
    return { ok: true, operation, request_id: requestId, challenge_fqdn: `${challengeFqdn}.`, value_count: entries.length };
  }
  if (operation === "check") {
    const entries = records.get(challengeFqdn) ?? [];
    return {
      ok: true,
      operation,
      request_id: requestId,
      challenge_fqdn: `${challengeFqdn}.`,
      propagated: entries.some((entry) => entry.value === value),
      value_count: entries.length,
    };
  }
  if (operation === "cleanup") {
    const entries = records.get(challengeFqdn) ?? [];
    const kept = entries.filter((entry) => entry.value !== value);
    const removed = entries.length - kept.length;
    if (kept.length > 0) {
      records.set(challengeFqdn, kept);
    } else {
      records.delete(challengeFqdn);
    }
    return { ok: true, operation, request_id: requestId, challenge_fqdn: `${challengeFqdn}.`, removed };
  }
  if (operation === "cleanup-stale") {
    return { ok: true, operation: "cleanupStale", request_id: requestId, removed: 0 };
  }
  throw Object.assign(new Error("unsupported operation"), { statusCode: 404, code: "operation_not_found" });
}

function buildDnsResponse(query) {
  const id = query.subarray(0, 2);
  const question = parseQuestion(query);
  const values = question.type === 16 ? (records.get(question.name) ?? []).map((entry) => entry.value) : [];
  const header = Buffer.alloc(12);
  id.copy(header, 0);
  header.writeUInt16BE(0x8180, 2);
  header.writeUInt16BE(1, 4);
  header.writeUInt16BE(values.length, 6);
  header.writeUInt16BE(0, 8);
  header.writeUInt16BE(0, 10);
  const answerBuffers = values.map((value) => encodeTxtAnswer(value, question.ttl));
  return Buffer.concat([header, question.raw, ...answerBuffers]);
}

function parseQuestion(query) {
  let offset = 12;
  const labels = [];
  while (query[offset] !== 0) {
    const length = query[offset];
    labels.push(query.subarray(offset + 1, offset + 1 + length).toString("ascii"));
    offset += length + 1;
  }
  offset += 1;
  const type = query.readUInt16BE(offset);
  const raw = query.subarray(12, offset + 4);
  return { name: normalizeName(labels.join(".")), type, ttl: 60, raw };
}

function encodeTxtAnswer(value, ttl) {
  const text = Buffer.from(String(value), "utf8");
  const chunks = [];
  for (let offset = 0; offset < text.length; offset += 255) {
    const chunk = text.subarray(offset, offset + 255);
    chunks.push(Buffer.from([chunk.length]), chunk);
  }
  const rdata = Buffer.concat(chunks);
  const answer = Buffer.alloc(12);
  answer.writeUInt16BE(0xc00c, 0);
  answer.writeUInt16BE(16, 2);
  answer.writeUInt16BE(1, 4);
  answer.writeUInt32BE(ttl, 6);
  answer.writeUInt16BE(rdata.length, 10);
  return Buffer.concat([answer, rdata]);
}

function snapshot() {
  return Array.from(records.entries()).map(([challengeFqdn, entries]) => ({
    challenge_fqdn: `${challengeFqdn}.`,
    value_count: entries.length,
    automation_owned_count: entries.filter((entry) => entry.automationOwned).length,
  }));
}

async function readJson(request) {
  const chunks = [];
  for await (const chunk of request) {
    chunks.push(chunk);
  }
  return chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : {};
}

function sendJson(response, statusCode, body) {
  response.writeHead(statusCode, { "content-type": "application/json" });
  response.end(`${JSON.stringify(body)}\n`);
}

function normalizeName(value) {
  return String(value ?? "").trim().toLowerCase().replace(/\.$/, "");
}
