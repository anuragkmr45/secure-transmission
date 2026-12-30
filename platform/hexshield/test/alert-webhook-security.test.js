import http from "node:http";
import test from "node:test";
import assert from "node:assert/strict";

import { createServer } from "../services/alert-webhook/server.js";

const ALERT_TOKEN = "local-alert-webhook-token-material-0001";

test("alert webhook bounds JSON bodies batches retention and parse errors", async () => {
  const server = createServer({
    env: {
      HEXSHIELD_ALERT_WEBHOOK_MAX_BODY_BYTES: "1024",
      HEXSHIELD_ALERT_WEBHOOK_MAX_ALERTS_PER_REQUEST: "2",
      HEXSHIELD_ALERT_WEBHOOK_MAX_RETAINED_ALERTS: "2",
      HEXSHIELD_ALERT_WEBHOOK_JSON_TIMEOUT_MS: "1000",
    },
  });
  await listen(server);
  try {
    const wrongMedia = await requestRaw(server, {
      method: "POST",
      path: "/alertmanager/webhook",
      body: Buffer.from("{}"),
      headers: { "content-type": "text/plain" },
    });
    assert.equal(wrongMedia.statusCode, 415);
    assert.equal(wrongMedia.body.code, "content_type_unsupported");

    const malformed = await requestRaw(server, {
      method: "POST",
      path: "/alertmanager/webhook",
      body: Buffer.from("{"),
      headers: { "content-type": "application/json" },
    });
    assert.equal(malformed.statusCode, 400);
    assert.equal(malformed.body.code, "json_invalid");

    const oversized = await requestRaw(server, {
      method: "POST",
      path: "/alertmanager/webhook",
      body: Buffer.alloc(1025, "a"),
      headers: { "content-type": "application/json" },
    });
    assert.equal(oversized.statusCode, 413);
    assert.equal(oversized.body.code, "request_body_too_large");

    const tooMany = await postAlerts(server, ["one", "two", "three"]);
    assert.equal(tooMany.statusCode, 413);
    assert.equal(tooMany.body.code, "alert_batch_too_large");

    const accepted = await postAlerts(server, ["one", "two"]);
    assert.equal(accepted.statusCode, 202);
    assert.equal(accepted.body.accepted_count, 2);
    assert.equal(accepted.body.retained_count, 2);

    const pruned = await postAlerts(server, ["three"]);
    assert.equal(pruned.statusCode, 202);
    assert.equal(pruned.body.retained_count, 2);

    const retained = await requestRaw(server, { method: "GET", path: "/alerts" });
    assert.equal(retained.statusCode, 200);
    assert.equal(retained.body.received_count, 2);
    assert.equal(retained.body.rejected_count, 2);
    assert.deepEqual(retained.body.alerts.map((alert) => alert.alertname), ["two", "three"]);
    assert.deepEqual(retained.body.rejected_alerts.map((event) => event.code), ["request_body_too_large", "alert_batch_too_large"]);
    assert.doesNotMatch(JSON.stringify(retained.body.rejected_alerts), /one|two|three|aaaa|Bearer|Authorization/i);
  } finally {
    await close(server);
  }
});

test("alert webhook token reference protects mutating delivery without echoing material", async () => {
  assert.throws(
    () => createServer({ env: { HEXSHIELD_ALERT_WEBHOOK_AUTH_TOKEN_REF: ALERT_TOKEN } }),
    /env: or file: reference/,
  );

  const server = createServer({
    env: {
      HEXSHIELD_ALERT_WEBHOOK_AUTH_TOKEN_REF: "env:HEXSHIELD_TEST_ALERT_TOKEN",
      HEXSHIELD_TEST_ALERT_TOKEN: ALERT_TOKEN,
    },
  });
  await listen(server);
  try {
    const missing = await postAlerts(server, ["missing"]);
    assert.equal(missing.statusCode, 401);
    assert.equal(missing.body.code, "alert_webhook_auth_failed");
    assert.doesNotMatch(JSON.stringify(missing.body), /local-alert-webhook-token/);

    const wrong = await postAlerts(server, ["wrong"], { authorization: `Bearer ${ALERT_TOKEN}-wrong` });
    assert.equal(wrong.statusCode, 401);
    assert.equal(wrong.body.code, "alert_webhook_auth_failed");

    const accepted = await postAlerts(server, ["accepted"], { authorization: `Bearer ${ALERT_TOKEN}` });
    assert.equal(accepted.statusCode, 202);
    assert.equal(accepted.body.accepted_count, 1);

    const deniedRead = await requestRaw(server, { method: "GET", path: "/alerts" });
    assert.equal(deniedRead.statusCode, 401);
    assert.equal(deniedRead.body.code, "alert_webhook_auth_failed");
    assert.doesNotMatch(JSON.stringify(deniedRead.body), /local-alert-webhook-token|accepted|wrong|missing|Authorization|Bearer/i);

    const retained = await requestRaw(server, {
      method: "GET",
      path: "/alerts",
      headers: { authorization: `Bearer ${ALERT_TOKEN}` },
    });
    assert.equal(retained.statusCode, 200);
    assert.equal(retained.body.received_count, 1);
    assert.equal(retained.body.rejected_count, 3);
    assert.deepEqual(retained.body.rejected_alerts.map((event) => event.code), [
      "alert_webhook_auth_failed",
      "alert_webhook_auth_failed",
      "alert_webhook_auth_failed",
    ]);
    assert.doesNotMatch(JSON.stringify(retained.body.rejected_alerts), /local-alert-webhook-token|missing|wrong|accepted/i);
  } finally {
    await close(server);
  }
});

test("alert webhook redacts accepted alert text before retention", async () => {
  const server = createServer();
  await listen(server);
  try {
    const accepted = await requestRaw(server, {
      method: "POST",
      path: "/alertmanager/webhook",
      body: Buffer.from(JSON.stringify({
        alerts: [{
          status: "firing",
          labels: {
            alertname: "Authorization: Bearer alert-secret-token",
            severity: "client_secret=alert-client-secret",
            evidence_kind: "private_key=alert-private-key",
          },
          annotations: {
            summary: "password=alert-password token=alert-token",
          },
        }],
      })),
      headers: { "content-type": "application/json" },
    });
    assert.equal(accepted.statusCode, 202);

    const retained = await requestRaw(server, { method: "GET", path: "/alerts" });
    assert.equal(retained.statusCode, 200);
    assert.equal(retained.body.received_count, 1);
    assert.match(retained.body.alerts[0].alertname, /Authorization: Bearer \[REDACTED\]/);
    assert.equal(retained.body.alerts[0].severity, "client_secret=[REDACTED]");
    assert.equal(retained.body.alerts[0].evidence_kind, "private_key=[REDACTED]");
    assert.equal(retained.body.alerts[0].summary, "password=[REDACTED] token=[REDACTED]");
    assert.doesNotMatch(JSON.stringify(retained.body), /alert-secret-token|alert-client-secret|alert-private-key|alert-password|alert-token/i);
  } finally {
    await close(server);
  }
});

test("alert webhook internal failures do not echo secret-like codes", async () => {
  const received = [];
  received.push = () => {
    const error = new Error("alert retention failed");
    error.code = `${"token"}=alert-webhook-internal-secret`;
    throw error;
  };
  const server = createServer({ received });
  await listen(server);
  try {
    const response = await postAlerts(server, ["failing-alert"]);
    const serialized = JSON.stringify(response.body);

    assert.equal(response.statusCode, 500);
    assert.equal(response.body.error, "alert_webhook_failed");
    assert.equal(response.body.code, "unexpected");
    assert.doesNotMatch(serialized, /alert-webhook-internal-secret|Bearer|Authorization|client_secret|private_key/i);
  } finally {
    await close(server);
  }
});

test("alert webhook rejection ledger is bounded separately from accepted alerts", async () => {
  const server = createServer({
    env: {
      HEXSHIELD_ALERT_WEBHOOK_MAX_BODY_BYTES: "1024",
      HEXSHIELD_ALERT_WEBHOOK_MAX_RETAINED_ALERTS: "2",
    },
  });
  await listen(server);
  try {
    const first = await requestRaw(server, {
      method: "POST",
      path: "/alertmanager/webhook",
      body: Buffer.from("{"),
      headers: { "content-type": "application/json" },
    });
    assert.equal(first.statusCode, 400);

    const second = await requestRaw(server, {
      method: "POST",
      path: "/alertmanager/webhook",
      body: Buffer.alloc(1025, "b"),
      headers: { "content-type": "application/json" },
    });
    assert.equal(second.statusCode, 413);

    const accepted = await postAlerts(server, ["accepted"]);
    assert.equal(accepted.statusCode, 202);

    const third = await requestRaw(server, {
      method: "POST",
      path: "/alertmanager/webhook",
      body: Buffer.from("{}"),
      headers: { "content-type": "text/plain" },
    });
    assert.equal(third.statusCode, 415);

    const retained = await requestRaw(server, { method: "GET", path: "/alerts" });
    assert.equal(retained.body.received_count, 1);
    assert.deepEqual(retained.body.alerts.map((alert) => alert.alertname), ["accepted"]);
    assert.equal(retained.body.rejected_count, 2);
    assert.deepEqual(retained.body.rejected_alerts.map((event) => event.code), [
      "request_body_too_large",
      "content_type_unsupported",
    ]);
  } finally {
    await close(server);
  }
});

function postAlerts(server, names, headers = {}) {
  return requestRaw(server, {
    method: "POST",
    path: "/alertmanager/webhook",
    body: Buffer.from(JSON.stringify({
      alerts: names.map((name) => ({
        status: "firing",
        labels: {
          alertname: name,
          severity: "warning",
          evidence_kind: "TEST_FIXTURE_ONLY",
        },
        annotations: {
          summary: `Synthetic ${name}`,
        },
      })),
    })),
    headers: { "content-type": "application/json", ...headers },
  });
}

function requestRaw(server, { method, path, body = Buffer.alloc(0), headers = {} }) {
  return new Promise((resolve, reject) => {
    const request = http.request({
      method,
      hostname: "127.0.0.1",
      port: server.address().port,
      path,
      headers: {
        ...headers,
        ...(body.length > 0 ? { "content-length": body.length } : {}),
      },
    }, async (response) => {
      const chunks = [];
      for await (const chunk of response) {
        chunks.push(chunk);
      }
      const text = Buffer.concat(chunks).toString("utf8");
      resolve({
        statusCode: response.statusCode,
        body: text ? JSON.parse(text) : {},
      });
    });
    request.on("error", reject);
    if (body.length > 0) {
      request.write(body);
    }
    request.end();
  });
}

function listen(server) {
  return new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
}

function close(server) {
  return new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  });
}
