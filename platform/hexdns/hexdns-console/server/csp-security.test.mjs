import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";
import test from "node:test";

import { INTERNAL_CSP_NONCE_HEADER, normalizeCspNonce } from "../csp-nonce.mjs";
import { buildContentSecurityPolicy, createCspNonce } from "../csp-security.server.mjs";

const fixtureNonce = `+${"A".repeat(42)}=`;
const forgedNonce = `${"A".repeat(43)}=`;

function directive(policy, name) {
  return policy
    .split(";")
    .map((value) => value.trim())
    .find((value) => value.startsWith(`${name} `));
}

function tags(body, name) {
  return [...body.matchAll(new RegExp(`<${name}\\b([^>]*)>`, "gi"))];
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

test("creates unpredictable validated 256-bit response nonces", () => {
  const first = createCspNonce();
  const second = createCspNonce();

  assert.equal(Buffer.from(first, "base64").length, 32);
  assert.equal(normalizeCspNonce(first), first);
  assert.equal(normalizeCspNonce(second), second);
  assert.notEqual(first, second);
  for (const invalid of [undefined, null, "", fixtureNonce.slice(1), `${fixtureNonce}x`, "x' y"]) {
    assert.equal(normalizeCspNonce(invalid), undefined);
  }
});

test("builds a nonce-only script policy with one bounded style-attribute exception", () => {
  const policy = buildContentSecurityPolicy(fixtureNonce);

  assert.equal(policy.includes("\n"), false);
  assert.match(directive(policy, "script-src"), /'self' 'nonce-[A-Za-z0-9+/]+=*'$/);
  assert.match(directive(policy, "script-src-elem"), /'self' 'nonce-[A-Za-z0-9+/]+=*'$/);
  assert.equal(directive(policy, "script-src-attr"), "script-src-attr 'none'");
  assert.match(directive(policy, "style-src-elem"), /'self' 'nonce-[A-Za-z0-9+/]+=*'$/);
  assert.equal(directive(policy, "style-src-attr"), "style-src-attr 'unsafe-inline'");
  assert.equal((policy.match(/'unsafe-inline'/g) ?? []).length, 1);
  assert.equal(directive(policy, "object-src"), "object-src 'none'");
  assert.equal(directive(policy, "frame-ancestors"), "frame-ancestors 'none'");
});

test("rejects malformed policy nonces", () => {
  for (const invalid of [undefined, "", "short", `${fixtureNonce}' 'unsafe-inline`]) {
    assert.throws(() => buildContentSecurityPolicy(invalid), /CSP nonce/);
  }
});

test("production SSR applies each trusted request nonce without accepting a forged header", async () => {
  const buildPath = process.env.HEXDNS_SSR_BUILD_PATH ?? "./dist/server/server.js";
  const app = (await import(pathToFileURL(buildPath).href)).default;
  const request = (nonce, options) =>
    app.fetch(
      new Request("http://localhost/login", {
        headers: nonce ? { [INTERNAL_CSP_NONCE_HEADER]: nonce } : undefined,
      }),
      options,
    );

  const firstNonce = fixtureNonce;
  const secondNonce = createCspNonce();
  const [firstResponse, secondResponse] = await Promise.all([
    request(forgedNonce, { context: { nonce: firstNonce } }),
    request(undefined, { context: { nonce: secondNonce } }),
  ]);
  const [firstBody, secondBody] = await Promise.all([firstResponse.text(), secondResponse.text()]);

  for (const [response, body, nonce, otherNonce] of [
    [firstResponse, firstBody, firstNonce, secondNonce],
    [secondResponse, secondBody, secondNonce, firstNonce],
  ]) {
    const escapedNonce = escapeRegExp(nonce);
    assert.equal(response.status, 200);
    assert.match(
      body,
      new RegExp(`<meta[^>]+property=["']csp-nonce["'][^>]+content=["']${escapedNonce}["']`),
    );
    assert.equal(body.includes(otherNonce), false);
    const scripts = tags(body, "script");
    assert.ok(scripts.length > 0, "SSR response must exercise script nonce propagation");
    for (const [, attributes] of scripts) {
      assert.match(attributes, new RegExp(`\\bnonce=["']${escapedNonce}["']`));
    }
    for (const [, attributes] of tags(body, "style")) {
      assert.match(attributes, new RegExp(`\\bnonce=["']${escapedNonce}["']`));
    }
    assert.doesNotMatch(body, /\son[a-z]+\s*=/i);
  }

  const forgedResponse = await request(forgedNonce, undefined);
  const forgedBody = await forgedResponse.text();
  assert.equal(forgedBody.includes(forgedNonce), false);
  assert.doesNotMatch(forgedBody, /property=["']csp-nonce["']/i);
});

test("API-mode raw SSR renders only the neutral unresolved-session boundary", async () => {
  const buildPath = process.env.HEXDNS_SSR_BUILD_PATH ?? "./dist/server/server.js";
  const app = (await import(pathToFileURL(buildPath).href)).default;
  const response = await app.fetch(new Request("http://localhost/security"), {
    context: { nonce: fixtureNonce },
  });
  const body = await response.text();

  assert.equal(response.status, 200);
  assert.match(body, /data-testid=["']session-boundary["']/);
  assert.match(body, /data-session-state=["']loading["']/);
  assert.match(body, /Checking Manager API session/);
  assert.doesNotMatch(body, /data-testid=["']app-shell["']/);
  assert.doesNotMatch(body, /Search zones, records, nodes/);
  assert.doesNotMatch(body, /Identity &amp; sessions/);
});

test("the production server delegates CSP construction to the reviewed policy module", async () => {
  const source = await readFile(
    new URL("../../deploy/onprem/images/console-server.mjs", import.meta.url),
    "utf8",
  );
  const dockerfile = await readFile(
    new URL("../../deploy/onprem/images/console.Dockerfile", import.meta.url),
    "utf8",
  );

  assert.match(source, /buildContentSecurityPolicy/);
  assert.match(source, /createCspNonce/);
  assert.match(source, /if \(res\.headersSent\)[\s\S]*res\.destroy\(\)/);
  assert.doesNotMatch(source, /script-src[^\n]*unsafe-inline/);
  assert.match(dockerfile, /COPY hexdns-console\/csp-nonce\.mjs/);
  assert.match(dockerfile, /COPY hexdns-console\/csp-security\.server\.mjs/);
});
