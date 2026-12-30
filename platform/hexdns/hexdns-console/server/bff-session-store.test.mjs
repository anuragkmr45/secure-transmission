import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

import {
  createBffSessionPayloadCodec,
  parseBffRateLimitHashKey,
  parseBffRateLimitHashKeyring,
  parseBffSessionKeyring,
  validateBffPostgresConnectionString,
} from "./bff-session-store.mjs";

const keyHash = "a".repeat(64);
const metadata = {
  keyHash,
  kind: "session",
  authMode: "oidc",
  revision: 7,
  absoluteExpiresAt: Date.parse("2026-07-17T01:00:00Z"),
  idleExpiresAt: Date.parse("2026-07-17T00:10:00Z"),
};

test("BFF payload encryption round-trips tokens without retaining plaintext", () => {
  const codec = createBffSessionPayloadCodec(keyring());
  const payload = {
    accessToken: "access-token-that-must-stay-encrypted",
    refreshToken: "refresh-token-that-must-stay-encrypted",
    idToken: "id-token-that-must-stay-encrypted",
    csrfToken: "csrf-token",
  };

  const encrypted = codec.encrypt(payload, metadata);
  const retained = Buffer.concat([encrypted.nonce, encrypted.ciphertext, encrypted.authTag]);
  for (const secret of [payload.accessToken, payload.refreshToken, payload.idToken]) {
    assert.equal(retained.includes(Buffer.from(secret)), false);
  }
  assert.equal(encrypted.encryptionKeyId, "active-2026-07");
  assert.deepEqual(codec.decrypt(encrypted, metadata), payload);
});

test("BFF payload encryption rejects tampering, row swapping, and metadata replay", () => {
  const codec = createBffSessionPayloadCodec(keyring());
  const encrypted = codec.encrypt({ accessToken: "secret" }, metadata);

  for (const changed of [
    { ...metadata, keyHash: "b".repeat(64) },
    { ...metadata, revision: metadata.revision + 1 },
    { ...metadata, kind: "oidc_transaction", authMode: null, idleExpiresAt: null },
  ]) {
    assert.throws(() => codec.decrypt(encrypted, changed), /BFF session payload integrity/);
  }

  const ciphertext = Buffer.from(encrypted.ciphertext);
  ciphertext[0] ^= 0x01;
  assert.throws(
    () => codec.decrypt({ ...encrypted, ciphertext }, metadata),
    /BFF session payload integrity/,
  );

  const sharedKey = randomBytes(32);
  const aliasedCodec = createBffSessionPayloadCodec({
    activeKeyId: "active",
    keys: { active: sharedKey, retained: sharedKey },
  });
  const aliased = aliasedCodec.encrypt({ accessToken: "secret" }, metadata);
  assert.throws(
    () => aliasedCodec.decrypt({ ...aliased, encryptionKeyId: "retained" }, metadata),
    /BFF session payload integrity/,
  );
});

test("OIDC identity projection is AAD-bound while legacy ciphertext remains readable", () => {
  const codec = createBffSessionPayloadCodec(keyring());
  const identityMetadata = { ...metadata, oidcIdentityHash: "c".repeat(64) };
  const encrypted = codec.encrypt(
    { accessToken: "secret", subject: "subject-1" },
    identityMetadata,
  );

  assert.deepEqual(codec.decrypt(encrypted, identityMetadata), {
    accessToken: "secret",
    subject: "subject-1",
  });
  for (const changed of [
    { ...identityMetadata, oidcIdentityHash: "d".repeat(64) },
    { ...identityMetadata, oidcIdentityHash: null },
  ]) {
    assert.throws(() => codec.decrypt(encrypted, changed), /BFF session payload integrity/);
  }

  const legacy = codec.encrypt({ accessToken: "legacy", subject: "subject-1" }, metadata);
  assert.deepEqual(codec.decrypt(legacy, metadata), {
    accessToken: "legacy",
    subject: "subject-1",
  });
});

test("BFF payload encryption reads retained keys while writing only the active key", () => {
  const oldKey = randomBytes(32);
  const oldCodec = createBffSessionPayloadCodec({
    activeKeyId: "old",
    keys: { old: oldKey },
  });
  const encrypted = oldCodec.encrypt({ accessToken: "old-session" }, metadata);
  const rotated = createBffSessionPayloadCodec({
    activeKeyId: "new",
    keys: { old: oldKey, new: randomBytes(32) },
  });

  assert.deepEqual(rotated.decrypt(encrypted, metadata), { accessToken: "old-session" });
  assert.equal(rotated.encrypt({ accessToken: "new-session" }, metadata).encryptionKeyId, "new");
});

test("BFF keyring parsing accepts canonical rotation input and rejects weak or ambiguous keys", () => {
  const oldKey = randomBytes(32);
  const newKey = randomBytes(32);
  const parsed = parseBffSessionKeyring(
    JSON.stringify({
      activeKeyId: "new",
      keys: { old: oldKey.toString("base64"), new: newKey.toString("base64") },
    }),
  );
  assert.equal(parsed.activeKeyId, "new");
  assert.deepEqual(parsed.keys.old, oldKey);
  assert.deepEqual(parsed.keys.new, newKey);

  for (const invalid of [
    "not-json",
    JSON.stringify({ activeKeyId: "missing", keys: { current: newKey.toString("base64") } }),
    JSON.stringify({
      activeKeyId: "current",
      keys: { current: randomBytes(16).toString("base64") },
    }),
    JSON.stringify({ activeKeyId: "current", keys: { current: `${newKey.toString("base64")}= ` } }),
  ]) {
    assert.throws(() => parseBffSessionKeyring(invalid), /BFF session keyring/);
  }
});

test("BFF rate-limit hash key is an independent canonical 32-byte secret", () => {
  const encoded = randomBytes(32).toString("base64");
  assert.deepEqual(parseBffRateLimitHashKey(encoded), Buffer.from(encoded, "base64"));
  for (const invalid of [
    "not-base64",
    randomBytes(31).toString("base64"),
    randomBytes(33).toString("base64"),
    `${encoded}=`,
  ]) {
    assert.throws(() => parseBffRateLimitHashKey(invalid), /rate-limit hash key/);
  }
});

test("BFF rate-limit hash keyring accepts a bridged rotation and rejects ambiguity", () => {
  const oldKey = randomBytes(32);
  const newKey = randomBytes(32);
  const legacy = parseBffRateLimitHashKeyring(oldKey.toString("base64"));
  assert.equal(legacy.activeKeyId, "legacy");
  assert.deepEqual(legacy.keys.legacy, oldKey);

  const rotated = parseBffRateLimitHashKeyring(
    JSON.stringify({
      activeKeyId: "2026-08",
      keys: {
        "2026-07": oldKey.toString("base64"),
        "2026-08": newKey.toString("base64"),
      },
    }),
  );
  assert.equal(rotated.activeKeyId, "2026-08");
  assert.deepEqual(rotated.keys["2026-07"], oldKey);
  assert.deepEqual(rotated.keys["2026-08"], newKey);

  for (const invalid of [
    "{}",
    JSON.stringify({ activeKeyId: "invalid key id", keys: {} }),
    JSON.stringify({ activeKeyId: "missing", keys: { current: newKey.toString("base64") } }),
    JSON.stringify({
      activeKeyId: "new",
      keys: { old: oldKey.toString("base64"), new: oldKey.toString("base64") },
    }),
    JSON.stringify({
      activeKeyId: "fifth",
      keys: Object.fromEntries(
        Array.from({ length: 5 }, (_, index) => [
          index === 4 ? "fifth" : `retained-${index}`,
          randomBytes(32).toString("base64"),
        ]),
      ),
    }),
  ]) {
    assert.throws(() => parseBffRateLimitHashKeyring(invalid), /rate-limit hash keyring/);
  }
});

test("BFF PostgreSQL URL validation keeps TLS and client options outside the secret URL", () => {
  const valid = "postgresql://bff:encoded%2Fpassword@db.internal:5432/hexdns_manager";
  assert.equal(validateBffPostgresConnectionString(valid), valid);
  for (const invalid of [
    "http://bff:password@db.internal/hexdns_manager",
    "postgresql://bff@db.internal/hexdns_manager",
    "postgresql://bff:password@db.internal/",
    "postgresql://bff:password@db.internal/hexdns_manager/extra",
    "postgresql://bff:password@db.internal/hexdns_manager?sslmode=disable",
    "postgresql://bff:password@db.internal/hexdns_manager?options=-c%20role%3Downer",
  ]) {
    assert.throws(() => validateBffPostgresConnectionString(invalid), /BFF database URL/);
  }
});

test("production wiring requires shared custody, private files, TLS, and bounded database work", async () => {
  const source = await readFile(
    new URL("../../deploy/onprem/images/console-server.mjs", import.meta.url),
    "utf8",
  );
  const dockerfile = await readFile(
    new URL("../../deploy/onprem/images/console.Dockerfile", import.meta.url),
    "utf8",
  );
  const compose = await readFile(
    new URL("../../deploy/onprem/docker-compose.vm1-management.yml", import.meta.url),
    "utf8",
  );

  for (const contract of [
    "HEXDNS_BFF_SESSION_STORE",
    "HEXDNS_BFF_ALLOW_PROCESS_LOCAL_SESSION_STORE",
    "HEXDNS_BFF_DATABASE_URL_FILE",
    "HEXDNS_BFF_SESSION_KEYRING_FILE",
    "HEXDNS_BFF_RATE_LIMIT_HASH_KEY_FILE",
    "HEXDNS_BFF_SESSION_ABSOLUTE_TTL_MS",
    "HEXDNS_BFF_SESSION_IDLE_TTL_MS",
    "HEXDNS_BFF_MAX_SESSIONS",
    "requiredPositiveIntegerEnvironment",
    "HEXDNS_BFF_LOGIN_ACCOUNT_RATE_LIMIT_WINDOW_MS",
    "HEXDNS_BFF_LOGIN_ACCOUNT_RATE_LIMIT_MAX_ATTEMPTS",
    "HEXDNS_BFF_TRUSTED_PROXY_ADDRESSES",
    "HEXDNS_BFF_LOCAL_STEP_UP_MAX_AGE_SECONDS",
    "HEXDNS_BFF_OIDC_STEP_UP_MAX_AGE_SECONDS",
    "parseTrustedProxyAddresses",
    "parseBffRateLimitHashKeyring",
    "rateLimitHashKeys",
    "HEXDNS_BFF_DATABASE_TLS_MODE",
    "rejectUnauthorized: true",
    "HEXDNS_BFF_DATABASE_STATEMENT_TIMEOUT_MS",
    "HEXDNS_BFF_DATABASE_LOCK_TIMEOUT_MS",
    "HEXDNS_BFF_DATABASE_IDLE_TRANSACTION_TIMEOUT_MS",
    "readBoundedPrivateFile",
    "onSecurityEvent",
    "hexdns.bff.security-event/v1",
    "observedAt",
    "severity",
    "eventType",
    "affectedSessionCount",
  ]) {
    assert.match(source, new RegExp(contract));
  }
  assert.match(source, /metadata\.isSymbolicLink\(\)/);
  assert.match(source, /metadata\.mode & 0o077/);
  assert.match(dockerfile, /COPY hexdns-console\/server\/bff-session-store\.mjs/);
  assert.match(dockerfile, /bun install --frozen-lockfile --ignore-scripts/);
  assert.match(dockerfile, /ENV HEXDNS_BFF_SESSION_STORE=postgres/);
  assert.doesNotMatch(dockerfile, /ENV HEXDNS_BFF_SESSION_ABSOLUTE_TTL_MS=/);
  assert.doesNotMatch(dockerfile, /ENV HEXDNS_BFF_SESSION_IDLE_TTL_MS=/);
  assert.doesNotMatch(dockerfile, /ENV HEXDNS_BFF_MAX_SESSIONS=/);
  assert.match(dockerfile, /ENV HEXDNS_BFF_LOGIN_ACCOUNT_RATE_LIMIT_WINDOW_MS=300000/);
  assert.match(dockerfile, /ENV HEXDNS_BFF_LOGIN_ACCOUNT_RATE_LIMIT_MAX_ATTEMPTS=10/);
  assert.match(dockerfile, /ENV HEXDNS_BFF_TRUSTED_PROXY_ADDRESSES=/);
  assert.match(
    compose,
    /HEXDNS_BFF_SESSION_ABSOLUTE_TTL_MS: \$\{HEXDNS_BFF_SESSION_ABSOLUTE_TTL_MS:\?set in deploy\/onprem\/\.env\}/,
  );
  assert.match(
    compose,
    /HEXDNS_BFF_SESSION_IDLE_TTL_MS: \$\{HEXDNS_BFF_SESSION_IDLE_TTL_MS:\?set in deploy\/onprem\/\.env\}/,
  );
  assert.match(
    compose,
    /HEXDNS_BFF_MAX_SESSIONS: \$\{HEXDNS_BFF_MAX_SESSIONS:\?set in deploy\/onprem\/\.env\}/,
  );
  assert.match(
    compose,
    /HEXDNS_BFF_LOGIN_ACCOUNT_RATE_LIMIT_WINDOW_MS: \$\{HEXDNS_BFF_LOGIN_ACCOUNT_RATE_LIMIT_WINDOW_MS:\?set in deploy\/onprem\/\.env\}/,
  );
  assert.match(
    compose,
    /HEXDNS_BFF_LOGIN_ACCOUNT_RATE_LIMIT_MAX_ATTEMPTS: \$\{HEXDNS_BFF_LOGIN_ACCOUNT_RATE_LIMIT_MAX_ATTEMPTS:\?set in deploy\/onprem\/\.env\}/,
  );
  assert.match(compose, /HEXDNS_BFF_TRUSTED_PROXY_ADDRESSES:/);
  assert.match(compose, /HEXDNS_BFF_LOCAL_STEP_UP_MAX_AGE_SECONDS: "?\$\{/);
  assert.match(compose, /HEXDNS_BFF_OIDC_STEP_UP_MAX_AGE_SECONDS:/);
});

function keyring() {
  return {
    activeKeyId: "active-2026-07",
    keys: { "active-2026-07": randomBytes(32) },
  };
}
