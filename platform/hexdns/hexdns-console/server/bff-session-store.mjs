import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";

const PAYLOAD_SCHEMA = "hexdns-bff-session-v1";
const MAX_PAYLOAD_BYTES = 128 * 1024;
const ENTRY_KINDS = new Set(["session", "oidc_transaction", "login_reservation"]);
const SESSION_AUTH_MODES = new Set(["local", "oidc"]);
const CAPACITY_LOCK_ID = 1_212_504_646;
const RATE_LIMIT_SCOPES = new Set(["login", "login_account", "api"]);
const RATE_LIMIT_CAPACITY_LOCK_IDS = new Map([
  ["login", 1_212_504_647],
  ["api", 1_212_504_648],
  ["login_account", 1_212_504_651],
]);
const RATE_LIMIT_IDENTITY_LOCK_NAMESPACES = new Map([
  ["login", 1_212_504_649],
  ["api", 1_212_504_650],
  ["login_account", 1_212_504_652],
]);
const MAX_RATE_LIMIT_HASH_KEYS = 4;
const OIDC_IDENTITY_LOCK_SEED = 1_212_504_653;

export class BffSessionStoreIntegrityError extends Error {
  constructor() {
    super("BFF session payload integrity verification failed");
    this.name = "BffSessionStoreIntegrityError";
  }
}

export function validateBffPostgresConnectionString(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error("BFF database URL is invalid");
  }
  if (
    !new Set(["postgres:", "postgresql:"]).has(url.protocol) ||
    !url.username ||
    !url.password ||
    !url.hostname ||
    !/^\/[A-Za-z0-9_.-]+$/.test(url.pathname) ||
    url.hash
  ) {
    throw new Error("BFF database URL is invalid");
  }
  if (url.search) {
    throw new Error("BFF database URL must not override the reviewed connection configuration");
  }
  return value;
}

export function parseBffSessionKeyring(text) {
  let document;
  try {
    document = JSON.parse(text);
  } catch {
    throw new Error("BFF session keyring must be valid JSON");
  }
  if (!plainObject(document) || !plainObject(document.keys)) {
    throw new Error("BFF session keyring must contain an activeKeyId and keys object");
  }
  const activeKeyId = validKeyId(document.activeKeyId);
  const entries = Object.entries(document.keys);
  if (entries.length === 0 || entries.length > 8) {
    throw new Error("BFF session keyring must contain between one and eight keys");
  }
  const keys = {};
  for (const [id, encoded] of entries) {
    validKeyId(id);
    if (typeof encoded !== "string" || encoded.length > 128) {
      throw new Error("BFF session keyring values must be canonical Base64 keys");
    }
    const key = Buffer.from(encoded, "base64");
    if (key.length !== 32 || key.toString("base64") !== encoded) {
      throw new Error("BFF session keyring values must decode to exactly 32 bytes");
    }
    keys[id] = key;
  }
  if (!Object.hasOwn(keys, activeKeyId)) {
    throw new Error("BFF session keyring activeKeyId is not present in keys");
  }
  return { activeKeyId, keys };
}

export function parseBffRateLimitHashKey(text) {
  if (typeof text !== "string" || text.length > 128) {
    throw new Error("BFF rate-limit hash key must be a canonical Base64 value");
  }
  const encoded = text.trim();
  const key = Buffer.from(encoded, "base64");
  if (key.length !== 32 || key.toString("base64") !== encoded) {
    throw new Error("BFF rate-limit hash key must decode to exactly 32 bytes");
  }
  return key;
}

export function parseBffRateLimitHashKeyring(text) {
  if (typeof text !== "string") {
    throw new Error("BFF rate-limit hash keyring must be a canonical Base64 key or JSON");
  }
  const value = text.trim();
  if (!value.startsWith("{")) {
    return { activeKeyId: "legacy", keys: { legacy: parseBffRateLimitHashKey(value) } };
  }

  let document;
  try {
    document = JSON.parse(value);
  } catch {
    throw new Error("BFF rate-limit hash keyring must be valid JSON");
  }
  if (!plainObject(document) || !plainObject(document.keys)) {
    throw new Error("BFF rate-limit hash keyring must contain an activeKeyId and keys object");
  }
  const activeKeyId = validRateLimitKeyId(document.activeKeyId);
  const entries = Object.entries(document.keys);
  if (entries.length === 0 || entries.length > MAX_RATE_LIMIT_HASH_KEYS) {
    throw new Error("BFF rate-limit hash keyring must contain between one and four keys");
  }
  const keys = {};
  const distinctKeys = new Set();
  for (const [id, encoded] of entries) {
    validRateLimitKeyId(id);
    if (typeof encoded !== "string" || encoded.length > 128) {
      throw new Error("BFF rate-limit hash keyring values must be canonical Base64 keys");
    }
    const key = Buffer.from(encoded, "base64");
    if (key.length !== 32 || key.toString("base64") !== encoded) {
      throw new Error("BFF rate-limit hash keyring values must decode to exactly 32 bytes");
    }
    const fingerprint = key.toString("hex");
    if (distinctKeys.has(fingerprint)) {
      throw new Error("BFF rate-limit hash keyring must not contain duplicate key material");
    }
    distinctKeys.add(fingerprint);
    keys[id] = key;
  }
  if (!Object.hasOwn(keys, activeKeyId)) {
    throw new Error("BFF rate-limit hash keyring activeKeyId is not present in keys");
  }
  return { activeKeyId, keys };
}

export function createBffSessionPayloadCodec(keyring) {
  const normalized = normalizeKeyring(keyring);
  return {
    encrypt(payload, metadata) {
      const encryptionKeyId = normalized.activeKeyId;
      const aad = additionalAuthenticatedData(metadata, encryptionKeyId);
      const plaintext = encodePayload(payload);
      const nonce = randomBytes(12);
      const cipher = createCipheriv("aes-256-gcm", normalized.keys.get(encryptionKeyId), nonce);
      cipher.setAAD(aad);
      const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
      return {
        encryptionKeyId,
        nonce,
        ciphertext,
        authTag: cipher.getAuthTag(),
      };
    },
    decrypt(encrypted, metadata) {
      try {
        const keyId = validKeyId(encrypted?.encryptionKeyId);
        const key = normalized.keys.get(keyId);
        const nonce = exactBuffer(encrypted?.nonce, 12);
        const ciphertext = boundedBuffer(encrypted?.ciphertext, 1, MAX_PAYLOAD_BYTES + 32);
        const authTag = exactBuffer(encrypted?.authTag, 16);
        if (!key) throw new Error("unknown key");
        const decipher = createDecipheriv("aes-256-gcm", key, nonce);
        decipher.setAAD(additionalAuthenticatedData(metadata, keyId));
        decipher.setAuthTag(authTag);
        const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
        if (plaintext.length > MAX_PAYLOAD_BYTES) throw new Error("payload too large");
        const payload = JSON.parse(plaintext.toString("utf8"));
        if (!plainObject(payload)) throw new Error("payload is not an object");
        return payload;
      } catch {
        throw new BffSessionStoreIntegrityError();
      }
    },
  };
}

export function createMemoryBffSessionStore() {
  const entries = new Map();
  const rateLimits = new Map([
    ["login", new Map()],
    ["login_account", new Map()],
    ["api", new Map()],
  ]);
  let exclusiveTail = Promise.resolve();

  async function exclusive(operation) {
    const previous = exclusiveTail;
    let release;
    exclusiveTail = new Promise((resolve) => {
      release = resolve;
    });
    await previous;
    try {
      return await operation();
    } finally {
      release();
    }
  }

  return {
    async assertReady() {},
    async reserveLogin(values) {
      return exclusive(() =>
        createMemoryEntry(entries, {
          key: values.key,
          kind: "login_reservation",
          authMode: null,
          payload: {},
          currentTime: values.currentTime,
          absoluteExpiresAt: values.expiresAt,
          idleExpiresAt: null,
          maxEntries: values.maxEntries,
        }),
      );
    },
    async createOidcTransaction(values) {
      return exclusive(() =>
        createMemoryEntry(entries, {
          key: values.key,
          kind: "oidc_transaction",
          authMode: null,
          payload: values.transaction,
          currentTime: values.currentTime,
          absoluteExpiresAt: values.expiresAt,
          idleExpiresAt: null,
          maxEntries: values.maxEntries,
        }),
      );
    },
    async consumeOidcTransaction({ key, currentTime, reservationExpiresAt }) {
      return exclusive(() => {
        const entry = entries.get(validKeyHash(key));
        if (!entry || entry.kind !== "oidc_transaction") return { status: "missing" };
        if (entry.absoluteExpiresAt <= currentTime) {
          entries.delete(key);
          return { status: "expired" };
        }
        entry.kind = "login_reservation";
        entry.authMode = null;
        entry.revision += 1;
        entry.absoluteExpiresAt = reservationExpiresAt;
        entry.idleExpiresAt = null;
        const transaction = entry.payload;
        entry.payload = {};
        return { status: "consumed", transaction };
      });
    },
    async completeSession({ reservationKey, sessionKey, session, currentTime }) {
      return exclusive(() => {
        validSession(session);
        const entry = entries.get(validKeyHash(reservationKey));
        if (
          !entry ||
          entry.kind !== "login_reservation" ||
          entry.absoluteExpiresAt <= currentTime ||
          entries.has(validKeyHash(sessionKey))
        ) {
          if (entry?.absoluteExpiresAt <= currentTime) entries.delete(reservationKey);
          return false;
        }
        entries.delete(reservationKey);
        entries.set(sessionKey, {
          key: sessionKey,
          kind: "session",
          authMode: session.authMode,
          oidcIdentityHash: sessionIdentityHash(session),
          revision: entry.revision + 1,
          absoluteExpiresAt: session.absoluteExpiresAt,
          idleExpiresAt: session.idleExpiresAt,
          payload: structuredClone(session),
        });
        return true;
      });
    },
    async resolveSession({ key, currentTime }) {
      return exclusive(() => {
        const entry = entries.get(validKeyHash(key));
        if (!entry || entry.kind !== "session") return { status: "missing" };
        if (entryExpired(entry, currentTime)) {
          entries.delete(key);
          return { status: "expired" };
        }
        return { status: "found", session: structuredClone(entry.payload) };
      });
    },
    async mutateSession({ key, currentTime, oidcIdentityHash, oidcSubject, mutate }) {
      return exclusive(async () => {
        const entry = entries.get(validKeyHash(key));
        if (!entry || entry.kind !== "session") return { status: "missing" };
        if (entryExpired(entry, currentTime)) {
          entries.delete(key);
          return { status: "expired" };
        }
        validateExpectedOidcIdentity(entry, oidcIdentityHash, oidcSubject);
        const outcome = await mutate(structuredClone(entry.payload));
        if (outcome?.action === "delete") {
          entries.delete(key);
          return { status: "deleted", value: outcome.value };
        }
        if (outcome?.action === "revoke_oidc_identity") {
          const identityHash = validOidcIdentityHash(outcome.oidcIdentityHash);
          const subject = validOidcSubject(outcome.oidcSubject);
          if (identityHash !== oidcIdentityHash || subject !== oidcSubject) {
            throw new BffSessionStoreIntegrityError();
          }
          const sessions = [];
          for (const [candidateKey, candidate] of entries) {
            if (candidate.kind !== "session" || candidate.authMode !== "oidc") continue;
            if (
              candidate.oidcIdentityHash !== identityHash &&
              !(candidate.oidcIdentityHash == null && candidate.payload.subject === subject)
            ) {
              continue;
            }
            sessions.push(structuredClone(candidate.payload));
            entries.delete(candidateKey);
          }
          return {
            status: "deleted",
            value: { ...outcome.value, sessionsToRevoke: sessions },
          };
        }
        if (outcome?.action !== "update") throw new Error("BFF session mutation is invalid");
        validSession(outcome.session);
        entry.authMode = outcome.session.authMode;
        entry.oidcIdentityHash = sessionIdentityHash(outcome.session);
        entry.revision += 1;
        entry.absoluteExpiresAt = outcome.session.absoluteExpiresAt;
        entry.idleExpiresAt = outcome.session.idleExpiresAt;
        entry.payload = structuredClone(outcome.session);
        return {
          status: "updated",
          session: structuredClone(outcome.session),
          value: outcome.value,
        };
      });
    },
    async takeSession({ key, currentTime }) {
      return exclusive(() => {
        const entry = entries.get(validKeyHash(key));
        if (!entry || entry.kind !== "session") return { status: "missing" };
        entries.delete(key);
        if (entryExpired(entry, currentTime)) return { status: "expired" };
        return { status: "found", session: structuredClone(entry.payload) };
      });
    },
    async deleteEntry({ key }) {
      return exclusive(() => entries.delete(validKeyHash(key)));
    },
    async consumeRateLimit(values) {
      return exclusive(() => consumeMemoryRateLimit(rateLimits, values));
    },
    async close() {},
  };
}

export function createPostgresBffSessionStore({ pool, keyring }) {
  if (!pool || typeof pool.connect !== "function" || typeof pool.query !== "function") {
    throw new Error("a PostgreSQL connection pool is required for BFF session storage");
  }
  const codec = createBffSessionPayloadCodec(keyring);

  return {
    async assertReady() {
      const result = await pool.query(`
        SELECT
          current_user AS current_user,
          COALESCE((SELECT rolsuper FROM pg_roles WHERE rolname = current_user), true) AS is_superuser,
          COALESCE((SELECT rolcreaterole FROM pg_roles WHERE rolname = current_user), true) AS can_create_role,
          COALESCE((SELECT rolcreatedb FROM pg_roles WHERE rolname = current_user), true) AS can_create_database,
          COALESCE((SELECT rolinherit FROM pg_roles WHERE rolname = current_user), false) AS inherits_roles,
          pg_has_role(current_user, 'hexdns_bff_session_runtime', 'MEMBER') AS has_runtime_membership,
          EXISTS (
            SELECT 1
            FROM pg_roles candidate
            WHERE candidate.rolname NOT IN (current_user, 'hexdns_bff_session_runtime')
              AND pg_has_role(current_user, candidate.oid, 'MEMBER')
          ) AS has_unapproved_membership,
          has_schema_privilege(current_user, 'public', 'USAGE') AS has_schema_usage,
          has_schema_privilege(current_user, 'public', 'CREATE') AS can_create_in_public,
          has_database_privilege(current_user, current_database(), 'CREATE') AS can_create_schema,
          has_table_privilege(current_user, 'public.bff_session_state', 'SELECT')
            AND has_table_privilege(current_user, 'public.bff_session_state', 'INSERT')
            AND has_table_privilege(current_user, 'public.bff_session_state', 'UPDATE')
            AND has_table_privilege(current_user, 'public.bff_session_state', 'DELETE')
            AND has_table_privilege(current_user, 'public.bff_rate_limit_state', 'SELECT')
            AND has_table_privilege(current_user, 'public.bff_rate_limit_state', 'INSERT')
            AND has_table_privilege(current_user, 'public.bff_rate_limit_state', 'UPDATE')
            AND has_table_privilege(current_user, 'public.bff_rate_limit_state', 'DELETE') AS has_store_access,
          has_table_privilege(current_user, 'public.bff_session_state', 'TRUNCATE')
            OR has_table_privilege(current_user, 'public.bff_session_state', 'REFERENCES')
            OR has_table_privilege(current_user, 'public.bff_session_state', 'TRIGGER')
            OR has_table_privilege(current_user, 'public.bff_rate_limit_state', 'TRUNCATE')
            OR has_table_privilege(current_user, 'public.bff_rate_limit_state', 'REFERENCES')
            OR has_table_privilege(current_user, 'public.bff_rate_limit_state', 'TRIGGER')
            AS has_excess_store_access,
          EXISTS (
            SELECT 1
            FROM pg_class relation
            JOIN pg_namespace namespace ON namespace.oid = relation.relnamespace
            WHERE namespace.nspname !~ '^pg_'
              AND namespace.nspname <> 'information_schema'
              AND NOT (
                namespace.nspname = 'public'
                AND relation.relname IN ('bff_session_state', 'bff_rate_limit_state')
              )
              AND relation.relkind IN ('r', 'p', 'v', 'm', 'f')
              AND (
                has_table_privilege(current_user, relation.oid, 'SELECT')
                OR has_table_privilege(current_user, relation.oid, 'INSERT')
                OR has_table_privilege(current_user, relation.oid, 'UPDATE')
                OR has_table_privilege(current_user, relation.oid, 'DELETE')
                OR has_table_privilege(current_user, relation.oid, 'TRUNCATE')
                OR has_table_privilege(current_user, relation.oid, 'REFERENCES')
                OR has_table_privilege(current_user, relation.oid, 'TRIGGER')
                OR has_any_column_privilege(current_user, relation.oid, 'SELECT')
                OR has_any_column_privilege(current_user, relation.oid, 'INSERT')
                OR has_any_column_privilege(current_user, relation.oid, 'UPDATE')
                OR has_any_column_privilege(current_user, relation.oid, 'REFERENCES')
              )
          ) AS has_other_relation_access,
          EXISTS (
            SELECT 1
            FROM pg_class sequence
            JOIN pg_namespace namespace ON namespace.oid = sequence.relnamespace
            WHERE namespace.nspname !~ '^pg_'
              AND namespace.nspname <> 'information_schema'
              AND sequence.relkind = 'S'
              AND (
                has_sequence_privilege(current_user, sequence.oid, 'USAGE')
                OR has_sequence_privilege(current_user, sequence.oid, 'SELECT')
                OR has_sequence_privilege(current_user, sequence.oid, 'UPDATE')
              )
          ) AS has_sequence_access,
          COALESCE((SELECT rolreplication FROM pg_roles WHERE rolname = current_user), true) AS can_replicate,
          COALESCE((SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user), true) AS can_bypass_rls
      `);
      const row = result.rows[0];
      if (
        !row ||
        row.is_superuser ||
        row.can_create_role ||
        row.can_create_database ||
        !row.inherits_roles ||
        !row.has_runtime_membership ||
        row.has_unapproved_membership ||
        !row.has_schema_usage ||
        row.can_create_in_public ||
        row.can_create_schema ||
        row.can_replicate ||
        row.can_bypass_rls ||
        !row.has_store_access ||
        row.has_excess_store_access ||
        row.has_other_relation_access ||
        row.has_sequence_access
      ) {
        throw new Error("BFF database role does not satisfy the least-privilege contract");
      }
      const columns = await pool.query(`
        SELECT table_name, column_name
        FROM information_schema.columns
        WHERE table_schema = 'public'
          AND table_name IN ('bff_session_state', 'bff_rate_limit_state')
      `);
      const actual = new Set(
        columns.rows.map(({ table_name: table, column_name: name }) => `${table}.${name}`),
      );
      for (const required of [
        "bff_session_state.key_hash",
        "bff_session_state.kind",
        "bff_session_state.auth_mode",
        "bff_session_state.oidc_identity_hash",
        "bff_session_state.encryption_key_id",
        "bff_session_state.revision",
        "bff_session_state.nonce",
        "bff_session_state.ciphertext",
        "bff_session_state.auth_tag",
        "bff_session_state.absolute_expires_at",
        "bff_session_state.idle_expires_at",
        "bff_rate_limit_state.scope",
        "bff_rate_limit_state.key_hash",
        "bff_rate_limit_state.request_count",
        "bff_rate_limit_state.window_expires_at",
      ]) {
        if (!actual.has(required)) throw new Error("BFF session-store schema is incomplete");
      }
    },
    async reserveLogin(values) {
      return createPostgresEntry(pool, codec, {
        key: values.key,
        kind: "login_reservation",
        authMode: null,
        payload: {},
        currentTime: values.currentTime,
        absoluteExpiresAt: values.expiresAt,
        idleExpiresAt: null,
        maxEntries: values.maxEntries,
      });
    },
    async createOidcTransaction(values) {
      return createPostgresEntry(pool, codec, {
        key: values.key,
        kind: "oidc_transaction",
        authMode: null,
        payload: values.transaction,
        currentTime: values.currentTime,
        absoluteExpiresAt: values.expiresAt,
        idleExpiresAt: null,
        maxEntries: values.maxEntries,
      });
    },
    async consumeOidcTransaction({ key, currentTime, reservationExpiresAt }) {
      return withTransaction(pool, async (client) => {
        const row = await selectEntryForUpdate(client, key);
        if (!row || row.kind !== "oidc_transaction") return { status: "missing" };
        const metadata = rowMetadata(row);
        if (metadata.absoluteExpiresAt <= currentTime) {
          await deleteEntry(client, key);
          return { status: "expired" };
        }
        const transaction = codec.decrypt(encryptedRow(row), metadata);
        const next = {
          keyHash: key,
          kind: "login_reservation",
          authMode: null,
          revision: metadata.revision + 1,
          absoluteExpiresAt: reservationExpiresAt,
          idleExpiresAt: null,
        };
        await updateEntry(client, codec, key, next, {});
        return { status: "consumed", transaction };
      });
    },
    async completeSession({ reservationKey, sessionKey, session, currentTime }) {
      validSession(session);
      return withTransaction(pool, async (client) => {
        const oidcIdentityHash = sessionIdentityHash(session);
        if (oidcIdentityHash) await lockOidcIdentity(client, oidcIdentityHash);
        const row = await selectEntryForUpdate(client, reservationKey);
        if (!row || row.kind !== "login_reservation") return false;
        const metadata = rowMetadata(row);
        if (metadata.absoluteExpiresAt <= currentTime) {
          await deleteEntry(client, reservationKey);
          return false;
        }
        const next = {
          keyHash: validKeyHash(sessionKey),
          kind: "session",
          authMode: session.authMode,
          oidcIdentityHash,
          revision: metadata.revision + 1,
          absoluteExpiresAt: session.absoluteExpiresAt,
          idleExpiresAt: session.idleExpiresAt,
        };
        await updateEntry(client, codec, reservationKey, next, session);
        return true;
      });
    },
    async resolveSession({ key, currentTime }) {
      return withTransaction(pool, async (client) => {
        const row = await selectEntryForUpdate(client, key);
        if (!row || row.kind !== "session") return { status: "missing" };
        const metadata = rowMetadata(row);
        if (metadataExpired(metadata, currentTime)) {
          await deleteEntry(client, key);
          return { status: "expired" };
        }
        return { status: "found", session: codec.decrypt(encryptedRow(row), metadata) };
      });
    },
    async mutateSession({ key, currentTime, oidcIdentityHash, oidcSubject, mutate }) {
      return withTransaction(pool, async (client) => {
        const expectedIdentityHash = optionalOidcIdentityHash(oidcIdentityHash);
        const expectedSubject = optionalOidcSubject(oidcSubject);
        if ((expectedIdentityHash == null) !== (expectedSubject == null)) {
          throw new Error("BFF OIDC mutation identity is incomplete");
        }
        if (expectedIdentityHash) await lockOidcIdentity(client, expectedIdentityHash);
        const row = await selectEntryForUpdate(client, key);
        if (!row || row.kind !== "session") return { status: "missing" };
        const metadata = rowMetadata(row);
        if (metadataExpired(metadata, currentTime)) {
          await deleteEntry(client, key);
          return { status: "expired" };
        }
        const session = codec.decrypt(encryptedRow(row), metadata);
        validateExpectedOidcIdentity(
          { ...metadata, payload: session },
          expectedIdentityHash,
          expectedSubject,
        );
        const outcome = await mutate(session);
        if (outcome?.action === "delete") {
          await deleteEntry(client, key);
          return { status: "deleted", value: outcome.value };
        }
        if (outcome?.action === "revoke_oidc_identity") {
          const identityHash = validOidcIdentityHash(outcome.oidcIdentityHash);
          const subject = validOidcSubject(outcome.oidcSubject);
          if (identityHash !== expectedIdentityHash || subject !== expectedSubject) {
            throw new BffSessionStoreIntegrityError();
          }
          const sessions = await takePostgresOidcIdentitySessions(
            client,
            codec,
            identityHash,
            subject,
          );
          return {
            status: "deleted",
            value: { ...outcome.value, sessionsToRevoke: sessions },
          };
        }
        if (outcome?.action !== "update") throw new Error("BFF session mutation is invalid");
        validSession(outcome.session);
        const next = {
          keyHash: key,
          kind: "session",
          authMode: outcome.session.authMode,
          oidcIdentityHash: sessionIdentityHash(outcome.session),
          revision: metadata.revision + 1,
          absoluteExpiresAt: outcome.session.absoluteExpiresAt,
          idleExpiresAt: outcome.session.idleExpiresAt,
        };
        await updateEntry(client, codec, key, next, outcome.session);
        return { status: "updated", session: outcome.session, value: outcome.value };
      });
    },
    async takeSession({ key, currentTime }) {
      return withTransaction(pool, async (client) => {
        const row = await selectEntryForUpdate(client, key);
        if (!row || row.kind !== "session") return { status: "missing" };
        await deleteEntry(client, key);
        const metadata = rowMetadata(row);
        if (metadataExpired(metadata, currentTime)) return { status: "expired" };
        return { status: "found", session: codec.decrypt(encryptedRow(row), metadata) };
      });
    },
    async deleteEntry({ key }) {
      const result = await pool.query(`DELETE FROM bff_session_state WHERE key_hash = $1`, [
        validKeyHash(key),
      ]);
      return result.rowCount > 0;
    },
    async consumeRateLimit(values) {
      validateRateLimitValues(values);
      return withTransaction(pool, async (client) => consumePostgresRateLimit(client, values));
    },
    async close() {
      await pool.end();
    },
  };
}

const ENTRY_COLUMNS = `
  key_hash, kind, auth_mode, oidc_identity_hash, encryption_key_id, revision::text,
  nonce, ciphertext, auth_tag,
  (extract(epoch FROM absolute_expires_at) * 1000)::bigint::text AS absolute_expires_at_ms,
  CASE WHEN idle_expires_at IS NULL THEN NULL
       ELSE (extract(epoch FROM idle_expires_at) * 1000)::bigint::text END AS idle_expires_at_ms
`;

const SELECT_ENTRY = `
  SELECT ${ENTRY_COLUMNS}
  FROM bff_session_state
  WHERE key_hash = $1
`;

async function createPostgresEntry(pool, codec, values) {
  validateEntryValues(values);
  return withTransaction(pool, async (client) => {
    await client.query(`SELECT pg_advisory_xact_lock(${CAPACITY_LOCK_ID})`);
    await client.query(
      `DELETE FROM bff_session_state
       WHERE absolute_expires_at <= $1::timestamptz
          OR (kind = 'session' AND idle_expires_at <= $1::timestamptz)`,
      [isoTime(values.currentTime)],
    );
    const countResult = await client.query(
      `SELECT count(*)::integer AS count FROM bff_session_state`,
    );
    if (countResult.rows[0].count >= values.maxEntries) return false;
    const metadata = {
      keyHash: values.key,
      kind: values.kind,
      authMode: values.authMode,
      oidcIdentityHash: null,
      revision: 1,
      absoluteExpiresAt: values.absoluteExpiresAt,
      idleExpiresAt: values.idleExpiresAt,
    };
    const encrypted = codec.encrypt(values.payload, metadata);
    const result = await client.query(
      `INSERT INTO bff_session_state
         (key_hash, kind, auth_mode, oidc_identity_hash, encryption_key_id, revision,
          nonce, ciphertext, auth_tag, absolute_expires_at, idle_expires_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::timestamptz, $11::timestamptz)
       ON CONFLICT (key_hash) DO NOTHING`,
      [
        metadata.keyHash,
        metadata.kind,
        metadata.authMode,
        metadata.oidcIdentityHash,
        encrypted.encryptionKeyId,
        metadata.revision,
        encrypted.nonce,
        encrypted.ciphertext,
        encrypted.authTag,
        isoTime(metadata.absoluteExpiresAt),
        metadata.idleExpiresAt == null ? null : isoTime(metadata.idleExpiresAt),
      ],
    );
    return result.rowCount === 1;
  });
}

async function updateEntry(client, codec, previousKey, metadata, payload) {
  const value = validateMetadata(metadata);
  const encrypted = codec.encrypt(payload, value);
  const result = await client.query(
    `UPDATE bff_session_state
     SET key_hash = $2, kind = $3, auth_mode = $4, oidc_identity_hash = $5,
         encryption_key_id = $6, revision = $7, nonce = $8, ciphertext = $9, auth_tag = $10,
         absolute_expires_at = $11::timestamptz, idle_expires_at = $12::timestamptz,
         updated_at = now()
     WHERE key_hash = $1`,
    [
      validKeyHash(previousKey),
      value.keyHash,
      value.kind,
      value.authMode,
      value.oidcIdentityHash,
      encrypted.encryptionKeyId,
      value.revision,
      encrypted.nonce,
      encrypted.ciphertext,
      encrypted.authTag,
      isoTime(value.absoluteExpiresAt),
      value.idleExpiresAt == null ? null : isoTime(value.idleExpiresAt),
    ],
  );
  if (result.rowCount !== 1) throw new Error("BFF session state changed unexpectedly");
}

async function selectEntryForUpdate(client, key) {
  const result = await client.query(`${SELECT_ENTRY} FOR UPDATE`, [validKeyHash(key)]);
  return result.rows[0];
}

async function lockOidcIdentity(client, identityHash) {
  await client.query(`SELECT pg_advisory_xact_lock(hashtextextended($1::text, $2::bigint))`, [
    validOidcIdentityHash(identityHash),
    OIDC_IDENTITY_LOCK_SEED,
  ]);
}

async function takePostgresOidcIdentitySessions(client, codec, identityHash, subject) {
  const result = await client.query(
    `SELECT ${ENTRY_COLUMNS}
     FROM bff_session_state
     WHERE kind = 'session'
       AND auth_mode = 'oidc'
       AND (oidc_identity_hash = $1 OR oidc_identity_hash IS NULL)
     ORDER BY key_hash
     FOR UPDATE`,
    [validOidcIdentityHash(identityHash)],
  );
  const keys = [];
  const sessions = [];
  for (const row of result.rows) {
    const metadata = rowMetadata(row);
    const session = codec.decrypt(encryptedRow(row), metadata);
    if (
      metadata.oidcIdentityHash !== identityHash &&
      !(metadata.oidcIdentityHash == null && session.subject === subject)
    ) {
      continue;
    }
    validateExpectedOidcIdentity({ ...metadata, payload: session }, identityHash, subject);
    keys.push(metadata.keyHash);
    sessions.push(session);
  }
  if (keys.length > 0) {
    const deleted = await client.query(
      `DELETE FROM bff_session_state WHERE key_hash = ANY($1::text[])`,
      [keys],
    );
    if (deleted.rowCount !== keys.length) {
      throw new Error("BFF OIDC session containment changed unexpectedly");
    }
  }
  return sessions;
}

async function deleteEntry(client, key) {
  await client.query(`DELETE FROM bff_session_state WHERE key_hash = $1`, [validKeyHash(key)]);
}

async function withTransaction(pool, operation) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    try {
      const value = await operation(client);
      await client.query("COMMIT");
      return value;
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    }
  } finally {
    client.release();
  }
}

function consumeMemoryRateLimit(rateLimits, values) {
  const normalized = validateRateLimitValues(values);
  const entries = rateLimits.get(normalized.scope);
  if (normalized.keys.length > 1) {
    return consumeRotatingMemoryRateLimit(entries, normalized);
  }
  const existing = entries.get(normalized.key);
  if (existing && existing.windowExpiresAt > normalized.currentTime) {
    if (existing.requestCount >= normalized.limit) {
      return deniedRateLimit(existing.windowExpiresAt, normalized.currentTime);
    }
    existing.requestCount += 1;
    return { allowed: true };
  }
  if (existing) entries.delete(normalized.key);

  if (entries.size >= normalized.maxEntries) {
    for (const [key, candidate] of entries) {
      if (candidate.windowExpiresAt <= normalized.currentTime) entries.delete(key);
    }
  }
  if (entries.size >= normalized.maxEntries) {
    const earliestExpiry = Math.min(
      ...Array.from(entries.values(), ({ windowExpiresAt }) => windowExpiresAt),
    );
    return deniedRateLimit(earliestExpiry, normalized.currentTime);
  }

  entries.set(normalized.key, {
    requestCount: 1,
    windowExpiresAt: normalized.currentTime + normalized.windowMs,
  });
  return { allowed: true };
}

function consumeRotatingMemoryRateLimit(entries, values) {
  let requestCount = 0;
  let windowExpiresAt = 0;
  let hadAlias = false;
  for (const key of values.keys) {
    const entry = entries.get(key);
    if (!entry) continue;
    hadAlias = true;
    entries.delete(key);
    if (entry.windowExpiresAt <= values.currentTime) continue;
    requestCount = Math.min(values.limit, requestCount + entry.requestCount);
    windowExpiresAt = Math.max(windowExpiresAt, entry.windowExpiresAt);
  }

  if (!hadAlias) {
    if (entries.size >= values.maxEntries) {
      for (const [key, candidate] of entries) {
        if (candidate.windowExpiresAt <= values.currentTime) entries.delete(key);
      }
    }
    if (entries.size >= values.maxEntries) {
      const earliestExpiry = Math.min(
        ...Array.from(entries.values(), ({ windowExpiresAt: expiry }) => expiry),
      );
      return deniedRateLimit(earliestExpiry, values.currentTime);
    }
  }

  if (requestCount >= values.limit) {
    entries.set(values.key, { requestCount: values.limit, windowExpiresAt });
    return deniedRateLimit(windowExpiresAt, values.currentTime);
  }
  entries.set(values.key, {
    requestCount: requestCount + 1,
    windowExpiresAt: windowExpiresAt === 0 ? values.currentTime + values.windowMs : windowExpiresAt,
  });
  return { allowed: true };
}

async function consumePostgresRateLimit(client, values) {
  const normalized = validateRateLimitValues(values);
  const clock = await client.query(`
    SELECT (extract(epoch FROM clock_timestamp()) * 1000)::bigint::text AS current_time_ms
  `);
  const currentTime = Number(clock.rows[0]?.current_time_ms);
  if (!Number.isSafeInteger(currentTime) || currentTime < 0) {
    throw new Error("BFF rate-limit database clock is invalid");
  }

  if (normalized.keys.length > 1) {
    return consumeRotatingPostgresRateLimit(client, normalized, currentTime);
  }

  let row = await selectRateLimitForUpdate(client, normalized.scope, normalized.key);
  if (row) {
    return consumeLockedPostgresRateLimit(client, normalized, row, currentTime);
  }

  await client.query(`SELECT pg_advisory_xact_lock($1::bigint)`, [
    RATE_LIMIT_CAPACITY_LOCK_IDS.get(normalized.scope),
  ]);
  row = await selectRateLimitForUpdate(client, normalized.scope, normalized.key);
  if (row) {
    return consumeLockedPostgresRateLimit(client, normalized, row, currentTime);
  }

  const currentTimeISO = isoTime(currentTime);
  await client.query(
    `DELETE FROM bff_rate_limit_state
     WHERE scope = $1 AND window_expires_at <= $2::timestamptz`,
    [normalized.scope, currentTimeISO],
  );
  const count = await client.query(
    `SELECT count(*)::integer AS count FROM bff_rate_limit_state WHERE scope = $1`,
    [normalized.scope],
  );
  if (count.rows[0].count >= normalized.maxEntries) {
    const earliest = await client.query(
      `SELECT (extract(epoch FROM min(window_expires_at)) * 1000)::bigint::text AS expires_at_ms
       FROM bff_rate_limit_state WHERE scope = $1`,
      [normalized.scope],
    );
    return deniedRateLimit(Number(earliest.rows[0].expires_at_ms), currentTime);
  }

  await client.query(
    `INSERT INTO bff_rate_limit_state
       (scope, key_hash, request_count, window_expires_at)
     VALUES ($1, $2, 1, $3::timestamptz)`,
    [normalized.scope, normalized.key, isoTime(currentTime + normalized.windowMs)],
  );
  return { allowed: true };
}

async function consumeRotatingPostgresRateLimit(client, values, currentTime) {
  for (const key of [...values.keys].sort()) {
    await client.query(`SELECT pg_advisory_xact_lock($1::integer, hashtext($2::text))`, [
      RATE_LIMIT_IDENTITY_LOCK_NAMESPACES.get(values.scope),
      key,
    ]);
  }

  let rows = await selectRateLimitsForUpdate(client, values.scope, values.keys);
  if (rows.length === 0) {
    await client.query(`SELECT pg_advisory_xact_lock($1::bigint)`, [
      RATE_LIMIT_CAPACITY_LOCK_IDS.get(values.scope),
    ]);
    rows = await selectRateLimitsForUpdate(client, values.scope, values.keys);
    if (rows.length === 0) {
      const currentTimeISO = isoTime(currentTime);
      await client.query(
        `DELETE FROM bff_rate_limit_state
         WHERE scope = $1 AND window_expires_at <= $2::timestamptz`,
        [values.scope, currentTimeISO],
      );
      const count = await client.query(
        `SELECT count(*)::integer AS count FROM bff_rate_limit_state WHERE scope = $1`,
        [values.scope],
      );
      if (count.rows[0].count >= values.maxEntries) {
        const earliest = await client.query(
          `SELECT (extract(epoch FROM min(window_expires_at)) * 1000)::bigint::text AS expires_at_ms
           FROM bff_rate_limit_state WHERE scope = $1`,
          [values.scope],
        );
        return deniedRateLimit(Number(earliest.rows[0].expires_at_ms), currentTime);
      }
    }
  }

  let requestCount = 0;
  let windowExpiresAt = 0;
  for (const row of rows) {
    const count = Number(row.request_count);
    const expiry = Number(row.expires_at_ms);
    if (!Number.isSafeInteger(count) || count <= 0 || !Number.isSafeInteger(expiry) || expiry < 0) {
      throw new Error("BFF rate-limit state is invalid");
    }
    if (expiry <= currentTime) continue;
    requestCount = Math.min(values.limit, requestCount + count);
    windowExpiresAt = Math.max(windowExpiresAt, expiry);
  }

  const allowed = requestCount < values.limit;
  const consolidatedCount = allowed ? requestCount + 1 : values.limit;
  const consolidatedExpiry =
    windowExpiresAt === 0 ? currentTime + values.windowMs : windowExpiresAt;
  await client.query(
    `DELETE FROM bff_rate_limit_state
     WHERE scope = $1 AND key_hash = ANY($2::text[]) AND key_hash <> $3`,
    [values.scope, values.keys, values.key],
  );
  await client.query(
    `INSERT INTO bff_rate_limit_state
       (scope, key_hash, request_count, window_expires_at)
     VALUES ($1, $2, $3, $4::timestamptz)
     ON CONFLICT (scope, key_hash) DO UPDATE
     SET request_count = EXCLUDED.request_count,
         window_expires_at = EXCLUDED.window_expires_at,
         updated_at = clock_timestamp()`,
    [values.scope, values.key, consolidatedCount, isoTime(consolidatedExpiry)],
  );
  return allowed ? { allowed: true } : deniedRateLimit(consolidatedExpiry, currentTime);
}

async function selectRateLimitForUpdate(client, scope, key) {
  const result = await client.query(
    `SELECT request_count::text,
            (extract(epoch FROM window_expires_at) * 1000)::bigint::text AS expires_at_ms
     FROM bff_rate_limit_state
     WHERE scope = $1 AND key_hash = $2
     FOR UPDATE`,
    [scope, key],
  );
  return result.rows[0];
}

async function selectRateLimitsForUpdate(client, scope, keys) {
  const result = await client.query(
    `SELECT key_hash, request_count::text,
            (extract(epoch FROM window_expires_at) * 1000)::bigint::text AS expires_at_ms
     FROM bff_rate_limit_state
     WHERE scope = $1 AND key_hash = ANY($2::text[])
     ORDER BY key_hash
     FOR UPDATE`,
    [scope, keys],
  );
  return result.rows;
}

async function consumeLockedPostgresRateLimit(client, values, row, currentTime) {
  const requestCount = Number(row.request_count);
  const windowExpiresAt = Number(row.expires_at_ms);
  if (
    !Number.isSafeInteger(requestCount) ||
    requestCount <= 0 ||
    !Number.isSafeInteger(windowExpiresAt)
  ) {
    throw new Error("BFF rate-limit state is invalid");
  }
  if (windowExpiresAt > currentTime && requestCount >= values.limit) {
    return deniedRateLimit(windowExpiresAt, currentTime);
  }

  const reset = windowExpiresAt <= currentTime;
  await client.query(
    `UPDATE bff_rate_limit_state
     SET request_count = $3,
         window_expires_at = $4::timestamptz,
         updated_at = clock_timestamp()
     WHERE scope = $1 AND key_hash = $2`,
    [
      values.scope,
      values.key,
      reset ? 1 : requestCount + 1,
      isoTime(reset ? currentTime + values.windowMs : windowExpiresAt),
    ],
  );
  return { allowed: true };
}

function validateRateLimitValues(values) {
  if (!plainObject(values) || !RATE_LIMIT_SCOPES.has(values.scope)) {
    throw new Error("BFF rate-limit scope is invalid");
  }
  let keys;
  if (values.keys !== undefined) {
    if (
      values.key !== undefined ||
      !Array.isArray(values.keys) ||
      values.keys.length === 0 ||
      values.keys.length > MAX_RATE_LIMIT_HASH_KEYS
    ) {
      throw new Error("BFF rate-limit keys must contain between one and four hashes");
    }
    keys = values.keys.map(validKeyHash);
    if (new Set(keys).size !== keys.length) {
      throw new Error("BFF rate-limit keys must be unique");
    }
  } else {
    keys = [validKeyHash(values.key)];
  }
  const currentTime = finiteNonnegativeTime(values.currentTime);
  const windowMs = positiveSafeInteger(values.windowMs, "BFF rate-limit windowMs");
  const limit = positiveSafeInteger(values.limit, "BFF rate-limit limit");
  const maxEntries = positiveSafeInteger(values.maxEntries, "BFF rate-limit maxEntries");
  if (!Number.isSafeInteger(Math.ceil(currentTime + windowMs))) {
    throw new Error("BFF rate-limit expiry is invalid");
  }
  return {
    scope: values.scope,
    key: keys[0],
    keys,
    currentTime,
    windowMs,
    limit,
    maxEntries,
  };
}

function finiteNonnegativeTime(value) {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    throw new Error("BFF rate-limit currentTime is invalid");
  }
  return value;
}

function deniedRateLimit(resetAt, currentTime) {
  if (!Number.isFinite(resetAt)) throw new Error("BFF rate-limit expiry is invalid");
  return {
    allowed: false,
    retryAfterSeconds: Math.max(1, Math.ceil((resetAt - currentTime) / 1000)),
  };
}

function createMemoryEntry(entries, values) {
  validateEntryValues(values);
  pruneMemoryEntries(entries, values.currentTime);
  if (entries.size >= values.maxEntries || entries.has(values.key)) return false;
  entries.set(values.key, {
    key: values.key,
    kind: values.kind,
    authMode: values.authMode,
    revision: 1,
    absoluteExpiresAt: values.absoluteExpiresAt,
    idleExpiresAt: values.idleExpiresAt,
    payload: structuredClone(values.payload),
  });
  return true;
}

function pruneMemoryEntries(entries, currentTime) {
  for (const [key, entry] of entries) {
    if (entryExpired(entry, currentTime)) entries.delete(key);
  }
}

function entryExpired(entry, currentTime) {
  return (
    entry.absoluteExpiresAt <= currentTime ||
    (entry.kind === "session" && entry.idleExpiresAt <= currentTime)
  );
}

function metadataExpired(metadata, currentTime) {
  return (
    metadata.absoluteExpiresAt <= currentTime ||
    (metadata.kind === "session" && metadata.idleExpiresAt <= currentTime)
  );
}

function rowMetadata(row) {
  return validateMetadata({
    keyHash: row.key_hash,
    kind: row.kind,
    authMode: row.auth_mode,
    oidcIdentityHash: row.oidc_identity_hash,
    revision: Number(row.revision),
    absoluteExpiresAt: Number(row.absolute_expires_at_ms),
    idleExpiresAt: row.idle_expires_at_ms == null ? null : Number(row.idle_expires_at_ms),
  });
}

function encryptedRow(row) {
  return {
    encryptionKeyId: row.encryption_key_id,
    nonce: row.nonce,
    ciphertext: row.ciphertext,
    authTag: row.auth_tag,
  };
}

function validateEntryValues(values) {
  validKeyHash(values.key);
  if (!ENTRY_KINDS.has(values.kind)) throw new Error("BFF session entry kind is invalid");
  if (!plainObject(values.payload)) throw new Error("BFF session entry payload is invalid");
  positiveSafeInteger(values.currentTime, "currentTime");
  positiveSafeInteger(values.absoluteExpiresAt, "absoluteExpiresAt");
  if (values.absoluteExpiresAt <= values.currentTime) {
    throw new Error("BFF session entry must expire in the future");
  }
  positiveSafeInteger(values.maxEntries, "maxEntries");
  validateMetadata({
    keyHash: values.key,
    kind: values.kind,
    authMode: values.authMode,
    revision: 1,
    absoluteExpiresAt: values.absoluteExpiresAt,
    idleExpiresAt: values.idleExpiresAt,
  });
}

function validSession(session) {
  if (!plainObject(session) || !SESSION_AUTH_MODES.has(session.authMode)) {
    throw new Error("BFF session is invalid");
  }
  if (typeof session.accessToken !== "string" || session.accessToken.length === 0) {
    throw new Error("BFF session access token is invalid");
  }
  if (session.authMode === "oidc") {
    validOidcSubject(session.subject);
    validOidcIdentityHash(session.oidcIdentityHash);
  } else {
    if (session.oidcIdentityHash != null || session.subject != null) {
      throw new Error("local BFF session contains OIDC identity state");
    }
    const localIdentityValues = [
      session.localUserId,
      session.localUsername,
      session.localAuthenticatedAt,
    ];
    const hasLocalIdentity = localIdentityValues.some((value) => value != null);
    if (hasLocalIdentity) {
      validLocalIdentityValue(session.localUserId, "session.localUserId");
      validNormalizedLocalUsername(session.localUsername);
      positiveSafeInteger(session.localAuthenticatedAt, "session.localAuthenticatedAt");
    }
  }
  positiveSafeInteger(session.absoluteExpiresAt, "session.absoluteExpiresAt");
  positiveSafeInteger(session.idleExpiresAt, "session.idleExpiresAt");
  if (session.idleExpiresAt > session.absoluteExpiresAt) {
    throw new Error("BFF session idle expiry exceeds its absolute expiry");
  }
  return session;
}

function additionalAuthenticatedData(metadata, encryptionKeyId) {
  const value = validateMetadata(metadata);
  const fields = [
    PAYLOAD_SCHEMA,
    validKeyId(encryptionKeyId),
    value.keyHash,
    value.kind,
    value.authMode ?? "",
    String(value.revision),
    String(value.absoluteExpiresAt),
    value.idleExpiresAt == null ? "" : String(value.idleExpiresAt),
  ];
  // Preserve the exact v1 AAD for rows created before migration 041. Once an
  // identity projection is present, it is cryptographically bound and cannot
  // be removed or swapped without invalidating the ciphertext.
  if (value.oidcIdentityHash != null) fields.push(value.oidcIdentityHash);
  return Buffer.from(fields.join("\n"), "utf8");
}

function validateMetadata(metadata) {
  const keyHash = validKeyHash(metadata?.keyHash);
  const kind = metadata?.kind;
  if (!ENTRY_KINDS.has(kind)) throw new Error("BFF session metadata kind is invalid");
  const authMode = metadata?.authMode ?? null;
  const oidcIdentityHash = optionalOidcIdentityHash(metadata?.oidcIdentityHash);
  const revision = positiveSafeInteger(metadata?.revision, "revision");
  const absoluteExpiresAt = positiveSafeInteger(metadata?.absoluteExpiresAt, "absoluteExpiresAt");
  let idleExpiresAt = metadata?.idleExpiresAt ?? null;
  if (kind === "session") {
    if (!SESSION_AUTH_MODES.has(authMode)) throw new Error("BFF session auth mode is invalid");
    if (authMode !== "oidc" && oidcIdentityHash !== null) {
      throw new Error("non-OIDC BFF session has OIDC identity metadata");
    }
    idleExpiresAt = positiveSafeInteger(idleExpiresAt, "idleExpiresAt");
    if (idleExpiresAt > absoluteExpiresAt) {
      throw new Error("BFF session idle expiry exceeds absolute expiry");
    }
  } else if (authMode !== null || idleExpiresAt !== null || oidcIdentityHash !== null) {
    throw new Error("non-session BFF state has session-only metadata");
  }
  return {
    keyHash,
    kind,
    authMode,
    oidcIdentityHash,
    revision,
    absoluteExpiresAt,
    idleExpiresAt,
  };
}

function normalizeKeyring(keyring) {
  if (!plainObject(keyring)) throw new Error("BFF session keyring is invalid");
  const activeKeyId = validKeyId(keyring.activeKeyId);
  const rawEntries =
    keyring.keys instanceof Map ? [...keyring.keys] : Object.entries(keyring.keys ?? {});
  if (rawEntries.length === 0 || rawEntries.length > 8) {
    throw new Error("BFF session keyring must contain between one and eight keys");
  }
  const keys = new Map();
  for (const [id, value] of rawEntries) {
    validKeyId(id);
    const key = Buffer.from(value ?? []);
    if (key.length !== 32) throw new Error("BFF session encryption keys must be exactly 32 bytes");
    keys.set(id, key);
  }
  if (!keys.has(activeKeyId)) throw new Error("BFF session active encryption key is unavailable");
  return { activeKeyId, keys };
}

function encodePayload(payload) {
  if (!plainObject(payload)) throw new Error("BFF session payload must be an object");
  const encoded = Buffer.from(JSON.stringify(payload), "utf8");
  if (encoded.length === 0 || encoded.length > MAX_PAYLOAD_BYTES) {
    throw new Error("BFF session payload exceeds its size limit");
  }
  return encoded;
}

function validKeyId(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(value)) {
    throw new Error("BFF session encryption key ID is invalid");
  }
  return value;
}

function validRateLimitKeyId(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(value)) {
    throw new Error("BFF rate-limit hash keyring key ID is invalid");
  }
  return value;
}

function validKeyHash(value) {
  if (typeof value !== "string" || !/^[0-9a-f]{64}$/.test(value)) {
    throw new Error("BFF session key hash is invalid");
  }
  return value;
}

function validOidcIdentityHash(value) {
  if (typeof value !== "string" || !/^[0-9a-f]{64}$/.test(value)) {
    throw new Error("BFF OIDC identity hash is invalid");
  }
  return value;
}

function optionalOidcIdentityHash(value) {
  return value == null ? null : validOidcIdentityHash(value);
}

function validOidcSubject(value) {
  if (typeof value !== "string" || value.trim() === "" || Buffer.byteLength(value, "utf8") > 1024) {
    throw new Error("BFF OIDC subject is invalid");
  }
  return value;
}

function validLocalIdentityValue(value, name) {
  if (
    typeof value !== "string" ||
    value.trim() !== value ||
    value.length === 0 ||
    Buffer.byteLength(value, "utf8") > 1024 ||
    /[\u0000-\u001f\u007f]/.test(value)
  ) {
    throw new Error(`${name} is invalid`);
  }
  return value;
}

function validNormalizedLocalUsername(value) {
  const username = validLocalIdentityValue(value, "session.localUsername");
  if (username !== username.toLowerCase()) {
    throw new Error("session.localUsername is invalid");
  }
  return username;
}

function optionalOidcSubject(value) {
  return value == null ? null : validOidcSubject(value);
}

function sessionIdentityHash(session) {
  if (session.authMode === "oidc") return validOidcIdentityHash(session.oidcIdentityHash);
  if (session.oidcIdentityHash != null) {
    throw new Error("non-OIDC BFF session has OIDC identity state");
  }
  return null;
}

function validateExpectedOidcIdentity(entry, expectedIdentityHash, expectedSubject) {
  const identityHash = optionalOidcIdentityHash(expectedIdentityHash);
  const subject = optionalOidcSubject(expectedSubject);
  if (entry.payload?.authMode !== entry.authMode) throw new BffSessionStoreIntegrityError();
  if (entry.authMode !== "oidc") {
    if (identityHash !== null || subject !== null) throw new BffSessionStoreIntegrityError();
    return;
  }
  if (identityHash === null || subject === null) throw new BffSessionStoreIntegrityError();
  if (entry.oidcIdentityHash != null && entry.oidcIdentityHash !== identityHash) {
    throw new BffSessionStoreIntegrityError();
  }
  if (entry.payload?.subject !== subject) throw new BffSessionStoreIntegrityError();
  if (entry.payload?.oidcIdentityHash != null && entry.payload.oidcIdentityHash !== identityHash) {
    throw new BffSessionStoreIntegrityError();
  }
}

function positiveSafeInteger(value, name) {
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new Error(`${name} must be a positive safe integer`);
  }
  return value;
}

function exactBuffer(value, length) {
  const result = Buffer.from(value ?? []);
  if (result.length !== length) throw new Error("invalid buffer length");
  return result;
}

function boundedBuffer(value, minimum, maximum) {
  const result = Buffer.from(value ?? []);
  if (result.length < minimum || result.length > maximum) throw new Error("invalid buffer length");
  return result;
}

function isoTime(value) {
  positiveSafeInteger(value, "timestamp");
  return new Date(value).toISOString();
}

function plainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
