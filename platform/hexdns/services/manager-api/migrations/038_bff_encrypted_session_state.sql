-- Shared, encrypted-at-application-layer custody for management-console BFF
-- sessions, one-time OIDC transactions, and bounded login reservations. The
-- browser continues to receive only random opaque cookie values; this table
-- never stores those values or OAuth/Manager tokens in plaintext.

CREATE TABLE IF NOT EXISTS bff_session_state (
  key_hash text PRIMARY KEY,
  kind text NOT NULL CHECK (kind IN ('session', 'oidc_transaction', 'login_reservation')),
  auth_mode text,
  encryption_key_id text NOT NULL,
  revision bigint NOT NULL DEFAULT 1,
  nonce bytea NOT NULL,
  ciphertext bytea NOT NULL,
  auth_tag bytea NOT NULL,
  absolute_expires_at timestamptz NOT NULL,
  idle_expires_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (key_hash ~ '^[0-9a-f]{64}$'),
  CHECK (char_length(encryption_key_id) BETWEEN 1 AND 64),
  CHECK (encryption_key_id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'),
  CHECK (revision > 0),
  CHECK (octet_length(nonce) = 12),
  CHECK (octet_length(ciphertext) BETWEEN 1 AND 131104),
  CHECK (octet_length(auth_tag) = 16),
  CHECK (
    (kind = 'session'
      AND auth_mode IN ('local', 'oidc')
      AND idle_expires_at IS NOT NULL
      AND idle_expires_at <= absolute_expires_at)
    OR
    (kind IN ('oidc_transaction', 'login_reservation')
      AND auth_mode IS NULL
      AND idle_expires_at IS NULL)
  )
);

CREATE INDEX IF NOT EXISTS bff_session_state_absolute_expiry_idx
  ON bff_session_state (absolute_expires_at);

CREATE INDEX IF NOT EXISTS bff_session_state_idle_expiry_idx
  ON bff_session_state (idle_expires_at)
  WHERE kind = 'session';

REVOKE ALL ON TABLE bff_session_state FROM PUBLIC;
