-- Shared fixed-window abuse-control state for the management-console BFF.
-- key_hash is an HMAC-SHA-256 digest made with a private deployment key; raw
-- client addresses, opaque cookies, bearer tokens, and credentials are never
-- stored in this table.

CREATE TABLE IF NOT EXISTS bff_rate_limit_state (
  scope text NOT NULL CHECK (scope IN ('login', 'api')),
  key_hash text NOT NULL CHECK (key_hash ~ '^[0-9a-f]{64}$'),
  request_count bigint NOT NULL CHECK (request_count > 0),
  window_expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (scope, key_hash)
);

CREATE INDEX IF NOT EXISTS bff_rate_limit_state_expiry_idx
  ON bff_rate_limit_state (scope, window_expires_at);

REVOKE ALL ON TABLE bff_rate_limit_state FROM PUBLIC;
