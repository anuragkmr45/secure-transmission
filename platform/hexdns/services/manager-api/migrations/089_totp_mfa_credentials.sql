-- HexDNS-owned TOTP MFA credentials and per-session verification state.

CREATE TABLE IF NOT EXISTS user_mfa_credentials (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  method text NOT NULL,
  display_name text NOT NULL,
  status text NOT NULL,
  secret_ciphertext text NOT NULL,
  secret_key_id text NOT NULL,
  activated_at timestamptz,
  last_used_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (method IN ('totp')),
  CHECK (status IN ('pending', 'active', 'revoked')),
  CHECK (btrim(display_name) = display_name AND display_name <> ''),
  CHECK (secret_ciphertext <> ''),
  CHECK (secret_key_id <> '')
);

CREATE INDEX IF NOT EXISTS user_mfa_credentials_user_id_idx
  ON user_mfa_credentials(user_id);

CREATE UNIQUE INDEX IF NOT EXISTS user_mfa_credentials_one_pending_totp_idx
  ON user_mfa_credentials(user_id, method)
  WHERE status = 'pending';

CREATE INDEX IF NOT EXISTS user_mfa_credentials_active_totp_idx
  ON user_mfa_credentials(user_id, method, status)
  WHERE status = 'active';

CREATE TRIGGER user_mfa_credentials_touch_updated_at
BEFORE UPDATE ON user_mfa_credentials
FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

ALTER TABLE auth_sessions
  ADD COLUMN IF NOT EXISTS mfa_verified_at timestamptz;

COMMENT ON TABLE user_mfa_credentials IS
  'Encrypted HexDNS-owned MFA credential seeds. Raw TOTP secrets are returned only during enrollment.';

COMMENT ON COLUMN auth_sessions.mfa_verified_at IS
  'Most recent server-verified MFA check for runtime privileged action step-up.';
