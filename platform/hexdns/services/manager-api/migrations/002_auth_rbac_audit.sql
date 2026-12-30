-- Slice 5 auth, API token, session, and audit metadata foundation.

ALTER TABLE users
  ADD COLUMN IF NOT EXISTS password_hash text,
  ADD COLUMN IF NOT EXISTS password_algorithm text,
  ADD COLUMN IF NOT EXISTS failed_login_attempts integer NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS locked_until_at timestamptz,
  ADD COLUMN IF NOT EXISTS disabled_at timestamptz;

ALTER TABLE users
  ADD CONSTRAINT users_password_algorithm_check
  CHECK (password_algorithm IS NULL OR password_algorithm IN ('bcrypt'));

CREATE TABLE api_tokens (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  token_hash text UNIQUE NOT NULL,
  token_prefix text NOT NULL,
  display_name text NOT NULL,
  owner_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  scopes text[] NOT NULL DEFAULT '{}',
  expires_at timestamptz,
  revoked_at timestamptz,
  last_used_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (display_name <> ''),
  CHECK (token_prefix <> '')
);

CREATE INDEX api_tokens_owner_user_id_idx ON api_tokens(owner_user_id);
CREATE INDEX api_tokens_token_hash_idx ON api_tokens(token_hash);
CREATE INDEX api_tokens_active_idx ON api_tokens(owner_user_id, revoked_at, expires_at);

CREATE TRIGGER api_tokens_touch_updated_at
BEFORE UPDATE ON api_tokens
FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

CREATE TABLE auth_sessions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  token_hash text UNIQUE NOT NULL,
  token_prefix text NOT NULL,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  last_used_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (token_prefix <> '')
);

CREATE INDEX auth_sessions_user_id_idx ON auth_sessions(user_id);
CREATE INDEX auth_sessions_token_hash_idx ON auth_sessions(token_hash);
CREATE INDEX auth_sessions_active_idx ON auth_sessions(user_id, revoked_at, expires_at);

CREATE TRIGGER auth_sessions_touch_updated_at
BEFORE UPDATE ON auth_sessions
FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

ALTER TABLE audit_events
  ADD COLUMN IF NOT EXISTS actor_id text,
  ADD COLUMN IF NOT EXISTS actor_type text,
  ADD COLUMN IF NOT EXISTS actor_display_name text,
  ADD COLUMN IF NOT EXISTS user_agent text,
  ADD COLUMN IF NOT EXISTS error_code text,
  ADD COLUMN IF NOT EXISTS error_message text,
  ADD COLUMN IF NOT EXISTS diff jsonb;

CREATE INDEX IF NOT EXISTS audit_events_actor_id_idx ON audit_events(actor_id);
