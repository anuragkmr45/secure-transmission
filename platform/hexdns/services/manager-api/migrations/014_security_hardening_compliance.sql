-- Slice 18 production security hardening and compliance foundation.

ALTER TABLE users
  ADD COLUMN IF NOT EXISTS locked_until timestamptz,
  ADD COLUMN IF NOT EXISTS password_changed_at timestamptz,
  ADD COLUMN IF NOT EXISTS password_expires_at timestamptz;

UPDATE users
SET locked_until = COALESCE(locked_until, locked_until_at)
WHERE locked_until IS NULL
  AND locked_until_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS password_history (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  password_hash text NOT NULL,
  password_algorithm text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS password_history_user_created_idx
ON password_history(user_id, created_at DESC);

ALTER TABLE auth_sessions
  ADD COLUMN IF NOT EXISTS revoked_reason text,
  ADD COLUMN IF NOT EXISTS source_ip inet,
  ADD COLUMN IF NOT EXISTS user_agent text,
  ADD COLUMN IF NOT EXISTS idle_timeout_at timestamptz,
  ADD COLUMN IF NOT EXISTS absolute_timeout_at timestamptz;

CREATE INDEX IF NOT EXISTS auth_sessions_last_used_idx
ON auth_sessions(last_used_at);

ALTER TABLE api_tokens
  ADD COLUMN IF NOT EXISTS revoked_reason text,
  ADD COLUMN IF NOT EXISTS rotated_from_token_id uuid REFERENCES api_tokens(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS inactivity_expires_at timestamptz;

CREATE INDEX IF NOT EXISTS api_tokens_expiry_idx
ON api_tokens(expires_at, revoked_at);

ALTER TABLE audit_events
  ADD COLUMN IF NOT EXISTS previous_hash text,
  ADD COLUMN IF NOT EXISTS event_hash text,
  ADD COLUMN IF NOT EXISTS hash_algorithm text;

CREATE INDEX IF NOT EXISTS audit_events_event_hash_idx
ON audit_events(event_hash);

CREATE TABLE IF NOT EXISTS security_auth_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid REFERENCES users(id) ON DELETE SET NULL,
  username text,
  event_type text NOT NULL,
  result text NOT NULL,
  source_ip inet,
  user_agent text,
  reason text,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (result IN ('success', 'failure', 'denied', 'locked'))
);

CREATE INDEX IF NOT EXISTS security_auth_events_created_idx
ON security_auth_events(created_at DESC);

CREATE TABLE IF NOT EXISTS compliance_reports (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  report_number text UNIQUE NOT NULL,
  requested_by text,
  status text NOT NULL DEFAULT 'generated',
  summary jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS compliance_reports_created_idx
ON compliance_reports(created_at DESC);
