CREATE TABLE IF NOT EXISTS bff_sessions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id text NOT NULL,
  oidc_subject text NOT NULL,
  roles jsonb NOT NULL DEFAULT '[]'::jsonb,
  mfa_level text NOT NULL DEFAULT 'none',
  csrf_token_hash text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  step_up_expires_at timestamptz
);

CREATE INDEX IF NOT EXISTS bff_sessions_user_id_idx ON bff_sessions (user_id);
CREATE INDEX IF NOT EXISTS bff_sessions_expires_at_idx ON bff_sessions (expires_at);
CREATE INDEX IF NOT EXISTS bff_sessions_revoked_at_idx ON bff_sessions (revoked_at);

CREATE TABLE IF NOT EXISTS bff_session_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  session_id uuid,
  event_type text NOT NULL,
  actor text NOT NULL DEFAULT 'system',
  details jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS bff_session_events_session_id_idx ON bff_session_events (session_id);
