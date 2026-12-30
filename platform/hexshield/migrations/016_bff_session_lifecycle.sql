ALTER TABLE bff_sessions
  ADD COLUMN IF NOT EXISTS last_seen_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN IF NOT EXISTS idle_timeout_seconds integer NOT NULL DEFAULT 1800;

CREATE INDEX IF NOT EXISTS bff_sessions_oidc_subject_idx ON bff_sessions (oidc_subject);
CREATE INDEX IF NOT EXISTS bff_sessions_last_seen_at_idx ON bff_sessions (last_seen_at);

