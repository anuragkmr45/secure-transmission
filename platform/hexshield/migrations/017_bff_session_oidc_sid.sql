ALTER TABLE bff_sessions
  ADD COLUMN IF NOT EXISTS oidc_sid text;

CREATE INDEX IF NOT EXISTS bff_sessions_oidc_sid_idx ON bff_sessions (oidc_sid);
