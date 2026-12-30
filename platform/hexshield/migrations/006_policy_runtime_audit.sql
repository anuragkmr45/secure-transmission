CREATE TABLE IF NOT EXISTS policy_bundle_versions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  bundle_version text NOT NULL,
  key_id text NOT NULL,
  digest text NOT NULL UNIQUE,
  status text NOT NULL,
  reason text NOT NULL DEFAULT 'ACCEPTED',
  issued_at timestamptz,
  expires_at timestamptz,
  source text NOT NULL DEFAULT 'fixture',
  contains_live_opa_evidence boolean NOT NULL DEFAULT false,
  accepted_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS policy_decision_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  session_id text,
  user_id text,
  allowed boolean NOT NULL,
  reason text NOT NULL,
  bundle_version text,
  policy_digest text,
  decision_context jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS policy_bundle_versions_status_idx ON policy_bundle_versions (status, created_at DESC);
CREATE INDEX IF NOT EXISTS policy_decision_events_created_at_idx ON policy_decision_events (created_at DESC);
CREATE INDEX IF NOT EXISTS policy_decision_events_user_id_idx ON policy_decision_events (user_id);
