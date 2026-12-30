CREATE TABLE IF NOT EXISTS restore_guard (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton = true),
  restore_required boolean NOT NULL DEFAULT false,
  backup_id text,
  armed_at timestamptz,
  reconciled_checkpoint_digest text,
  updated_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO restore_guard (singleton, restore_required)
VALUES (true, false)
ON CONFLICT (singleton) DO NOTHING;

CREATE TABLE IF NOT EXISTS restore_sessions (
  checkpoint_digest text PRIMARY KEY,
  checkpoint_id text NOT NULL UNIQUE,
  key_id text NOT NULL,
  checkpoint_created_at timestamptz NOT NULL,
  outbox_cutoff timestamptz NOT NULL,
  status text NOT NULL CHECK (status IN ('RECONCILED', 'FORWARD_RECOVERY_REQUIRED')),
  checkpoint_payload jsonb NOT NULL,
  reconciled_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS control_plane_restore_watermarks (
  plane text NOT NULL CHECK (plane IN ('xds', 'sds')),
  node_id text NOT NULL,
  checkpoint_digest text NOT NULL REFERENCES restore_sessions(checkpoint_digest),
  minimum_generation bigint NOT NULL CHECK (minimum_generation >= 1),
  expected_state_digest text NOT NULL,
  validated_at timestamptz,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (plane, node_id)
);

CREATE TABLE IF NOT EXISTS application_restore_watermarks (
  application_id uuid PRIMARY KEY REFERENCES applications(id) ON DELETE CASCADE,
  checkpoint_digest text NOT NULL REFERENCES restore_sessions(checkpoint_digest),
  minimum_generation bigint NOT NULL CHECK (minimum_generation >= 1),
  recovered_generation bigint,
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS security_domain_restore_watermarks (
  domain text NOT NULL CHECK (domain IN ('certificate', 'trust_bundle', 'policy_bundle')),
  subject_id text NOT NULL CHECK (length(subject_id) > 0 AND length(subject_id) <= 200),
  checkpoint_digest text NOT NULL REFERENCES restore_sessions(checkpoint_digest),
  expected_state_digest text NOT NULL,
  recovered_at timestamptz,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (domain, subject_id)
);

ALTER TABLE outbox_events
  ADD COLUMN IF NOT EXISTS restore_disposition text NOT NULL DEFAULT 'NORMAL',
  ADD COLUMN IF NOT EXISTS restore_checkpoint_digest text;

CREATE INDEX IF NOT EXISTS outbox_events_restore_disposition_idx
  ON outbox_events (restore_disposition, created_at, id);
