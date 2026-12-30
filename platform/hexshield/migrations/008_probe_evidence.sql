CREATE TABLE IF NOT EXISTS probe_evidence (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  application_id uuid NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
  generation integer NOT NULL CHECK (generation > 0),
  probe_id text NOT NULL CHECK (length(probe_id) BETWEEN 3 AND 64),
  correlation_id text NOT NULL CHECK (length(correlation_id) BETWEEN 8 AND 128),
  request_digest text NOT NULL CHECK (request_digest ~ '^[a-f0-9]{64}$'),
  observed_at timestamptz NOT NULL,
  decision text NOT NULL CHECK (decision IN ('ACCEPTED', 'REJECTED')),
  evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (correlation_id),
  UNIQUE (request_digest),
  UNIQUE (application_id, generation, correlation_id)
);

CREATE INDEX IF NOT EXISTS probe_evidence_application_idx
  ON probe_evidence (application_id, generation, created_at DESC);
