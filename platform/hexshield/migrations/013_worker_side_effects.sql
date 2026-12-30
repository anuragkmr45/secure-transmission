CREATE TABLE IF NOT EXISTS worker_side_effects (
  event_id uuid NOT NULL REFERENCES outbox_events(id) ON DELETE CASCADE,
  effect_key text NOT NULL,
  status text NOT NULL CHECK (status IN ('CLAIMED', 'SUCCEEDED', 'FAILED_RETRYABLE')),
  claim_token uuid NOT NULL,
  claimed_by text,
  attempts integer NOT NULL DEFAULT 1,
  claimed_at timestamptz NOT NULL DEFAULT now(),
  completed_at timestamptz,
  failed_at timestamptz,
  failure_code text,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  PRIMARY KEY (event_id, effect_key)
);

CREATE INDEX IF NOT EXISTS worker_side_effects_status_idx
  ON worker_side_effects (status, claimed_at, event_id, effect_key);
