-- Durable per-attempt evidence for every provider dispatch. The outbox keeps the
-- current delivery state; each attempt row transitions once from dispatching to
-- its terminal outcome.

CREATE TABLE IF NOT EXISTS workflow_execution_attempts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workflow_outbox_id uuid NOT NULL REFERENCES workflow_execution_outbox(id) ON DELETE CASCADE,
  workflow_execution_id uuid NOT NULL REFERENCES workflow_executions(id) ON DELETE CASCADE,
  change_request_id uuid NOT NULL REFERENCES change_requests(id) ON DELETE CASCADE,
  provider text NOT NULL,
  attempt integer NOT NULL CHECK (attempt > 0),
  status text NOT NULL
    CHECK (status IN ('dispatching', 'succeeded', 'failed', 'ambiguous')),
  result jsonb NOT NULL DEFAULT '{}'::jsonb,
  error_code text,
  error_message text,
  started_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz,
  UNIQUE (workflow_outbox_id, attempt),
  CHECK (
    (status = 'dispatching' AND finished_at IS NULL)
    OR (status <> 'dispatching' AND finished_at IS NOT NULL)
  )
);

CREATE INDEX IF NOT EXISTS workflow_execution_attempts_request_idx
  ON workflow_execution_attempts(change_request_id, attempt);

CREATE INDEX IF NOT EXISTS workflow_execution_attempts_status_idx
  ON workflow_execution_attempts(status, started_at);

CREATE UNIQUE INDEX IF NOT EXISTS workflow_execution_attempts_active_idx
  ON workflow_execution_attempts(workflow_outbox_id)
  WHERE status = 'dispatching';
