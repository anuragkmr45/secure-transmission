-- Durable provider-dispatch intent. Desired state, the execution ledger, and
-- this outbox row are committed together before any remote provider mutation.

CREATE TABLE IF NOT EXISTS workflow_execution_outbox (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workflow_execution_id uuid NOT NULL UNIQUE REFERENCES workflow_executions(id) ON DELETE CASCADE,
  change_request_id uuid NOT NULL UNIQUE REFERENCES change_requests(id) ON DELETE CASCADE,
  provider text NOT NULL,
  status text NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'dispatching', 'succeeded', 'failed', 'ambiguous')),
  idempotency_key text NOT NULL UNIQUE,
  desired_state jsonb NOT NULL,
  last_error_code text,
  last_error_message text,
  dispatch_started_at timestamptz,
  completed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS workflow_execution_outbox_status_created_idx
  ON workflow_execution_outbox(status, created_at);

CREATE INDEX IF NOT EXISTS workflow_execution_outbox_change_request_idx
  ON workflow_execution_outbox(change_request_id, status);

DROP TRIGGER IF EXISTS workflow_execution_outbox_touch_updated_at ON workflow_execution_outbox;
CREATE TRIGGER workflow_execution_outbox_touch_updated_at
BEFORE UPDATE ON workflow_execution_outbox
FOR EACH ROW EXECUTE FUNCTION touch_updated_at();
