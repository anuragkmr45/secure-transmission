-- Slice 7 workflow hardening: quorum, scheduling metadata, stale-diff state,
-- per-item execution metadata, and rollback execution tracking.

ALTER TABLE change_requests
  ADD COLUMN IF NOT EXISTS requester_principal_id text,
  ADD COLUMN IF NOT EXISTS approval_summary jsonb,
  ADD COLUMN IF NOT EXISTS stale_diff_detected boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS rollback_result jsonb,
  ADD COLUMN IF NOT EXISTS rolled_back_at timestamptz;

UPDATE change_requests
SET requester_principal_id = COALESCE(requester_principal_id, requester_actor_id)
WHERE requester_principal_id IS NULL;

ALTER TABLE change_request_items
  ADD COLUMN IF NOT EXISTS risk_assessment jsonb,
  ADD COLUMN IF NOT EXISTS execution_result jsonb,
  ADD COLUMN IF NOT EXISTS rollback_result jsonb,
  ADD COLUMN IF NOT EXISTS applied boolean NOT NULL DEFAULT false;

ALTER TABLE change_approvals
  ADD COLUMN IF NOT EXISTS actor_type text,
  ADD COLUMN IF NOT EXISTS actor_principal_id text,
  ADD COLUMN IF NOT EXISTS revoked_at timestamptz;

UPDATE change_approvals
SET actor_principal_id = COALESCE(actor_principal_id, actor_id)
WHERE actor_principal_id IS NULL;

ALTER TABLE workflow_executions
  ADD COLUMN IF NOT EXISTS execution_type text NOT NULL DEFAULT 'execute',
  ADD COLUMN IF NOT EXISTS metadata jsonb NOT NULL DEFAULT '{}'::jsonb;

CREATE INDEX IF NOT EXISTS change_requests_scheduled_due_idx
  ON change_requests(scheduled_for)
  WHERE status = 'scheduled';

CREATE INDEX IF NOT EXISTS change_requests_stale_diff_idx
  ON change_requests(stale_diff_detected)
  WHERE stale_diff_detected = true;

CREATE INDEX IF NOT EXISTS change_requests_rolled_back_at_idx
  ON change_requests(rolled_back_at)
  WHERE rolled_back_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS change_approvals_principal_idx
  ON change_approvals(change_request_id, actor_principal_id)
  WHERE actor_principal_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS change_request_items_applied_idx
  ON change_request_items(change_request_id, applied)
  WHERE applied = true;

CREATE INDEX IF NOT EXISTS workflow_executions_type_status_idx
  ON workflow_executions(execution_type, status);
