-- Slice 6 change workflow, diff/risk/approval, execution, and rollback planning.

CREATE SEQUENCE IF NOT EXISTS change_request_number_seq START WITH 1001;

ALTER TABLE change_requests
  DROP CONSTRAINT IF EXISTS change_requests_status_check;

ALTER TABLE change_requests
  DROP CONSTRAINT IF EXISTS change_requests_risk_level_check;

UPDATE change_requests
SET status = 'executing'
WHERE status = 'running';

ALTER TABLE change_requests
  ADD COLUMN IF NOT EXISTS request_number text,
  ADD COLUMN IF NOT EXISTS title text,
  ADD COLUMN IF NOT EXISTS description text,
  ADD COLUMN IF NOT EXISTS requester_actor_id text,
  ADD COLUMN IF NOT EXISTS requester_display_name text,
  ADD COLUMN IF NOT EXISTS approver_actor_id text,
  ADD COLUMN IF NOT EXISTS approver_display_name text,
  ADD COLUMN IF NOT EXISTS zone_id uuid REFERENCES zones(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS zone_name text,
  ADD COLUMN IF NOT EXISTS risk_assessment jsonb,
  ADD COLUMN IF NOT EXISTS rollback_plan jsonb,
  ADD COLUMN IF NOT EXISTS validation_result jsonb,
  ADD COLUMN IF NOT EXISTS submitted_at timestamptz,
  ADD COLUMN IF NOT EXISTS approved_at timestamptz,
  ADD COLUMN IF NOT EXISTS rejected_at timestamptz,
  ADD COLUMN IF NOT EXISTS executed_at timestamptz;

UPDATE change_requests
SET title = COALESCE(title, summary);

UPDATE change_requests
SET request_number = generated.request_number
FROM (
  SELECT id, 'cr-' || (1000 + row_number() OVER (ORDER BY created_at, id))::text AS request_number
  FROM change_requests
  WHERE request_number IS NULL
) AS generated
WHERE change_requests.id = generated.id;

ALTER TABLE change_requests
  ALTER COLUMN request_number SET NOT NULL,
  ALTER COLUMN title SET NOT NULL,
  ALTER COLUMN planned_diff SET DEFAULT '{}'::jsonb,
  ALTER COLUMN planned_diff SET NOT NULL;

ALTER TABLE change_requests
  ADD CONSTRAINT change_requests_status_check
  CHECK (status IN ('draft', 'submitted', 'pending_approval', 'approved', 'rejected', 'cancelled', 'scheduled', 'executing', 'succeeded', 'failed', 'rollback_ready', 'rolled_back'));

ALTER TABLE change_requests
  ADD CONSTRAINT change_requests_risk_level_check
  CHECK (risk_level IN ('low', 'medium', 'high', 'critical'));

CREATE UNIQUE INDEX IF NOT EXISTS change_requests_request_number_idx ON change_requests(request_number);
CREATE INDEX IF NOT EXISTS change_requests_zone_id_idx ON change_requests(zone_id);
CREATE INDEX IF NOT EXISTS change_requests_requester_actor_id_idx ON change_requests(requester_actor_id);

CREATE TABLE IF NOT EXISTS change_request_items (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  change_request_id uuid NOT NULL REFERENCES change_requests(id) ON DELETE CASCADE,
  operation text NOT NULL CHECK (operation IN ('create_zone', 'update_zone', 'delete_zone', 'upsert_record', 'delete_record')),
  zone_id uuid REFERENCES zones(id) ON DELETE SET NULL,
  zone_name text,
  record_value_id uuid REFERENCES record_values(id) ON DELETE SET NULL,
  payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  diff jsonb,
  validation_result jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS change_request_items_change_request_id_idx ON change_request_items(change_request_id);
CREATE INDEX IF NOT EXISTS change_request_items_zone_id_idx ON change_request_items(zone_id);
CREATE INDEX IF NOT EXISTS change_request_items_record_value_id_idx ON change_request_items(record_value_id);
CREATE INDEX IF NOT EXISTS change_request_items_operation_idx ON change_request_items(operation);

ALTER TABLE change_approvals
  DROP CONSTRAINT IF EXISTS change_approvals_action_check;

ALTER TABLE change_approvals
  ADD COLUMN IF NOT EXISTS actor_id text,
  ADD COLUMN IF NOT EXISTS actor_display_name text,
  ADD COLUMN IF NOT EXISTS decision text,
  ADD COLUMN IF NOT EXISTS idempotency_key text;

UPDATE change_approvals
SET decision = COALESCE(decision, action);

ALTER TABLE change_approvals
  ADD CONSTRAINT change_approvals_action_check
  CHECK (action IN ('approved', 'rejected', 'commented'));

ALTER TABLE change_approvals
  ADD CONSTRAINT change_approvals_decision_check
  CHECK (decision IS NULL OR decision IN ('approved', 'rejected', 'commented'));

CREATE INDEX IF NOT EXISTS change_approvals_actor_id_idx ON change_approvals(actor_id);
CREATE INDEX IF NOT EXISTS change_approvals_idempotency_key_idx ON change_approvals(idempotency_key) WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS change_request_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  change_request_id uuid NOT NULL REFERENCES change_requests(id) ON DELETE CASCADE,
  actor_id text,
  actor_type text,
  actor_display_name text,
  action text NOT NULL,
  message text,
  result text NOT NULL CHECK (result IN ('success', 'failure', 'denied', 'noop')),
  idempotency_key text,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS change_request_events_change_request_id_idx ON change_request_events(change_request_id);
CREATE INDEX IF NOT EXISTS change_request_events_action_idx ON change_request_events(action);
CREATE INDEX IF NOT EXISTS change_request_events_idempotency_key_idx ON change_request_events(idempotency_key) WHERE idempotency_key IS NOT NULL;

DROP TRIGGER IF EXISTS change_request_events_prevent_update ON change_request_events;
CREATE TRIGGER change_request_events_prevent_update
BEFORE UPDATE ON change_request_events
FOR EACH ROW EXECUTE FUNCTION prevent_audit_event_mutation();

DROP TRIGGER IF EXISTS change_request_events_prevent_delete ON change_request_events;
CREATE TRIGGER change_request_events_prevent_delete
BEFORE DELETE ON change_request_events
FOR EACH ROW EXECUTE FUNCTION prevent_audit_event_mutation();

CREATE TABLE IF NOT EXISTS workflow_executions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  change_request_id uuid NOT NULL REFERENCES change_requests(id) ON DELETE CASCADE,
  provider text NOT NULL,
  status text NOT NULL CHECK (status IN ('started', 'succeeded', 'failed')),
  idempotency_key text,
  result jsonb NOT NULL DEFAULT '{}'::jsonb,
  started_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz
);

CREATE INDEX IF NOT EXISTS workflow_executions_change_request_id_idx ON workflow_executions(change_request_id);
CREATE INDEX IF NOT EXISTS workflow_executions_status_idx ON workflow_executions(status);
CREATE UNIQUE INDEX IF NOT EXISTS workflow_executions_idempotency_key_idx ON workflow_executions(idempotency_key) WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS rollback_plans (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  change_request_id uuid NOT NULL REFERENCES change_requests(id) ON DELETE CASCADE,
  required boolean NOT NULL DEFAULT true,
  supported boolean NOT NULL DEFAULT false,
  reason text,
  plan jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (change_request_id)
);

CREATE INDEX IF NOT EXISTS rollback_plans_change_request_id_idx ON rollback_plans(change_request_id);
