-- Retain every privileged operator decision that releases a quarantined
-- desired-state delivery. Mutable dispatch state remains in the task table;
-- this table is immutable operational evidence and never stores claim secrets.

CREATE UNIQUE INDEX IF NOT EXISTS node_desired_state_delivery_tasks_id_node_idx
  ON node_desired_state_delivery_tasks(id, node_id);

CREATE TABLE IF NOT EXISTS node_desired_state_delivery_dispositions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  task_id uuid NOT NULL,
  node_id uuid NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
  action text NOT NULL CHECK (action IN ('retry', 'supersede')),
  reason text NOT NULL CHECK (
    char_length(reason) BETWEEN 10 AND 512
    AND reason = btrim(reason)
    AND reason !~ '[[:cntrl:]]'
  ),
  previous_status text NOT NULL CHECK (previous_status = 'dead_letter'),
  resulting_status text NOT NULL CHECK (resulting_status IN ('pending', 'superseded')),
  actor_id text NOT NULL,
  actor_type text NOT NULL,
  idempotency_key text NOT NULL CHECK (btrim(idempotency_key) <> ''),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (task_id, idempotency_key),
  FOREIGN KEY (task_id, node_id)
    REFERENCES node_desired_state_delivery_tasks(id, node_id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS node_desired_state_delivery_dispositions_node_time_idx
  ON node_desired_state_delivery_dispositions(node_id, created_at DESC, id DESC);

CREATE OR REPLACE FUNCTION reject_node_desired_state_delivery_disposition_mutation()
RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'node_desired_state_delivery_dispositions is append-only';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS node_desired_state_delivery_dispositions_no_update ON node_desired_state_delivery_dispositions;
CREATE TRIGGER node_desired_state_delivery_dispositions_no_update
BEFORE UPDATE ON node_desired_state_delivery_dispositions
FOR EACH ROW EXECUTE FUNCTION reject_node_desired_state_delivery_disposition_mutation();

DROP TRIGGER IF EXISTS node_desired_state_delivery_dispositions_no_delete ON node_desired_state_delivery_dispositions;
CREATE TRIGGER node_desired_state_delivery_dispositions_no_delete
BEFORE DELETE ON node_desired_state_delivery_dispositions
FOR EACH ROW EXECUTE FUNCTION reject_node_desired_state_delivery_disposition_mutation();
