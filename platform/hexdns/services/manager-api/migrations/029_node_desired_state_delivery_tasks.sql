-- Add an at-least-once delivery queue in front of the immutable desired-state
-- ledger. The ledger remains evidence; these rows are the mutable dispatch
-- state used for leases, bounded retries, terminal acknowledgement, and poison
-- delivery quarantine.

CREATE TABLE IF NOT EXISTS node_desired_state_delivery_tasks (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  node_id uuid NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
  delivery_id text NOT NULL,
  generation bigint NOT NULL CHECK (generation > 0),
  status text NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'claimed', 'retry_wait', 'delivered', 'dead_letter', 'superseded')),
  available_at timestamptz NOT NULL DEFAULT now(),
  attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
  max_attempts integer NOT NULL DEFAULT 5 CHECK (max_attempts BETWEEN 1 AND 20),
  claim_token_hash text,
  claim_expires_at timestamptz,
  last_error_code text,
  delivered_at timestamptz,
  dead_lettered_at timestamptz,
  superseded_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (node_id, delivery_id),
  FOREIGN KEY (node_id, delivery_id)
    REFERENCES node_desired_state_deliveries(node_id, delivery_id) ON DELETE RESTRICT,
  CHECK (
    (status = 'claimed' AND claim_token_hash IS NOT NULL AND claim_expires_at IS NOT NULL)
    OR status <> 'claimed'
  ),
  CHECK ((status = 'delivered') = (delivered_at IS NOT NULL)),
  CHECK ((status = 'dead_letter') = (dead_lettered_at IS NOT NULL)),
  CHECK ((status = 'superseded') = (superseded_at IS NOT NULL))
);

-- Existing delivery history is expanded deterministically. A matching result
-- is terminal. Of the remaining deliveries only the newest is made pending;
-- older projections are retained but superseded so an upgrade cannot replay
-- every historical configuration.
WITH ranked AS (
  SELECT delivery.node_id,
         delivery.delivery_id,
         delivery.generation,
         delivery.created_at,
         apply.id AS apply_id,
         row_number() OVER (
           PARTITION BY delivery.node_id
           ORDER BY delivery.generation DESC, delivery.created_at DESC, delivery.id DESC
         ) AS newest_rank
  FROM node_desired_state_deliveries AS delivery
  LEFT JOIN node_config_applies AS apply
    ON apply.node_id = delivery.node_id
   AND apply.delivery_id = delivery.delivery_id
)
INSERT INTO node_desired_state_delivery_tasks (
  node_id, delivery_id, generation, status, available_at,
  delivered_at, superseded_at, created_at, updated_at
)
SELECT node_id,
       delivery_id,
       generation,
       CASE
         WHEN apply_id IS NOT NULL THEN 'delivered'
         WHEN newest_rank = 1 THEN 'pending'
         ELSE 'superseded'
       END,
       created_at,
       CASE WHEN apply_id IS NOT NULL THEN created_at END,
       CASE WHEN apply_id IS NULL AND newest_rank <> 1 THEN created_at END,
       created_at,
       now()
FROM ranked
ON CONFLICT (node_id, delivery_id) DO NOTHING;

CREATE INDEX IF NOT EXISTS node_desired_state_delivery_tasks_due_idx
  ON node_desired_state_delivery_tasks(node_id, generation, available_at, created_at)
  WHERE status IN ('pending', 'retry_wait');

CREATE INDEX IF NOT EXISTS node_desired_state_delivery_tasks_expired_claim_idx
  ON node_desired_state_delivery_tasks(claim_expires_at)
  WHERE status = 'claimed';

CREATE INDEX IF NOT EXISTS node_desired_state_delivery_tasks_dead_letter_idx
  ON node_desired_state_delivery_tasks(node_id, dead_lettered_at DESC)
  WHERE status = 'dead_letter';

CREATE UNIQUE INDEX IF NOT EXISTS node_desired_state_delivery_tasks_one_node_claim_idx
  ON node_desired_state_delivery_tasks(node_id)
  WHERE status = 'claimed';

DROP TRIGGER IF EXISTS node_desired_state_delivery_tasks_touch_updated_at ON node_desired_state_delivery_tasks;
CREATE TRIGGER node_desired_state_delivery_tasks_touch_updated_at
BEFORE UPDATE ON node_desired_state_delivery_tasks
FOR EACH ROW EXECUTE FUNCTION touch_updated_at();
