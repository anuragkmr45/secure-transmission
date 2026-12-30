-- Bind every newly issued desired-state envelope to a durable, monotonically
-- increasing per-node generation. The latest desired-state row is a mutable
-- projection; the immutable delivery ledger preserves the generation history.

ALTER TABLE node_desired_states
  ADD COLUMN IF NOT EXISTS generation bigint NOT NULL DEFAULT 0;

ALTER TABLE node_desired_states
  ADD CONSTRAINT node_desired_states_generation_nonnegative
  CHECK (generation >= 0);

ALTER TABLE node_desired_state_deliveries
  ADD COLUMN IF NOT EXISTS generation bigint;

-- Migration 027 made the delivery ledger append-only. Temporarily remove the
-- triggers so existing rows can receive deterministic generations and so the
-- retained JSON envelope can be brought into agreement with its indexed data.
DROP TRIGGER IF EXISTS node_desired_state_deliveries_prevent_update ON node_desired_state_deliveries;
DROP TRIGGER IF EXISTS node_desired_state_deliveries_prevent_delete ON node_desired_state_deliveries;

WITH ranked AS (
  SELECT id,
         row_number() OVER (PARTITION BY node_id ORDER BY created_at, id)::bigint AS generation
  FROM node_desired_state_deliveries
)
UPDATE node_desired_state_deliveries AS delivery
SET generation = ranked.generation
FROM ranked
WHERE delivery.id = ranked.id
  AND delivery.generation IS NULL;

UPDATE node_desired_state_deliveries
SET desired_state = jsonb_set(desired_state, '{generation}', to_jsonb(generation), true);

UPDATE node_desired_states AS desired
SET generation = delivery.generation
FROM node_desired_state_deliveries AS delivery
WHERE desired.node_id = delivery.node_id
  AND desired.nonce = delivery.delivery_id;

ALTER TABLE node_desired_state_deliveries
  ALTER COLUMN generation SET NOT NULL;

ALTER TABLE node_desired_state_deliveries
  ADD CONSTRAINT node_desired_state_deliveries_generation_positive
  CHECK (generation > 0);

ALTER TABLE node_desired_state_deliveries
  ADD CONSTRAINT node_desired_state_deliveries_node_generation_key
  UNIQUE (node_id, generation);

CREATE TABLE IF NOT EXISTS node_desired_state_generations (
  node_id uuid PRIMARY KEY REFERENCES nodes(id) ON DELETE RESTRICT,
  last_generation bigint NOT NULL DEFAULT 0,
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (last_generation >= 0)
);

INSERT INTO node_desired_state_generations (node_id, last_generation)
SELECT node.id,
       GREATEST(COALESCE(MAX(delivery.generation), 0), COALESCE(desired.generation, 0))
FROM nodes AS node
LEFT JOIN node_desired_state_deliveries AS delivery ON delivery.node_id = node.id
LEFT JOIN node_desired_states AS desired ON desired.node_id = node.id
GROUP BY node.id, desired.generation
ON CONFLICT (node_id) DO UPDATE
SET last_generation = GREATEST(
      node_desired_state_generations.last_generation,
      EXCLUDED.last_generation
    ),
    updated_at = now();

CREATE OR REPLACE FUNCTION prevent_node_desired_state_delivery_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'node_desired_state_deliveries is append-only';
END;
$$;

CREATE TRIGGER node_desired_state_deliveries_prevent_update
BEFORE UPDATE ON node_desired_state_deliveries
FOR EACH ROW EXECUTE FUNCTION prevent_node_desired_state_delivery_mutation();

CREATE TRIGGER node_desired_state_deliveries_prevent_delete
BEFORE DELETE ON node_desired_state_deliveries
FOR EACH ROW EXECUTE FUNCTION prevent_node_desired_state_delivery_mutation();
