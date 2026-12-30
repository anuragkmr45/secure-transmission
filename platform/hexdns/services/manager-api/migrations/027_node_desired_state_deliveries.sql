-- Retain every Manager-issued desired-state envelope so an Agent result can be
-- bound to an actual delivery even after the latest desired state is replaced.

CREATE TABLE IF NOT EXISTS node_desired_state_deliveries (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  node_id uuid NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
  delivery_id text NOT NULL,
  config_version text NOT NULL,
  payload_hash text,
  desired_state jsonb NOT NULL,
  issued_at timestamptz,
  created_by text,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (node_id, delivery_id),
  CHECK (delivery_id = btrim(delivery_id) AND length(delivery_id) BETWEEN 1 AND 128),
  CHECK (config_version = btrim(config_version) AND config_version <> '')
);

CREATE INDEX IF NOT EXISTS node_desired_state_deliveries_node_created_idx
  ON node_desired_state_deliveries (node_id, created_at DESC);

CREATE INDEX IF NOT EXISTS node_desired_state_deliveries_payload_hash_idx
  ON node_desired_state_deliveries (payload_hash)
  WHERE payload_hash IS NOT NULL;

-- Expand safely from the former latest-only projection. This preserves the one
-- delivery that can still be proven at migration time; already-overwritten
-- history cannot be reconstructed.
INSERT INTO node_desired_state_deliveries (
  node_id, delivery_id, config_version, payload_hash, desired_state, issued_at, created_by, created_at
)
SELECT node_id, nonce, config_version, payload_hash, to_jsonb(node_desired_states),
       issued_at, created_by, created_at
FROM node_desired_states
WHERE nonce IS NOT NULL
  AND nonce = btrim(nonce)
  AND length(nonce) BETWEEN 1 AND 128
  AND config_version = btrim(config_version)
  AND config_version <> ''
ON CONFLICT (node_id, delivery_id) DO NOTHING;

CREATE OR REPLACE FUNCTION prevent_node_desired_state_delivery_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'node_desired_state_deliveries is append-only';
END;
$$;

DROP TRIGGER IF EXISTS node_desired_state_deliveries_prevent_update ON node_desired_state_deliveries;
CREATE TRIGGER node_desired_state_deliveries_prevent_update
BEFORE UPDATE ON node_desired_state_deliveries
FOR EACH ROW EXECUTE FUNCTION prevent_node_desired_state_delivery_mutation();

DROP TRIGGER IF EXISTS node_desired_state_deliveries_prevent_delete ON node_desired_state_deliveries;
CREATE TRIGGER node_desired_state_deliveries_prevent_delete
BEFORE DELETE ON node_desired_state_deliveries
FOR EACH ROW EXECUTE FUNCTION prevent_node_desired_state_delivery_mutation();
