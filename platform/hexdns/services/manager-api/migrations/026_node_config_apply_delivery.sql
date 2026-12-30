-- Give each desired-state apply result a stable delivery identity so Agent retries
-- are idempotent even when the Manager commits a result but its response is lost.

ALTER TABLE node_config_applies
  ADD COLUMN IF NOT EXISTS delivery_id text;

ALTER TABLE node_config_applies
  DROP CONSTRAINT IF EXISTS node_config_applies_delivery_id_valid;

ALTER TABLE node_config_applies
  ADD CONSTRAINT node_config_applies_delivery_id_valid
  CHECK (
    delivery_id IS NULL
    OR (delivery_id = btrim(delivery_id) AND length(delivery_id) BETWEEN 1 AND 128)
  );

CREATE UNIQUE INDEX IF NOT EXISTS node_config_applies_node_delivery_uidx
  ON node_config_applies (node_id, delivery_id)
  WHERE delivery_id IS NOT NULL;
