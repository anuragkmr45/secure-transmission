-- Add an opt-in, signed per-zone delivery-fence projection to Agent desired
-- state. This is a control-channel anti-replay foundation, not a PowerDNS
-- writer lease: cross-node reassignment and serving-path enforcement require a
-- later explicit promotion/cutover protocol.

CREATE TABLE IF NOT EXISTS zone_desired_state_delivery_fence_sequences (
  zone_id uuid PRIMARY KEY REFERENCES zones(id) ON DELETE RESTRICT,
  assigned_node_id uuid NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
  zone_epoch bigint NOT NULL,
  recovery_epoch bigint NOT NULL,
  last_fencing_token bigint NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (zone_epoch > 0),
  CHECK (recovery_epoch > 0),
  CHECK (last_fencing_token > 0)
);

CREATE INDEX IF NOT EXISTS zone_desired_state_delivery_fence_sequences_node_idx
  ON zone_desired_state_delivery_fence_sequences (assigned_node_id, zone_id);

ALTER TABLE node_desired_states
  ADD COLUMN IF NOT EXISTS zone_delivery_fences jsonb NOT NULL DEFAULT '[]'::jsonb;

ALTER TABLE node_desired_states
  DROP CONSTRAINT IF EXISTS node_desired_states_zone_delivery_fences_array;

ALTER TABLE node_desired_states
  ADD CONSTRAINT node_desired_states_zone_delivery_fences_array
  CHECK (jsonb_typeof(zone_delivery_fences) = 'array');
