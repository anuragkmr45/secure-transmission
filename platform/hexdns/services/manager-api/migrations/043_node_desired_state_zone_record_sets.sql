-- Expand desired-state envelopes with complete Manager-owned zone RRsets.
-- This is transport/projection state only: the Agent must still validate the
-- matching signed fence and a later privileged local writer must apply it.

ALTER TABLE node_desired_states
  ADD COLUMN IF NOT EXISTS zone_record_sets jsonb NOT NULL DEFAULT '[]'::jsonb;

ALTER TABLE node_desired_states
  DROP CONSTRAINT IF EXISTS node_desired_states_zone_record_sets_array;

ALTER TABLE node_desired_states
  ADD CONSTRAINT node_desired_states_zone_record_sets_array
  CHECK (jsonb_typeof(zone_record_sets) = 'array');
