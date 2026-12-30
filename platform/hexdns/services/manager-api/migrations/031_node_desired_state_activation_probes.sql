-- Bind post-activation DNS expectations to each signed desired-state envelope.
-- The immutable delivery ledger already retains the complete desired-state JSON;
-- this column keeps the mutable latest projection queryable without reconstructing
-- it from delivery history.

ALTER TABLE node_desired_states
  ADD COLUMN IF NOT EXISTS activation_probes jsonb NOT NULL DEFAULT '[]'::jsonb;

ALTER TABLE node_desired_states
  DROP CONSTRAINT IF EXISTS node_desired_states_activation_probes_array;

ALTER TABLE node_desired_states
  ADD CONSTRAINT node_desired_states_activation_probes_array
  CHECK (jsonb_typeof(activation_probes) = 'array');
