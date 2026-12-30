ALTER TABLE gateway_runtime_states
  ALTER COLUMN desired_state SET DEFAULT 'disabled';

COMMENT ON COLUMN gateway_runtime_states.desired_state IS
  'Named-administrator control state. Newly observed gateways default disabled; existing rows are preserved.';
