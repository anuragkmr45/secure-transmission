ALTER TABLE gateway_runtime_states
  ADD CONSTRAINT gateway_runtime_states_capacity_consistency_check
    CHECK (active_sessions <= maximum_sessions) NOT VALID;

ALTER TABLE gateway_runtime_states
  VALIDATE CONSTRAINT gateway_runtime_states_capacity_consistency_check;

COMMENT ON CONSTRAINT gateway_runtime_states_capacity_consistency_check
  ON gateway_runtime_states IS
  'Gateway runtime heartbeats must never persist an impossible active_sessions greater than maximum_sessions capacity state.';
