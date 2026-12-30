ALTER TABLE gateway_runtime_states
  ADD CONSTRAINT gateway_runtime_states_policy_generation_safe_integer_check
    CHECK (policy_generation >= 0 AND policy_generation <= 9007199254740991) NOT VALID,
  ADD CONSTRAINT gateway_runtime_states_firewall_generation_safe_integer_check
    CHECK (firewall_generation >= 0 AND firewall_generation <= 9007199254740991) NOT VALID,
  ADD CONSTRAINT gateway_runtime_states_policy_epoch_safe_integer_check
    CHECK (policy_epoch >= 0 AND policy_epoch <= 9007199254740991) NOT VALID,
  ADD CONSTRAINT gateway_runtime_states_heartbeat_sequence_safe_integer_check
    CHECK (heartbeat_sequence >= 0 AND heartbeat_sequence <= 9007199254740991) NOT VALID,
  ADD CONSTRAINT gateway_runtime_states_control_version_safe_integer_check
    CHECK (control_version >= 1 AND control_version <= 9007199254740991) NOT VALID;

ALTER TABLE gateway_runtime_states
  VALIDATE CONSTRAINT gateway_runtime_states_policy_generation_safe_integer_check,
  VALIDATE CONSTRAINT gateway_runtime_states_firewall_generation_safe_integer_check,
  VALIDATE CONSTRAINT gateway_runtime_states_policy_epoch_safe_integer_check,
  VALIDATE CONSTRAINT gateway_runtime_states_heartbeat_sequence_safe_integer_check,
  VALIDATE CONSTRAINT gateway_runtime_states_control_version_safe_integer_check;

COMMENT ON CONSTRAINT gateway_runtime_states_policy_generation_safe_integer_check
  ON gateway_runtime_states IS
  'Runtime policy generation must stay within JavaScript safe-integer bounds used by the API and gateway agents.';

COMMENT ON CONSTRAINT gateway_runtime_states_firewall_generation_safe_integer_check
  ON gateway_runtime_states IS
  'Runtime firewall generation must stay within JavaScript safe-integer bounds used by the API and gateway agents.';

COMMENT ON CONSTRAINT gateway_runtime_states_policy_epoch_safe_integer_check
  ON gateway_runtime_states IS
  'Runtime policy epoch must stay within JavaScript safe-integer bounds used by the API and gateway agents.';

COMMENT ON CONSTRAINT gateway_runtime_states_heartbeat_sequence_safe_integer_check
  ON gateway_runtime_states IS
  'Runtime heartbeat sequence must stay within JavaScript safe-integer bounds used by the API and gateway agents.';

COMMENT ON CONSTRAINT gateway_runtime_states_control_version_safe_integer_check
  ON gateway_runtime_states IS
  'Runtime administrator control version must stay within JavaScript safe-integer bounds used by the API and gateway agents.';
