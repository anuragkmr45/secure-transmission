ALTER TABLE gateway_runtime_states
  ADD COLUMN policy_epoch bigint NOT NULL DEFAULT 0
    CHECK (policy_epoch >= 0);

COMMENT ON COLUMN gateway_runtime_states.policy_epoch IS
  'Signed administrator-policy epoch reported by the gateway after local firewall apply acknowledgement verification. Zero means no epoch-bound runtime proof has been received yet.';
