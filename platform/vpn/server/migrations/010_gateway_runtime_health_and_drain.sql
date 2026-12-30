CREATE TABLE gateway_runtime_states (
  gateway_id text PRIMARY KEY
    CHECK (gateway_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$'),
  desired_state text NOT NULL DEFAULT 'active'
    CHECK (desired_state IN ('active', 'draining', 'disabled')),
  reported_state text NOT NULL DEFAULT 'unknown'
    CHECK (reported_state IN ('unknown', 'ready', 'degraded', 'unavailable')),
  reported_accepting_new_sessions boolean NOT NULL DEFAULT false,
  active_sessions integer NOT NULL DEFAULT 0
    CHECK (active_sessions >= 0 AND active_sessions <= 1000000),
  maximum_sessions integer NOT NULL DEFAULT 1
    CHECK (maximum_sessions >= 1 AND maximum_sessions <= 1000000),
  policy_generation bigint NOT NULL DEFAULT 0
    CHECK (policy_generation >= 0),
  firewall_generation bigint NOT NULL DEFAULT 0
    CHECK (firewall_generation >= 0),
  service_token_id uuid REFERENCES service_tokens(id) ON DELETE RESTRICT,
  last_heartbeat_at timestamptz,
  lease_expires_at timestamptz,
  heartbeat_sequence bigint NOT NULL DEFAULT 0
    CHECK (heartbeat_sequence >= 0),
  control_version bigint NOT NULL DEFAULT 1
    CHECK (control_version >= 1),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (
    (last_heartbeat_at IS NULL AND lease_expires_at IS NULL AND service_token_id IS NULL)
    OR
    (
      last_heartbeat_at IS NOT NULL
      AND lease_expires_at IS NOT NULL
      AND service_token_id IS NOT NULL
      AND lease_expires_at > last_heartbeat_at
    )
  )
);

CREATE INDEX gateway_runtime_states_lease_idx
  ON gateway_runtime_states(lease_expires_at)
  WHERE desired_state = 'active'
    AND reported_state = 'ready'
    AND reported_accepting_new_sessions = true;

COMMENT ON TABLE gateway_runtime_states IS
  'Durable administrator drain state and short-lived authenticated gateway readiness leases.';

COMMENT ON COLUMN gateway_runtime_states.control_version IS
  'Optimistic-concurrency version for administrator desired-state changes; heartbeats do not advance it.';

COMMENT ON COLUMN gateway_runtime_states.heartbeat_sequence IS
  'Server-side monotonic count of accepted authenticated gateway heartbeats.';
