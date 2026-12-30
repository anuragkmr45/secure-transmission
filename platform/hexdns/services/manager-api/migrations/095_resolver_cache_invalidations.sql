-- Managed resolver cache convergence.
-- Additive only: disabling the feature leaves normal DNS TTL expiry unchanged.

ALTER TABLE nodes
  ADD COLUMN IF NOT EXISTS capabilities text[] NOT NULL DEFAULT '{}';

CREATE INDEX IF NOT EXISTS nodes_capabilities_gin_idx
  ON nodes USING gin(capabilities);

CREATE TABLE IF NOT EXISTS resolver_cache_invalidation_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  zone_id uuid NOT NULL REFERENCES zones(id) ON DELETE RESTRICT,
  zone_name text NOT NULL,
  scope text NOT NULL CHECK (scope IN ('rrset', 'zone')),
  action text NOT NULL CHECK (action IN ('flush_type', 'flush_zone')),
  owner_name text,
  record_type text,
  expected_state_hash text NOT NULL CHECK (expected_state_hash ~ '^[0-9a-f]{64}$'),
  expected_soa_serial bigint NOT NULL DEFAULT 0 CHECK (expected_soa_serial >= 0),
  client_cache_not_after timestamptz,
  aggregate_state text NOT NULL DEFAULT 'pending'
    CHECK (aggregate_state IN ('pending', 'converged', 'published_degraded', 'unmanaged', 'unsupported')),
  provider_mutation_attempt_id uuid REFERENCES zone_provider_mutation_attempts(id) ON DELETE SET NULL,
  source_delivery_id text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (
    (scope = 'rrset' AND action = 'flush_type' AND owner_name IS NOT NULL AND record_type IS NOT NULL)
    OR (scope = 'zone' AND action = 'flush_zone' AND owner_name IS NULL AND record_type IS NULL)
  )
);

CREATE INDEX IF NOT EXISTS resolver_cache_invalidation_events_zone_created_idx
  ON resolver_cache_invalidation_events(zone_id, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS resolver_cache_invalidation_events_state_idx
  ON resolver_cache_invalidation_events(aggregate_state, updated_at);

CREATE UNIQUE INDEX IF NOT EXISTS resolver_cache_invalidation_events_provider_attempt_idx
  ON resolver_cache_invalidation_events(provider_mutation_attempt_id)
  WHERE provider_mutation_attempt_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS resolver_cache_invalidation_events_delivery_zone_idx
  ON resolver_cache_invalidation_events(source_delivery_id, zone_id)
  WHERE source_delivery_id IS NOT NULL;

CREATE TRIGGER resolver_cache_invalidation_events_touch_updated_at
BEFORE UPDATE ON resolver_cache_invalidation_events
FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

CREATE TABLE IF NOT EXISTS resolver_cache_invalidation_tasks (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  event_id uuid NOT NULL REFERENCES resolver_cache_invalidation_events(id) ON DELETE CASCADE,
  node_id uuid NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
  status text NOT NULL CHECK (
    status IN ('waiting_authoritative', 'pending', 'claimed', 'retry_wait', 'succeeded', 'dead_letter', 'unsupported')
  ),
  available_at timestamptz NOT NULL DEFAULT now(),
  attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
  max_attempts integer NOT NULL DEFAULT 5 CHECK (max_attempts > 0),
  claim_token_hash text,
  result_hash text,
  claim_expires_at timestamptz,
  last_error_code text,
  observed_state_hash text CHECK (observed_state_hash IS NULL OR observed_state_hash ~ '^[0-9a-f]{64}$'),
  observed_soa_serial bigint CHECK (observed_soa_serial IS NULL OR observed_soa_serial >= 0),
  rcode text,
  started_at timestamptz,
  finished_at timestamptz,
  dead_lettered_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (event_id, node_id),
  CHECK (
    (status = 'claimed' AND claim_token_hash IS NOT NULL AND claim_expires_at IS NOT NULL)
    OR (status <> 'claimed' AND claim_token_hash IS NULL AND claim_expires_at IS NULL)
  )
);

CREATE INDEX IF NOT EXISTS resolver_cache_invalidation_tasks_node_dispatch_idx
  ON resolver_cache_invalidation_tasks(node_id, status, available_at, created_at);

CREATE INDEX IF NOT EXISTS resolver_cache_invalidation_tasks_event_idx
  ON resolver_cache_invalidation_tasks(event_id, status);

CREATE TRIGGER resolver_cache_invalidation_tasks_touch_updated_at
BEFORE UPDATE ON resolver_cache_invalidation_tasks
FOR EACH ROW EXECUTE FUNCTION touch_updated_at();
