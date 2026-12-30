-- Persist a per-zone reservation before any compatibility provider mutation.
-- Dispatching and ambiguous rows fence first change-set opt-in and later remote
-- writes until the outcome is terminally verified or explicitly reconciled.

CREATE TABLE IF NOT EXISTS zone_provider_mutation_attempts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  zone_id uuid NOT NULL REFERENCES zones(id) ON DELETE RESTRICT,
  zone_name text NOT NULL,
  provider text NOT NULL,
  operation text NOT NULL,
  scope text NOT NULL CHECK (scope IN ('zone', 'rrset')),
  record_name text,
  record_type text,
  manager_state_hash text NOT NULL CHECK (manager_state_hash ~ '^[0-9a-f]{64}$'),
  manager_zone_metadata_hash text NOT NULL CHECK (manager_zone_metadata_hash ~ '^[0-9a-f]{64}$'),
  expected_state_hash text NOT NULL CHECK (expected_state_hash ~ '^[0-9a-f]{64}$'),
  observed_state_hash text CHECK (observed_state_hash IS NULL OR observed_state_hash ~ '^[0-9a-f]{64}$'),
  observed_serial bigint,
  status text NOT NULL CHECK (status IN ('dispatching', 'succeeded', 'failed', 'ambiguous')),
  error_code text,
  dispatch_started_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (
    (scope = 'zone' AND record_name IS NULL AND record_type IS NULL)
    OR (scope = 'rrset' AND record_name IS NOT NULL AND record_type IS NOT NULL)
  ),
  CHECK (
    (status = 'dispatching' AND finished_at IS NULL AND observed_state_hash IS NULL AND observed_serial IS NULL AND error_code IS NULL)
    OR (status = 'succeeded' AND finished_at IS NOT NULL AND observed_state_hash = expected_state_hash AND observed_serial IS NOT NULL AND error_code IS NULL)
    OR (status IN ('failed', 'ambiguous') AND finished_at IS NOT NULL AND error_code IS NOT NULL)
  )
);

CREATE UNIQUE INDEX IF NOT EXISTS zone_provider_mutation_attempts_unresolved_idx
  ON zone_provider_mutation_attempts(zone_id)
  WHERE status IN ('dispatching', 'ambiguous');

CREATE INDEX IF NOT EXISTS zone_provider_mutation_attempts_status_started_idx
  ON zone_provider_mutation_attempts(status, dispatch_started_at);

CREATE INDEX IF NOT EXISTS zone_provider_mutation_attempts_zone_created_idx
  ON zone_provider_mutation_attempts(zone_id, created_at DESC, id DESC);

CREATE TRIGGER zone_provider_mutation_attempts_touch_updated_at
BEFORE UPDATE ON zone_provider_mutation_attempts
FOR EACH ROW EXECUTE FUNCTION touch_updated_at();
