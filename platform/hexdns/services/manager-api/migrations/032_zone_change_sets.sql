-- Add the ADR-0022 per-zone desired-state concurrency projection and immutable
-- command ledger. Existing zones remain on the compatibility path until their
-- first non-no-op change set succeeds; generation-zero baselines are computed
-- deterministically by the Manager from all active record values.

CREATE TABLE IF NOT EXISTS zone_desired_states (
  zone_id uuid PRIMARY KEY REFERENCES zones(id) ON DELETE RESTRICT,
  zone_generation bigint NOT NULL CHECK (zone_generation > 0),
  desired_zone_hash text NOT NULL CHECK (desired_zone_hash ~ '^[0-9a-f]{64}$'),
  schema_version text NOT NULL,
  canonicalizer_version text NOT NULL,
  record_sets jsonb NOT NULL CHECK (jsonb_typeof(record_sets) = 'array'),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS zone_desired_states_hash_idx
  ON zone_desired_states (desired_zone_hash);

CREATE TRIGGER zone_desired_states_touch_updated_at
BEFORE UPDATE ON zone_desired_states
FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

CREATE TABLE IF NOT EXISTS zone_change_sets (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  zone_id uuid NOT NULL REFERENCES zones(id) ON DELETE RESTRICT,
  idempotency_key text NOT NULL,
  request_hash text NOT NULL CHECK (request_hash ~ '^[0-9a-f]{64}$'),
  schema_version text NOT NULL,
  canonicalizer_version text NOT NULL,
  expected_zone_generation bigint NOT NULL CHECK (expected_zone_generation >= 0),
  expected_desired_zone_hash text NOT NULL CHECK (expected_desired_zone_hash ~ '^[0-9a-f]{64}$'),
  result_zone_generation bigint NOT NULL CHECK (result_zone_generation >= 0),
  result_desired_zone_hash text NOT NULL CHECK (result_desired_zone_hash ~ '^[0-9a-f]{64}$'),
  operations jsonb NOT NULL CHECK (jsonb_typeof(operations) = 'array'),
  before_record_set_hashes jsonb NOT NULL CHECK (jsonb_typeof(before_record_set_hashes) = 'object'),
  after_record_set_hashes jsonb NOT NULL CHECK (jsonb_typeof(after_record_set_hashes) = 'object'),
  result_state jsonb NOT NULL CHECK (jsonb_typeof(result_state) = 'object'),
  no_op boolean NOT NULL DEFAULT false,
  actor_id text,
  actor_type text,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (zone_id, idempotency_key),
  CHECK (
    (no_op = true
      AND result_zone_generation = expected_zone_generation
      AND result_desired_zone_hash = expected_desired_zone_hash)
    OR
    (no_op = false AND result_zone_generation = expected_zone_generation + 1)
  )
);

CREATE UNIQUE INDEX IF NOT EXISTS zone_change_sets_zone_generation_idx
  ON zone_change_sets (zone_id, result_zone_generation)
  WHERE no_op = false;

CREATE INDEX IF NOT EXISTS zone_change_sets_zone_created_idx
  ON zone_change_sets (zone_id, created_at DESC, id DESC);

CREATE OR REPLACE FUNCTION reject_zone_change_set_mutation()
RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'zone_change_sets is append-only';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER zone_change_sets_reject_update
BEFORE UPDATE ON zone_change_sets
FOR EACH ROW EXECUTE FUNCTION reject_zone_change_set_mutation();

CREATE TRIGGER zone_change_sets_reject_delete
BEFORE DELETE ON zone_change_sets
FOR EACH ROW EXECUTE FUNCTION reject_zone_change_set_mutation();
