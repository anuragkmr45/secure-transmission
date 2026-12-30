-- Retain every privileged, read-back-verified decision that releases an
-- ambiguous per-zone provider fence. This ledger is append-only and cannot
-- be used to force-clear a mismatch or retry a provider mutation.

CREATE UNIQUE INDEX IF NOT EXISTS zone_provider_mutation_attempts_id_zone_idx
  ON zone_provider_mutation_attempts(id, zone_id);

CREATE TABLE IF NOT EXISTS zone_provider_mutation_reconciliations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  attempt_id uuid NOT NULL,
  zone_id uuid NOT NULL REFERENCES zones(id) ON DELETE RESTRICT,
  action text NOT NULL CHECK (action = 'verified_success'),
  reason text NOT NULL CHECK (
    char_length(reason) BETWEEN 10 AND 512
    AND reason = btrim(reason)
    AND reason !~ '[[:cntrl:]]'
  ),
  previous_status text NOT NULL CHECK (previous_status = 'ambiguous'),
  resulting_status text NOT NULL CHECK (resulting_status = 'succeeded'),
  observed_state_hash text NOT NULL CHECK (observed_state_hash ~ '^[0-9a-f]{64}$'),
  observed_serial bigint NOT NULL CHECK (observed_serial >= 0),
  actor_id text NOT NULL CHECK (btrim(actor_id) <> ''),
  actor_type text NOT NULL CHECK (btrim(actor_type) <> ''),
  idempotency_key text NOT NULL CHECK (btrim(idempotency_key) <> ''),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (attempt_id),
  UNIQUE (attempt_id, idempotency_key),
  FOREIGN KEY (attempt_id, zone_id)
    REFERENCES zone_provider_mutation_attempts(id, zone_id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS zone_provider_mutation_reconciliations_zone_time_idx
  ON zone_provider_mutation_reconciliations(zone_id, created_at DESC, id DESC);

CREATE OR REPLACE FUNCTION reject_zone_provider_mutation_reconciliation_mutation()
RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'zone_provider_mutation_reconciliations is append-only';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS zone_provider_mutation_reconciliations_no_update ON zone_provider_mutation_reconciliations;
CREATE TRIGGER zone_provider_mutation_reconciliations_no_update
BEFORE UPDATE ON zone_provider_mutation_reconciliations
FOR EACH ROW EXECUTE FUNCTION reject_zone_provider_mutation_reconciliation_mutation();

DROP TRIGGER IF EXISTS zone_provider_mutation_reconciliations_no_delete ON zone_provider_mutation_reconciliations;
CREATE TRIGGER zone_provider_mutation_reconciliations_no_delete
BEFORE DELETE ON zone_provider_mutation_reconciliations
FOR EACH ROW EXECUTE FUNCTION reject_zone_provider_mutation_reconciliation_mutation();
