-- Ambiguous provider mutation rows may either carry no observed serving-state
-- evidence, or a complete readback tuple that reconciliation can evaluate. For
-- non-delete operations, a hash without a positive serial is not authoritative.

DO $$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM zone_provider_mutation_attempts
    WHERE status = 'ambiguous'
      AND (
        (observed_state_hash IS NULL AND observed_serial IS NOT NULL)
        OR (observed_state_hash IS NOT NULL AND operation <> 'delete_zone' AND COALESCE(observed_serial, 0) <= 0)
      )
  ) THEN
    RAISE EXCEPTION 'zone_provider_mutation_attempts contains ambiguous rows with partial observed serving-state evidence'
      USING ERRCODE = '23514';
  END IF;
END $$;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conrelid = 'zone_provider_mutation_attempts'::regclass
      AND conname = 'zone_provider_mutation_attempts_ambiguous_observed_evidence_check'
  ) THEN
    ALTER TABLE zone_provider_mutation_attempts
      ADD CONSTRAINT zone_provider_mutation_attempts_ambiguous_observed_evidence_check
      CHECK (status <> 'ambiguous'
        OR (observed_state_hash IS NULL AND observed_serial IS NULL)
        OR (observed_state_hash IS NOT NULL AND (operation = 'delete_zone' OR observed_serial > 0))) NOT VALID;
  END IF;
END $$;

ALTER TABLE zone_provider_mutation_attempts
  VALIDATE CONSTRAINT zone_provider_mutation_attempts_ambiguous_observed_evidence_check;
