-- A reconciliation decision is valid only when it is bound to the terminal
-- provider-attempt evidence it claims to release. Direct SQL cannot use the
-- append-only reconciliation ledger to imply a verified success for a failed,
-- dispatching, ambiguous, or mismatched attempt.

DO $$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM zone_provider_mutation_reconciliations AS reconciliation
    JOIN zone_provider_mutation_attempts AS attempt
      ON attempt.id = reconciliation.attempt_id
     AND attempt.zone_id = reconciliation.zone_id
    WHERE attempt.status <> 'succeeded'
       OR attempt.error_code IS NOT NULL
       OR attempt.expected_state_hash <> reconciliation.observed_state_hash
       OR attempt.observed_state_hash IS DISTINCT FROM reconciliation.observed_state_hash
       OR attempt.observed_serial IS DISTINCT FROM reconciliation.observed_serial
  ) THEN
    RAISE EXCEPTION 'zone_provider_mutation_reconciliations contains mismatched attempt evidence';
  END IF;
END $$;

CREATE OR REPLACE FUNCTION enforce_zone_provider_mutation_reconciliation_attempt_evidence()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
  attempt_status text;
  attempt_expected_state_hash text;
  attempt_observed_state_hash text;
  attempt_observed_serial bigint;
  attempt_error_code text;
BEGIN
  SELECT status, expected_state_hash, observed_state_hash, observed_serial, error_code
  INTO attempt_status, attempt_expected_state_hash, attempt_observed_state_hash, attempt_observed_serial, attempt_error_code
  FROM zone_provider_mutation_attempts
  WHERE id = NEW.attempt_id
    AND zone_id = NEW.zone_id;

  IF attempt_status IS NULL
     OR attempt_status <> 'succeeded'
     OR attempt_error_code IS NOT NULL
     OR attempt_expected_state_hash <> NEW.observed_state_hash
     OR attempt_observed_state_hash IS DISTINCT FROM NEW.observed_state_hash
     OR attempt_observed_serial IS DISTINCT FROM NEW.observed_serial THEN
    RAISE EXCEPTION 'zone_provider_mutation_reconciliations attempt evidence mismatch'
      USING ERRCODE = '23514';
  END IF;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS zone_provider_mutation_reconciliations_attempt_evidence_guard
  ON zone_provider_mutation_reconciliations;

CREATE TRIGGER zone_provider_mutation_reconciliations_attempt_evidence_guard
BEFORE INSERT ON zone_provider_mutation_reconciliations
FOR EACH ROW EXECUTE FUNCTION enforce_zone_provider_mutation_reconciliation_attempt_evidence();
