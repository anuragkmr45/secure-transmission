-- Migration 076 added operator-cleared provider mutations, but the earlier
-- reconciliation evidence trigger still only accepted verified successes.
-- Allow the append-only reconciliation ledger to record a failed operator
-- clear when the attempt was terminally marked with the clear error code.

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

  IF NEW.action = 'verified_success' THEN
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
  END IF;

  IF NEW.action = 'operator_clear_failed' THEN
    IF attempt_status IS NULL
       OR attempt_status <> 'failed'
       OR attempt_error_code <> 'OPERATOR_CLEARED_PROVIDER_MUTATION'
       OR NEW.observed_state_hash IS NOT NULL
       OR NEW.observed_serial <> 0 THEN
      RAISE EXCEPTION 'zone_provider_mutation_reconciliations attempt evidence mismatch'
        USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
  END IF;

  RAISE EXCEPTION 'zone_provider_mutation_reconciliations attempt evidence mismatch'
    USING ERRCODE = '23514';
END;
$$;
