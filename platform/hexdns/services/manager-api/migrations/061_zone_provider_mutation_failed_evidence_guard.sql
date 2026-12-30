-- Failed provider mutation attempts represent pre-dispatch or fail-closed
-- terminal outcomes. Observed serving-state hashes or serials are valid only
-- for succeeded attempts or ambiguous attempts that require reconciliation.

CREATE OR REPLACE FUNCTION reject_zone_provider_mutation_failed_evidence()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF NEW.status = 'failed'
     AND (NEW.observed_state_hash IS NOT NULL OR COALESCE(NEW.observed_serial, 0) <> 0) THEN
    RAISE EXCEPTION 'zone_provider_mutation_attempts failed rows cannot retain observed serving-state evidence'
      USING ERRCODE = '23514';
  END IF;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS zone_provider_mutation_attempts_failed_evidence_guard
  ON zone_provider_mutation_attempts;

CREATE TRIGGER zone_provider_mutation_attempts_failed_evidence_guard
BEFORE INSERT OR UPDATE OF status, observed_state_hash, observed_serial
ON zone_provider_mutation_attempts
FOR EACH ROW EXECUTE FUNCTION reject_zone_provider_mutation_failed_evidence();
