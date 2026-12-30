-- Once a reconciliation decision is appended, the provider attempt evidence it
-- released is immutable. Otherwise direct SQL could make the append-only
-- reconciliation ledger refer to a different or no-longer-succeeded attempt.

CREATE OR REPLACE FUNCTION reject_zone_provider_mutation_reconciled_attempt_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM zone_provider_mutation_reconciliations
    WHERE attempt_id = OLD.id
      AND zone_id = OLD.zone_id
  ) THEN
    RAISE EXCEPTION 'zone_provider_mutation_attempts referenced by reconciliation are immutable'
      USING ERRCODE = '23514';
  END IF;

  IF TG_OP = 'DELETE' THEN
    RETURN OLD;
  END IF;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS zone_provider_mutation_attempts_reconciled_update_guard
  ON zone_provider_mutation_attempts;

CREATE TRIGGER zone_provider_mutation_attempts_reconciled_update_guard
BEFORE UPDATE ON zone_provider_mutation_attempts
FOR EACH ROW EXECUTE FUNCTION reject_zone_provider_mutation_reconciled_attempt_mutation();

DROP TRIGGER IF EXISTS zone_provider_mutation_attempts_reconciled_delete_guard
  ON zone_provider_mutation_attempts;

CREATE TRIGGER zone_provider_mutation_attempts_reconciled_delete_guard
BEFORE DELETE ON zone_provider_mutation_attempts
FOR EACH ROW EXECUTE FUNCTION reject_zone_provider_mutation_reconciled_attempt_mutation();
