-- Provider mutation attempts transition once through the store state machine.
-- Direct SQL cannot rewrite terminal evidence, and an ambiguous attempt can
-- become succeeded only when the append-only reconciliation ledger is inserted
-- in the same transaction.

CREATE OR REPLACE FUNCTION reject_zone_provider_mutation_terminal_attempt_update()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF OLD.status <> 'dispatching' THEN
    IF OLD.status = 'ambiguous'
       AND NEW.status = 'succeeded'
       AND NEW.id = OLD.id
       AND NEW.zone_id = OLD.zone_id
       AND NEW.zone_name = OLD.zone_name
       AND NEW.provider = OLD.provider
       AND NEW.operation = OLD.operation
       AND NEW.lane = OLD.lane
       AND NEW.scope = OLD.scope
       AND NEW.idempotency_key IS NOT DISTINCT FROM OLD.idempotency_key
       AND NEW.record_name IS NOT DISTINCT FROM OLD.record_name
       AND NEW.record_type IS NOT DISTINCT FROM OLD.record_type
       AND NEW.manager_state_hash = OLD.manager_state_hash
       AND NEW.manager_zone_metadata_hash = OLD.manager_zone_metadata_hash
       AND NEW.expected_state_hash = OLD.expected_state_hash
       AND NEW.observed_state_hash = OLD.expected_state_hash
       AND NEW.observed_serial IS NOT NULL
       AND NEW.error_code IS NULL
       AND NEW.finished_at IS NOT NULL
       AND NEW.dispatch_started_at = OLD.dispatch_started_at
       AND NEW.created_at = OLD.created_at THEN
      RETURN NEW;
    END IF;

    RAISE EXCEPTION 'zone_provider_mutation_attempts terminal evidence is immutable'
      USING ERRCODE = '23514';
  END IF;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS zone_provider_mutation_attempts_terminal_update_guard
  ON zone_provider_mutation_attempts;

CREATE TRIGGER zone_provider_mutation_attempts_terminal_update_guard
BEFORE UPDATE ON zone_provider_mutation_attempts
FOR EACH ROW EXECUTE FUNCTION reject_zone_provider_mutation_terminal_attempt_update();

CREATE OR REPLACE FUNCTION enforce_zone_provider_mutation_reconciled_update_has_ledger()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF OLD.status = 'ambiguous' AND NEW.status = 'succeeded' THEN
    IF NOT EXISTS (
      SELECT 1
      FROM zone_provider_mutation_reconciliations AS reconciliation
      WHERE reconciliation.attempt_id = NEW.id
        AND reconciliation.zone_id = NEW.zone_id
        AND reconciliation.previous_status = 'ambiguous'
        AND reconciliation.resulting_status = 'succeeded'
        AND reconciliation.observed_state_hash = NEW.observed_state_hash
        AND reconciliation.observed_serial = NEW.observed_serial
    ) THEN
      RAISE EXCEPTION 'zone_provider_mutation_attempts reconciliation update lacks append-only ledger'
        USING ERRCODE = '23514';
    END IF;
  END IF;

  RETURN NULL;
END;
$$;

DROP TRIGGER IF EXISTS zone_provider_mutation_attempts_reconciled_update_ledger_guard
  ON zone_provider_mutation_attempts;

CREATE CONSTRAINT TRIGGER zone_provider_mutation_attempts_reconciled_update_ledger_guard
AFTER UPDATE ON zone_provider_mutation_attempts
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW EXECUTE FUNCTION enforce_zone_provider_mutation_reconciled_update_has_ledger();
