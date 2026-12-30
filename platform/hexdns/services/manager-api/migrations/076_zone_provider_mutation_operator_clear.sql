-- Operator clear is a terminal failure decision for an ambiguous provider
-- mutation. It releases the per-zone fence without retrying the provider
-- mutation and without claiming provider success.

ALTER TABLE zone_provider_mutation_reconciliations
  DROP CONSTRAINT IF EXISTS zone_provider_mutation_reconciliations_action_check;

ALTER TABLE zone_provider_mutation_reconciliations
  DROP CONSTRAINT IF EXISTS zone_provider_mutation_reconciliations_resulting_status_check;

ALTER TABLE zone_provider_mutation_reconciliations
  DROP CONSTRAINT IF EXISTS zone_provider_mutation_reconciliations_observed_state_hash_check;

ALTER TABLE zone_provider_mutation_reconciliations
  DROP CONSTRAINT IF EXISTS zone_provider_mutation_reconciliations_observed_serial_check;

ALTER TABLE zone_provider_mutation_reconciliations
  ALTER COLUMN observed_state_hash DROP NOT NULL;

ALTER TABLE zone_provider_mutation_reconciliations
  ADD CONSTRAINT zone_provider_mutation_reconciliations_action_check
  CHECK (action IN ('verified_success', 'operator_clear_failed')) NOT VALID;

ALTER TABLE zone_provider_mutation_reconciliations
  ADD CONSTRAINT zone_provider_mutation_reconciliations_result_shape_check
  CHECK (
    (
      action = 'verified_success'
      AND previous_status = 'ambiguous'
      AND resulting_status = 'succeeded'
      AND observed_state_hash ~ '^[0-9a-f]{64}$'
      AND observed_serial >= 0
    )
    OR (
      action = 'operator_clear_failed'
      AND previous_status = 'ambiguous'
      AND resulting_status = 'failed'
      AND observed_state_hash IS NULL
      AND observed_serial = 0
    )
  ) NOT VALID;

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

    IF OLD.status = 'ambiguous'
       AND NEW.status = 'failed'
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
       AND NEW.observed_state_hash IS NULL
       AND NEW.observed_serial IS NULL
       AND NEW.error_code = 'OPERATOR_CLEARED_PROVIDER_MUTATION'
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
        AND reconciliation.action = 'verified_success'
        AND reconciliation.previous_status = 'ambiguous'
        AND reconciliation.resulting_status = 'succeeded'
        AND reconciliation.observed_state_hash = NEW.observed_state_hash
        AND reconciliation.observed_serial = NEW.observed_serial
    ) THEN
      RAISE EXCEPTION 'zone_provider_mutation_attempts reconciliation update lacks append-only ledger'
        USING ERRCODE = '23514';
    END IF;
  END IF;

  IF OLD.status = 'ambiguous' AND NEW.status = 'failed' THEN
    IF NOT EXISTS (
      SELECT 1
      FROM zone_provider_mutation_reconciliations AS reconciliation
      WHERE reconciliation.attempt_id = NEW.id
        AND reconciliation.zone_id = NEW.zone_id
        AND reconciliation.action = 'operator_clear_failed'
        AND reconciliation.previous_status = 'ambiguous'
        AND reconciliation.resulting_status = 'failed'
        AND reconciliation.observed_state_hash IS NULL
        AND reconciliation.observed_serial = 0
    ) THEN
      RAISE EXCEPTION 'zone_provider_mutation_attempts operator clear update lacks append-only ledger'
        USING ERRCODE = '23514';
    END IF;
  END IF;

  RETURN NULL;
END;
$$;

ALTER TABLE zone_provider_mutation_reconciliations
  VALIDATE CONSTRAINT zone_provider_mutation_reconciliations_action_check;

ALTER TABLE zone_provider_mutation_reconciliations
  VALIDATE CONSTRAINT zone_provider_mutation_reconciliations_result_shape_check;
