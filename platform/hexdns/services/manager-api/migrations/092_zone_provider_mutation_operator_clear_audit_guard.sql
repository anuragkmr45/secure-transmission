-- Operator-cleared provider mutations are terminal failures backed by the
-- reconciliation ledger. The older terminal audit guard only accepted the
-- original audit-event shape, so a valid operator clear could be rolled back
-- even when its append-only reconciliation row existed.

CREATE OR REPLACE FUNCTION enforce_zone_provider_mutation_terminal_update_audit()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF OLD.status IS DISTINCT FROM NEW.status
     AND NEW.status IN ('succeeded', 'failed', 'ambiguous') THEN
    IF EXISTS (
      SELECT 1
      FROM audit_events
      WHERE object_type = 'zone'
        AND object_id = NEW.zone_id::text
        AND after_value ->> 'attemptId' = NEW.id::text
        AND after_value ->> 'status' = NEW.status
        AND (
          (NEW.error_code IS NULL AND error_code IS NULL)
          OR error_code = NEW.error_code
        )
        AND result IN ('success', 'failure')
    ) THEN
      RETURN NULL;
    END IF;

    IF OLD.status = 'ambiguous'
       AND NEW.status = 'failed'
       AND NEW.error_code = 'OPERATOR_CLEARED_PROVIDER_MUTATION'
       AND EXISTS (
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
      RETURN NULL;
    END IF;

    RAISE EXCEPTION 'zone_provider_mutation_attempts terminal update lacks append-only audit evidence'
      USING ERRCODE = '23514';
  END IF;

  RETURN NULL;
END;
$$;
