-- Provider mutation attempts are a durable state machine. Dispatching rows may
-- only take the store-owned terminal transition shape, and every terminal
-- status change must have matching append-only audit evidence in the same
-- transaction before commit.

CREATE OR REPLACE FUNCTION reject_zone_provider_mutation_dispatching_tamper()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF OLD.status <> 'dispatching' THEN
    RETURN NEW;
  END IF;

  IF NEW.status NOT IN ('succeeded', 'failed', 'ambiguous') THEN
    RAISE EXCEPTION 'zone_provider_mutation_attempts dispatching rows may only transition terminally'
      USING ERRCODE = '23514';
  END IF;

  IF NEW.id <> OLD.id
     OR NEW.zone_id <> OLD.zone_id
     OR NEW.zone_name <> OLD.zone_name
     OR NEW.provider <> OLD.provider
     OR NEW.operation <> OLD.operation
     OR NEW.lane <> OLD.lane
     OR NEW.scope <> OLD.scope
     OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key
     OR NEW.record_name IS DISTINCT FROM OLD.record_name
     OR NEW.record_type IS DISTINCT FROM OLD.record_type
     OR NEW.manager_state_hash <> OLD.manager_state_hash
     OR NEW.manager_zone_metadata_hash <> OLD.manager_zone_metadata_hash
     OR NEW.expected_state_hash <> OLD.expected_state_hash
     OR NEW.dispatch_started_at <> OLD.dispatch_started_at
     OR NEW.created_at <> OLD.created_at THEN
    RAISE EXCEPTION 'zone_provider_mutation_attempts dispatching evidence is immutable'
      USING ERRCODE = '23514';
  END IF;

  IF NEW.status = 'succeeded' THEN
    IF NEW.observed_state_hash IS DISTINCT FROM OLD.expected_state_hash
       OR NEW.observed_serial IS NULL
       OR NEW.error_code IS NOT NULL
       OR NEW.finished_at IS NULL THEN
      RAISE EXCEPTION 'zone_provider_mutation_attempts succeeded transition evidence mismatch'
        USING ERRCODE = '23514';
    END IF;
  ELSIF NEW.error_code IS NULL OR NEW.finished_at IS NULL THEN
    RAISE EXCEPTION 'zone_provider_mutation_attempts non-success transition requires terminal error evidence'
      USING ERRCODE = '23514';
  END IF;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS zone_provider_mutation_attempts_dispatching_update_guard
  ON zone_provider_mutation_attempts;

CREATE TRIGGER zone_provider_mutation_attempts_dispatching_update_guard
BEFORE UPDATE ON zone_provider_mutation_attempts
FOR EACH ROW EXECUTE FUNCTION reject_zone_provider_mutation_dispatching_tamper();

CREATE OR REPLACE FUNCTION enforce_zone_provider_mutation_terminal_update_audit()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF OLD.status IS DISTINCT FROM NEW.status
     AND NEW.status IN ('succeeded', 'failed', 'ambiguous') THEN
    IF NOT EXISTS (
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
      RAISE EXCEPTION 'zone_provider_mutation_attempts terminal update lacks append-only audit evidence'
        USING ERRCODE = '23514';
    END IF;
  END IF;

  RETURN NULL;
END;
$$;

DROP TRIGGER IF EXISTS zone_provider_mutation_attempts_terminal_update_audit_guard
  ON zone_provider_mutation_attempts;

CREATE CONSTRAINT TRIGGER zone_provider_mutation_attempts_terminal_update_audit_guard
AFTER UPDATE ON zone_provider_mutation_attempts
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW EXECUTE FUNCTION enforce_zone_provider_mutation_terminal_update_audit();
