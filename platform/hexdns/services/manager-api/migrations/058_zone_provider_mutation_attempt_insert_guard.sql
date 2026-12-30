-- New provider mutation attempts must enter the durable state machine as
-- dispatching reservations. Terminal evidence is reached only by guarded
-- updates or by a paired reconciliation ledger in the same transaction.

CREATE OR REPLACE FUNCTION enforce_zone_provider_mutation_attempt_insert_state()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF NEW.status <> 'dispatching' THEN
    RAISE EXCEPTION 'zone_provider_mutation_attempts must be inserted as dispatching'
      USING ERRCODE = '23514';
  END IF;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS zone_provider_mutation_attempts_insert_state_guard
  ON zone_provider_mutation_attempts;

CREATE TRIGGER zone_provider_mutation_attempts_insert_state_guard
BEFORE INSERT ON zone_provider_mutation_attempts
FOR EACH ROW EXECUTE FUNCTION enforce_zone_provider_mutation_attempt_insert_state();
