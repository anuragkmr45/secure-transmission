-- Provider mutation attempts are a durable state-machine ledger. Direct SQL
-- cannot remove unresolved fences or historical terminal evidence.

CREATE OR REPLACE FUNCTION reject_zone_provider_mutation_attempt_delete()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'zone_provider_mutation_attempts is delete-protected'
    USING ERRCODE = '23514';
END;
$$;

DROP TRIGGER IF EXISTS zone_provider_mutation_attempts_no_delete
  ON zone_provider_mutation_attempts;

CREATE TRIGGER zone_provider_mutation_attempts_no_delete
BEFORE DELETE ON zone_provider_mutation_attempts
FOR EACH ROW EXECUTE FUNCTION reject_zone_provider_mutation_attempt_delete();
