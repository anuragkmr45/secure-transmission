-- Provider mutation observed serial evidence is DNS SOA serial evidence. Keep
-- both durable ledgers inside the uint32 SOA serial domain before operators or
-- direct SQL can finalize/reconcile impossible serial values.

DO $$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM zone_provider_mutation_attempts
    WHERE observed_serial IS NOT NULL
      AND (observed_serial < 0 OR observed_serial > 4294967295)
  ) THEN
    RAISE EXCEPTION 'zone_provider_mutation_attempts contains observed serial evidence outside the DNS SOA serial range'
      USING ERRCODE = '23514';
  END IF;

  IF EXISTS (
    SELECT 1
    FROM zone_provider_mutation_reconciliations
    WHERE observed_serial < 0 OR observed_serial > 4294967295
  ) THEN
    RAISE EXCEPTION 'zone_provider_mutation_reconciliations contains observed serial evidence outside the DNS SOA serial range'
      USING ERRCODE = '23514';
  END IF;
END $$;

ALTER TABLE zone_provider_mutation_attempts
  DROP CONSTRAINT IF EXISTS zone_provider_mutation_attempts_observed_serial_check;

ALTER TABLE zone_provider_mutation_attempts
  ADD CONSTRAINT zone_provider_mutation_attempts_observed_serial_check
  CHECK (observed_serial IS NULL OR (observed_serial >= 0 AND observed_serial <= 4294967295)) NOT VALID;

ALTER TABLE zone_provider_mutation_attempts
  VALIDATE CONSTRAINT zone_provider_mutation_attempts_observed_serial_check;

ALTER TABLE zone_provider_mutation_reconciliations
  DROP CONSTRAINT IF EXISTS zone_provider_mutation_reconciliations_observed_serial_check;

ALTER TABLE zone_provider_mutation_reconciliations
  ADD CONSTRAINT zone_provider_mutation_reconciliations_observed_serial_check
  CHECK (observed_serial >= 0 AND observed_serial <= 4294967295) NOT VALID;

ALTER TABLE zone_provider_mutation_reconciliations
  VALIDATE CONSTRAINT zone_provider_mutation_reconciliations_observed_serial_check;
