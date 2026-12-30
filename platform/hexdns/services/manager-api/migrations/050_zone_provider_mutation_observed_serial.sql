-- Keep provider mutation attempt serial evidence in the same domain as the
-- Manager runtime validator. Successful provider read-back can report serial
-- zero, but direct SQL must not store negative serial evidence.

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conrelid = 'zone_provider_mutation_attempts'::regclass
      AND conname = 'zone_provider_mutation_attempts_observed_serial_check'
  ) THEN
    ALTER TABLE zone_provider_mutation_attempts
      ADD CONSTRAINT zone_provider_mutation_attempts_observed_serial_check
      CHECK (observed_serial IS NULL OR observed_serial >= 0) NOT VALID;
  END IF;
END $$;

ALTER TABLE zone_provider_mutation_attempts
  VALIDATE CONSTRAINT zone_provider_mutation_attempts_observed_serial_check;
