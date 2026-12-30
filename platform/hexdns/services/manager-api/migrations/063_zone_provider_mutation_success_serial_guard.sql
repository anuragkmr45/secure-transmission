-- Store-side provider mutation validation requires positive serial evidence
-- before a successful non-delete provider mutation can be trusted. Keep direct
-- PostgreSQL writes in the same domain so a zero-serial success cannot bypass
-- the Manager state-machine boundary.

DO $$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM zone_provider_mutation_attempts
    WHERE status = 'succeeded'
      AND operation <> 'delete_zone'
      AND COALESCE(observed_serial, 0) <= 0
  ) THEN
    RAISE EXCEPTION 'zone_provider_mutation_attempts contains succeeded non-delete rows without positive serial evidence'
      USING ERRCODE = '23514';
  END IF;
END $$;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conrelid = 'zone_provider_mutation_attempts'::regclass
      AND conname = 'zone_provider_mutation_attempts_success_serial_check'
  ) THEN
    ALTER TABLE zone_provider_mutation_attempts
      ADD CONSTRAINT zone_provider_mutation_attempts_success_serial_check
      CHECK (status <> 'succeeded' OR operation = 'delete_zone' OR observed_serial > 0) NOT VALID;
  END IF;
END $$;

ALTER TABLE zone_provider_mutation_attempts
  VALIDATE CONSTRAINT zone_provider_mutation_attempts_success_serial_check;
