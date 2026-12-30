-- Provider mutation terminal error codes are operator-facing recovery
-- evidence. Keep direct SQL writes in the same bounded symbolic code domain
-- as runtime finish/recovery paths.

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conrelid = 'zone_provider_mutation_attempts'::regclass
      AND conname = 'zone_provider_mutation_attempts_error_code_check'
  ) THEN
    ALTER TABLE zone_provider_mutation_attempts
      ADD CONSTRAINT zone_provider_mutation_attempts_error_code_check
      CHECK (
        error_code IS NULL
        OR (
          char_length(error_code) BETWEEN 1 AND 128
          AND error_code ~ '^[A-Z0-9_]+$'
        )
      ) NOT VALID;
  END IF;
END $$;

ALTER TABLE zone_provider_mutation_attempts
  VALIDATE CONSTRAINT zone_provider_mutation_attempts_error_code_check;
