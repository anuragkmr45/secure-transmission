-- Bind provider mutation attempts to canonical provider identities. The
-- provider string is part of replay and reconciliation matching, so direct SQL
-- writes must not create identities the Manager would never emit.

UPDATE zone_provider_mutation_attempts
SET provider = lower(btrim(provider))
WHERE provider <> lower(btrim(provider));

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conrelid = 'zone_provider_mutation_attempts'::regclass
      AND conname = 'zone_provider_mutation_attempts_provider_check'
  ) THEN
    ALTER TABLE zone_provider_mutation_attempts
      ADD CONSTRAINT zone_provider_mutation_attempts_provider_check
      CHECK (
        provider = lower(btrim(provider))
        AND length(provider) BETWEEN 1 AND 128
        AND provider ~ '^[a-z0-9][a-z0-9._-]{0,127}$'
      ) NOT VALID;
  END IF;
END $$;

ALTER TABLE zone_provider_mutation_attempts
  VALIDATE CONSTRAINT zone_provider_mutation_attempts_provider_check;
