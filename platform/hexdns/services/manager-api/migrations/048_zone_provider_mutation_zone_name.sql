-- Bind provider mutation attempts to canonical fully-qualified zone names.
-- The zone name is part of replay, reconciliation, and provider-state hash
-- evidence, so direct SQL writes must match the Manager parser's identity.

UPDATE zone_provider_mutation_attempts
SET zone_name = lower(btrim(zone_name))
WHERE zone_name <> lower(btrim(zone_name));

UPDATE zone_provider_mutation_attempts
SET zone_name = zone_name || '.'
WHERE zone_name !~ '\.$';

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conrelid = 'zone_provider_mutation_attempts'::regclass
      AND conname = 'zone_provider_mutation_attempts_zone_name_check'
  ) THEN
    ALTER TABLE zone_provider_mutation_attempts
      ADD CONSTRAINT zone_provider_mutation_attempts_zone_name_check
      CHECK (
        zone_name = lower(btrim(zone_name))
        AND length(zone_name) BETWEEN 2 AND 254
        AND zone_name ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\.$'
      ) NOT VALID;
  END IF;
END $$;

ALTER TABLE zone_provider_mutation_attempts
  VALIDATE CONSTRAINT zone_provider_mutation_attempts_zone_name_check;
