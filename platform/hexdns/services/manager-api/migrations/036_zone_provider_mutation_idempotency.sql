-- Retain the caller's mutation identity on the durable provider attempt so a
-- successful HTTP retry can return the verified result without dispatching a
-- second remote mutation. Historical/internal attempts remain nullable.

ALTER TABLE zone_provider_mutation_attempts
  ADD COLUMN IF NOT EXISTS idempotency_key text;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conrelid = 'zone_provider_mutation_attempts'::regclass
      AND conname = 'zone_provider_mutation_attempts_idempotency_key_check'
  ) THEN
    ALTER TABLE zone_provider_mutation_attempts
      ADD CONSTRAINT zone_provider_mutation_attempts_idempotency_key_check
      CHECK (
        idempotency_key IS NULL
        OR (
          char_length(idempotency_key) BETWEEN 8 AND 512
          AND btrim(idempotency_key) = idempotency_key
          AND idempotency_key !~ '[[:cntrl:]]'
        )
      ) NOT VALID;
  END IF;
END;
$$;

ALTER TABLE zone_provider_mutation_attempts
  VALIDATE CONSTRAINT zone_provider_mutation_attempts_idempotency_key_check;

CREATE UNIQUE INDEX IF NOT EXISTS zone_provider_mutation_attempts_zone_idempotency_idx
  ON zone_provider_mutation_attempts(zone_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;
