-- Bind provider mutation idempotency replay to the actor that created the
-- durable dispatch attempt. Existing retained attempts are conservative
-- legacy rows and cannot be replayed as a fresh actor identity.

ALTER TABLE zone_provider_mutation_attempts
  ADD COLUMN IF NOT EXISTS actor_id text NOT NULL DEFAULT 'legacy-provider-mutation',
  ADD COLUMN IF NOT EXISTS actor_type text NOT NULL DEFAULT 'legacy';

ALTER TABLE zone_provider_mutation_attempts
  ALTER COLUMN actor_id DROP DEFAULT,
  ALTER COLUMN actor_type DROP DEFAULT;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conrelid = 'zone_provider_mutation_attempts'::regclass
      AND conname = 'zone_provider_mutation_attempts_actor_identity_shape_check'
  ) THEN
    ALTER TABLE zone_provider_mutation_attempts
      ADD CONSTRAINT zone_provider_mutation_attempts_actor_identity_shape_check
      CHECK (
        char_length(actor_id) BETWEEN 1 AND 256
        AND btrim(actor_id) = actor_id
        AND actor_id !~ '[[:cntrl:]]'
        AND char_length(actor_type) BETWEEN 1 AND 256
        AND btrim(actor_type) = actor_type
        AND actor_type !~ '[[:cntrl:]]'
      ) NOT VALID;
  END IF;
END $$;

ALTER TABLE zone_provider_mutation_attempts
  VALIDATE CONSTRAINT zone_provider_mutation_attempts_actor_identity_shape_check;
