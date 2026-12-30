-- Reconciliation decisions are replayed by idempotency key just like provider
-- mutation starts. Keep the append-only reconciliation ledger in the same
-- bounded, trim-exact, control-free key domain as the Manager API.

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conrelid = 'zone_provider_mutation_reconciliations'::regclass
      AND conname = 'zone_provider_mutation_reconciliations_idempotency_key_shape_check'
  ) THEN
    ALTER TABLE zone_provider_mutation_reconciliations
      ADD CONSTRAINT zone_provider_mutation_reconciliations_idempotency_key_shape_check
      CHECK (
        char_length(idempotency_key) BETWEEN 8 AND 512
        AND btrim(idempotency_key) = idempotency_key
        AND idempotency_key !~ '[[:cntrl:]]'
      ) NOT VALID;
  END IF;
END $$;

ALTER TABLE zone_provider_mutation_reconciliations
  VALIDATE CONSTRAINT zone_provider_mutation_reconciliations_idempotency_key_shape_check;
