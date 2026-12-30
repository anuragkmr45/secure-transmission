-- Reconciliation actor identity is security evidence for the privileged
-- operator decision. Keep direct SQL writes in the same trim-exact,
-- control-free, bounded identity domain as runtime reconciliation.

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conrelid = 'zone_provider_mutation_reconciliations'::regclass
      AND conname = 'zone_provider_mutation_reconciliations_actor_identity_shape_check'
  ) THEN
    ALTER TABLE zone_provider_mutation_reconciliations
      ADD CONSTRAINT zone_provider_mutation_reconciliations_actor_identity_shape_check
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

ALTER TABLE zone_provider_mutation_reconciliations
  VALIDATE CONSTRAINT zone_provider_mutation_reconciliations_actor_identity_shape_check;
