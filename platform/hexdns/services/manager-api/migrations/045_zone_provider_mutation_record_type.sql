-- Bind RRset-scoped provider mutation attempts to supported DNS record types.
-- The ledger is used for replay/reconciliation decisions, so record identity
-- must stay in the same canonical type set as the Manager record model.

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conrelid = 'zone_provider_mutation_attempts'::regclass
      AND conname = 'zone_provider_mutation_attempts_record_type_check'
  ) THEN
    ALTER TABLE zone_provider_mutation_attempts
      ADD CONSTRAINT zone_provider_mutation_attempts_record_type_check
      CHECK (
        record_type IS NULL
        OR record_type IN ('A', 'AAAA', 'CNAME', 'TXT', 'MX', 'SRV', 'PTR', 'CAA', 'NS', 'SOA')
      ) NOT VALID;
  END IF;
END $$;

ALTER TABLE zone_provider_mutation_attempts
  VALIDATE CONSTRAINT zone_provider_mutation_attempts_record_type_check;
