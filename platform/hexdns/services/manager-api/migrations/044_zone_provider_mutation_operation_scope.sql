-- Bind provider mutation operations to the scope they can be verified against.
-- Zone read-back can verify zone metadata, deletion, and DNSSEC state; RRset
-- read-back can verify one complete owner/type RRset only.

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conrelid = 'zone_provider_mutation_attempts'::regclass
      AND conname = 'zone_provider_mutation_attempts_operation_scope_check'
  ) THEN
    ALTER TABLE zone_provider_mutation_attempts
      ADD CONSTRAINT zone_provider_mutation_attempts_operation_scope_check
      CHECK (
        (
          scope = 'zone'
          AND operation IN ('create_zone', 'update_zone', 'delete_zone', 'enable_dnssec', 'disable_dnssec')
        )
        OR (
          scope = 'rrset'
          AND operation IN ('upsert_record_set', 'delete_record_set')
        )
      ) NOT VALID;
  END IF;
END $$;

ALTER TABLE zone_provider_mutation_attempts
  VALIDATE CONSTRAINT zone_provider_mutation_attempts_operation_scope_check;
