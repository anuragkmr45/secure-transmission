-- Bind RRset-scoped provider mutation attempts to canonical relative owner
-- names. Provider read-back and replay compare these ledger identities exactly,
-- so direct SQL writes must not bypass the Manager record-name parser's shape.

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conrelid = 'zone_provider_mutation_attempts'::regclass
      AND conname = 'zone_provider_mutation_attempts_record_name_check'
  ) THEN
    ALTER TABLE zone_provider_mutation_attempts
      ADD CONSTRAINT zone_provider_mutation_attempts_record_name_check
      CHECK (
        record_name IS NULL
        OR (
          record_name = lower(btrim(record_name))
          AND (
            record_name = '@'
            OR (
              length(record_name) <= 253
              AND record_name !~ '\.\.'
              AND record_name !~ '^\.'
              AND record_name !~ '\.$'
              AND record_name ~ '^(\*|_[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?|[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.(\*|_[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?|[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?))*$'
            )
          )
        )
      ) NOT VALID;
  END IF;
END $$;

ALTER TABLE zone_provider_mutation_attempts
  VALIDATE CONSTRAINT zone_provider_mutation_attempts_record_name_check;
