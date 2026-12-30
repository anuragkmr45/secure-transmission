-- Forward-repair databases that applied an earlier migration-033 table shape
-- before manager_zone_metadata_hash became part of the provider fence. Never
-- rewrite an applied migration: derive the exact hexdns-dns-v1 metadata hash
-- from the current canonical zone name and kind, then enforce the final shape.

ALTER TABLE zone_provider_mutation_attempts
  ADD COLUMN IF NOT EXISTS manager_zone_metadata_hash text;

UPDATE zone_provider_mutation_attempts AS attempt
SET manager_zone_metadata_hash = encode(
  digest(
    '{"canonicalizerVersion":"hexdns-dns-v1","name":"'
      || rtrim(lower(btrim(zone.name)), '.') || '.","kind":"'
      || zone.kind || '"}',
    'sha256'
  ),
  'hex'
)
FROM zones AS zone
WHERE zone.id = attempt.zone_id
  AND attempt.manager_zone_metadata_hash IS NULL;

DO $$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM zone_provider_mutation_attempts
    WHERE manager_zone_metadata_hash IS NULL
  ) THEN
    RAISE EXCEPTION 'cannot backfill manager_zone_metadata_hash for every provider mutation attempt';
  END IF;
END;
$$;

ALTER TABLE zone_provider_mutation_attempts
  ALTER COLUMN manager_zone_metadata_hash SET NOT NULL;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conrelid = 'zone_provider_mutation_attempts'::regclass
      AND conname = 'zone_provider_mutation_attempts_manager_zone_metadata_hash_check'
  ) THEN
    ALTER TABLE zone_provider_mutation_attempts
      ADD CONSTRAINT zone_provider_mutation_attempts_manager_zone_metadata_hash_check
      CHECK (manager_zone_metadata_hash ~ '^[0-9a-f]{64}$') NOT VALID;
  END IF;
END;
$$;

ALTER TABLE zone_provider_mutation_attempts
  VALIDATE CONSTRAINT zone_provider_mutation_attempts_manager_zone_metadata_hash_check;
