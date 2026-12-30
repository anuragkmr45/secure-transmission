ALTER TABLE policy_bundle_versions
  ADD COLUMN IF NOT EXISTS policy_generation bigint
  GENERATED ALWAYS AS (
    CASE
      WHEN bundle_version ~ '(^|[-_.])v?[1-9][0-9]*$'
        THEN substring(bundle_version FROM '([1-9][0-9]*)$')::bigint
      ELSE NULL
    END
  ) STORED;

DO $$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM policy_bundle_versions
    WHERE policy_generation IS NULL
  ) THEN
    RAISE EXCEPTION 'existing policy bundle version does not have a monotonic numeric suffix';
  END IF;
END
$$;

ALTER TABLE policy_bundle_versions
  DROP CONSTRAINT IF EXISTS policy_bundle_versions_generation_required;

ALTER TABLE policy_bundle_versions
  ADD CONSTRAINT policy_bundle_versions_generation_required
  CHECK (policy_generation > 0);

CREATE UNIQUE INDEX IF NOT EXISTS policy_bundle_versions_accepted_generation_idx
  ON policy_bundle_versions (policy_generation)
  WHERE status = 'ACCEPTED';

CREATE OR REPLACE FUNCTION enforce_policy_bundle_generation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
  highest_generation bigint;
  highest_digest text;
BEGIN
  IF TG_OP = 'UPDATE'
     AND OLD.status = 'ACCEPTED'
     AND (
       NEW.status <> OLD.status
       OR NEW.bundle_version <> OLD.bundle_version
       OR NEW.key_id <> OLD.key_id
       OR NEW.digest <> OLD.digest
     ) THEN
    RAISE EXCEPTION 'POLICY_ACCEPTED_BUNDLE_IMMUTABLE';
  END IF;

  IF NEW.status <> 'ACCEPTED' THEN
    RETURN NEW;
  END IF;

  PERFORM pg_advisory_xact_lock(hashtext('hexshield_policy_generation_guard'));

  SELECT policy_generation, digest
    INTO highest_generation, highest_digest
  FROM policy_bundle_versions
  WHERE status = 'ACCEPTED'
    AND id <> NEW.id
  ORDER BY policy_generation DESC
  LIMIT 1;

  IF highest_generation IS NOT NULL AND NEW.policy_generation < highest_generation THEN
    RAISE EXCEPTION 'POLICY_BUNDLE_ROLLBACK';
  END IF;

  IF highest_generation IS NOT NULL
     AND NEW.policy_generation = highest_generation
     AND NEW.digest <> highest_digest THEN
    RAISE EXCEPTION 'POLICY_VERSION_CONFLICT';
  END IF;

  RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS policy_bundle_generation_guard
  ON policy_bundle_versions;

CREATE TRIGGER policy_bundle_generation_guard
AFTER INSERT OR UPDATE OF bundle_version, digest, status
ON policy_bundle_versions
FOR EACH ROW
EXECUTE FUNCTION enforce_policy_bundle_generation();
