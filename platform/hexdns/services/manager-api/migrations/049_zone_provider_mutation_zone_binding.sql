-- Bind provider mutation attempts to the current Manager zone identity at
-- insertion time. Shape checks keep zone_name canonical; this trigger prevents
-- direct SQL from pairing a valid zone_id with a different valid zone_name.

DO $$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM zone_provider_mutation_attempts AS attempt
    JOIN zones AS zone ON zone.id = attempt.zone_id
    WHERE attempt.zone_name <> zone.name
  ) THEN
    RAISE EXCEPTION 'zone_provider_mutation_attempts contains zone_id/zone_name mismatches';
  END IF;
END $$;

CREATE OR REPLACE FUNCTION enforce_zone_provider_mutation_zone_identity()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
  expected_zone_name text;
BEGIN
  SELECT name INTO expected_zone_name
  FROM zones
  WHERE id = NEW.zone_id;

  IF expected_zone_name IS NULL OR expected_zone_name <> NEW.zone_name THEN
    RAISE EXCEPTION 'zone_provider_mutation_attempts zone identity mismatch'
      USING ERRCODE = '23514';
  END IF;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS zone_provider_mutation_attempts_zone_identity_guard
  ON zone_provider_mutation_attempts;

CREATE TRIGGER zone_provider_mutation_attempts_zone_identity_guard
BEFORE INSERT OR UPDATE OF zone_id, zone_name ON zone_provider_mutation_attempts
FOR EACH ROW EXECUTE FUNCTION enforce_zone_provider_mutation_zone_identity();
