-- Preserve explicit ACME DNS-01 proof timestamps in updated_at.
--
-- The generic touch_updated_at() trigger uses transaction-stable now(), which can
-- be a few milliseconds earlier than Agent apply proof timestamps generated after
-- the transaction begins. ACME DNS-01 status validation requires updated_at to
-- cover the retained proof timestamp, so this table needs to preserve explicit
-- forward updated_at assignments made by the store transition SQL.

CREATE OR REPLACE FUNCTION touch_updated_at_preserve_explicit_forward()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF NEW.updated_at IS DISTINCT FROM OLD.updated_at THEN
    NEW.updated_at = GREATEST(NEW.updated_at, now());
  ELSE
    NEW.updated_at = now();
  END IF;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS acme_dns01_challenge_intents_touch_updated_at ON acme_dns01_challenge_intents;
CREATE TRIGGER acme_dns01_challenge_intents_touch_updated_at
BEFORE UPDATE ON acme_dns01_challenge_intents
FOR EACH ROW EXECUTE FUNCTION touch_updated_at_preserve_explicit_forward();
