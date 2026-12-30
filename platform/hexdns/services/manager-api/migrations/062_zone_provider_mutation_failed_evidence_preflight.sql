-- Fail closed if historical failed provider mutation rows already contain
-- observed serving-state evidence. Operators must reconcile or repair those
-- rows deliberately before this source can claim the failed/evidenced states
-- are separated.

DO $$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM zone_provider_mutation_attempts
    WHERE status = 'failed'
      AND (observed_state_hash IS NOT NULL OR COALESCE(observed_serial, 0) <> 0)
  ) THEN
    RAISE EXCEPTION 'zone_provider_mutation_attempts contains failed rows with observed serving-state evidence'
      USING ERRCODE = '23514';
  END IF;
END $$;
