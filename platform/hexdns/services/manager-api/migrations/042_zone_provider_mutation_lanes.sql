-- Persist the ownership lane for every compatibility-provider mutation.
-- Audit event types are useful for operators, but reconciliation and restart
-- recovery must retain the lane in the durable ledger itself.

ALTER TABLE zone_provider_mutation_attempts
  ADD COLUMN IF NOT EXISTS lane text;

UPDATE zone_provider_mutation_attempts
SET lane = CASE
  WHEN operation IN ('enable_dnssec', 'disable_dnssec') THEN 'dnssec'
  ELSE 'legacy'
END
WHERE lane IS NULL;

ALTER TABLE zone_provider_mutation_attempts
  ALTER COLUMN lane SET DEFAULT 'human',
  ALTER COLUMN lane SET NOT NULL;

DO $$
BEGIN
  ALTER TABLE zone_provider_mutation_attempts
    ADD CONSTRAINT zone_provider_mutation_attempts_lane_check
    CHECK (lane IN ('human', 'dnssec', 'acme_dns01', 'legacy'));
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

CREATE INDEX IF NOT EXISTS zone_provider_mutation_attempts_lane_created_idx
  ON zone_provider_mutation_attempts(lane, created_at DESC, id DESC);
