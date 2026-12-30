CREATE TABLE IF NOT EXISTS integration_source_generations (
  source text PRIMARY KEY,
  source_generation bigint NOT NULL DEFAULT 0 CHECK (source_generation >= 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TRIGGER integration_source_generations_touch_updated_at
BEFORE UPDATE ON integration_source_generations
FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

ALTER TABLE zone_change_sets
  ADD COLUMN IF NOT EXISTS integration_source text,
  ADD COLUMN IF NOT EXISTS integration_source_generation bigint;

ALTER TABLE zone_observed_states
  ADD COLUMN IF NOT EXISTS integration_source text,
  ADD COLUMN IF NOT EXISTS integration_source_generation bigint;

WITH existing AS (
  SELECT
    id,
    row_number() OVER (ORDER BY created_at ASC, id ASC)::bigint AS generation
  FROM zone_change_sets
  WHERE integration_kind = 'hexshield_application_record'
)
UPDATE zone_change_sets zcs
SET integration_source = 'hexdns',
    integration_source_generation = existing.generation
FROM existing
WHERE zcs.id = existing.id
  AND zcs.integration_source_generation IS NULL;

INSERT INTO integration_source_generations (source, source_generation)
SELECT 'hexdns', COALESCE(MAX(integration_source_generation), 0)
FROM zone_change_sets
WHERE integration_source = 'hexdns'
ON CONFLICT (source)
DO UPDATE SET source_generation = GREATEST(
  integration_source_generations.source_generation,
  EXCLUDED.source_generation
);

ALTER TABLE zone_change_sets
  DROP CONSTRAINT IF EXISTS zone_change_sets_integration_source_generation_chk;

ALTER TABLE zone_change_sets
  ADD CONSTRAINT zone_change_sets_integration_source_generation_chk
  CHECK (
    (integration_source IS NULL AND integration_source_generation IS NULL)
    OR
    (integration_source <> '' AND integration_source_generation > 0)
  );

ALTER TABLE zone_observed_states
  DROP CONSTRAINT IF EXISTS zone_observed_states_integration_source_generation_chk;

ALTER TABLE zone_observed_states
  ADD CONSTRAINT zone_observed_states_integration_source_generation_chk
  CHECK (
    (integration_source IS NULL AND integration_source_generation IS NULL)
    OR
    (integration_source <> '' AND integration_source_generation > 0)
  );

CREATE UNIQUE INDEX IF NOT EXISTS zone_change_sets_integration_source_generation_idx
  ON zone_change_sets (integration_source, integration_source_generation)
  WHERE integration_source IS NOT NULL AND integration_source_generation IS NOT NULL;

CREATE INDEX IF NOT EXISTS zone_observed_states_integration_source_generation_idx
  ON zone_observed_states (integration_source, integration_source_generation)
  WHERE integration_source IS NOT NULL AND integration_source_generation IS NOT NULL;
