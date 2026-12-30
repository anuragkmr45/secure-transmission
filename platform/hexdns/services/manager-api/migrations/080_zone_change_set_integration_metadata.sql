ALTER TABLE zone_change_sets
  ADD COLUMN IF NOT EXISTS integration_kind text,
  ADD COLUMN IF NOT EXISTS integration_metadata jsonb NOT NULL DEFAULT '{}'::jsonb;

ALTER TABLE zone_change_sets
  DROP CONSTRAINT IF EXISTS zone_change_sets_integration_metadata_object_chk;

ALTER TABLE zone_change_sets
  ADD CONSTRAINT zone_change_sets_integration_metadata_object_chk
  CHECK (jsonb_typeof(integration_metadata) = 'object');

CREATE INDEX IF NOT EXISTS zone_change_sets_integration_kind_idx
  ON zone_change_sets (integration_kind)
  WHERE integration_kind IS NOT NULL AND integration_kind <> '';
