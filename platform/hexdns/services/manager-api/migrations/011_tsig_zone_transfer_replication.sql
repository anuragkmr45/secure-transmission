-- Slice 15 TSIG-protected zone transfer and replication status hardening.

ALTER TABLE zone_replication_status
  DROP CONSTRAINT IF EXISTS zone_replication_status_status_check;

ALTER TABLE zone_replication_status
  ADD CONSTRAINT zone_replication_status_status_check
  CHECK (status IN ('unknown', 'in-sync', 'healthy', 'lagging', 'failed', 'degraded', 'seeded'));

ALTER TABLE zone_replication_status
  ADD COLUMN IF NOT EXISTS source_soa_serial bigint,
  ADD COLUMN IF NOT EXISTS target_soa_serial bigint,
  ADD COLUMN IF NOT EXISTS serial_match boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS lag_seconds bigint NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS last_success_at timestamptz,
  ADD COLUMN IF NOT EXISTS last_error text,
  ADD COLUMN IF NOT EXISTS transfer_mode text,
  ADD COLUMN IF NOT EXISTS tsig_required boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS tsig_validated boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS messages jsonb NOT NULL DEFAULT '[]'::jsonb;

ALTER TABLE tsig_keys
  ADD COLUMN IF NOT EXISTS deprecated_at timestamptz,
  ADD COLUMN IF NOT EXISTS rotation_due_at timestamptz,
  ADD COLUMN IF NOT EXISTS previous_key_id text;

CREATE INDEX IF NOT EXISTS zone_replication_status_checked_idx
  ON zone_replication_status(zone_id, last_checked_at DESC);

CREATE INDEX IF NOT EXISTS zone_replication_status_status_idx
  ON zone_replication_status(status);

CREATE INDEX IF NOT EXISTS tsig_keys_rotation_due_idx
  ON tsig_keys(status, rotation_due_at);
