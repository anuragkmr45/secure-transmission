-- Slice 16 HA security and operations hardening.

ALTER TABLE tsig_keys
  ADD COLUMN IF NOT EXISTS encryption_status text NOT NULL DEFAULT 'unencrypted',
  ADD COLUMN IF NOT EXISTS encryption_key_id text,
  ADD COLUMN IF NOT EXISTS custody_warning text;

ALTER TABLE tsig_keys
  DROP CONSTRAINT IF EXISTS tsig_keys_encryption_status_check;

ALTER TABLE tsig_keys
  ADD CONSTRAINT tsig_keys_encryption_status_check
  CHECK (encryption_status IN ('encrypted', 'unencrypted', 'disabled'));

ALTER TABLE zone_replication_status
  DROP CONSTRAINT IF EXISTS zone_replication_status_status_check;

ALTER TABLE zone_replication_status
  ADD CONSTRAINT zone_replication_status_status_check
  CHECK (status IN ('unknown', 'in-sync', 'healthy', 'lagging', 'critical', 'failed', 'degraded', 'seeded'));

ALTER TABLE zone_replication_status
  ADD COLUMN IF NOT EXISTS slo_status text,
  ADD COLUMN IF NOT EXISTS slo_warning_seconds bigint NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS slo_critical_seconds bigint NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS ha_upgrade_plans (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL,
  mode text NOT NULL DEFAULT 'dry-run',
  risk text NOT NULL DEFAULT 'medium',
  plan jsonb NOT NULL DEFAULT '{}'::jsonb,
  status text NOT NULL DEFAULT 'planned',
  created_by text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ha_upgrade_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  plan_id uuid REFERENCES ha_upgrade_plans(id) ON DELETE CASCADE,
  step_name text NOT NULL,
  status text NOT NULL,
  detail text,
  recorded_by text,
  recorded_at timestamptz NOT NULL DEFAULT now(),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS tsig_keys_encryption_status_idx
  ON tsig_keys(encryption_status, status);

CREATE INDEX IF NOT EXISTS zone_replication_status_slo_idx
  ON zone_replication_status(slo_status, last_checked_at DESC);

CREATE INDEX IF NOT EXISTS ha_upgrade_plans_status_idx
  ON ha_upgrade_plans(status, created_at DESC);
