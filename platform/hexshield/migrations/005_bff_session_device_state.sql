ALTER TABLE bff_sessions
  ADD COLUMN IF NOT EXISTS device_id text,
  ADD COLUMN IF NOT EXISTS device_managed boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS device_revoked boolean NOT NULL DEFAULT false;

CREATE INDEX IF NOT EXISTS bff_sessions_device_id_idx ON bff_sessions (device_id);
