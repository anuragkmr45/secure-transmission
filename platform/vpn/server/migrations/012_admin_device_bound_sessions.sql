ALTER TABLE auth_sessions
  ADD COLUMN admin_device_id text;

ALTER TABLE auth_sessions
  ADD CONSTRAINT auth_sessions_admin_device_id_check CHECK (
    admin_device_id IS NULL
    OR admin_device_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$'
  );

CREATE INDEX auth_sessions_admin_device_idx
  ON auth_sessions (admin_device_id)
  WHERE admin_device_id IS NOT NULL;
