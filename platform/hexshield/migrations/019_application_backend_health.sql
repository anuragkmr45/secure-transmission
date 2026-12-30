ALTER TABLE applications
  ADD COLUMN IF NOT EXISTS last_backend_health_at timestamptz,
  ADD COLUMN IF NOT EXISTS last_backend_health_status text,
  ADD COLUMN IF NOT EXISTS last_backend_health_summary jsonb NOT NULL DEFAULT '{}'::jsonb;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'applications_last_backend_health_status_check'
  ) THEN
    ALTER TABLE applications
      ADD CONSTRAINT applications_last_backend_health_status_check
        CHECK (last_backend_health_status IS NULL OR last_backend_health_status IN ('PASS', 'FAIL'));
  END IF;
END $$;

CREATE INDEX IF NOT EXISTS applications_backend_health_idx
  ON applications (last_backend_health_status, last_backend_health_at DESC);
