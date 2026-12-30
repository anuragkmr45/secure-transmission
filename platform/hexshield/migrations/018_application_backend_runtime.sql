ALTER TABLE applications
  ADD COLUMN IF NOT EXISTS name text,
  ADD COLUMN IF NOT EXISTS backend_scheme text,
  ADD COLUMN IF NOT EXISTS backend_host text,
  ADD COLUMN IF NOT EXISTS backend_port integer,
  ADD COLUMN IF NOT EXISTS backend_transport_mode text,
  ADD COLUMN IF NOT EXISTS health_check_path text NOT NULL DEFAULT '/',
  ADD COLUMN IF NOT EXISTS backend_isolation_mode text NOT NULL DEFAULT 'disabled';

UPDATE applications
SET
  name = COALESCE(NULLIF(name, ''), domain),
  backend_scheme = COALESCE(
    NULLIF(backend_scheme, ''),
    lower(substring(backend_url FROM '^([a-z][a-z0-9+.-]*)://'))
  ),
  backend_host = COALESCE(
    NULLIF(backend_host, ''),
    lower(substring(backend_url FROM '^[a-z][a-z0-9+.-]*://([^/:?#]+)'))
  ),
  backend_transport_mode = COALESCE(
    NULLIF(backend_transport_mode, ''),
    CASE
      WHEN backend_url LIKE 'http://%' THEN 'HTTP_LEGACY'
      ELSE 'MTLS'
    END
  ),
  health_check_path = COALESCE(NULLIF(health_check_path, ''), '/'),
  backend_isolation_mode = COALESCE(NULLIF(backend_isolation_mode, ''), 'disabled')
WHERE name IS NULL
  OR name = ''
  OR backend_scheme IS NULL
  OR backend_scheme = ''
  OR backend_host IS NULL
  OR backend_host = ''
  OR backend_transport_mode IS NULL
  OR backend_transport_mode = ''
  OR health_check_path IS NULL
  OR health_check_path = ''
  OR backend_isolation_mode IS NULL
  OR backend_isolation_mode = '';

UPDATE applications
SET backend_port = COALESCE(
  backend_port,
  NULLIF(substring(backend_url FROM '^[a-z][a-z0-9+.-]*://[^/:?#]+:([0-9]+)'), '')::integer,
  CASE
    WHEN backend_scheme = 'http' THEN 80
    WHEN backend_scheme = 'https' THEN 443
    ELSE NULL
  END
)
WHERE backend_port IS NULL;

ALTER TABLE applications
  ALTER COLUMN name SET NOT NULL,
  ALTER COLUMN backend_scheme SET NOT NULL,
  ALTER COLUMN backend_host SET NOT NULL,
  ALTER COLUMN backend_port SET NOT NULL,
  ALTER COLUMN backend_transport_mode SET NOT NULL,
  ALTER COLUMN health_check_path SET NOT NULL,
  ALTER COLUMN backend_isolation_mode SET NOT NULL;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'applications_backend_scheme_check'
  ) THEN
    ALTER TABLE applications
      ADD CONSTRAINT applications_backend_scheme_check
        CHECK (backend_scheme IN ('http', 'https'));
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'applications_backend_host_check'
  ) THEN
    ALTER TABLE applications
      ADD CONSTRAINT applications_backend_host_check
        CHECK (length(backend_host) > 0 AND length(backend_host) <= 253);
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'applications_backend_port_check'
  ) THEN
    ALTER TABLE applications
      ADD CONSTRAINT applications_backend_port_check
        CHECK (backend_port >= 1 AND backend_port <= 65535);
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'applications_backend_transport_mode_check'
  ) THEN
    ALTER TABLE applications
      ADD CONSTRAINT applications_backend_transport_mode_check
        CHECK (backend_transport_mode IN ('HTTP_LEGACY', 'HTTPS', 'MTLS'));
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'applications_backend_isolation_mode_check'
  ) THEN
    ALTER TABLE applications
      ADD CONSTRAINT applications_backend_isolation_mode_check
        CHECK (backend_isolation_mode IN ('disabled', 'monitor', 'enforced'));
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'applications_health_check_path_check'
  ) THEN
    ALTER TABLE applications
      ADD CONSTRAINT applications_health_check_path_check
        CHECK (health_check_path LIKE '/%' AND health_check_path NOT LIKE '%?%' AND health_check_path NOT LIKE '%#%');
  END IF;
END $$;

CREATE INDEX IF NOT EXISTS applications_gateway_status_idx
  ON applications (gateway_cluster, status, domain);

CREATE INDEX IF NOT EXISTS applications_backend_host_idx
  ON applications (backend_host, backend_port);
