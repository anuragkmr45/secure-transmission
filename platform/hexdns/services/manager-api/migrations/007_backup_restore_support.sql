-- Slice 10 backup, restore, support bundle, and offline artifact foundation.

CREATE TABLE IF NOT EXISTS backup_jobs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  backup_number text UNIQUE NOT NULL,
  kind text NOT NULL CHECK (kind IN ('full', 'config-only', 'database-only', 'dns-export', 'support')),
  status text NOT NULL CHECK (status IN ('pending', 'running', 'succeeded', 'failed', 'verified', 'expired')),
  requested_by text,
  storage_path text,
  manifest_path text,
  size_bytes bigint NOT NULL DEFAULT 0,
  checksum_sha256 text,
  signature text,
  encryption_status text NOT NULL DEFAULT 'not_encrypted',
  manifest jsonb NOT NULL DEFAULT '{}'::jsonb,
  verification jsonb NOT NULL DEFAULT 'null'::jsonb,
  started_at timestamptz,
  completed_at timestamptz,
  expires_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (backup_number <> '')
);

CREATE TRIGGER backup_jobs_touch_updated_at
BEFORE UPDATE ON backup_jobs
FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

CREATE INDEX IF NOT EXISTS backup_jobs_status_created_idx ON backup_jobs(status, created_at DESC);
CREATE INDEX IF NOT EXISTS backup_jobs_kind_created_idx ON backup_jobs(kind, created_at DESC);
CREATE INDEX IF NOT EXISTS backup_jobs_expires_at_idx ON backup_jobs(expires_at);

CREATE TABLE IF NOT EXISTS backup_artifacts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  backup_id uuid NOT NULL REFERENCES backup_jobs(id) ON DELETE CASCADE,
  name text NOT NULL,
  path text NOT NULL,
  kind text NOT NULL,
  size_bytes bigint NOT NULL DEFAULT 0,
  checksum_sha256 text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (name <> ''),
  CHECK (path <> ''),
  CHECK (checksum_sha256 <> '')
);

CREATE INDEX IF NOT EXISTS backup_artifacts_backup_id_idx ON backup_artifacts(backup_id);

CREATE TABLE IF NOT EXISTS restore_jobs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  restore_number text UNIQUE NOT NULL,
  backup_id uuid REFERENCES backup_jobs(id) ON DELETE SET NULL,
  status text NOT NULL CHECK (status IN ('planned', 'running', 'succeeded', 'failed', 'cancelled')),
  dry_run boolean NOT NULL DEFAULT true,
  requested_by text,
  plan jsonb NOT NULL DEFAULT '{}'::jsonb,
  result jsonb NOT NULL DEFAULT '{}'::jsonb,
  started_at timestamptz,
  completed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (restore_number <> '')
);

CREATE TRIGGER restore_jobs_touch_updated_at
BEFORE UPDATE ON restore_jobs
FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

CREATE INDEX IF NOT EXISTS restore_jobs_status_created_idx ON restore_jobs(status, created_at DESC);
CREATE INDEX IF NOT EXISTS restore_jobs_backup_id_idx ON restore_jobs(backup_id);

CREATE TABLE IF NOT EXISTS restore_steps (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  restore_id uuid NOT NULL REFERENCES restore_jobs(id) ON DELETE CASCADE,
  name text NOT NULL,
  status text NOT NULL,
  description text,
  destructive boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (name <> ''),
  CHECK (status <> '')
);

CREATE INDEX IF NOT EXISTS restore_steps_restore_id_idx ON restore_steps(restore_id);

CREATE TABLE IF NOT EXISTS support_bundles (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  bundle_number text UNIQUE NOT NULL,
  status text NOT NULL CHECK (status IN ('running', 'succeeded', 'failed', 'expired')),
  requested_by text,
  storage_path text,
  manifest_path text,
  sanitized boolean NOT NULL DEFAULT true,
  size_bytes bigint NOT NULL DEFAULT 0,
  checksum_sha256 text,
  manifest jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz,
  CHECK (bundle_number <> '')
);

CREATE INDEX IF NOT EXISTS support_bundles_status_created_idx ON support_bundles(status, created_at DESC);
CREATE INDEX IF NOT EXISTS support_bundles_expires_at_idx ON support_bundles(expires_at);

CREATE TABLE IF NOT EXISTS artifact_manifests (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  manifest_number text UNIQUE NOT NULL,
  kind text NOT NULL,
  storage_path text,
  checksum_sha256 text,
  signature text,
  manifest jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (manifest_number <> ''),
  CHECK (kind <> '')
);

CREATE INDEX IF NOT EXISTS artifact_manifests_kind_created_idx ON artifact_manifests(kind, created_at DESC);
