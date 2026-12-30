-- Slice 12 observability, diagnostics, alerting, and acceptance automation.

CREATE TABLE IF NOT EXISTS ops_acceptance_runs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  run_number text UNIQUE NOT NULL,
  status text NOT NULL CHECK (status IN ('running', 'succeeded', 'failed')),
  started_by text,
  started_at timestamptz NOT NULL DEFAULT now(),
  completed_at timestamptz,
  summary jsonb NOT NULL DEFAULT '{}'::jsonb,
  checks jsonb NOT NULL DEFAULT '[]'::jsonb,
  artifact_path text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (run_number <> '')
);

CREATE TRIGGER ops_acceptance_runs_touch_updated_at
BEFORE UPDATE ON ops_acceptance_runs
FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

CREATE INDEX IF NOT EXISTS ops_acceptance_runs_status_created_idx ON ops_acceptance_runs(status, created_at DESC);
CREATE INDEX IF NOT EXISTS ops_acceptance_runs_started_at_idx ON ops_acceptance_runs(started_at DESC);

CREATE TABLE IF NOT EXISTS ops_acceptance_checks (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  run_id uuid NOT NULL REFERENCES ops_acceptance_runs(id) ON DELETE CASCADE,
  name text NOT NULL,
  status text NOT NULL CHECK (status IN ('pass', 'warn', 'fail', 'skipped')),
  message text,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  started_at timestamptz,
  ended_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (name <> '')
);

CREATE INDEX IF NOT EXISTS ops_acceptance_checks_run_id_idx ON ops_acceptance_checks(run_id);
CREATE INDEX IF NOT EXISTS ops_acceptance_checks_status_idx ON ops_acceptance_checks(status);

CREATE TABLE IF NOT EXISTS ops_alert_snapshots (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  snapshot_number text UNIQUE NOT NULL,
  status text NOT NULL DEFAULT 'captured',
  alerts jsonb NOT NULL DEFAULT '[]'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (snapshot_number <> '')
);

CREATE INDEX IF NOT EXISTS ops_alert_snapshots_created_idx ON ops_alert_snapshots(created_at DESC);
