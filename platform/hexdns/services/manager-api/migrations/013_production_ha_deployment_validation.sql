-- Slice 17: production HA deployment validation and dry-run planning.
-- Plans are intentionally non-executing and store safe JSON metadata only.

CREATE TABLE IF NOT EXISTS deployment_profiles (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL,
  environment text NOT NULL CHECK (environment IN ('lab', 'staging', 'production')),
  inventory jsonb NOT NULL,
  validation_result jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_by text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (name, environment)
);

DROP TRIGGER IF EXISTS deployment_profiles_touch_updated_at ON deployment_profiles;
CREATE TRIGGER deployment_profiles_touch_updated_at
BEFORE UPDATE ON deployment_profiles
FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

CREATE INDEX IF NOT EXISTS deployment_profiles_environment_idx ON deployment_profiles(environment);
CREATE INDEX IF NOT EXISTS deployment_profiles_created_at_idx ON deployment_profiles(created_at DESC);

CREATE TABLE IF NOT EXISTS deployment_plans (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  plan_number text UNIQUE NOT NULL,
  name text NOT NULL,
  environment text NOT NULL CHECK (environment IN ('lab', 'staging', 'production')),
  topology_version_id text,
  inventory_hash text NOT NULL,
  bundle_version text,
  status text NOT NULL CHECK (status IN ('draft', 'validated', 'planned', 'blocked', 'ready', 'simulated', 'accepted', 'failed', 'cancelled')),
  risk text NOT NULL CHECK (risk IN ('low', 'medium', 'high', 'critical')),
  validation_result jsonb NOT NULL DEFAULT '{}'::jsonb,
  waves jsonb NOT NULL DEFAULT '[]'::jsonb,
  rollback_plan jsonb NOT NULL DEFAULT '{}'::jsonb,
  acceptance_gates jsonb NOT NULL DEFAULT '[]'::jsonb,
  simulation_result jsonb,
  created_by text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

DROP TRIGGER IF EXISTS deployment_plans_touch_updated_at ON deployment_plans;
CREATE TRIGGER deployment_plans_touch_updated_at
BEFORE UPDATE ON deployment_plans
FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

CREATE INDEX IF NOT EXISTS deployment_plans_environment_status_idx ON deployment_plans(environment, status);
CREATE INDEX IF NOT EXISTS deployment_plans_risk_idx ON deployment_plans(risk);
CREATE INDEX IF NOT EXISTS deployment_plans_created_at_idx ON deployment_plans(created_at DESC);
