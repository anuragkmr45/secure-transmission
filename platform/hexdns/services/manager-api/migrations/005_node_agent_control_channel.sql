-- Slice 8 node agent enrollment, credentials, desired state, heartbeats, and safe config apply telemetry.

ALTER TABLE nodes
  DROP CONSTRAINT IF EXISTS nodes_status_check;

ALTER TABLE nodes
  ADD COLUMN IF NOT EXISTS site text,
  ADD COLUMN IF NOT EXISTS config_version text,
  ADD COLUMN IF NOT EXISTS last_known_good_version text,
  ADD COLUMN IF NOT EXISTS credential_expires_at timestamptz;

UPDATE nodes
SET site = COALESCE(site, 'unassigned')
WHERE site IS NULL;

UPDATE nodes
SET status = CASE status
  WHEN 'degraded' THEN 'warning'
  WHEN 'down' THEN 'offline'
  WHEN 'maintenance' THEN 'warning'
  ELSE status
END
WHERE status IN ('degraded', 'down', 'maintenance');

ALTER TABLE nodes
  ALTER COLUMN management_ip DROP NOT NULL,
  ALTER COLUMN status SET DEFAULT 'pending',
  ADD CONSTRAINT nodes_status_check
  CHECK (status IN ('pending', 'enrolling', 'healthy', 'warning', 'critical', 'offline', 'disabled'));

CREATE TABLE IF NOT EXISTS node_roles (
  node_id uuid NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  role text NOT NULL CHECK (role IN ('manager', 'auth-primary', 'auth-secondary', 'resolver', 'edge')),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (node_id, role)
);

INSERT INTO node_roles (node_id, role)
SELECT id, unnest(roles)
FROM nodes
ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS node_enrollment_tokens (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  token_hash text UNIQUE NOT NULL,
  token_prefix text NOT NULL,
  allowed_roles text[] NOT NULL DEFAULT '{}',
  allowed_site text,
  expires_at timestamptz,
  used_at timestamptz,
  revoked_at timestamptz,
  created_by text,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (token_hash <> ''),
  CHECK (token_prefix <> '')
);

CREATE INDEX IF NOT EXISTS node_enrollment_tokens_hash_idx ON node_enrollment_tokens(token_hash);
CREATE INDEX IF NOT EXISTS node_enrollment_tokens_active_idx ON node_enrollment_tokens(revoked_at, used_at, expires_at);

CREATE TABLE IF NOT EXISTS node_credentials (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  node_id uuid NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  token_hash text UNIQUE NOT NULL,
  token_prefix text NOT NULL,
  expires_at timestamptz,
  revoked_at timestamptz,
  last_used_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (token_hash <> ''),
  CHECK (token_prefix <> '')
);

CREATE INDEX IF NOT EXISTS node_credentials_hash_idx ON node_credentials(token_hash);
CREATE INDEX IF NOT EXISTS node_credentials_node_id_idx ON node_credentials(node_id);
CREATE INDEX IF NOT EXISTS node_credentials_active_idx ON node_credentials(node_id, revoked_at, expires_at);

CREATE TABLE IF NOT EXISTS node_desired_states (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  node_id uuid NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  config_version text NOT NULL,
  roles text[] NOT NULL DEFAULT '{}',
  site text,
  internal_zones text[] NOT NULL DEFAULT '{}',
  trusted_cidrs text[] NOT NULL DEFAULT '{}',
  auth_servers text[] NOT NULL DEFAULT '{}',
  resolver_pool text[] NOT NULL DEFAULT '{}',
  service_ports jsonb NOT NULL DEFAULT '{}'::jsonb,
  strict_airgap boolean NOT NULL DEFAULT true,
  rendered_config jsonb NOT NULL DEFAULT '{}'::jsonb,
  checksum text,
  created_by text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (node_id)
);

CREATE TRIGGER node_desired_states_touch_updated_at
BEFORE UPDATE ON node_desired_states
FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

CREATE INDEX IF NOT EXISTS node_desired_states_node_id_idx ON node_desired_states(node_id);
CREATE INDEX IF NOT EXISTS node_desired_states_config_version_idx ON node_desired_states(config_version);

CREATE TABLE IF NOT EXISTS node_heartbeats (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  node_id uuid NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  hostname text NOT NULL,
  roles text[] NOT NULL DEFAULT '{}',
  agent_version text,
  active_config_version text,
  last_known_good_version text,
  service_health jsonb NOT NULL DEFAULT '[]'::jsonb,
  disk_free_bytes bigint,
  reported_time timestamptz,
  warnings text[] NOT NULL DEFAULT '{}',
  errors text[] NOT NULL DEFAULT '{}',
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS node_heartbeats_node_created_idx ON node_heartbeats(node_id, created_at DESC);

CREATE TABLE IF NOT EXISTS node_service_health (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  node_id uuid NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  service text NOT NULL,
  status text NOT NULL,
  detail text,
  checked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS node_service_health_node_service_idx ON node_service_health(node_id, service, created_at DESC);

CREATE TABLE IF NOT EXISTS node_preflight_results (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  node_id uuid NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  checks jsonb NOT NULL DEFAULT '[]'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS node_preflight_results_node_created_idx ON node_preflight_results(node_id, created_at DESC);

ALTER TABLE node_config_applies
  ADD COLUMN IF NOT EXISTS config_version text,
  ADD COLUMN IF NOT EXISTS started_at_agent text,
  ADD COLUMN IF NOT EXISTS finished_at_agent text;

ALTER TABLE node_config_applies
  ALTER COLUMN config_version_id DROP NOT NULL;

CREATE INDEX IF NOT EXISTS node_config_applies_node_created_idx ON node_config_applies(node_id, created_at DESC);
