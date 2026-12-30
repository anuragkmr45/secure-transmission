-- Slice 14 HA and multi-site DNS topology foundation.

ALTER TABLE sites
  ADD COLUMN IF NOT EXISTS status text NOT NULL DEFAULT 'active'
    CHECK (status IN ('active', 'warning', 'critical', 'disabled')),
  ADD COLUMN IF NOT EXISTS production boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now();

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger WHERE tgname = 'sites_touch_updated_at'
  ) THEN
    CREATE TRIGGER sites_touch_updated_at
    BEFORE UPDATE ON sites
    FOR EACH ROW EXECUTE FUNCTION touch_updated_at();
  END IF;
END $$;

CREATE TABLE IF NOT EXISTS site_links (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL,
  source_site_id uuid REFERENCES sites(id) ON DELETE CASCADE,
  target_site_id uuid REFERENCES sites(id) ON DELETE CASCADE,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'degraded', 'disabled')),
  latency_ms integer CHECK (latency_ms IS NULL OR latency_ms >= 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS topology_versions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  version text UNIQUE NOT NULL,
  status text NOT NULL DEFAULT 'planned' CHECK (status IN ('planned', 'applied', 'failed')),
  risk text NOT NULL DEFAULT 'low' CHECK (risk IN ('low', 'medium', 'high', 'critical')),
  plan jsonb NOT NULL DEFAULT '{}'::jsonb,
  applied_by text,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS topology_nodes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  topology_version_id uuid REFERENCES topology_versions(id) ON DELETE CASCADE,
  node_id uuid REFERENCES nodes(id) ON DELETE SET NULL,
  site_code text,
  roles text[] NOT NULL DEFAULT '{}',
  client_facing boolean NOT NULL DEFAULT false,
  hidden_primary boolean NOT NULL DEFAULT false,
  desired_state jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS authoritative_clusters (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text UNIQUE NOT NULL,
  zone_names text[] NOT NULL DEFAULT '{}',
  primary_node_id text,
  hidden_primary boolean NOT NULL DEFAULT true,
  members jsonb NOT NULL DEFAULT '[]'::jsonb,
  tsig_key_id text,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'warning', 'critical', 'disabled')),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS authoritative_cluster_members (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  cluster_id uuid NOT NULL REFERENCES authoritative_clusters(id) ON DELETE CASCADE,
  node_id text NOT NULL,
  role text NOT NULL CHECK (role IN ('primary', 'secondary')),
  site text,
  address text,
  priority integer NOT NULL DEFAULT 100,
  client_facing boolean NOT NULL DEFAULT false,
  status text,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS resolver_pools (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text UNIQUE NOT NULL,
  site text NOT NULL,
  members jsonb NOT NULL DEFAULT '[]'::jsonb,
  auth_servers text[] NOT NULL DEFAULT '{}',
  trusted_cidrs text[] NOT NULL DEFAULT '{}',
  strict_airgap boolean NOT NULL DEFAULT true,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'healthy', 'warning', 'critical', 'disabled')),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS resolver_pool_members (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  pool_id uuid NOT NULL REFERENCES resolver_pools(id) ON DELETE CASCADE,
  node_id text NOT NULL,
  address text,
  priority integer NOT NULL DEFAULT 100,
  status text,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS edge_pools (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text UNIQUE NOT NULL,
  site text NOT NULL,
  members jsonb NOT NULL DEFAULT '[]'::jsonb,
  resolver_pool_id text,
  backends text[] NOT NULL DEFAULT '{}',
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'healthy', 'warning', 'critical', 'disabled')),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS edge_pool_members (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  pool_id uuid NOT NULL REFERENCES edge_pools(id) ON DELETE CASCADE,
  node_id text NOT NULL,
  address text,
  priority integer NOT NULL DEFAULT 100,
  status text,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS zone_replication_policies (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  zone_id text UNIQUE NOT NULL,
  zone_name text NOT NULL,
  source_node_id text NOT NULL,
  target_node_ids text[] NOT NULL DEFAULT '{}',
  tsig_key_id text,
  mode text NOT NULL DEFAULT 'axfr-ixfr',
  status text NOT NULL DEFAULT 'planned' CHECK (status IN ('planned', 'active', 'seeded', 'disabled')),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS zone_replication_status (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  policy_id uuid REFERENCES zone_replication_policies(id) ON DELETE CASCADE,
  zone_id text NOT NULL,
  source_node_id text NOT NULL,
  target_node_id text NOT NULL,
  status text NOT NULL DEFAULT 'unknown' CHECK (status IN ('unknown', 'in-sync', 'lagging', 'failed', 'seeded')),
  soa_serial bigint,
  last_checked_at timestamptz,
  detail text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS tsig_keys (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text UNIQUE NOT NULL,
  algorithm text NOT NULL DEFAULT 'hmac-sha256',
  secret text NOT NULL,
  secret_preview text,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'deprecated', 'revoked')),
  rotated_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (secret <> '')
);

CREATE TABLE IF NOT EXISTS failover_plans (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  site_id text,
  scenario text NOT NULL,
  risk text NOT NULL DEFAULT 'medium',
  plan jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS failover_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  site_id text,
  event_type text NOT NULL,
  result text NOT NULL,
  detail text,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  recorded_by text,
  recorded_at timestamptz NOT NULL DEFAULT now(),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS site_health_snapshots (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  site_id text NOT NULL,
  status text NOT NULL,
  summary jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS site_links_source_target_idx ON site_links(source_site_id, target_site_id);
CREATE INDEX IF NOT EXISTS topology_versions_created_idx ON topology_versions(created_at DESC);
CREATE INDEX IF NOT EXISTS topology_nodes_version_idx ON topology_nodes(topology_version_id);
CREATE INDEX IF NOT EXISTS authoritative_clusters_status_idx ON authoritative_clusters(status);
CREATE INDEX IF NOT EXISTS resolver_pools_site_idx ON resolver_pools(site);
CREATE INDEX IF NOT EXISTS edge_pools_site_idx ON edge_pools(site);
CREATE INDEX IF NOT EXISTS zone_replication_status_zone_idx ON zone_replication_status(zone_id, target_node_id);
CREATE INDEX IF NOT EXISTS tsig_keys_status_idx ON tsig_keys(status);
CREATE INDEX IF NOT EXISTS failover_events_site_created_idx ON failover_events(site_id, created_at DESC);
