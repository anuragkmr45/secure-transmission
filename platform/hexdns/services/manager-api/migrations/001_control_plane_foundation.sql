-- HexDNS Airgap control-plane foundation.
-- This migration follows the TRD data model and adds conservative constraints/indexes.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE OR REPLACE FUNCTION touch_updated_at()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  NEW.updated_at = now();
  RETURN NEW;
END;
$$;

CREATE TABLE users (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  username text UNIQUE NOT NULL,
  display_name text,
  email text UNIQUE,
  status text NOT NULL CHECK (status IN ('active', 'disabled', 'locked')),
  last_login_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TRIGGER users_touch_updated_at
BEFORE UPDATE ON users
FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

CREATE TABLE roles (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text UNIQUE NOT NULL,
  description text,
  permissions jsonb NOT NULL DEFAULT '[]'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE user_roles (
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role_id uuid NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, role_id)
);

CREATE INDEX user_roles_role_id_idx ON user_roles(role_id);

CREATE TABLE sites (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text UNIQUE NOT NULL,
  code text UNIQUE NOT NULL,
  location text,
  network_cidrs cidr[] NOT NULL DEFAULT '{}',
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE nodes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  site_id uuid REFERENCES sites(id) ON DELETE SET NULL,
  hostname text NOT NULL,
  management_ip inet NOT NULL,
  roles text[] NOT NULL,
  status text NOT NULL CHECK (status IN ('pending', 'healthy', 'degraded', 'down', 'maintenance', 'disabled')),
  agent_version text,
  last_heartbeat_at timestamptz,
  certificate_not_after timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (hostname)
);

CREATE INDEX nodes_site_id_idx ON nodes(site_id);
CREATE INDEX nodes_management_ip_idx ON nodes(management_ip);
CREATE INDEX nodes_roles_gin_idx ON nodes USING gin(roles);

CREATE TRIGGER nodes_touch_updated_at
BEFORE UPDATE ON nodes
FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

CREATE TABLE zones (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text UNIQUE NOT NULL,
  kind text NOT NULL CHECK (kind IN ('primary', 'secondary', 'stub', 'reverse')),
  status text NOT NULL CHECK (status IN ('active', 'disabled', 'locked', 'pending_delete')),
  default_ttl integer NOT NULL CHECK (default_ttl > 0),
  soa_mname text,
  soa_rname text,
  soa_serial bigint,
  soa_refresh integer CHECK (soa_refresh IS NULL OR soa_refresh > 0),
  soa_retry integer CHECK (soa_retry IS NULL OR soa_retry > 0),
  soa_expire integer CHECK (soa_expire IS NULL OR soa_expire > 0),
  soa_minimum integer CHECK (soa_minimum IS NULL OR soa_minimum > 0),
  dnssec_enabled boolean NOT NULL DEFAULT false,
  owner_team text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (name = lower(name)),
  CHECK (right(name, 1) = '.')
);

CREATE INDEX zones_kind_idx ON zones(kind);
CREATE INDEX zones_status_idx ON zones(status);
CREATE INDEX zones_owner_team_idx ON zones(owner_team);

CREATE TRIGGER zones_touch_updated_at
BEFORE UPDATE ON zones
FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

CREATE TABLE record_sets (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  zone_id uuid NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
  name text NOT NULL,
  record_type text NOT NULL CHECK (record_type IN ('A', 'AAAA', 'CNAME', 'TXT', 'MX', 'SRV', 'PTR', 'CAA', 'NS', 'SOA')),
  ttl integer NOT NULL CHECK (ttl > 0),
  status text NOT NULL CHECK (status IN ('active', 'pending', 'disabled')),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (zone_id, name, record_type)
);

CREATE INDEX record_sets_zone_id_idx ON record_sets(zone_id);
CREATE INDEX record_sets_name_idx ON record_sets(name);
CREATE INDEX record_sets_type_idx ON record_sets(record_type);

CREATE TRIGGER record_sets_touch_updated_at
BEFORE UPDATE ON record_sets
FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

CREATE TABLE record_values (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  record_set_id uuid NOT NULL REFERENCES record_sets(id) ON DELETE CASCADE,
  content text NOT NULL,
  priority integer CHECK (priority IS NULL OR priority >= 0),
  weight integer CHECK (weight IS NULL OR weight >= 0),
  port integer CHECK (port IS NULL OR port BETWEEN 0 AND 65535),
  disabled boolean NOT NULL DEFAULT false,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX record_values_record_set_id_idx ON record_values(record_set_id);
CREATE INDEX record_values_content_idx ON record_values(content);

CREATE TRIGGER record_values_touch_updated_at
BEFORE UPDATE ON record_values
FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

CREATE TABLE change_requests (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  requester_id uuid REFERENCES users(id) ON DELETE SET NULL,
  status text NOT NULL CHECK (status IN ('draft', 'pending_approval', 'approved', 'rejected', 'scheduled', 'running', 'succeeded', 'failed', 'rolled_back')),
  risk_level text NOT NULL CHECK (risk_level IN ('low', 'medium', 'high', 'critical')),
  summary text NOT NULL,
  reason text,
  ticket_ref text,
  planned_diff jsonb NOT NULL,
  execution_result jsonb,
  scheduled_for timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX change_requests_requester_id_idx ON change_requests(requester_id);
CREATE INDEX change_requests_status_idx ON change_requests(status);
CREATE INDEX change_requests_risk_level_idx ON change_requests(risk_level);
CREATE INDEX change_requests_scheduled_for_idx ON change_requests(scheduled_for);

CREATE TRIGGER change_requests_touch_updated_at
BEFORE UPDATE ON change_requests
FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

CREATE TABLE change_approvals (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  change_request_id uuid NOT NULL REFERENCES change_requests(id) ON DELETE CASCADE,
  actor_user_id uuid REFERENCES users(id) ON DELETE SET NULL,
  action text NOT NULL CHECK (action IN ('approved', 'rejected', 'commented')),
  note text,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX change_approvals_change_request_id_idx ON change_approvals(change_request_id);
CREATE INDEX change_approvals_actor_user_id_idx ON change_approvals(actor_user_id);

CREATE TABLE audit_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  correlation_id uuid,
  event_type text NOT NULL,
  actor_user_id uuid REFERENCES users(id) ON DELETE SET NULL,
  source_ip inet,
  action text NOT NULL,
  object_type text NOT NULL,
  object_id text,
  idempotency_key text,
  before_value jsonb,
  after_value jsonb,
  result text NOT NULL CHECK (result IN ('success', 'failure', 'denied', 'noop')),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX audit_events_correlation_id_idx ON audit_events(correlation_id);
CREATE INDEX audit_events_actor_user_id_idx ON audit_events(actor_user_id);
CREATE INDEX audit_events_action_idx ON audit_events(action);
CREATE INDEX audit_events_object_idx ON audit_events(object_type, object_id);
CREATE INDEX audit_events_idempotency_key_idx ON audit_events(idempotency_key) WHERE idempotency_key IS NOT NULL;
CREATE INDEX audit_events_created_at_idx ON audit_events(created_at);

CREATE OR REPLACE FUNCTION prevent_audit_event_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'audit_events is append-only';
END;
$$;

CREATE TRIGGER audit_events_prevent_update
BEFORE UPDATE ON audit_events
FOR EACH ROW EXECUTE FUNCTION prevent_audit_event_mutation();

CREATE TRIGGER audit_events_prevent_delete
BEFORE DELETE ON audit_events
FOR EACH ROW EXECUTE FUNCTION prevent_audit_event_mutation();

CREATE TABLE config_versions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  version text UNIQUE NOT NULL,
  status text NOT NULL CHECK (status IN ('draft', 'active', 'superseded', 'failed', 'rolled_back')),
  change_request_id uuid REFERENCES change_requests(id) ON DELETE SET NULL,
  rendered_config jsonb NOT NULL DEFAULT '{}'::jsonb,
  checksum text NOT NULL,
  created_by uuid REFERENCES users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX config_versions_status_idx ON config_versions(status);
CREATE INDEX config_versions_change_request_id_idx ON config_versions(change_request_id);

CREATE TABLE node_config_applies (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  node_id uuid NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  config_version_id uuid NOT NULL REFERENCES config_versions(id) ON DELETE CASCADE,
  status text NOT NULL CHECK (status IN ('pending', 'running', 'succeeded', 'failed', 'rolled_back')),
  started_at timestamptz,
  finished_at timestamptz,
  result jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (node_id, config_version_id)
);

CREATE INDEX node_config_applies_node_id_idx ON node_config_applies(node_id);
CREATE INDEX node_config_applies_config_version_id_idx ON node_config_applies(config_version_id);
CREATE INDEX node_config_applies_status_idx ON node_config_applies(status);
