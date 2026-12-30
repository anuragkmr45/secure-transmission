CREATE TABLE IF NOT EXISTS schema_migrations (
  version text PRIMARY KEY,
  checksum text NOT NULL,
  applied_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE identities (
  id uuid PRIMARY KEY,
  username text NOT NULL,
  display_name text NOT NULL,
  kind text NOT NULL DEFAULT 'user' CHECK (kind IN ('user', 'service')),
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'locked')),
  groups text[] NOT NULL DEFAULT '{}',
  roles text[] NOT NULL DEFAULT '{}',
  attributes jsonb NOT NULL DEFAULT '{}'::jsonb,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX identities_username_lower_uidx ON identities (lower(username));
CREATE INDEX identities_status_idx ON identities (status);

CREATE TABLE identity_credentials (
  identity_id uuid PRIMARY KEY REFERENCES identities(id) ON DELETE CASCADE,
  password_hash text NOT NULL,
  password_changed_at timestamptz NOT NULL DEFAULT now(),
  failed_attempts integer NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
  locked_until timestamptz
);

CREATE TABLE identity_mfa (
  identity_id uuid PRIMARY KEY REFERENCES identities(id) ON DELETE CASCADE,
  encrypted_secret text NOT NULL,
  confirmed_at timestamptz,
  last_used_step bigint,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE devices (
  id uuid PRIMARY KEY,
  external_id text NOT NULL UNIQUE,
  hostname text NOT NULL,
  serial_number text,
  owner_identity_id uuid REFERENCES identities(id) ON DELETE SET NULL,
  device_group text NOT NULL,
  certificate_serial text NOT NULL UNIQUE,
  certificate_status text NOT NULL DEFAULT 'valid' CHECK (certificate_status IN ('valid', 'revoked')),
  certificate_not_before timestamptz NOT NULL,
  certificate_not_after timestamptz NOT NULL,
  certificate_revoked_at timestamptz,
  posture_state text NOT NULL DEFAULT 'unknown' CHECK (posture_state IN ('compliant', 'noncompliant', 'unknown')),
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked', 'lost', 'quarantined', 'retired')),
  attributes jsonb NOT NULL DEFAULT '{}'::jsonb,
  last_seen_at timestamptz,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE devices ADD CONSTRAINT devices_certificate_window_check CHECK (certificate_not_after > certificate_not_before);
ALTER TABLE devices ADD CONSTRAINT devices_certificate_revocation_check CHECK (
  (certificate_status = 'valid' AND certificate_revoked_at IS NULL)
  OR (certificate_status = 'revoked' AND certificate_revoked_at IS NOT NULL)
);
CREATE INDEX devices_owner_idx ON devices (owner_identity_id);
CREATE INDEX devices_status_group_idx ON devices (status, device_group);

CREATE TABLE applications (
  id uuid PRIMARY KEY,
  name text NOT NULL,
  fqdn text NOT NULL,
  business_owner text NOT NULL,
  technical_owner text NOT NULL,
  criticality text NOT NULL CHECK (criticality IN ('low', 'medium', 'high', 'critical')),
  status text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'security_review', 'network_review', 'approved', 'published', 'suspended', 'retired')),
  vip_address inet,
  backends jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(backends) = 'array'),
  tls_mode text NOT NULL DEFAULT 'edge_tls' CHECK (tls_mode IN ('edge_tls', 'reencrypt', 'mtls')),
  certificate_profile text NOT NULL DEFAULT 'server_tls',
  logging_profile text NOT NULL DEFAULT 'full' CHECK (logging_profile IN ('minimal', 'standard', 'full')),
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX applications_fqdn_lower_uidx ON applications (lower(fqdn));
CREATE INDEX applications_status_idx ON applications (status);

CREATE TABLE policies (
  id uuid PRIMARY KEY,
  application_id uuid NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
  name text NOT NULL,
  description text NOT NULL DEFAULT '',
  effect text NOT NULL CHECK (effect IN ('allow', 'deny')),
  priority integer NOT NULL DEFAULT 100 CHECK (priority BETWEEN 0 AND 10000),
  enabled boolean NOT NULL DEFAULT true,
  allowed_identity_ids uuid[] NOT NULL DEFAULT '{}',
  allowed_user_groups text[] NOT NULL DEFAULT '{}',
  allowed_device_groups text[] NOT NULL DEFAULT '{}',
  allowed_source_zones text[] NOT NULL DEFAULT '{}',
  required_posture text CHECK (required_posture IN ('compliant', 'noncompliant', 'unknown')),
  require_mfa boolean NOT NULL DEFAULT true,
  session_ttl_seconds integer NOT NULL DEFAULT 3600 CHECK (session_ttl_seconds BETWEEN 60 AND 86400),
  conditions jsonb NOT NULL DEFAULT '{}'::jsonb,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (application_id, name)
);
CREATE INDEX policies_application_enabled_idx ON policies (application_id, enabled, priority DESC);

CREATE TABLE change_requests (
  id uuid PRIMARY KEY,
  title text NOT NULL,
  description text NOT NULL,
  resource_type text NOT NULL CHECK (resource_type IN ('application', 'device', 'identity', 'policy', 'configuration')),
  resource_id uuid,
  proposed_change jsonb NOT NULL CHECK (jsonb_typeof(proposed_change) = 'object'),
  rollback_plan jsonb NOT NULL CHECK (jsonb_typeof(rollback_plan) IN ('object', 'array')),
  status text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'submitted', 'approved', 'rejected', 'applied', 'rolled_back')),
  requested_by uuid NOT NULL REFERENCES identities(id),
  approved_by uuid REFERENCES identities(id),
  approval_comment text,
  implementation_window tstzrange,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX change_requests_status_idx ON change_requests (status, created_at DESC);
ALTER TABLE change_requests ADD CONSTRAINT change_request_separation_of_duties_check
  CHECK (approved_by IS NULL OR approved_by <> requested_by);

CREATE TABLE auth_sessions (
  id uuid PRIMARY KEY,
  identity_id uuid NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
  token_hash text NOT NULL UNIQUE,
  roles text[] NOT NULL,
  expires_at timestamptz NOT NULL,
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  created_ip inet,
  user_agent text,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX auth_sessions_identity_idx ON auth_sessions (identity_id, expires_at DESC);
CREATE INDEX auth_sessions_active_idx ON auth_sessions (token_hash) WHERE revoked_at IS NULL;

CREATE TABLE service_tokens (
  id uuid PRIMARY KEY,
  name text NOT NULL UNIQUE,
  token_hash text NOT NULL UNIQUE,
  roles text[] NOT NULL DEFAULT '{}',
  permissions text[] NOT NULL DEFAULT '{}',
  expires_at timestamptz NOT NULL,
  last_used_at timestamptz,
  revoked_at timestamptz,
  created_by uuid REFERENCES identities(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT service_tokens_finite_expiry CHECK (
    expires_at > created_at AND expires_at <= created_at + interval '8760 hours'
  )
);
CREATE INDEX service_tokens_active_idx ON service_tokens (token_hash) WHERE revoked_at IS NULL;

CREATE TABLE configuration_artifacts (
  id uuid PRIMARY KEY,
  application_id uuid NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
  artifact_type text NOT NULL DEFAULT 'application_bundle',
  content jsonb NOT NULL,
  sha256 text NOT NULL,
  signature text NOT NULL,
  signature_algorithm text NOT NULL CHECK (signature_algorithm = 'Ed25519'),
  signing_key_id text NOT NULL,
  generated_by_type text NOT NULL CHECK (generated_by_type IN ('identity', 'service')),
  generated_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX configuration_artifacts_application_idx ON configuration_artifacts (application_id, created_at DESC);

CREATE TABLE audit_events (
  sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  id uuid NOT NULL UNIQUE,
  occurred_at timestamptz NOT NULL,
  request_id text,
  actor_type text NOT NULL CHECK (actor_type IN ('identity', 'service', 'system', 'anonymous')),
  actor_id text NOT NULL,
  action text NOT NULL,
  resource_type text NOT NULL,
  resource_id text,
  result text NOT NULL CHECK (result IN ('success', 'failure', 'denied')),
  source_ip inet,
  details jsonb NOT NULL DEFAULT '{}'::jsonb,
  previous_hash text NOT NULL,
  event_hash text NOT NULL UNIQUE,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_events_occurred_idx ON audit_events (occurred_at DESC);
CREATE INDEX audit_events_actor_idx ON audit_events (actor_type, actor_id, occurred_at DESC);
CREATE INDEX audit_events_resource_idx ON audit_events (resource_type, resource_id, occurred_at DESC);

CREATE OR REPLACE FUNCTION reject_audit_mutation() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'audit_events is append-only';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS audit_events_append_only ON audit_events;
CREATE TRIGGER audit_events_append_only
BEFORE UPDATE OR DELETE ON audit_events
FOR EACH ROW EXECUTE FUNCTION reject_audit_mutation();
