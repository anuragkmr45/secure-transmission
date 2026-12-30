-- Slice 21: optional secure DNS transport planning/rendering foundation.
-- Private certificate key material is intentionally not stored here; only local
-- file paths and certificate fingerprints are tracked.

ALTER TABLE node_desired_states
  ADD COLUMN IF NOT EXISTS secure_dns_listeners jsonb NOT NULL DEFAULT '[]'::jsonb;

CREATE TABLE IF NOT EXISTS secure_dns_policies (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL,
  enabled boolean NOT NULL DEFAULT false,
  mode text NOT NULL DEFAULT 'planning',
  site text,
  protocols text[] NOT NULL DEFAULT ARRAY['dot','doh']::text[],
  ca_mode text NOT NULL DEFAULT 'internal-ca',
  min_tls_version text NOT NULL DEFAULT '1.2',
  require_client_auth boolean NOT NULL DEFAULT false,
  status text NOT NULL DEFAULT 'disabled',
  warnings text[] NOT NULL DEFAULT ARRAY[]::text[],
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT secure_dns_policies_mode_check CHECK (mode IN ('planning','lab','production')),
  CONSTRAINT secure_dns_policies_ca_mode_check CHECK (ca_mode IN ('internal-ca','pki','external-ca-placeholder')),
  CONSTRAINT secure_dns_policies_status_check CHECK (status IN ('disabled','planned','enabled','unsupported','failed','validating','healthy'))
);

CREATE INDEX IF NOT EXISTS idx_secure_dns_policies_status ON secure_dns_policies(status);
CREATE INDEX IF NOT EXISTS idx_secure_dns_policies_site ON secure_dns_policies(site);

CREATE TABLE IF NOT EXISTS secure_dns_certificates (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL,
  common_name text NOT NULL,
  sans text[] NOT NULL DEFAULT ARRAY[]::text[],
  issuer text,
  ca_mode text NOT NULL DEFAULT 'internal-ca',
  cert_file text,
  key_file text,
  ca_file text,
  fingerprint text,
  not_after timestamptz,
  status text NOT NULL DEFAULT 'planned',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT secure_dns_certificates_ca_mode_check CHECK (ca_mode IN ('internal-ca','pki','external-ca-placeholder')),
  CONSTRAINT secure_dns_certificates_status_check CHECK (status IN ('planned','issued','active','expired','revoked','failed'))
);

CREATE INDEX IF NOT EXISTS idx_secure_dns_certificates_status ON secure_dns_certificates(status);
CREATE INDEX IF NOT EXISTS idx_secure_dns_certificates_not_after ON secure_dns_certificates(not_after);

CREATE TABLE IF NOT EXISTS secure_dns_listeners (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  policy_id uuid REFERENCES secure_dns_policies(id) ON DELETE SET NULL,
  name text NOT NULL,
  node_id uuid REFERENCES nodes(id) ON DELETE SET NULL,
  site text,
  service text NOT NULL DEFAULT 'dnsdist',
  protocol text NOT NULL,
  address text NOT NULL DEFAULT '0.0.0.0',
  port integer NOT NULL,
  cert_id uuid REFERENCES secure_dns_certificates(id) ON DELETE SET NULL,
  cert_file text,
  key_file text,
  ca_file text,
  path text,
  enabled boolean NOT NULL DEFAULT false,
  supported boolean NOT NULL DEFAULT true,
  status text NOT NULL DEFAULT 'disabled',
  warnings text[] NOT NULL DEFAULT ARRAY[]::text[],
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT secure_dns_listeners_service_check CHECK (service IN ('dnsdist','unbound')),
  CONSTRAINT secure_dns_listeners_protocol_check CHECK (protocol IN ('dot','doh','doq')),
  CONSTRAINT secure_dns_listeners_status_check CHECK (status IN ('disabled','planned','enabled','unsupported','failed','validating','healthy')),
  CONSTRAINT secure_dns_listeners_port_check CHECK (port > 0 AND port < 65536)
);

CREATE INDEX IF NOT EXISTS idx_secure_dns_listeners_policy ON secure_dns_listeners(policy_id);
CREATE INDEX IF NOT EXISTS idx_secure_dns_listeners_node ON secure_dns_listeners(node_id);
CREATE INDEX IF NOT EXISTS idx_secure_dns_listeners_protocol_status ON secure_dns_listeners(protocol, status);

CREATE TABLE IF NOT EXISTS secure_dns_probe_results (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  listener_id uuid NOT NULL REFERENCES secure_dns_listeners(id) ON DELETE CASCADE,
  protocol text NOT NULL,
  status text NOT NULL,
  supported boolean NOT NULL DEFAULT false,
  message text,
  latency_ms integer NOT NULL DEFAULT 0,
  checked_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT secure_dns_probe_results_protocol_check CHECK (protocol IN ('dot','doh','doq')),
  CONSTRAINT secure_dns_probe_results_status_check CHECK (status IN ('passed','failed','skipped','disabled','unsupported','planned','unknown')),
  CONSTRAINT secure_dns_probe_results_latency_check CHECK (latency_ms >= 0)
);

CREATE INDEX IF NOT EXISTS idx_secure_dns_probe_results_listener_checked ON secure_dns_probe_results(listener_id, checked_at DESC);
CREATE INDEX IF NOT EXISTS idx_secure_dns_probe_results_status ON secure_dns_probe_results(status);
