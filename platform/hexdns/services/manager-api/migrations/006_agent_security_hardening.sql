-- Slice 9 agent security hardening: PKI metadata, signed desired state, and health-gated apply telemetry.

ALTER TABLE nodes
  ADD COLUMN IF NOT EXISTS cert_fingerprint text,
  ADD COLUMN IF NOT EXISTS cert_subject text,
  ADD COLUMN IF NOT EXISTS cert_expires_at timestamptz;

CREATE INDEX IF NOT EXISTS nodes_cert_fingerprint_idx ON nodes(cert_fingerprint);
CREATE INDEX IF NOT EXISTS nodes_cert_expires_at_idx ON nodes(cert_expires_at);

ALTER TABLE node_desired_states
  ADD COLUMN IF NOT EXISTS issued_at timestamptz,
  ADD COLUMN IF NOT EXISTS expires_at timestamptz,
  ADD COLUMN IF NOT EXISTS nonce text,
  ADD COLUMN IF NOT EXISTS payload_hash text,
  ADD COLUMN IF NOT EXISTS signature jsonb NOT NULL DEFAULT 'null'::jsonb;

CREATE INDEX IF NOT EXISTS node_desired_states_expires_at_idx ON node_desired_states(expires_at);
CREATE INDEX IF NOT EXISTS node_desired_states_payload_hash_idx ON node_desired_states(payload_hash);

ALTER TABLE node_heartbeats
  ADD COLUMN IF NOT EXISTS cert_fingerprint text,
  ADD COLUMN IF NOT EXISTS cert_expires_at timestamptz,
  ADD COLUMN IF NOT EXISTS signature_status text,
  ADD COLUMN IF NOT EXISTS health_gate_status text,
  ADD COLUMN IF NOT EXISTS service_reload_status text,
  ADD COLUMN IF NOT EXISTS rollback_status text;

CREATE INDEX IF NOT EXISTS node_heartbeats_cert_fingerprint_idx ON node_heartbeats(cert_fingerprint);

ALTER TABLE node_config_applies
  ADD COLUMN IF NOT EXISTS signature_status text,
  ADD COLUMN IF NOT EXISTS health_gate_status text,
  ADD COLUMN IF NOT EXISTS service_reload_status text,
  ADD COLUMN IF NOT EXISTS rollback_status text,
  ADD COLUMN IF NOT EXISTS cert_fingerprint text;

CREATE INDEX IF NOT EXISTS node_config_applies_health_gate_idx ON node_config_applies(node_id, health_gate_status, created_at DESC);

CREATE TABLE IF NOT EXISTS node_certificate_renewals (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  node_id uuid NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  cert_fingerprint text NOT NULL,
  cert_subject text,
  cert_expires_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (cert_fingerprint <> '')
);

CREATE INDEX IF NOT EXISTS node_certificate_renewals_node_created_idx ON node_certificate_renewals(node_id, created_at DESC);
