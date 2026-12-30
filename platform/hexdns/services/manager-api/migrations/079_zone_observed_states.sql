CREATE TABLE IF NOT EXISTS zone_observed_states (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  zone_id uuid NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
  zone_name text NOT NULL,
  fqdn text NOT NULL,
  record_type text NOT NULL,
  rrset_digest text NOT NULL CHECK (rrset_digest ~ '^[0-9a-f]{64}$'),
  zone_digest text NOT NULL CHECK (zone_digest ~ '^[0-9a-f]{64}$'),
  soa_serial text NOT NULL,
  desired_generation text NOT NULL DEFAULT '',
  best_known_observed_generation text NOT NULL DEFAULT '',
  convergence_state text NOT NULL,
  drift_state text NOT NULL,
  dnssec_state text NOT NULL,
  secondary_transfer_state text NOT NULL,
  dnsdist_vip_result text NOT NULL,
  resolver_result text NOT NULL,
  observed_at timestamptz NOT NULL,
  artifact jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_zone_observed_states_zone_time
  ON zone_observed_states(zone_id, observed_at DESC, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_zone_observed_states_name_type
  ON zone_observed_states(zone_id, fqdn, record_type, observed_at DESC);
