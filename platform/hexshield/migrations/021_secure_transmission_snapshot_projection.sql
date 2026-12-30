CREATE TABLE IF NOT EXISTS secure_transmission_provider_state (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  source_generation bigint NOT NULL CHECK (source_generation > 0 AND source_generation <= 9007199254740991),
  updated_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO secure_transmission_provider_state (singleton, source_generation)
VALUES (true, 1)
ON CONFLICT (singleton) DO NOTHING;

CREATE OR REPLACE FUNCTION advance_secure_transmission_source_generation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF current_setting('hexshield.secure_transmission_projection_advanced', true) IS DISTINCT FROM 'true' THEN
    UPDATE secure_transmission_provider_state
    SET source_generation = source_generation + 1,
        updated_at = now()
    WHERE singleton = true
      AND source_generation < 9007199254740991;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Secure Transmission provider generation exhausted';
    END IF;
    PERFORM set_config('hexshield.secure_transmission_projection_advanced', 'true', true);
  END IF;
  RETURN NULL;
END;
$$;

ALTER TABLE applications
  ADD COLUMN IF NOT EXISTS tenant text NOT NULL DEFAULT 'default',
  ADD COLUMN IF NOT EXISTS backend_id uuid NOT NULL DEFAULT gen_random_uuid(),
  ADD COLUMN IF NOT EXISTS secure_transmission_retirement_requested_at timestamptz,
  ADD COLUMN IF NOT EXISTS secure_transmission_retired_at timestamptz;

CREATE UNIQUE INDEX IF NOT EXISTS applications_backend_id_idx
  ON applications (backend_id);

CREATE TABLE IF NOT EXISTS secure_transmission_snapshot_readers (
  reader_id text PRIMARY KEY,
  token_sha256 text NOT NULL UNIQUE CHECK (token_sha256 ~ '^[0-9a-f]{64}$'),
  client_certificate_sha256 text NOT NULL CHECK (client_certificate_sha256 ~ '^[0-9a-f]{64}$'),
  scopes text[] NOT NULL CHECK (scopes @> ARRAY['secure-transmission:snapshot:read']::text[]),
  allowed_sites text[] NOT NULL,
  allowed_environments text[] NOT NULL,
  allowed_application_ids uuid[] NOT NULL,
  allowed_tenants text[] NOT NULL,
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz
);

CREATE INDEX IF NOT EXISTS secure_transmission_snapshot_readers_active_idx
  ON secure_transmission_snapshot_readers (expires_at)
  WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS secure_transmission_application_tombstones (
  application_id uuid PRIMARY KEY REFERENCES applications(id),
  application_generation integer NOT NULL CHECK (application_generation > 0),
  hexdns_change_id text NOT NULL,
  hexdns_source_generation bigint NOT NULL CHECK (hexdns_source_generation > 0),
  fqdn text NOT NULL,
  record_type text NOT NULL,
  expected_values text[] NOT NULL,
  expected_ttl integer NOT NULL CHECK (expected_ttl > 0),
  removed_observed_at timestamptz NOT NULL,
  evidence_reference text NOT NULL,
  retired_at timestamptz NOT NULL DEFAULT now(),
  correlation_id text NOT NULL
);

CREATE INDEX IF NOT EXISTS secure_transmission_application_tombstones_generation_idx
  ON secure_transmission_application_tombstones (hexdns_source_generation, retired_at);

DROP TRIGGER IF EXISTS applications_secure_transmission_projection_generation ON applications;
CREATE TRIGGER applications_secure_transmission_projection_generation
AFTER INSERT OR UPDATE OR DELETE ON applications
FOR EACH ROW EXECUTE FUNCTION advance_secure_transmission_source_generation();

DROP TRIGGER IF EXISTS application_generations_secure_transmission_projection_generation ON application_generations;
CREATE TRIGGER application_generations_secure_transmission_projection_generation
AFTER INSERT OR UPDATE OR DELETE ON application_generations
FOR EACH ROW EXECUTE FUNCTION advance_secure_transmission_source_generation();

DROP TRIGGER IF EXISTS certificate_versions_secure_transmission_projection_generation ON certificate_versions;
CREATE TRIGGER certificate_versions_secure_transmission_projection_generation
AFTER INSERT OR UPDATE OR DELETE ON certificate_versions
FOR EACH ROW EXECUTE FUNCTION advance_secure_transmission_source_generation();

DROP TRIGGER IF EXISTS application_activation_events_secure_transmission_projection_generation ON application_activation_events;
CREATE TRIGGER application_activation_events_secure_transmission_projection_generation
AFTER INSERT OR UPDATE OR DELETE ON application_activation_events
FOR EACH ROW EXECUTE FUNCTION advance_secure_transmission_source_generation();

DROP TRIGGER IF EXISTS xds_sds_node_state_secure_transmission_projection_generation ON xds_sds_node_state;
CREATE TRIGGER xds_sds_node_state_secure_transmission_projection_generation
AFTER INSERT OR UPDATE OR DELETE ON xds_sds_node_state
FOR EACH ROW EXECUTE FUNCTION advance_secure_transmission_source_generation();

DROP TRIGGER IF EXISTS xds_sds_resource_state_secure_transmission_projection_generation ON xds_sds_resource_state;
CREATE TRIGGER xds_sds_resource_state_secure_transmission_projection_generation
AFTER INSERT OR UPDATE OR DELETE ON xds_sds_resource_state
FOR EACH ROW EXECUTE FUNCTION advance_secure_transmission_source_generation();

DROP TRIGGER IF EXISTS secure_transmission_application_tombstones_projection_generation ON secure_transmission_application_tombstones;
CREATE TRIGGER secure_transmission_application_tombstones_projection_generation
AFTER INSERT OR UPDATE OR DELETE ON secure_transmission_application_tombstones
FOR EACH ROW EXECUTE FUNCTION advance_secure_transmission_source_generation();

CREATE OR REPLACE FUNCTION prevent_secure_transmission_generation_rewind()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF NEW.source_generation < OLD.source_generation THEN
    RAISE EXCEPTION 'Secure Transmission provider generation cannot rewind';
  END IF;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS secure_transmission_provider_generation_no_rewind ON secure_transmission_provider_state;
CREATE TRIGGER secure_transmission_provider_generation_no_rewind
BEFORE UPDATE OF source_generation ON secure_transmission_provider_state
FOR EACH ROW EXECUTE FUNCTION prevent_secure_transmission_generation_rewind();

ALTER TABLE control_plane_restore_watermarks
  DROP CONSTRAINT IF EXISTS control_plane_restore_watermarks_plane_check;
ALTER TABLE control_plane_restore_watermarks
  ADD CONSTRAINT control_plane_restore_watermarks_plane_check
  CHECK (plane IN ('xds', 'sds', 'secure-transmission'));

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'hexshield_snapshot') THEN
    GRANT SELECT ON secure_transmission_provider_state,
      secure_transmission_application_tombstones TO hexshield_snapshot;
    GRANT SELECT, INSERT, UPDATE ON secure_transmission_snapshot_readers TO hexshield_snapshot;
  END IF;
END $$;
