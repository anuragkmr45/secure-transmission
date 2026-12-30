CREATE OR REPLACE FUNCTION prevent_integration_source_generation_rewind()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF NEW.source_generation < OLD.source_generation THEN
    RAISE EXCEPTION 'integration source generation cannot decrease'
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS integration_source_generations_no_rewind ON integration_source_generations;
CREATE TRIGGER integration_source_generations_no_rewind
BEFORE UPDATE OF source_generation ON integration_source_generations
FOR EACH ROW EXECUTE FUNCTION prevent_integration_source_generation_rewind();

CREATE TABLE IF NOT EXISTS integration_application_record_tombstones (
  change_set_id uuid PRIMARY KEY REFERENCES zone_change_sets(id) ON DELETE RESTRICT,
  source text NOT NULL CHECK (source = 'hexdns'),
  source_generation bigint NOT NULL CHECK (source_generation > 0),
  application_id text NOT NULL CHECK (application_id <> ''),
  application_generation text NOT NULL CHECK (application_generation <> ''),
  zone_id uuid NOT NULL REFERENCES zones(id) ON DELETE RESTRICT,
  zone_name text NOT NULL CHECK (zone_name <> ''),
  fqdn text NOT NULL CHECK (fqdn <> ''),
  record_type text NOT NULL CHECK (record_type IN ('A', 'AAAA', 'CNAME')),
  expected_values jsonb NOT NULL CHECK (jsonb_typeof(expected_values) = 'array' AND jsonb_array_length(expected_values) > 0),
  expected_ttl integer NOT NULL CHECK (expected_ttl BETWEEN 30 AND 3600),
  observed_state_id uuid NOT NULL REFERENCES zone_observed_states(id) ON DELETE RESTRICT,
  observed_at timestamptz NOT NULL,
  evidence_reference text NOT NULL CHECK (evidence_reference <> ''),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (source, source_generation),
  UNIQUE (application_id, application_generation, fqdn, record_type)
);

CREATE INDEX IF NOT EXISTS integration_application_record_tombstones_scope_idx
  ON integration_application_record_tombstones (zone_id, application_id, fqdn, record_type);

CREATE INDEX IF NOT EXISTS zone_change_sets_secure_transmission_projection_idx
  ON zone_change_sets (integration_source, integration_source_generation DESC, created_at DESC, id DESC)
  WHERE integration_kind IN ('hexshield_application_record', 'hexshield_application_record_removal');
