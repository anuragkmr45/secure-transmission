CREATE TABLE integration_events (
  event_id uuid PRIMARY KEY,
  source text NOT NULL CHECK (source ~ '^[a-z][a-z0-9_-]{2,63}$'),
  event_type text NOT NULL CHECK (event_type ~ '^[a-z][a-z0-9_.:-]{2,99}$'),
  schema_version integer NOT NULL CHECK (schema_version BETWEEN 1 AND 100),
  aggregate_id text NOT NULL CHECK (aggregate_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}$'),
  aggregate_version bigint NOT NULL CHECK (aggregate_version >= 0),
  generation bigint NOT NULL CHECK (generation >= 0),
  correlation_id text NOT NULL CHECK (correlation_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{2,127}$'),
  change_id text CHECK (change_id IS NULL OR change_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{2,127}$'),
  event_at timestamptz NOT NULL,
  valid_from timestamptz NOT NULL,
  valid_until timestamptz,
  payload_digest_sha256 text NOT NULL CHECK (payload_digest_sha256 ~ '^[A-Fa-f0-9]{64}$'),
  signature jsonb NOT NULL CHECK (jsonb_typeof(signature) = 'object'),
  data jsonb NOT NULL CHECK (jsonb_typeof(data) = 'object'),
  received_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT integration_events_valid_window CHECK (valid_until IS NULL OR valid_until > valid_from)
);

CREATE INDEX integration_events_source_generation_idx ON integration_events (source, generation DESC);
CREATE INDEX integration_events_aggregate_idx ON integration_events (source, aggregate_id, aggregate_version DESC);
CREATE INDEX integration_events_received_idx ON integration_events (received_at DESC);

CREATE TABLE integration_snapshots (
  source text PRIMARY KEY CHECK (source ~ '^[a-z][a-z0-9_-]{2,63}$'),
  schema_version integer NOT NULL CHECK (schema_version BETWEEN 1 AND 100),
  source_generation bigint NOT NULL CHECK (source_generation >= 0),
  observed_at timestamptz NOT NULL,
  valid_until timestamptz,
  payload_digest_sha256 text NOT NULL CHECK (payload_digest_sha256 ~ '^[A-Fa-f0-9]{64}$'),
  signature jsonb NOT NULL CHECK (jsonb_typeof(signature) = 'object'),
  data jsonb NOT NULL CHECK (jsonb_typeof(data) = 'object'),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT integration_snapshots_valid_window CHECK (valid_until IS NULL OR valid_until > observed_at)
);

CREATE TABLE integration_source_status (
  source text PRIMARY KEY CHECK (source ~ '^[a-z][a-z0-9_-]{2,63}$'),
  status text NOT NULL CHECK (status IN ('unknown', 'healthy', 'degraded', 'blocked_external')),
  high_water_generation bigint NOT NULL DEFAULT 0 CHECK (high_water_generation >= 0),
  last_event_id uuid,
  last_event_at timestamptz,
  last_snapshot_generation bigint CHECK (last_snapshot_generation IS NULL OR last_snapshot_generation >= 0),
  last_snapshot_at timestamptz,
  dead_letter_count integer NOT NULL DEFAULT 0 CHECK (dead_letter_count >= 0),
  last_error_code text CHECK (last_error_code IS NULL OR last_error_code ~ '^[a-z][a-z0-9_:-]{0,63}$'),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE integration_webhook_subscriptions (
  id uuid PRIMARY KEY,
  source text NOT NULL CHECK (source ~ '^[a-z][a-z0-9_-]{2,63}$'),
  url text NOT NULL CHECK (url ~ '^https://[^[:cntrl:]]+$'),
  event_types text[] NOT NULL CHECK (array_length(event_types, 1) BETWEEN 1 AND 100),
  status text NOT NULL CHECK (status IN ('draft', 'active', 'disabled')),
  signing_key_id text NOT NULL CHECK (signing_key_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$'),
  mtls_identity text NOT NULL CHECK (mtls_identity ~ '^[A-Za-z0-9][A-Za-z0-9._:@/-]{2,252}$'),
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX integration_webhook_subscriptions_source_url_uidx
  ON integration_webhook_subscriptions (source, lower(url));
CREATE INDEX integration_webhook_subscriptions_status_idx
  ON integration_webhook_subscriptions (status, source);
