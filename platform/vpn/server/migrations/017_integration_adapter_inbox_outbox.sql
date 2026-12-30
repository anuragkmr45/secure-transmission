CREATE TABLE integration_inbox (
  event_id uuid PRIMARY KEY,
  source text NOT NULL CHECK (source ~ '^[a-z][a-z0-9_-]{2,63}$'),
  event_type text NOT NULL CHECK (event_type ~ '^[a-z][a-z0-9_.:-]{2,99}$'),
  aggregate_id text NOT NULL CHECK (aggregate_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}$'),
  aggregate_version bigint NOT NULL CHECK (aggregate_version >= 0),
  generation bigint NOT NULL CHECK (generation >= 0),
  payload_digest_sha256 text NOT NULL CHECK (payload_digest_sha256 ~ '^[a-f0-9]{64}$'),
  payload jsonb NOT NULL CHECK (jsonb_typeof(payload) = 'object'),
  signature jsonb NOT NULL CHECK (jsonb_typeof(signature) = 'object'),
  status text NOT NULL CHECK (status IN ('accepted', 'duplicate', 'processed', 'dead_letter')),
  received_at timestamptz NOT NULL DEFAULT now(),
  processed_at timestamptz,
  error_code text CHECK (error_code IS NULL OR error_code ~ '^[a-z][a-z0-9_:-]{0,63}$'),
  CONSTRAINT integration_inbox_processed_status_coherent CHECK (
    (status = 'processed' AND processed_at IS NOT NULL)
    OR (status <> 'processed' AND processed_at IS NULL)
  )
);

CREATE UNIQUE INDEX integration_inbox_source_generation_uidx
  ON integration_inbox (source, generation);
CREATE INDEX integration_inbox_source_received_idx
  ON integration_inbox (source, received_at);
CREATE INDEX integration_inbox_aggregate_idx
  ON integration_inbox (source, aggregate_id, aggregate_version DESC);

CREATE TABLE integration_outbox (
  id uuid PRIMARY KEY,
  source text NOT NULL CHECK (source ~ '^[a-z][a-z0-9_-]{2,63}$'),
  message_type text NOT NULL CHECK (message_type ~ '^[a-z][a-z0-9_.:-]{2,99}$'),
  reference_id text NOT NULL CHECK (reference_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}$'),
  generation bigint NOT NULL CHECK (generation >= 0),
  payload_digest_sha256 text NOT NULL CHECK (payload_digest_sha256 ~ '^[a-f0-9]{64}$'),
  payload jsonb NOT NULL CHECK (jsonb_typeof(payload) = 'object'),
  status text NOT NULL CHECK (status IN ('pending', 'claimed', 'delivered', 'dead_letter')),
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0 AND attempts <= 100),
  next_attempt_at timestamptz NOT NULL DEFAULT now(),
  claimed_by text CHECK (claimed_by IS NULL OR claimed_by ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
  claim_expires_at timestamptz,
  delivered_at timestamptz,
  last_error_code text CHECK (last_error_code IS NULL OR last_error_code ~ '^[a-z][a-z0-9_:-]{0,63}$'),
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT integration_outbox_terminal_status_coherent CHECK (
    (status = 'delivered' AND delivered_at IS NOT NULL)
    OR (status <> 'delivered' AND delivered_at IS NULL)
  ),
  CONSTRAINT integration_outbox_claim_status_coherent CHECK (
    (status = 'claimed' AND claimed_by IS NOT NULL AND claim_expires_at IS NOT NULL)
    OR (status <> 'claimed' AND claimed_by IS NULL AND claim_expires_at IS NULL)
  )
);

CREATE INDEX integration_outbox_due_idx
  ON integration_outbox (next_attempt_at, created_at)
  WHERE status = 'pending';
CREATE INDEX integration_outbox_source_generation_idx
  ON integration_outbox (source, generation DESC);

CREATE TABLE integration_dead_letters (
  id uuid PRIMARY KEY,
  source text NOT NULL CHECK (source ~ '^[a-z][a-z0-9_-]{2,63}$'),
  reference_type text NOT NULL CHECK (reference_type IN ('event', 'snapshot', 'outbox')),
  reference_id text NOT NULL CHECK (reference_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}$'),
  generation bigint NOT NULL CHECK (generation >= 0),
  error_code text NOT NULL CHECK (error_code ~ '^[a-z][a-z0-9_:-]{0,63}$'),
  error_message text NOT NULL CHECK (length(error_message) BETWEEN 1 AND 1000),
  payload_digest_sha256 text NOT NULL CHECK (payload_digest_sha256 ~ '^[a-f0-9]{64}$'),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX integration_dead_letters_source_created_idx
  ON integration_dead_letters (source, created_at DESC);

CREATE TABLE integration_fences (
  source text PRIMARY KEY CHECK (source ~ '^[a-z][a-z0-9_-]{2,63}$'),
  worker_id text NOT NULL CHECK (worker_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
  lease_token text NOT NULL CHECK (lease_token ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
  expires_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT integration_fences_future_expiry CHECK (expires_at > updated_at)
);
