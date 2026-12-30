-- Durable ACME DNS-01 challenge intents.
--
-- This table records the separated automation lane state without storing raw
-- TXT challenge values.  The only value evidence kept here is a SHA-256
-- fingerprint so later Agent delivery, readback, and cleanup work can bind to
-- the same request without turning Manager storage into ACME secret custody.

CREATE TABLE IF NOT EXISTS acme_dns01_challenge_intents (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  zone_id uuid NOT NULL REFERENCES zones(id) ON DELETE RESTRICT,
  challenge_fqdn text NOT NULL CHECK (
    challenge_fqdn = lower(challenge_fqdn)
    AND challenge_fqdn LIKE '_acme-challenge.%'
    AND right(challenge_fqdn, 1) = '.'
    AND challenge_fqdn !~ '[[:cntrl:]]'
    AND challenge_fqdn !~ '\*'
  ),
  value_fingerprint text NOT NULL CHECK (value_fingerprint ~ '^[0-9a-f]{64}$'),
  owner text NOT NULL CHECK (owner = 'securecomm_acme_dns01_writer'),
  requester_identity text NOT NULL CHECK (
    btrim(requester_identity) = requester_identity
    AND requester_identity <> ''
    AND char_length(requester_identity) <= 256
    AND requester_identity !~ '[[:cntrl:]]'
  ),
  certificate_request_id text CHECK (
    certificate_request_id IS NULL OR (
      btrim(certificate_request_id) = certificate_request_id
      AND certificate_request_id <> ''
      AND char_length(certificate_request_id) <= 256
      AND certificate_request_id !~ '[[:cntrl:]]'
    )
  ),
  status text NOT NULL CHECK (
    status IN (
      'requested',
      'desired',
      'queued',
      'delivered',
      'agent_acknowledged',
      'observation_pending',
      'observed',
      'cleanup_requested',
      'cleanup_desired',
      'cleanup_delivered',
      'cleaned',
      'failed',
      'expired',
      'ambiguous'
    )
  ),
  ttl integer NOT NULL CHECK (ttl BETWEEN 30 AND 300),
  present_requested_at timestamptz NOT NULL DEFAULT now(),
  desired_generation bigint CHECK (desired_generation IS NULL OR desired_generation > 0),
  delivery_id text CHECK (
    delivery_id IS NULL OR (
      btrim(delivery_id) = delivery_id
      AND delivery_id <> ''
      AND char_length(delivery_id) <= 128
      AND delivery_id !~ '[[:cntrl:]]'
    )
  ),
  agent_acknowledged_at timestamptz,
  observation_pending_at timestamptz,
  observed_at timestamptz,
  cleanup_requested_at timestamptz,
  cleanup_generation bigint CHECK (cleanup_generation IS NULL OR cleanup_generation > 0),
  cleanup_delivered_at timestamptz,
  cleaned_at timestamptz,
  failure_code text CHECK (
    failure_code IS NULL OR (
      failure_code ~ '^[A-Z0-9_]{1,128}$'
    )
  ),
  failure_reason text CHECK (
    failure_reason IS NULL OR (
      btrim(failure_reason) = failure_reason
      AND char_length(failure_reason) BETWEEN 10 AND 512
      AND failure_reason !~ '[[:cntrl:]]'
    )
  ),
  expires_at timestamptz NOT NULL CHECK (expires_at > present_requested_at),
  idempotency_key text NOT NULL CHECK (
    btrim(idempotency_key) = idempotency_key
    AND char_length(idempotency_key) BETWEEN 8 AND 512
    AND idempotency_key !~ '[[:cntrl:]]'
  ),
  correlation_id text CHECK (
    correlation_id IS NULL OR (
      btrim(correlation_id) = correlation_id
      AND correlation_id <> ''
      AND char_length(correlation_id) <= 256
      AND correlation_id !~ '[[:cntrl:]]'
    )
  ),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (zone_id, idempotency_key),
  CHECK (
    (status = 'requested' AND desired_generation IS NULL AND delivery_id IS NULL AND observed_at IS NULL AND cleanup_requested_at IS NULL AND failure_code IS NULL)
    OR status <> 'requested'
  )
);

CREATE INDEX IF NOT EXISTS acme_dns01_challenge_intents_zone_status_idx
  ON acme_dns01_challenge_intents(zone_id, status, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS acme_dns01_challenge_intents_expiry_idx
  ON acme_dns01_challenge_intents(status, expires_at);

CREATE TRIGGER acme_dns01_challenge_intents_touch_updated_at
BEFORE UPDATE ON acme_dns01_challenge_intents
FOR EACH ROW EXECUTE FUNCTION touch_updated_at();
