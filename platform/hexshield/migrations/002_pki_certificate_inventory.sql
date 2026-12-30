CREATE TABLE IF NOT EXISTS certificate_requests (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  application_id uuid NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
  application_generation integer NOT NULL,
  profile_id text NOT NULL,
  identity_type text NOT NULL DEFAULT 'dns',
  identity_id text NOT NULL,
  subject text NOT NULL,
  sans text[] NOT NULL,
  status text NOT NULL DEFAULT 'REQUESTED',
  key_reference text,
  failure_code text,
  failure_reason text,
  correlation_id text NOT NULL,
  idempotency_key text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS certificate_requests_idempotency_idx
  ON certificate_requests (idempotency_key)
  WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS certificate_versions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  request_id uuid NOT NULL REFERENCES certificate_requests(id) ON DELETE CASCADE,
  application_id uuid NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
  application_generation integer NOT NULL,
  profile_id text NOT NULL,
  identity_type text NOT NULL,
  identity_id text NOT NULL,
  issuer_id text NOT NULL,
  serial_number text NOT NULL,
  fingerprint text NOT NULL,
  subject text NOT NULL,
  sans text[] NOT NULL,
  not_before timestamptz NOT NULL,
  not_after timestamptz NOT NULL,
  status text NOT NULL,
  key_reference text NOT NULL,
  trust_bundle_version text NOT NULL,
  certificate_pem_path text NOT NULL,
  chain_pem_path text NOT NULL,
  issued_at timestamptz NOT NULL,
  failure_code text,
  failure_reason text,
  correlation_id text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (request_id)
);

CREATE INDEX IF NOT EXISTS certificate_versions_application_idx
  ON certificate_versions (application_id, application_generation, created_at DESC);

CREATE TABLE IF NOT EXISTS certificate_renewal_jobs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  certificate_id uuid NOT NULL REFERENCES certificate_versions(id) ON DELETE CASCADE,
  application_id uuid NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
  due_at timestamptz NOT NULL,
  jitter_seconds integer NOT NULL DEFAULT 0,
  status text NOT NULL DEFAULT 'SCHEDULED',
  attempts integer NOT NULL DEFAULT 0,
  rate_limit_scope text NOT NULL DEFAULT 'dev-step-ca',
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (certificate_id)
);
