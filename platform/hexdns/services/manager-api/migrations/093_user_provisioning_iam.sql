-- HexDNS IAM user provisioning metadata.
-- Additive only: existing local users, roles, sessions, and OIDC bindings remain intact.

ALTER TABLE users
  ADD COLUMN IF NOT EXISTS version integer NOT NULL DEFAULT 1,
  ADD COLUMN IF NOT EXISTS provisioning_provider text NOT NULL DEFAULT 'local',
  ADD COLUMN IF NOT EXISTS provisioning_state text NOT NULL DEFAULT 'active',
  ADD COLUMN IF NOT EXISTS provisioning_updated_at timestamptz NOT NULL DEFAULT now();

ALTER TABLE users
  DROP CONSTRAINT IF EXISTS users_version_positive_check,
  DROP CONSTRAINT IF EXISTS users_provisioning_provider_check,
  DROP CONSTRAINT IF EXISTS users_provisioning_state_check,
  ADD CONSTRAINT users_version_positive_check
  CHECK (version > 0),
  ADD CONSTRAINT users_provisioning_provider_check
  CHECK (
    provisioning_provider = btrim(provisioning_provider)
    AND char_length(provisioning_provider) BETWEEN 1 AND 64
  ),
  ADD CONSTRAINT users_provisioning_state_check
  CHECK (provisioning_state IN ('pending', 'applying', 'active', 'failed', 'disabled', 'reconciliation_required'));

CREATE INDEX IF NOT EXISTS users_status_idx ON users(status);
CREATE INDEX IF NOT EXISTS users_provisioning_provider_idx ON users(provisioning_provider);
CREATE INDEX IF NOT EXISTS users_provisioning_state_idx ON users(provisioning_state);

CREATE TABLE IF NOT EXISTS iam_provisioning_operations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  idempotency_key text NOT NULL,
  principal_id uuid REFERENCES users(id) ON DELETE SET NULL,
  provider text NOT NULL,
  operation text NOT NULL,
  desired_hash text NOT NULL,
  status text NOT NULL DEFAULT 'pending',
  attempt_count integer NOT NULL DEFAULT 0,
  last_error_class text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT iam_provisioning_operations_provider_check CHECK (
    provider = btrim(provider) AND char_length(provider) BETWEEN 1 AND 64
  ),
  CONSTRAINT iam_provisioning_operations_operation_check CHECK (
    operation = btrim(operation) AND char_length(operation) BETWEEN 1 AND 64
  ),
  CONSTRAINT iam_provisioning_operations_status_check CHECK (
    status IN ('pending', 'applying', 'active', 'failed', 'disabled', 'reconciliation_required')
  ),
  CONSTRAINT iam_provisioning_operations_attempt_count_check CHECK (attempt_count >= 0),
  CONSTRAINT iam_provisioning_operations_desired_hash_check CHECK (
    desired_hash ~ '^[a-f0-9]{64}$'
  )
);

CREATE UNIQUE INDEX IF NOT EXISTS iam_provisioning_operations_idempotency_key_idx
ON iam_provisioning_operations(provider, operation, idempotency_key);

CREATE INDEX IF NOT EXISTS iam_provisioning_operations_principal_idx
ON iam_provisioning_operations(principal_id);

DROP TRIGGER IF EXISTS iam_provisioning_operations_touch_updated_at ON iam_provisioning_operations;

CREATE TRIGGER iam_provisioning_operations_touch_updated_at
BEFORE UPDATE ON iam_provisioning_operations
FOR EACH ROW EXECUTE FUNCTION touch_updated_at();
