-- Device-specific Windows release material. The six-digit uninstall secret is
-- never persisted: only a salted, deliberately expensive verifier is stored.

CREATE TABLE device_uninstall_credentials (
  device_id uuid PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
  verifier_format text NOT NULL CHECK (verifier_format = 'pbkdf2-sha256.v1'),
  verifier_iterations integer NOT NULL CHECK (verifier_iterations >= 300000),
  verifier_salt_base64url text NOT NULL CHECK (
    verifier_salt_base64url ~ '^[A-Za-z0-9_-]{22}$'
  ),
  verifier_base64url text NOT NULL CHECK (
    verifier_base64url ~ '^[A-Za-z0-9_-]{43}$'
  ),
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  generated_by uuid NOT NULL REFERENCES identities(id) ON DELETE RESTRICT,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE demo_device_installation_releases (
  id uuid PRIMARY KEY,
  device_id uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  binding_sha256 text NOT NULL CHECK (binding_sha256 ~ '^[a-f0-9]{64}$'),
  uninstall_credential_version integer NOT NULL CHECK (uninstall_credential_version > 0),
  bootstrap_expires_at timestamptz NOT NULL,
  generated_by uuid NOT NULL REFERENCES identities(id) ON DELETE RESTRICT,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (bootstrap_expires_at > created_at)
);

CREATE INDEX demo_device_installation_releases_device_idx
  ON demo_device_installation_releases(device_id, created_at DESC, id DESC);

COMMENT ON TABLE device_uninstall_credentials IS
  'Per-device uninstall verifier only. Plaintext six-digit uninstall keys must never be stored.';
COMMENT ON TABLE demo_device_installation_releases IS
  'Audit metadata for short-lived device-bound commissioning records; bootstrap bearer material is not persisted.';
