-- Demo-only LAN onboarding, local OIDC, client release, and independently
-- verified hybrid-PQC capability evidence. All bearer material is stored only
-- as a keyed hash produced by the application.

CREATE TABLE demo_device_activation_codes (
  id uuid PRIMARY KEY,
  device_id uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  token_hash text NOT NULL UNIQUE CHECK (token_hash ~ '^[a-f0-9]{64}$'),
  approved_source_ip inet NOT NULL,
  expires_at timestamptz NOT NULL,
  redeemed_at timestamptz,
  revoked_at timestamptz,
  created_by uuid NOT NULL REFERENCES identities(id) ON DELETE RESTRICT,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (expires_at > created_at),
  CHECK (redeemed_at IS NULL OR redeemed_at >= created_at),
  CHECK (revoked_at IS NULL OR revoked_at >= created_at)
);
CREATE INDEX demo_device_activation_codes_device_idx
  ON demo_device_activation_codes(device_id, created_at DESC);
CREATE UNIQUE INDEX demo_device_activation_codes_one_open_idx
  ON demo_device_activation_codes(device_id)
  WHERE redeemed_at IS NULL AND revoked_at IS NULL;

CREATE TABLE demo_onboarding_sessions (
  id uuid PRIMARY KEY,
  activation_code_id uuid NOT NULL REFERENCES demo_device_activation_codes(id) ON DELETE CASCADE,
  device_id uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  identity_id uuid REFERENCES identities(id) ON DELETE SET NULL,
  token_hash text NOT NULL UNIQUE CHECK (token_hash ~ '^[a-f0-9]{64}$'),
  source_ip inet NOT NULL,
  state text NOT NULL CHECK (state IN ('activated', 'signup_mfa_pending', 'authenticated', 'completed')),
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (expires_at > created_at)
);
CREATE INDEX demo_onboarding_sessions_device_idx
  ON demo_onboarding_sessions(device_id, created_at DESC);
CREATE INDEX demo_onboarding_sessions_identity_idx
  ON demo_onboarding_sessions(identity_id, created_at DESC)
  WHERE identity_id IS NOT NULL;

CREATE TABLE demo_client_packages (
  device_id uuid PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
  filename text NOT NULL CHECK (
    filename ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$'
    AND filename !~ '\.\.'
  ),
  relative_path text NOT NULL CHECK (
    relative_path ~ '^[A-Za-z0-9][A-Za-z0-9._/-]{0,499}$'
    AND relative_path !~ '(^|/)\.\.(/|$)'
    AND relative_path !~ '^/'
  ),
  sha256 text NOT NULL CHECK (sha256 ~ '^[a-f0-9]{64}$'),
  size_bytes bigint NOT NULL CHECK (size_bytes > 0),
  registered_by uuid NOT NULL REFERENCES identities(id) ON DELETE RESTRICT,
  registered_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE demo_oidc_authorization_codes (
  id uuid PRIMARY KEY,
  code_hash text NOT NULL UNIQUE CHECK (code_hash ~ '^[a-f0-9]{64}$'),
  provider_session_id uuid NOT NULL REFERENCES auth_sessions(id) ON DELETE CASCADE,
  identity_id uuid NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
  device_id uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  client_id text NOT NULL,
  redirect_uri text NOT NULL,
  code_challenge text NOT NULL CHECK (code_challenge ~ '^[A-Za-z0-9_-]{43,128}$'),
  nonce text NOT NULL CHECK (length(nonce) BETWEEN 16 AND 256),
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (expires_at > created_at AND expires_at <= created_at + interval '60 seconds')
);
CREATE INDEX demo_oidc_authorization_codes_expiry_idx
  ON demo_oidc_authorization_codes(expires_at)
  WHERE consumed_at IS NULL;

CREATE TABLE demo_oidc_access_tokens (
  token_hash text PRIMARY KEY CHECK (token_hash ~ '^[a-f0-9]{64}$'),
  provider_session_id uuid NOT NULL REFERENCES auth_sessions(id) ON DELETE CASCADE,
  client_session_id uuid REFERENCES auth_sessions(id) ON DELETE SET NULL,
  identity_id uuid NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
  device_id uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  client_id text NOT NULL,
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (expires_at > created_at AND expires_at <= created_at + interval '10 minutes')
);
CREATE INDEX demo_oidc_access_tokens_client_session_idx
  ON demo_oidc_access_tokens(client_session_id)
  WHERE client_session_id IS NOT NULL AND revoked_at IS NULL;
CREATE INDEX demo_oidc_access_tokens_provider_session_idx
  ON demo_oidc_access_tokens(provider_session_id)
  WHERE revoked_at IS NULL;

-- Revoking the browser/provider authentication session also revokes every
-- derived client session. Existing auth-session triggers then terminate the
-- matching tunnel sessions and publish their durable revocation events.
CREATE FUNCTION demo_revoke_oidc_session_chain() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  UPDATE demo_oidc_access_tokens
  SET revoked_at=COALESCE(revoked_at,NEW.revoked_at,clock_timestamp())
  WHERE provider_session_id=NEW.id AND revoked_at IS NULL;

  UPDATE auth_sessions AS client
  SET revoked_at=COALESCE(client.revoked_at,NEW.revoked_at,clock_timestamp())
  FROM demo_oidc_access_tokens AS token
  WHERE token.provider_session_id=NEW.id
    AND token.client_session_id=client.id
    AND client.revoked_at IS NULL;
  RETURN NEW;
END;
$$;

CREATE TRIGGER auth_sessions_demo_oidc_revocation
AFTER UPDATE OF revoked_at ON auth_sessions
FOR EACH ROW
WHEN (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL)
EXECUTE FUNCTION demo_revoke_oidc_session_chain();

CREATE TABLE demo_portal_launch_tokens (
  id uuid PRIMARY KEY,
  token_hash text NOT NULL UNIQUE CHECK (token_hash ~ '^[a-f0-9]{64}$'),
  device_id uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  return_uri text NOT NULL,
  expires_at timestamptz NOT NULL,
  redeemed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (expires_at > created_at AND expires_at <= created_at + interval '5 minutes')
);

CREATE TABLE pqc_capability_evidence (
  id uuid PRIMARY KEY,
  artifact_sha256 text NOT NULL UNIQUE CHECK (artifact_sha256 ~ '^[a-f0-9]{64}$'),
  artifact_name text NOT NULL,
  base_key_exchange text NOT NULL CHECK (base_key_exchange = 'X25519'),
  additional_key_exchange text NOT NULL CHECK (additional_key_exchange = 'ML-KEM-768'),
  traffic_cipher text NOT NULL CHECK (traffic_cipher = 'AES-256-GCM'),
  rekey_verified boolean NOT NULL CHECK (rekey_verified),
  downgrade_rejection_verified boolean NOT NULL CHECK (downgrade_rejection_verified),
  verifier_name text NOT NULL,
  verifier_key_id text NOT NULL,
  verified_at timestamptz NOT NULL,
  valid_until timestamptz NOT NULL,
  evidence jsonb NOT NULL CHECK (jsonb_typeof(evidence) = 'object'),
  imported_at timestamptz NOT NULL DEFAULT now(),
  CHECK (valid_until > verified_at AND valid_until <= verified_at + interval '7 days')
);
CREATE INDEX pqc_capability_evidence_freshness_idx
  ON pqc_capability_evidence(verified_at DESC, valid_until DESC);

-- Inventory evidence is authoritative for this demo workflow. Partial indexes
-- avoid affecting devices provisioned by other integrations.
CREATE UNIQUE INDEX devices_demo_inventory_ipv4_uidx
  ON devices ((attributes->>'ipv4_address'))
  WHERE attributes ? 'ipv4_address';
CREATE UNIQUE INDEX devices_demo_inventory_mac_uidx
  ON devices (lower(attributes->>'mac_address'))
  WHERE attributes ? 'mac_address';
