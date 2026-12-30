ALTER TABLE auth_sessions
  ADD COLUMN authentication_methods text[] NOT NULL DEFAULT ARRAY['pwd']::text[],
  ADD COLUMN authenticated_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN mfa_authenticated_at timestamptz;

UPDATE auth_sessions
SET authenticated_at = created_at;

ALTER TABLE auth_sessions
  ADD CONSTRAINT auth_sessions_authentication_methods_check CHECK (
    cardinality(authentication_methods) BETWEEN 1 AND 8
    AND authentication_methods <@ ARRAY['pwd', 'otp', 'totp', 'webauthn', 'smartcard', 'federated']::text[]
  ),
  ADD CONSTRAINT auth_sessions_mfa_method_check CHECK (
    mfa_authenticated_at IS NULL
    OR authentication_methods && ARRAY['otp', 'totp', 'webauthn', 'smartcard']::text[]
  ),
  ADD CONSTRAINT auth_sessions_auth_time_check CHECK (
    mfa_authenticated_at IS NULL
    OR (mfa_authenticated_at >= authenticated_at - interval '5 seconds' AND mfa_authenticated_at <= created_at + interval '5 seconds')
  );

CREATE TABLE device_tunnel_credentials (
  device_id uuid PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
  certificate_thumbprint_sha256 text NOT NULL UNIQUE CHECK (certificate_thumbprint_sha256 ~ '^[a-f0-9]{64}$'),
  public_key_spki_sha256 text CHECK (public_key_spki_sha256 IS NULL OR public_key_spki_sha256 ~ '^[a-f0-9]{64}$'),
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked', 'replaced')),
  not_before timestamptz NOT NULL,
  not_after timestamptz NOT NULL,
  revoked_at timestamptz,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT device_tunnel_credentials_window_check CHECK (not_after > not_before),
  CONSTRAINT device_tunnel_credentials_revocation_check CHECK (
    (status = 'active' AND revoked_at IS NULL)
    OR (status IN ('revoked', 'replaced') AND revoked_at IS NOT NULL)
  )
);
CREATE INDEX device_tunnel_credentials_status_expiry_idx
  ON device_tunnel_credentials(status, not_after);

CREATE TABLE tunnel_assertions (
  id uuid PRIMARY KEY,
  identity_id uuid NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
  user_auth_epoch bigint NOT NULL CHECK (user_auth_epoch > 0 AND user_auth_epoch <= 9007199254740991),
  auth_session_id uuid NOT NULL REFERENCES auth_sessions(id) ON DELETE CASCADE,
  device_id uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  certificate_thumbprint_sha256 text NOT NULL CHECK (certificate_thumbprint_sha256 ~ '^[a-f0-9]{64}$'),
  tunnel_instance_id uuid NOT NULL,
  gateway_id text NOT NULL CHECK (gateway_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$'),
  client_nonce_sha256 text NOT NULL CHECK (client_nonce_sha256 ~ '^[A-Za-z0-9_-]{43}$'),
  authentication_methods text[] NOT NULL,
  mfa_authenticated_at timestamptz NOT NULL,
  policy_generation bigint NOT NULL CHECK (policy_generation > 0 AND policy_generation <= 9007199254740991),
  source_zone text NOT NULL CHECK (source_zone ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$'),
  token_sha256 text NOT NULL UNIQUE CHECK (token_sha256 ~ '^[a-f0-9]{64}$'),
  issued_at timestamptz NOT NULL,
  not_before timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  redeemed_at timestamptz,
  redeemed_by_service_token_id uuid REFERENCES service_tokens(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT tunnel_assertions_time_check CHECK (
    not_before >= issued_at - interval '5 seconds'
    AND expires_at > not_before
    AND expires_at <= issued_at + interval '120 seconds'
  ),
  CONSTRAINT tunnel_assertions_mfa_check CHECK (
    authentication_methods && ARRAY['otp', 'totp', 'webauthn', 'smartcard']::text[]
  ),
  UNIQUE (tunnel_instance_id, client_nonce_sha256)
);
CREATE INDEX tunnel_assertions_active_idx
  ON tunnel_assertions(expires_at)
  WHERE redeemed_at IS NULL;
CREATE INDEX tunnel_assertions_identity_device_idx
  ON tunnel_assertions(identity_id, device_id, issued_at DESC);

