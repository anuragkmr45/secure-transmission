ALTER TABLE service_tokens
  ADD COLUMN gateway_id text,
  ADD CONSTRAINT service_tokens_gateway_id_check CHECK (
    gateway_id IS NULL OR gateway_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$'
  );

CREATE INDEX service_tokens_gateway_id_idx
  ON service_tokens(gateway_id)
  WHERE gateway_id IS NOT NULL AND revoked_at IS NULL;

CREATE TABLE tunnel_sessions (
  id uuid PRIMARY KEY,
  assertion_id uuid NOT NULL UNIQUE REFERENCES tunnel_assertions(id) ON DELETE RESTRICT,
  identity_id uuid NOT NULL REFERENCES identities(id) ON DELETE RESTRICT,
  user_auth_epoch bigint NOT NULL CHECK (user_auth_epoch > 0 AND user_auth_epoch <= 9007199254740991),
  auth_session_id uuid NOT NULL REFERENCES auth_sessions(id) ON DELETE RESTRICT,
  device_id uuid NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
  certificate_thumbprint_sha256 text NOT NULL CHECK (certificate_thumbprint_sha256 ~ '^[a-f0-9]{64}$'),
  tunnel_instance_id uuid NOT NULL,
  tunnel_ip inet NOT NULL CHECK (family(tunnel_ip) = 4 AND masklen(tunnel_ip) = 32),
  gateway_id text NOT NULL CHECK (gateway_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$'),
  gateway_service_token_id uuid NOT NULL REFERENCES service_tokens(id) ON DELETE RESTRICT,
  authentication_methods text[] NOT NULL,
  mfa_authenticated_at timestamptz NOT NULL,
  policy_generation bigint NOT NULL CHECK (policy_generation > 0 AND policy_generation <= 9007199254740991),
  source_zone text NOT NULL CHECK (source_zone ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$'),
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'terminated', 'expired')),
  started_at timestamptz NOT NULL DEFAULT now(),
  authorization_expires_at timestamptz NOT NULL,
  lease_expires_at timestamptz NOT NULL,
  last_heartbeat_at timestamptz NOT NULL DEFAULT now(),
  ended_at timestamptz,
  termination_reason text CHECK (
    termination_reason IS NULL OR char_length(termination_reason) BETWEEN 1 AND 100
  ),
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT tunnel_sessions_mfa_check CHECK (
    authentication_methods && ARRAY['otp', 'totp', 'webauthn', 'smartcard']::text[]
  ),
  CONSTRAINT tunnel_sessions_time_check CHECK (
    authorization_expires_at > started_at
    AND authorization_expires_at <= started_at + interval '8 hours 5 seconds'
    AND lease_expires_at > started_at
    AND lease_expires_at <= authorization_expires_at
    AND last_heartbeat_at >= started_at - interval '5 seconds'
  ),
  CONSTRAINT tunnel_sessions_end_state_check CHECK (
    (status = 'active' AND ended_at IS NULL AND termination_reason IS NULL)
    OR (status IN ('terminated', 'expired') AND ended_at IS NOT NULL AND termination_reason IS NOT NULL)
  )
);

CREATE UNIQUE INDEX tunnel_sessions_active_ip_idx
  ON tunnel_sessions(tunnel_ip)
  WHERE status = 'active';
CREATE UNIQUE INDEX tunnel_sessions_active_instance_idx
  ON tunnel_sessions(tunnel_instance_id)
  WHERE status = 'active';
CREATE INDEX tunnel_sessions_gateway_status_idx
  ON tunnel_sessions(gateway_id, status, started_at DESC);
CREATE INDEX tunnel_sessions_identity_status_idx
  ON tunnel_sessions(identity_id, status, started_at DESC);
CREATE INDEX tunnel_sessions_device_status_idx
  ON tunnel_sessions(device_id, status, started_at DESC);
CREATE INDEX tunnel_sessions_lease_idx
  ON tunnel_sessions(lease_expires_at)
  WHERE status = 'active';

CREATE TABLE tunnel_revocation_events (
  sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  session_id uuid NOT NULL REFERENCES tunnel_sessions(id) ON DELETE RESTRICT,
  gateway_id text NOT NULL CHECK (gateway_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$'),
  tunnel_ip inet NOT NULL CHECK (family(tunnel_ip) = 4 AND masklen(tunnel_ip) = 32),
  reason text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 100),
  occurred_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(session_id)
);
CREATE INDEX tunnel_revocation_events_gateway_sequence_idx
  ON tunnel_revocation_events(gateway_id, sequence);

CREATE FUNCTION terminate_tunnel_sessions_for_identity() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.status IS DISTINCT FROM OLD.status OR NEW.auth_epoch IS DISTINCT FROM OLD.auth_epoch THEN
    WITH terminated AS (
      UPDATE tunnel_sessions
      SET status = 'terminated',
          ended_at = now(),
          termination_reason = 'identity_security_state_changed',
          version = version + 1,
          updated_at = now()
      WHERE identity_id = NEW.id AND status = 'active'
      RETURNING id, gateway_id, tunnel_ip, termination_reason
    )
    INSERT INTO tunnel_revocation_events(session_id, gateway_id, tunnel_ip, reason)
    SELECT id, gateway_id, tunnel_ip, termination_reason FROM terminated
    ON CONFLICT (session_id) DO NOTHING;
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER identities_terminate_tunnel_sessions
AFTER UPDATE OF status, auth_epoch ON identities
FOR EACH ROW EXECUTE FUNCTION terminate_tunnel_sessions_for_identity();

CREATE FUNCTION terminate_tunnel_sessions_for_device() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.status IS DISTINCT FROM OLD.status
     OR NEW.posture_state IS DISTINCT FROM OLD.posture_state
     OR NEW.certificate_status IS DISTINCT FROM OLD.certificate_status
     OR NEW.certificate_serial IS DISTINCT FROM OLD.certificate_serial
     OR NEW.certificate_not_before IS DISTINCT FROM OLD.certificate_not_before
     OR NEW.certificate_not_after IS DISTINCT FROM OLD.certificate_not_after
     OR NEW.certificate_revoked_at IS DISTINCT FROM OLD.certificate_revoked_at THEN
    WITH terminated AS (
      UPDATE tunnel_sessions
      SET status = 'terminated',
          ended_at = now(),
          termination_reason = 'device_security_state_changed',
          version = version + 1,
          updated_at = now()
      WHERE device_id = NEW.id AND status = 'active'
      RETURNING id, gateway_id, tunnel_ip, termination_reason
    )
    INSERT INTO tunnel_revocation_events(session_id, gateway_id, tunnel_ip, reason)
    SELECT id, gateway_id, tunnel_ip, termination_reason FROM terminated
    ON CONFLICT (session_id) DO NOTHING;
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER devices_terminate_tunnel_sessions
AFTER UPDATE OF status, posture_state, certificate_status, certificate_serial,
  certificate_not_before, certificate_not_after, certificate_revoked_at ON devices
FOR EACH ROW EXECUTE FUNCTION terminate_tunnel_sessions_for_device();

CREATE FUNCTION terminate_tunnel_sessions_for_credential() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.status IS DISTINCT FROM OLD.status
     OR NEW.certificate_thumbprint_sha256 IS DISTINCT FROM OLD.certificate_thumbprint_sha256
     OR NEW.public_key_spki_sha256 IS DISTINCT FROM OLD.public_key_spki_sha256
     OR NEW.not_before IS DISTINCT FROM OLD.not_before
     OR NEW.not_after IS DISTINCT FROM OLD.not_after
     OR NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
    WITH terminated AS (
      UPDATE tunnel_sessions
      SET status = 'terminated',
          ended_at = now(),
          termination_reason = 'device_credential_changed',
          version = version + 1,
          updated_at = now()
      WHERE device_id = NEW.device_id AND status = 'active'
      RETURNING id, gateway_id, tunnel_ip, termination_reason
    )
    INSERT INTO tunnel_revocation_events(session_id, gateway_id, tunnel_ip, reason)
    SELECT id, gateway_id, tunnel_ip, termination_reason FROM terminated
    ON CONFLICT (session_id) DO NOTHING;
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER device_credentials_terminate_tunnel_sessions
AFTER UPDATE ON device_tunnel_credentials
FOR EACH ROW EXECUTE FUNCTION terminate_tunnel_sessions_for_credential();

CREATE FUNCTION terminate_tunnel_sessions_for_auth_session() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.revoked_at IS NOT NULL AND OLD.revoked_at IS NULL THEN
    WITH terminated AS (
      UPDATE tunnel_sessions
      SET status = 'terminated',
          ended_at = now(),
          termination_reason = 'user_session_revoked',
          version = version + 1,
          updated_at = now()
      WHERE auth_session_id = NEW.id AND status = 'active'
      RETURNING id, gateway_id, tunnel_ip, termination_reason
    )
    INSERT INTO tunnel_revocation_events(session_id, gateway_id, tunnel_ip, reason)
    SELECT id, gateway_id, tunnel_ip, termination_reason FROM terminated
    ON CONFLICT (session_id) DO NOTHING;
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER auth_sessions_terminate_tunnel_sessions
AFTER UPDATE OF revoked_at ON auth_sessions
FOR EACH ROW EXECUTE FUNCTION terminate_tunnel_sessions_for_auth_session();

CREATE FUNCTION terminate_tunnel_sessions_for_gateway_token() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.revoked_at IS NOT NULL AND OLD.revoked_at IS NULL AND NEW.gateway_id IS NOT NULL THEN
    WITH terminated AS (
      UPDATE tunnel_sessions
      SET status = 'terminated',
          ended_at = now(),
          termination_reason = 'gateway_credential_revoked',
          version = version + 1,
          updated_at = now()
      WHERE gateway_service_token_id = NEW.id AND status = 'active'
      RETURNING id, gateway_id, tunnel_ip, termination_reason
    )
    INSERT INTO tunnel_revocation_events(session_id, gateway_id, tunnel_ip, reason)
    SELECT id, gateway_id, tunnel_ip, termination_reason FROM terminated
    ON CONFLICT (session_id) DO NOTHING;
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER service_tokens_terminate_tunnel_sessions
AFTER UPDATE OF revoked_at ON service_tokens
FOR EACH ROW EXECUTE FUNCTION terminate_tunnel_sessions_for_gateway_token();

CREATE FUNCTION expire_stale_tunnel_sessions() RETURNS integer
LANGUAGE plpgsql AS $$
DECLARE
  expired_count integer;
BEGIN
  WITH expired AS (
    UPDATE tunnel_sessions
    SET status = 'expired',
        ended_at = now(),
        termination_reason = CASE
          WHEN authorization_expires_at <= now() THEN 'authorization_expired'
          ELSE 'gateway_heartbeat_expired'
        END,
        version = version + 1,
        updated_at = now()
    WHERE status = 'active'
      AND (authorization_expires_at <= now() OR lease_expires_at <= now())
    RETURNING id, gateway_id, tunnel_ip, termination_reason
  ), events AS (
    INSERT INTO tunnel_revocation_events(session_id, gateway_id, tunnel_ip, reason)
    SELECT id, gateway_id, tunnel_ip, termination_reason FROM expired
    ON CONFLICT (session_id) DO NOTHING
    RETURNING 1
  )
  SELECT count(*)::integer INTO expired_count FROM expired;
  RETURN expired_count;
END;
$$;
