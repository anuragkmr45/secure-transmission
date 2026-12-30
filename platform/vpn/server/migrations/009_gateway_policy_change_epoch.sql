-- A sequence allocation is intentionally nontransactional, while the singleton
-- projection update is transactional. Readers therefore observe a new epoch
-- only after the policy-affecting mutation commits; rolled-back mutations may
-- leave gaps in the sequence but can never publish an uncommitted epoch.
CREATE SEQUENCE gateway_policy_change_epoch_seq
  AS bigint
  MINVALUE 1
  START WITH 1
  NO CYCLE;

CREATE TABLE gateway_policy_change_epoch (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  epoch bigint NOT NULL CHECK (epoch > 0 AND epoch <= 9007199254740991),
  updated_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO gateway_policy_change_epoch(singleton, epoch)
VALUES (true, nextval('gateway_policy_change_epoch_seq'));

CREATE FUNCTION advance_gateway_policy_change_epoch() RETURNS void
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
  -- Lock before allocating so concurrent writers publish monotonically in
  -- lock/commit order. The sequence itself still advances across rollbacks.
  PERFORM 1
  FROM gateway_policy_change_epoch
  WHERE singleton
  FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'gateway policy change epoch singleton is missing';
  END IF;

  UPDATE gateway_policy_change_epoch
  SET epoch = GREATEST(epoch + 1, nextval('gateway_policy_change_epoch_seq')),
      updated_at = clock_timestamp()
  WHERE singleton;
END;
$$;

CREATE FUNCTION bump_gateway_policy_change_epoch() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
  PERFORM advance_gateway_policy_change_epoch();
  RETURN NULL;
END;
$$;

-- INSERT/DELETE/TRUNCATE can always change the material set.
CREATE TRIGGER identities_gateway_policy_epoch_set
AFTER INSERT OR DELETE OR TRUNCATE ON identities
FOR EACH STATEMENT EXECUTE FUNCTION bump_gateway_policy_change_epoch();
CREATE TRIGGER devices_gateway_policy_epoch_set
AFTER INSERT OR DELETE OR TRUNCATE ON devices
FOR EACH STATEMENT EXECUTE FUNCTION bump_gateway_policy_change_epoch();
CREATE TRIGGER applications_gateway_policy_epoch_set
AFTER INSERT OR DELETE OR TRUNCATE ON applications
FOR EACH STATEMENT EXECUTE FUNCTION bump_gateway_policy_change_epoch();
CREATE TRIGGER policies_gateway_policy_epoch_set
AFTER INSERT OR DELETE OR TRUNCATE ON policies
FOR EACH STATEMENT EXECUTE FUNCTION bump_gateway_policy_change_epoch();
CREATE TRIGGER device_credentials_gateway_policy_epoch_set
AFTER INSERT OR DELETE OR TRUNCATE ON device_tunnel_credentials
FOR EACH STATEMENT EXECUTE FUNCTION bump_gateway_policy_change_epoch();
CREATE TRIGGER service_tokens_gateway_policy_epoch_set
AFTER INSERT OR DELETE OR TRUNCATE ON service_tokens
FOR EACH STATEMENT EXECUTE FUNCTION bump_gateway_policy_change_epoch();
CREATE TRIGGER tunnel_sessions_gateway_policy_epoch_set
AFTER INSERT OR DELETE OR TRUNCATE ON tunnel_sessions
FOR EACH STATEMENT EXECUTE FUNCTION bump_gateway_policy_change_epoch();

-- Limit UPDATE triggers to fields that affect an authorization decision,
-- listener tuple, or a tuple's validity window. Routine login bookkeeping,
-- service-token last_used_at writes, and heartbeat lease extensions must not
-- invalidate every gateway's cache.
CREATE TRIGGER identities_gateway_policy_epoch_update
AFTER UPDATE OF status, groups, auth_epoch ON identities
FOR EACH STATEMENT EXECUTE FUNCTION bump_gateway_policy_change_epoch();

CREATE TRIGGER devices_gateway_policy_epoch_update
AFTER UPDATE OF device_group, certificate_serial, certificate_status,
  certificate_not_before, certificate_not_after, certificate_revoked_at,
  posture_state, status ON devices
FOR EACH STATEMENT EXECUTE FUNCTION bump_gateway_policy_change_epoch();

CREATE TRIGGER applications_gateway_policy_epoch_update
AFTER UPDATE ON applications
FOR EACH STATEMENT EXECUTE FUNCTION bump_gateway_policy_change_epoch();

CREATE TRIGGER policies_gateway_policy_epoch_update
AFTER UPDATE ON policies
FOR EACH STATEMENT EXECUTE FUNCTION bump_gateway_policy_change_epoch();

CREATE TRIGGER device_credentials_gateway_policy_epoch_update
AFTER UPDATE OF certificate_thumbprint_sha256, public_key_spki_sha256, status,
  not_before, not_after, revoked_at ON device_tunnel_credentials
FOR EACH STATEMENT EXECUTE FUNCTION bump_gateway_policy_change_epoch();

CREATE TRIGGER service_tokens_gateway_policy_epoch_update
AFTER UPDATE OF roles, permissions, gateway_id,
  mtls_certificate_thumbprint_sha256, expires_at, revoked_at ON service_tokens
FOR EACH STATEMENT EXECUTE FUNCTION bump_gateway_policy_change_epoch();

-- Transition tables let a bulk UPDATE publish one epoch while avoiding a bump
-- for zero-row expiry sweeps and heartbeat-only writes.
CREATE FUNCTION bump_gateway_policy_change_epoch_for_tunnel_session_update()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM old_tunnel_sessions AS old_session
    JOIN new_tunnel_sessions AS new_session USING (id)
    WHERE new_session.identity_id IS DISTINCT FROM old_session.identity_id
       OR new_session.user_auth_epoch IS DISTINCT FROM old_session.user_auth_epoch
       OR new_session.device_id IS DISTINCT FROM old_session.device_id
       OR new_session.certificate_thumbprint_sha256 IS DISTINCT FROM old_session.certificate_thumbprint_sha256
       OR new_session.tunnel_instance_id IS DISTINCT FROM old_session.tunnel_instance_id
       OR new_session.tunnel_ip IS DISTINCT FROM old_session.tunnel_ip
       OR new_session.gateway_id IS DISTINCT FROM old_session.gateway_id
       OR new_session.gateway_service_token_id IS DISTINCT FROM old_session.gateway_service_token_id
       OR new_session.authentication_methods IS DISTINCT FROM old_session.authentication_methods
       OR new_session.mfa_authenticated_at IS DISTINCT FROM old_session.mfa_authenticated_at
       OR new_session.policy_generation IS DISTINCT FROM old_session.policy_generation
       OR new_session.source_zone IS DISTINCT FROM old_session.source_zone
       OR new_session.status IS DISTINCT FROM old_session.status
       OR new_session.authorization_expires_at IS DISTINCT FROM old_session.authorization_expires_at
  ) THEN
    PERFORM advance_gateway_policy_change_epoch();
  END IF;
  RETURN NULL;
END;
$$;

CREATE TRIGGER tunnel_sessions_gateway_policy_epoch_update
AFTER UPDATE ON tunnel_sessions
REFERENCING OLD TABLE AS old_tunnel_sessions NEW TABLE AS new_tunnel_sessions
FOR EACH STATEMENT
EXECUTE FUNCTION bump_gateway_policy_change_epoch_for_tunnel_session_update();

-- A heartbeat only extends lease_expires_at and is safe to observe at the
-- cache's earlier recorded lease deadline. A shortening is security-reducing,
-- so it receives an immediate epoch bump.
CREATE TRIGGER tunnel_sessions_gateway_policy_epoch_lease_shortened
AFTER UPDATE OF lease_expires_at ON tunnel_sessions
FOR EACH ROW
WHEN (NEW.lease_expires_at < OLD.lease_expires_at)
EXECUTE FUNCTION bump_gateway_policy_change_epoch();
