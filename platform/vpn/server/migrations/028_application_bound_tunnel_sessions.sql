ALTER TABLE tunnel_assertions
  ADD COLUMN application_id uuid REFERENCES applications(id) ON DELETE RESTRICT;

ALTER TABLE tunnel_sessions
  ADD COLUMN application_id uuid REFERENCES applications(id) ON DELETE RESTRICT;

COMMENT ON COLUMN tunnel_assertions.application_id IS
  'Exact registered application cryptographically bound into this one-use assertion. NULL is retained only on pre-migration history.';
COMMENT ON COLUMN tunnel_sessions.application_id IS
  'Exact registered application authorized for this tunnel session. NULL is retained only on terminated pre-migration history.';

-- An old device-wide session has no defensible single application binding. It
-- must lose every allow tuple before this schema is considered applied.
WITH observed AS MATERIALIZED (
  SELECT clock_timestamp() AS terminated_at
), terminated AS (
  UPDATE tunnel_sessions
  SET status='terminated',
      ended_at=observed.terminated_at,
      termination_reason='application_binding_upgrade',
      version=version+1,
      updated_at=observed.terminated_at
  FROM observed
  WHERE status='active' AND application_id IS NULL
  RETURNING id,gateway_id,tunnel_ip,termination_reason
)
INSERT INTO tunnel_revocation_events(session_id,gateway_id,tunnel_ip,reason)
SELECT id,gateway_id,tunnel_ip,termination_reason
FROM terminated
ON CONFLICT (session_id) DO NOTHING;

CREATE FUNCTION require_tunnel_assertion_application_binding() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.application_id IS NULL THEN
    RAISE EXCEPTION 'new tunnel assertions require application_id'
      USING ERRCODE='23514', CONSTRAINT='tunnel_assertions_application_binding_check';
  END IF;
  IF TG_OP='UPDATE' AND OLD.application_id IS DISTINCT FROM NEW.application_id THEN
    RAISE EXCEPTION 'tunnel assertion application_id is immutable'
      USING ERRCODE='23514', CONSTRAINT='tunnel_assertions_application_binding_immutable';
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER tunnel_assertions_require_application_binding
BEFORE INSERT OR UPDATE OF application_id ON tunnel_assertions
FOR EACH ROW EXECUTE FUNCTION require_tunnel_assertion_application_binding();

CREATE FUNCTION require_tunnel_session_application_binding() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.application_id IS NULL THEN
    RAISE EXCEPTION 'new tunnel sessions require application_id'
      USING ERRCODE='23514', CONSTRAINT='tunnel_sessions_application_binding_check';
  END IF;
  IF TG_OP='UPDATE' AND OLD.application_id IS DISTINCT FROM NEW.application_id THEN
    RAISE EXCEPTION 'tunnel session application_id is immutable'
      USING ERRCODE='23514', CONSTRAINT='tunnel_sessions_application_binding_immutable';
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER tunnel_sessions_require_application_binding
BEFORE INSERT OR UPDATE OF application_id ON tunnel_sessions
FOR EACH ROW EXECUTE FUNCTION require_tunnel_session_application_binding();

CREATE INDEX tunnel_assertions_application_issued_idx
  ON tunnel_assertions(application_id, issued_at DESC)
  WHERE application_id IS NOT NULL;
CREATE INDEX tunnel_sessions_application_status_idx
  ON tunnel_sessions(application_id, status, started_at DESC)
  WHERE application_id IS NOT NULL;
