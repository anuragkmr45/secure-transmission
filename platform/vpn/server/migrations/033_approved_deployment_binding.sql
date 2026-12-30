-- A registry version also changes on policy and metadata edits. Never infer
-- deployment approval from it, including for existing published applications.
ALTER TABLE applications
  ADD COLUMN approved_deployment_generation bigint,
  ADD COLUMN deployment_high_water bigint NOT NULL DEFAULT 0
    CHECK (deployment_high_water BETWEEN 0 AND 9007199254740991),
  ADD COLUMN deployment_change_id uuid REFERENCES change_requests(id) ON DELETE RESTRICT,
  ADD CONSTRAINT application_deployment_binding CHECK (
    (approved_deployment_generation IS NULL OR
      (approved_deployment_generation > 0 AND approved_deployment_generation = deployment_high_water))
    AND (deployment_change_id IS NULL) = (deployment_high_water = 0)
  );

-- The change ID is an authorization epoch. Preserve it on withdrawal so an
-- assertion issued before the first binding cannot return after unbinding.
ALTER TABLE tunnel_assertions ADD COLUMN deployment_change_id uuid REFERENCES change_requests(id);
ALTER TABLE tunnel_sessions ADD COLUMN deployment_change_id uuid REFERENCES change_requests(id);

CREATE FUNCTION verify_deployment_binding() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.deployment_change_id IS NOT NULL THEN
      RAISE EXCEPTION 'initial application must be unbound' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
  END IF;
  IF NEW.deployment_change_id IS NOT DISTINCT FROM OLD.deployment_change_id
     AND NEW.approved_deployment_generation IS NOT DISTINCT FROM OLD.approved_deployment_generation
     AND NEW.deployment_high_water = OLD.deployment_high_water THEN
    RETURN NEW;
  END IF;
  IF NEW.deployment_change_id IS NOT DISTINCT FROM OLD.deployment_change_id
     OR NEW.version <> OLD.version + 1
     OR (NEW.approved_deployment_generation IS NOT NULL AND NEW.approved_deployment_generation <= OLD.deployment_high_water)
     OR NEW.deployment_high_water <> COALESCE(NEW.approved_deployment_generation, OLD.deployment_high_water)
     OR NOT EXISTS (
       SELECT 1 FROM change_requests c
       WHERE c.id = NEW.deployment_change_id AND c.status = 'applied'
         AND c.resource_type = 'application' AND c.resource_id = NEW.id
         AND c.approved_by <> c.requested_by AND c.evidence_sha256 IS NOT NULL
         AND c.external_change_id IS NOT NULL AND c.implementation_window @> clock_timestamp()
         AND c.proposed_change @> jsonb_build_object('expected_version', OLD.version,
           'approved_deployment_generation', NEW.approved_deployment_generation)
     ) THEN
    RAISE EXCEPTION 'invalid deployment binding approval' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER applications_verify_deployment_binding
BEFORE INSERT OR UPDATE ON applications FOR EACH ROW EXECUTE FUNCTION verify_deployment_binding();

CREATE FUNCTION revoke_replaced_deployment_sessions() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  WITH terminated AS (
    UPDATE tunnel_sessions SET status='terminated', ended_at=clock_timestamp(),
      termination_reason='deployment_binding_changed', version=version+1, updated_at=clock_timestamp()
    WHERE application_id=NEW.id AND status='active'
    RETURNING id,gateway_id,tunnel_ip,termination_reason
  )
  INSERT INTO tunnel_revocation_events(session_id,gateway_id,tunnel_ip,reason)
    SELECT id,gateway_id,tunnel_ip,termination_reason FROM terminated
    ON CONFLICT (session_id) DO NOTHING;
  RETURN NULL;
END;
$$;

CREATE TRIGGER applications_revoke_replaced_deployment
AFTER UPDATE ON applications FOR EACH ROW
WHEN (NEW.deployment_change_id IS DISTINCT FROM OLD.deployment_change_id)
EXECUTE FUNCTION revoke_replaced_deployment_sessions();
