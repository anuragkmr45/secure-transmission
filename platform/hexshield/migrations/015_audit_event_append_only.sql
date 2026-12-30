CREATE OR REPLACE FUNCTION public.hexshield_audit_append_only_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'HexShield audit event history is append-only'
    USING ERRCODE = '42501';
END;
$$;

DROP TRIGGER IF EXISTS audit_events_append_only_guard ON audit_events;
CREATE TRIGGER audit_events_append_only_guard
BEFORE UPDATE OR DELETE ON audit_events
FOR EACH ROW
EXECUTE FUNCTION public.hexshield_audit_append_only_guard();

DROP TRIGGER IF EXISTS audit_events_truncate_guard ON audit_events;
CREATE TRIGGER audit_events_truncate_guard
BEFORE TRUNCATE ON audit_events
FOR EACH STATEMENT
EXECUTE FUNCTION public.hexshield_audit_append_only_guard();

DROP TRIGGER IF EXISTS bff_session_events_append_only_guard ON bff_session_events;
CREATE TRIGGER bff_session_events_append_only_guard
BEFORE UPDATE OR DELETE ON bff_session_events
FOR EACH ROW
EXECUTE FUNCTION public.hexshield_audit_append_only_guard();

DROP TRIGGER IF EXISTS bff_session_events_truncate_guard ON bff_session_events;
CREATE TRIGGER bff_session_events_truncate_guard
BEFORE TRUNCATE ON bff_session_events
FOR EACH STATEMENT
EXECUTE FUNCTION public.hexshield_audit_append_only_guard();

COMMENT ON FUNCTION public.hexshield_audit_append_only_guard()
  IS 'Prevents runtime mutation of HexShield security audit history.';
COMMENT ON TRIGGER audit_events_append_only_guard ON audit_events
  IS 'Blocks UPDATE and DELETE for append-only control-plane audit events.';
COMMENT ON TRIGGER audit_events_truncate_guard ON audit_events
  IS 'Blocks TRUNCATE for append-only control-plane audit events.';
COMMENT ON TRIGGER bff_session_events_append_only_guard ON bff_session_events
  IS 'Blocks UPDATE and DELETE for append-only BFF session audit events.';
COMMENT ON TRIGGER bff_session_events_truncate_guard ON bff_session_events
  IS 'Blocks TRUNCATE for append-only BFF session audit events.';
