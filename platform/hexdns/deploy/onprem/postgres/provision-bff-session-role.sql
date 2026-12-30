-- Run after Manager migration 039 with a PostgreSQL administrator. This
-- creates a fixed NOLOGIN capability role only; create the deployment's LOGIN
-- role and password through the approved secret-management process, then grant
-- membership in hexdns_bff_session_runtime. No credential belongs in this file.

DO $provision$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'hexdns_bff_session_runtime') THEN
    CREATE ROLE hexdns_bff_session_runtime
      NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
  END IF;
END
$provision$;

ALTER ROLE hexdns_bff_session_runtime
  NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;

DO $verify$
DECLARE
  runtime_role_oid oid;
BEGIN
  SELECT oid INTO STRICT runtime_role_oid
  FROM pg_roles
  WHERE rolname = 'hexdns_bff_session_runtime';

  IF EXISTS (
    SELECT 1 FROM pg_auth_members WHERE member = runtime_role_oid
  ) THEN
    RAISE EXCEPTION
      'hexdns_bff_session_runtime must not inherit any other database role';
  END IF;

  IF EXISTS (
    SELECT 1 FROM pg_namespace WHERE nspowner = runtime_role_oid
    UNION ALL
    SELECT 1 FROM pg_class WHERE relowner = runtime_role_oid
    UNION ALL
    SELECT 1 FROM pg_proc WHERE proowner = runtime_role_oid
    UNION ALL
    SELECT 1 FROM pg_type WHERE typowner = runtime_role_oid
    UNION ALL
    SELECT 1 FROM pg_database WHERE datdba = runtime_role_oid
  ) THEN
    RAISE EXCEPTION
      'hexdns_bff_session_runtime must not own database objects';
  END IF;
END
$verify$;

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM hexdns_bff_session_runtime;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM hexdns_bff_session_runtime;
REVOKE CREATE ON SCHEMA public FROM hexdns_bff_session_runtime;
GRANT USAGE ON SCHEMA public TO hexdns_bff_session_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE bff_session_state
  TO hexdns_bff_session_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE bff_rate_limit_state
  TO hexdns_bff_session_runtime;
