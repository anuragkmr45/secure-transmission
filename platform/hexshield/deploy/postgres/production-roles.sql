-- HexShield production PostgreSQL role contract.
-- Run this with an authorized database administration role before application
-- migrations. Do not add passwords, certificates, or deployment secrets here.

DO $$
BEGIN
  CREATE ROLE hexshield_migrator NOLOGIN;
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$
BEGIN
  CREATE ROLE hexshield_api NOLOGIN;
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$
BEGIN
  CREATE ROLE hexshield_worker NOLOGIN;
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$
BEGIN
  CREATE ROLE hexshield_xds NOLOGIN;
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$
BEGIN
  CREATE ROLE hexshield_sds NOLOGIN;
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$
BEGIN
  CREATE ROLE hexshield_read NOLOGIN;
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$
BEGIN
  CREATE ROLE hexshield_audit NOLOGIN;
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$
BEGIN
  CREATE ROLE hexshield_backup NOLOGIN;
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$
BEGIN
  CREATE ROLE hexshield_restore NOLOGIN;
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$
BEGIN
  CREATE ROLE hexshield_snapshot NOLOGIN;
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

ALTER ROLE hexshield_migrator SET search_path = public, pg_catalog;
ALTER ROLE hexshield_api SET search_path = public, pg_catalog;
ALTER ROLE hexshield_worker SET search_path = public, pg_catalog;
ALTER ROLE hexshield_xds SET search_path = public, pg_catalog;
ALTER ROLE hexshield_sds SET search_path = public, pg_catalog;
ALTER ROLE hexshield_read SET search_path = public, pg_catalog;
ALTER ROLE hexshield_audit SET search_path = public, pg_catalog;
ALTER ROLE hexshield_backup SET search_path = public, pg_catalog;
ALTER ROLE hexshield_restore SET search_path = public, pg_catalog;
ALTER ROLE hexshield_snapshot SET search_path = public, pg_catalog;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT CREATE, USAGE ON SCHEMA public TO hexshield_migrator;
GRANT USAGE ON SCHEMA public TO
  hexshield_api,
  hexshield_worker,
  hexshield_xds,
  hexshield_sds,
  hexshield_read,
  hexshield_audit,
  hexshield_backup,
  hexshield_restore;
GRANT USAGE ON SCHEMA public TO hexshield_snapshot;

GRANT CONNECT ON DATABASE hexshield TO
  hexshield_migrator,
  hexshield_api,
  hexshield_worker,
  hexshield_xds,
  hexshield_sds,
  hexshield_read,
  hexshield_audit,
  hexshield_backup,
  hexshield_restore;
GRANT CONNECT ON DATABASE hexshield TO hexshield_snapshot;

GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO hexshield_api;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO hexshield_worker;
GRANT SELECT, INSERT, UPDATE ON xds_sds_node_state TO hexshield_xds, hexshield_sds;
GRANT SELECT, INSERT, UPDATE ON xds_sds_resource_state TO hexshield_xds, hexshield_sds;
GRANT SELECT, UPDATE ON control_plane_restore_watermarks TO hexshield_xds, hexshield_sds;
GRANT SELECT ON restore_guard TO hexshield_xds, hexshield_sds;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO hexshield_read, hexshield_backup;
GRANT SELECT ON audit_events, bff_session_events TO hexshield_audit;
GRANT SELECT, UPDATE ON restore_guard TO hexshield_restore;
GRANT SELECT, INSERT, UPDATE ON restore_sessions TO hexshield_restore;
GRANT SELECT, INSERT, UPDATE ON application_restore_watermarks TO hexshield_restore;
GRANT SELECT, INSERT, UPDATE ON control_plane_restore_watermarks TO hexshield_restore;

GRANT SELECT ON
  applications,
  certificate_versions,
  application_activation_events,
  xds_sds_resource_state,
  restore_guard
TO hexshield_snapshot;
GRANT SELECT, INSERT ON audit_events TO hexshield_snapshot;

REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM
  hexshield_api,
  hexshield_worker,
  hexshield_xds,
  hexshield_sds,
  hexshield_read,
  hexshield_audit,
  hexshield_backup,
  hexshield_restore;
REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM hexshield_snapshot;
GRANT SELECT, INSERT ON audit_events TO hexshield_api, hexshield_worker;

REVOKE UPDATE, DELETE, TRUNCATE ON bff_session_events FROM
  hexshield_api,
  hexshield_worker,
  hexshield_xds,
  hexshield_sds,
  hexshield_read,
  hexshield_audit,
  hexshield_backup,
  hexshield_restore;
REVOKE UPDATE, DELETE, TRUNCATE ON bff_session_events FROM hexshield_snapshot;
GRANT SELECT, INSERT ON bff_session_events TO hexshield_api, hexshield_worker;

REVOKE CREATE ON SCHEMA public FROM
  hexshield_api,
  hexshield_worker,
  hexshield_xds,
  hexshield_sds,
  hexshield_read,
  hexshield_audit,
  hexshield_backup,
  hexshield_restore;
REVOKE CREATE ON SCHEMA public FROM hexshield_snapshot;

ALTER DEFAULT PRIVILEGES FOR ROLE hexshield_migrator IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE ON TABLES TO hexshield_api, hexshield_worker;
ALTER DEFAULT PRIVILEGES FOR ROLE hexshield_migrator IN SCHEMA public
  GRANT SELECT ON TABLES TO hexshield_read, hexshield_backup;
