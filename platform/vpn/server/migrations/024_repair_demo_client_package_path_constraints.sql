-- PostgreSQL ARE repetition bounds are limited below the 499-character bound
-- used by migration 020. Express path length independently so both the
-- per-device Stage-1 record and singleton generic record remain insertable
-- while retaining the same accepted character and traversal constraints.

ALTER TABLE demo_client_packages
  DROP CONSTRAINT IF EXISTS demo_client_packages_relative_path_check;

ALTER TABLE demo_client_packages
  ADD CONSTRAINT demo_client_packages_relative_path_check CHECK (
    char_length(relative_path) BETWEEN 1 AND 500
    AND relative_path ~ '^[A-Za-z0-9][A-Za-z0-9._/-]*$'
    AND relative_path !~ '(^|/)\.\.(/|$)'
    AND relative_path !~ '^/'
  );

ALTER TABLE demo_generic_client_package
  DROP CONSTRAINT IF EXISTS demo_generic_client_package_relative_path_check;

ALTER TABLE demo_generic_client_package
  ADD CONSTRAINT demo_generic_client_package_relative_path_check CHECK (
    char_length(relative_path) BETWEEN 1 AND 500
    AND relative_path ~ '^[A-Za-z0-9][A-Za-z0-9._/-]*$'
    AND relative_path !~ '(^|/)\.\.(/|$)'
    AND relative_path !~ '^/'
    AND lower(relative_path) ~ '\.(msi|zip)$'
  );
