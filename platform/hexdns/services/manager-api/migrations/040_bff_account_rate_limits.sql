-- Expand the shared BFF limiter projection with a privacy-preserving account
-- scope. Migration 039 remains immutable. The Manager migrator executes this
-- file transactionally, so no committed state exists without a scope check.

ALTER TABLE bff_rate_limit_state
  DROP CONSTRAINT IF EXISTS bff_rate_limit_state_scope_check;

ALTER TABLE bff_rate_limit_state
  ADD CONSTRAINT bff_rate_limit_state_scope_check
  CHECK (scope IN ('login', 'login_account', 'api')) NOT VALID;

ALTER TABLE bff_rate_limit_state
  VALIDATE CONSTRAINT bff_rate_limit_state_scope_check;
