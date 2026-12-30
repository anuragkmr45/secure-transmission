-- Re-polling an unchanged, fully verified snapshot refreshes its signed
-- envelope/receipt time so runtime authority does not age out. Those refreshes
-- must not invalidate every gateway policy cache. Only signed state, schema,
-- generation, or scope changes advance the authorization epoch.
DROP TRIGGER integration_snapshots_gateway_policy_epoch_set ON integration_snapshots;

CREATE TRIGGER integration_snapshots_gateway_policy_epoch_set
AFTER INSERT OR DELETE OR TRUNCATE ON integration_snapshots
FOR EACH STATEMENT EXECUTE FUNCTION bump_gateway_policy_change_epoch();

CREATE TRIGGER integration_snapshots_gateway_policy_epoch_update
AFTER UPDATE OF schema_version, source_generation, valid_until, payload_digest_sha256, data, projection_scope
ON integration_snapshots
FOR EACH ROW
WHEN (
  OLD.schema_version IS DISTINCT FROM NEW.schema_version
  OR OLD.source_generation IS DISTINCT FROM NEW.source_generation
  OR OLD.valid_until IS DISTINCT FROM NEW.valid_until
  OR OLD.payload_digest_sha256 IS DISTINCT FROM NEW.payload_digest_sha256
  OR OLD.data IS DISTINCT FROM NEW.data
  OR OLD.projection_scope IS DISTINCT FROM NEW.projection_scope
)
EXECUTE FUNCTION bump_gateway_policy_change_epoch();

COMMENT ON TRIGGER integration_snapshots_gateway_policy_epoch_update ON integration_snapshots IS
  'Advances gateway authorization when signed state, scope, or validity deadline changes; observed-time receipt refreshes alone do not churn policy generations.';
