ALTER TABLE integration_snapshots
  ADD COLUMN projection_scope jsonb;

ALTER TABLE integration_snapshots
  ADD CONSTRAINT integration_snapshots_projection_scope_version_check CHECK (
    (schema_version = 2 AND jsonb_typeof(projection_scope) = 'object')
    OR (schema_version <> 2 AND projection_scope IS NULL)
  );

COMMENT ON COLUMN integration_snapshots.projection_scope IS
  'Signed schema-v2 provider scope. It is persisted separately from data so envelope verification and authorization evidence are not discarded.';

-- A newly accepted HexDNS or HexShield projection can remove authorization
-- even when the local application/policy rows did not change. Publish a new
-- gateway epoch transactionally so cached gateway policy is re-materialized
-- and stale application tuples are withdrawn.
CREATE TRIGGER integration_snapshots_gateway_policy_epoch_set
AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON integration_snapshots
FOR EACH STATEMENT EXECUTE FUNCTION bump_gateway_policy_change_epoch();
