ALTER TABLE node_desired_states
	ADD COLUMN IF NOT EXISTS not_before timestamptz;

UPDATE node_desired_states
   SET not_before = issued_at
 WHERE not_before IS NULL
   AND issued_at IS NOT NULL;

-- Keep the immutable delivery JSON aligned for upgrade-created rows that can
-- be proven from the mutable projection. New delivery rows are append-only and
-- are inserted with a complete signed envelope by the Manager.
DROP TRIGGER IF EXISTS node_desired_state_deliveries_prevent_update ON node_desired_state_deliveries;
DROP TRIGGER IF EXISTS node_desired_state_deliveries_prevent_delete ON node_desired_state_deliveries;

UPDATE node_desired_state_deliveries
   SET desired_state = jsonb_set(desired_state, '{notBefore}', to_jsonb(desired_state->>'issuedAt'), true)
 WHERE issued_at IS NOT NULL
   AND desired_state ? 'issuedAt'
   AND NOT (desired_state ? 'notBefore');

CREATE TRIGGER node_desired_state_deliveries_prevent_update
BEFORE UPDATE ON node_desired_state_deliveries
FOR EACH ROW EXECUTE FUNCTION prevent_node_desired_state_delivery_mutation();

CREATE TRIGGER node_desired_state_deliveries_prevent_delete
BEFORE DELETE ON node_desired_state_deliveries
FOR EACH ROW EXECUTE FUNCTION prevent_node_desired_state_delivery_mutation();
