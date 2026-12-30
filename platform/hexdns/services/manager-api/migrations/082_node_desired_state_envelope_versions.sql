ALTER TABLE node_desired_states
	ADD COLUMN IF NOT EXISTS schema_version text,
	ADD COLUMN IF NOT EXISTS contract_version text;

ALTER TABLE node_desired_states
	DROP CONSTRAINT IF EXISTS node_desired_states_schema_version_check,
	DROP CONSTRAINT IF EXISTS node_desired_states_contract_version_check,
	ADD CONSTRAINT node_desired_states_schema_version_check
		CHECK (schema_version IS NULL OR schema_version = 'hexdns-node-desired-state-v1'),
	ADD CONSTRAINT node_desired_states_contract_version_check
		CHECK (contract_version IS NULL OR contract_version = 'hexdns-agent-desired-state-v1');
