ALTER TABLE node_desired_states
	ADD COLUMN IF NOT EXISTS environment text;

ALTER TABLE node_desired_states
	DROP CONSTRAINT IF EXISTS node_desired_states_environment_check,
	ADD CONSTRAINT node_desired_states_environment_check
		CHECK (environment IS NULL OR environment IN ('lab', 'staging', 'production'));
