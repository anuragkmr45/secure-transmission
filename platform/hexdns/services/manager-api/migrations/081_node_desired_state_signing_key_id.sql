ALTER TABLE node_desired_states
    ADD COLUMN IF NOT EXISTS signing_key_id text;
