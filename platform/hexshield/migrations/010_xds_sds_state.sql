CREATE TABLE IF NOT EXISTS xds_sds_node_state (
  plane text NOT NULL CHECK (plane IN ('xds', 'sds')),
  node_id text NOT NULL,
  current_generation bigint NOT NULL CHECK (current_generation >= 0),
  desired_version text NOT NULL,
  state_document jsonb NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (plane, node_id)
);

CREATE TABLE IF NOT EXISTS xds_sds_resource_state (
  plane text NOT NULL CHECK (plane IN ('xds', 'sds')),
  node_id text NOT NULL,
  resource_name text NOT NULL,
  desired_generation bigint NOT NULL CHECK (desired_generation >= 0),
  desired_version text NOT NULL,
  delivered_version text,
  ack_version text,
  nack_version text,
  nack_code text,
  last_known_good_version text,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (plane, node_id, resource_name),
  FOREIGN KEY (plane, node_id)
    REFERENCES xds_sds_node_state (plane, node_id)
    ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS xds_sds_resource_state_delivery_idx
  ON xds_sds_resource_state (plane, node_id, desired_generation, updated_at DESC);
