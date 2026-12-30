CREATE TABLE device_bootstrap_authorization_redemptions (
  authorization_hash text PRIMARY KEY CHECK (authorization_hash ~ '^[a-f0-9]{64}$'),
  device_id uuid NOT NULL UNIQUE REFERENCES devices(id) ON DELETE RESTRICT,
  issued_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  CONSTRAINT device_bootstrap_authorization_redemptions_window_check CHECK (
    expires_at > issued_at
    AND expires_at <= issued_at + interval '1 day'
    AND consumed_at >= issued_at - interval '60 seconds'
    AND consumed_at < expires_at
  )
);

CREATE INDEX device_bootstrap_authorization_redemptions_consumed_idx
  ON device_bootstrap_authorization_redemptions(consumed_at DESC);
