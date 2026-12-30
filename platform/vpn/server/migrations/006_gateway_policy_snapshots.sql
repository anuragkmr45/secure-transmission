CREATE SEQUENCE gateway_policy_generation_seq
  AS bigint
  MINVALUE 1
  MAXVALUE 9007199254740991
  START WITH 1
  INCREMENT BY 1
  NO CYCLE;

CREATE TABLE gateway_policy_snapshots (
  id uuid PRIMARY KEY,
  gateway_id text NOT NULL CHECK (gateway_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$'),
  generation bigint NOT NULL UNIQUE CHECK (generation > 0 AND generation <= 9007199254740991),
  tuple_sha256 text NOT NULL CHECK (tuple_sha256 ~ '^[a-f0-9]{64}$'),
  tuple_count integer NOT NULL CHECK (tuple_count >= 0 AND tuple_count <= 100000),
  issued_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  signing_key_id text NOT NULL CHECK (signing_key_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
  envelope jsonb NOT NULL,
  created_by_service_token_id uuid NOT NULL REFERENCES service_tokens(id) ON DELETE RESTRICT,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT gateway_policy_snapshot_time_check CHECK (
    expires_at > issued_at
    AND expires_at <= issued_at + interval '5 minutes 5 seconds'
  ),
  CONSTRAINT gateway_policy_snapshot_envelope_check CHECK (
    jsonb_typeof(envelope) = 'object'
    AND envelope->>'format' = 'secure-transmission.gateway-policy.v1'
    AND envelope->>'algorithm' = 'Ed25519'
    AND envelope->>'keyId' = signing_key_id
  )
);

CREATE INDEX gateway_policy_snapshots_latest_idx
  ON gateway_policy_snapshots(gateway_id, generation DESC);
CREATE INDEX gateway_policy_snapshots_reuse_idx
  ON gateway_policy_snapshots(gateway_id, tuple_sha256, expires_at DESC);
