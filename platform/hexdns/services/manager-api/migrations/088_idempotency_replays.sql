CREATE TABLE IF NOT EXISTS idempotency_replays (
  scope text NOT NULL,
  idempotency_key text NOT NULL CHECK (
    btrim(idempotency_key) = idempotency_key
    AND char_length(idempotency_key) BETWEEN 8 AND 512
    AND idempotency_key !~ '[[:cntrl:]]'
  ),
  request_hash text NOT NULL CHECK (request_hash ~ '^[a-f0-9]{64}$'),
  principal_hash text NOT NULL CHECK (principal_hash ~ '^[a-f0-9]{64}$'),
  method text NOT NULL CHECK (method IN ('POST', 'PUT', 'PATCH', 'DELETE')),
  path text NOT NULL CHECK (btrim(path) = path AND path <> ''),
  status_code integer NOT NULL CHECK (status_code BETWEEN 200 AND 299),
  content_type text NOT NULL,
  response_body bytea NOT NULL,
  retention_until timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_replayed_at timestamptz,
  replay_count integer NOT NULL DEFAULT 0 CHECK (replay_count >= 0),
  PRIMARY KEY (scope, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idempotency_replays_retention_until_idx
  ON idempotency_replays(retention_until);
