ALTER TABLE identities
  ADD COLUMN auth_epoch bigint NOT NULL DEFAULT 1 CHECK (auth_epoch > 0 AND auth_epoch <= 9007199254740991);

ALTER TABLE auth_sessions
  ADD COLUMN auth_epoch bigint;

UPDATE auth_sessions AS sessions
SET auth_epoch = identities.auth_epoch
FROM identities
WHERE identities.id = sessions.identity_id;

ALTER TABLE auth_sessions
  ALTER COLUMN auth_epoch SET NOT NULL;

ALTER TABLE change_requests
  ADD COLUMN external_change_id text,
  ADD COLUMN evidence_sha256 text;

ALTER TABLE change_requests
  ADD CONSTRAINT change_requests_external_change_id_check CHECK (
    external_change_id IS NULL
    OR external_change_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{2,99}$'
  ),
  ADD CONSTRAINT change_requests_evidence_sha256_check CHECK (
    evidence_sha256 IS NULL
    OR evidence_sha256 ~ '^[a-f0-9]{64}$'
  );

CREATE SEQUENCE configuration_artifact_generation_seq AS bigint START WITH 1 MAXVALUE 9007199254740991;

ALTER TABLE configuration_artifacts
  ADD COLUMN generation bigint;

WITH ordered AS (
  SELECT id, row_number() OVER (ORDER BY created_at, id)::bigint AS generation
  FROM configuration_artifacts
)
UPDATE configuration_artifacts AS artifacts
SET generation = ordered.generation
FROM ordered
WHERE artifacts.id = ordered.id;

DO $$
DECLARE
  highest bigint;
BEGIN
  SELECT max(generation) INTO highest FROM configuration_artifacts;
  IF highest IS NULL THEN
    PERFORM setval('configuration_artifact_generation_seq', 1, false);
  ELSE
    PERFORM setval('configuration_artifact_generation_seq', highest, true);
  END IF;
END
$$;

ALTER TABLE configuration_artifacts
  ALTER COLUMN generation SET NOT NULL,
  ADD CONSTRAINT configuration_artifacts_generation_unique UNIQUE (generation),
  ADD CONSTRAINT configuration_artifacts_generation_positive CHECK (generation > 0);
