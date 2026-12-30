CREATE TABLE device_certificate_generations (
  certificate_serial text PRIMARY KEY,
  device_id uuid NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
  certificate_thumbprint_sha256 text UNIQUE
    CHECK (
      certificate_thumbprint_sha256 IS NULL
      OR certificate_thumbprint_sha256 ~ '^[a-f0-9]{64}$'
    ),
  public_key_spki_sha256 text
    CHECK (
      public_key_spki_sha256 IS NULL
      OR public_key_spki_sha256 ~ '^[a-f0-9]{64}$'
    ),
  status text NOT NULL CHECK (status IN ('active', 'revoked', 'replaced')),
  not_before timestamptz NOT NULL,
  not_after timestamptz NOT NULL,
  revoked_at timestamptz,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  CONSTRAINT device_certificate_generations_window_check CHECK (not_after > not_before),
  CONSTRAINT device_certificate_generations_terminal_check CHECK (
    (status = 'active' AND revoked_at IS NULL)
    OR (status IN ('revoked', 'replaced') AND revoked_at IS NOT NULL)
  )
);

CREATE UNIQUE INDEX device_certificate_generations_one_active_per_device_idx
  ON device_certificate_generations(device_id)
  WHERE status = 'active';

CREATE INDEX device_certificate_generations_crl_idx
  ON device_certificate_generations(revoked_at DESC, certificate_serial)
  WHERE status IN ('revoked', 'replaced');

-- Preserve the currently known generation before future renewal can replace
-- the one-row credential pointer. Active registry-only placeholders are not
-- certificate generations until a credential exists, but an already revoked
-- registry serial remains CRL evidence even when no credential was recorded.
INSERT INTO device_certificate_generations(
  certificate_serial,device_id,certificate_thumbprint_sha256,
  public_key_spki_sha256,status,not_before,not_after,revoked_at,
  created_at,updated_at
)
SELECT
  device.certificate_serial,
  device.id,
  credential.certificate_thumbprint_sha256,
  credential.public_key_spki_sha256,
  CASE
    WHEN device.certificate_status = 'revoked' THEN 'revoked'
    WHEN credential.status IN ('revoked', 'replaced') THEN credential.status
    ELSE 'active'
  END,
  COALESCE(credential.not_before, device.certificate_not_before),
  COALESCE(credential.not_after, device.certificate_not_after),
  CASE
    WHEN device.certificate_status = 'revoked'
      OR credential.status IN ('revoked', 'replaced')
    THEN COALESCE(device.certificate_revoked_at, credential.revoked_at)
    ELSE NULL
  END,
  LEAST(device.created_at, COALESCE(credential.created_at, device.created_at)),
  GREATEST(device.updated_at, COALESCE(credential.updated_at, device.updated_at))
FROM devices AS device
LEFT JOIN device_tunnel_credentials AS credential
  ON credential.device_id = device.id
WHERE credential.device_id IS NOT NULL
   OR device.certificate_status = 'revoked';

CREATE FUNCTION enforce_device_certificate_generation_transition() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.status <> 'active'
     OR NEW.device_id IS DISTINCT FROM OLD.device_id
     OR NEW.certificate_serial IS DISTINCT FROM OLD.certificate_serial
     OR NEW.certificate_thumbprint_sha256 IS DISTINCT FROM OLD.certificate_thumbprint_sha256
     OR NEW.public_key_spki_sha256 IS DISTINCT FROM OLD.public_key_spki_sha256
     OR NEW.not_before IS DISTINCT FROM OLD.not_before
     OR NEW.not_after IS DISTINCT FROM OLD.not_after
     OR NEW.created_at IS DISTINCT FROM OLD.created_at
     OR NEW.status NOT IN ('revoked', 'replaced')
     OR NEW.revoked_at IS NULL THEN
    RAISE EXCEPTION 'device certificate generation history is immutable';
  END IF;
  NEW.version := OLD.version + 1;
  NEW.updated_at := clock_timestamp();
  RETURN NEW;
END;
$$;

CREATE TRIGGER device_certificate_generations_terminal_transition
BEFORE UPDATE ON device_certificate_generations
FOR EACH ROW EXECUTE FUNCTION enforce_device_certificate_generation_transition();

CREATE FUNCTION reject_device_certificate_generation_removal() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'device certificate generation history cannot be removed';
END;
$$;

CREATE TRIGGER device_certificate_generations_no_delete
BEFORE DELETE ON device_certificate_generations
FOR EACH STATEMENT EXECUTE FUNCTION reject_device_certificate_generation_removal();

CREATE TRIGGER device_certificate_generations_no_truncate
BEFORE TRUNCATE ON device_certificate_generations
FOR EACH STATEMENT EXECUTE FUNCTION reject_device_certificate_generation_removal();
