CREATE TABLE device_posture_reports (
  id uuid PRIMARY KEY,
  device_id uuid NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
  generation bigint NOT NULL CHECK (generation > 0 AND generation <= 9007199254740991),
  nonce_sha256 text NOT NULL CHECK (nonce_sha256 ~ '^[a-f0-9]{64}$'),
  certificate_thumbprint_sha256 text NOT NULL CHECK (certificate_thumbprint_sha256 ~ '^[a-f0-9]{64}$'),
  observed_at timestamptz NOT NULL,
  received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  compared_to_report_id uuid,
  report_sha256 text NOT NULL CHECK (report_sha256 ~ '^[a-f0-9]{64}$'),
  measurements jsonb NOT NULL CHECK (
    jsonb_typeof(measurements) = 'object'
    AND octet_length(measurements::text) <= 32768
  ),
  assessment text NOT NULL CHECK (assessment IN ('healthy', 'review', 'quarantine')),
  auto_quarantined boolean NOT NULL,
  correlation_id text NOT NULL CHECK (correlation_id ~ '^[a-f0-9]{32}$'),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  UNIQUE (id, device_id),
  CONSTRAINT device_posture_report_previous_device_fk FOREIGN KEY (compared_to_report_id, device_id)
    REFERENCES device_posture_reports(id, device_id) ON DELETE RESTRICT,
  UNIQUE (device_id, generation),
  UNIQUE (device_id, nonce_sha256)
);

CREATE INDEX device_posture_reports_device_received_idx
  ON device_posture_reports(device_id, received_at DESC, id DESC);

-- A newly accepted report can restore a tuple that was omitted while its
-- predecessor was stale. Advance the coherency epoch so gateways do not keep
-- a cached default-deny snapshot until its ordinary TTL expires.
CREATE TRIGGER device_posture_reports_gateway_policy_epoch_set
AFTER INSERT OR DELETE OR TRUNCATE ON device_posture_reports
FOR EACH STATEMENT EXECUTE FUNCTION bump_gateway_policy_change_epoch();

CREATE TABLE device_posture_findings (
  id uuid PRIMARY KEY,
  report_id uuid NOT NULL,
  device_id uuid NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
  code text NOT NULL CHECK (code ~ '^[a-z0-9_]{3,80}$'),
  severity text NOT NULL CHECK (severity IN ('info', 'warning', 'high', 'critical')),
  disposition text NOT NULL CHECK (disposition IN ('review', 'auto_quarantine')),
  field text NOT NULL CHECK (field ~ '^[a-z0-9_.]{1,100}$'),
  previous_value jsonb,
  current_value jsonb,
  title text NOT NULL CHECK (char_length(title) BETWEEN 3 AND 200),
  guidance text NOT NULL CHECK (char_length(guidance) BETWEEN 3 AND 1000),
  re_enrollment_required boolean NOT NULL DEFAULT false,
  status text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged')),
  acknowledged_at timestamptz,
  acknowledged_by uuid REFERENCES identities(id) ON DELETE RESTRICT,
  acknowledgement_note text,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  CONSTRAINT device_posture_finding_report_device_fk FOREIGN KEY (report_id, device_id)
    REFERENCES device_posture_reports(id, device_id) ON DELETE RESTRICT,
  UNIQUE (report_id, code),
  CONSTRAINT device_posture_finding_ack_check CHECK (
    (status = 'open' AND acknowledged_at IS NULL AND acknowledged_by IS NULL AND acknowledgement_note IS NULL)
    OR
    (status = 'acknowledged' AND acknowledged_at IS NOT NULL AND acknowledged_by IS NOT NULL
      AND acknowledgement_note IS NOT NULL AND char_length(acknowledgement_note) BETWEEN 3 AND 500)
  )
);

CREATE INDEX device_posture_findings_device_status_idx
  ON device_posture_findings(device_id, status, created_at DESC, id DESC);

COMMENT ON TABLE device_posture_reports IS
  'Certificate-authenticated endpoint posture reports. Stable endpoint identifiers are stored only as digests; this is not a universal hardware identity or remote-attestation result.';
COMMENT ON COLUMN device_posture_reports.measurements IS
  'Bounded v1 posture measurements containing hashes, booleans, and software versions; raw serial numbers, MAC addresses, IP addresses, TPM keys, and secrets are prohibited by the API contract.';
