-- Preserve the previously active node identity for a bounded retry window when
-- certificate renewal commits before the Agent receives or stores the response.
-- These rows contain fingerprints only; no private key or certificate bytes are
-- stored in the control-plane database.

CREATE TABLE IF NOT EXISTS node_certificate_overlaps (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  node_id uuid NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  cert_fingerprint text NOT NULL CHECK (cert_fingerprint <> ''),
  valid_until timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  CHECK (valid_until > created_at)
);

CREATE INDEX IF NOT EXISTS node_certificate_overlaps_lookup_idx
  ON node_certificate_overlaps(node_id, cert_fingerprint, valid_until)
  WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS node_certificate_overlaps_expiry_idx
  ON node_certificate_overlaps(valid_until)
  WHERE revoked_at IS NULL;
