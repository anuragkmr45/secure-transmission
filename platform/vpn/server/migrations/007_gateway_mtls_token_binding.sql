ALTER TABLE service_tokens
  ADD COLUMN mtls_certificate_thumbprint_sha256 text;

-- Existing gateway bearer tokens predate certificate binding. Revoke them
-- during upgrade so they cannot authenticate with an arbitrary valid client
-- certificate; operators must issue a replacement bound to the commissioned
-- gateway leaf certificate.
UPDATE service_tokens
SET revoked_at = COALESCE(revoked_at, now())
WHERE gateway_id IS NOT NULL
  AND mtls_certificate_thumbprint_sha256 IS NULL;

ALTER TABLE service_tokens
  ADD CONSTRAINT service_tokens_gateway_mtls_binding_check CHECK (
    (
      gateway_id IS NULL
      AND mtls_certificate_thumbprint_sha256 IS NULL
    )
    OR (
      gateway_id IS NOT NULL
      AND (
        mtls_certificate_thumbprint_sha256 ~ '^[a-f0-9]{64}$'
        OR (
          revoked_at IS NOT NULL
          AND mtls_certificate_thumbprint_sha256 IS NULL
        )
      )
    )
  );

CREATE INDEX service_tokens_gateway_mtls_thumbprint_idx
  ON service_tokens(mtls_certificate_thumbprint_sha256)
  WHERE gateway_id IS NOT NULL AND revoked_at IS NULL;
