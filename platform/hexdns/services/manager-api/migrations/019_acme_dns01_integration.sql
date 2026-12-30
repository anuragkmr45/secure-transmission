-- SecureCommKit/cert-manager ACME DNS-01 integration.
-- Adds narrow DNS-01 permissions to built-in DNS administrators without
-- granting broad record-write access to ACME service accounts.

UPDATE roles
SET permissions = (
  SELECT jsonb_agg(DISTINCT permission ORDER BY permission)
  FROM jsonb_array_elements_text(
    permissions || '[
      "dns01:read",
      "dns01:present",
      "dns01:cleanup",
      "dns01:check"
    ]'::jsonb
  ) AS p(permission)
)
WHERE name = 'DNS Admin';
