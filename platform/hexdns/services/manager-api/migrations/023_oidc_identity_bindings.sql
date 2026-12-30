-- Bind an immutable external OIDC identity to one existing HexDNS user.
-- No automatic username-based binding or user provisioning is performed.

CREATE TABLE IF NOT EXISTS oidc_identity_bindings (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  issuer text NOT NULL,
  subject text NOT NULL,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
  created_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  CONSTRAINT oidc_identity_bindings_issuer_subject_unique UNIQUE (issuer, subject),
  CONSTRAINT oidc_identity_bindings_issuer_user_unique UNIQUE (issuer, user_id),
  CONSTRAINT oidc_identity_bindings_issuer_bounded CHECK (
    issuer = btrim(issuer) AND char_length(issuer) BETWEEN 1 AND 2048
  ),
  CONSTRAINT oidc_identity_bindings_subject_bounded CHECK (
    subject = btrim(subject) AND char_length(subject) BETWEEN 1 AND 512
  ),
  CONSTRAINT oidc_identity_bindings_revocation_consistent CHECK (
    (status = 'active' AND revoked_at IS NULL)
    OR (status = 'revoked' AND revoked_at IS NOT NULL)
  )
);

CREATE INDEX IF NOT EXISTS oidc_identity_bindings_user_id_idx
ON oidc_identity_bindings(user_id);

CREATE INDEX IF NOT EXISTS oidc_identity_bindings_active_lookup_idx
ON oidc_identity_bindings(issuer, subject)
WHERE status = 'active';
