-- Add a privacy-preserving identity projection used only to contain server-side
-- OIDC sessions after the provider rejects a refresh grant. Existing OIDC rows
-- may remain NULL during a rolling upgrade; the BFF decrypts and compares those
-- legacy rows before deleting an exact-subject match.

ALTER TABLE bff_session_state
  ADD COLUMN IF NOT EXISTS oidc_identity_hash text;

ALTER TABLE bff_session_state
  DROP CONSTRAINT IF EXISTS bff_session_state_oidc_identity_hash_check;

ALTER TABLE bff_session_state
  ADD CONSTRAINT bff_session_state_oidc_identity_hash_check
  CHECK (
    (kind = 'session' AND auth_mode = 'oidc'
      AND (oidc_identity_hash IS NULL OR oidc_identity_hash ~ '^[0-9a-f]{64}$'))
    OR
    (auth_mode <> 'oidc' AND oidc_identity_hash IS NULL)
    OR
    (auth_mode IS NULL AND oidc_identity_hash IS NULL)
  ) NOT VALID;

ALTER TABLE bff_session_state
  VALIDATE CONSTRAINT bff_session_state_oidc_identity_hash_check;

CREATE INDEX IF NOT EXISTS bff_session_state_oidc_identity_hash_idx
  ON bff_session_state (oidc_identity_hash)
  WHERE kind = 'session' AND auth_mode = 'oidc';

COMMENT ON COLUMN bff_session_state.oidc_identity_hash IS
  'Domain-separated SHA-256 of the exact OIDC issuer and subject; raw identity and OAuth tokens remain encrypted in the payload.';

REVOKE ALL ON TABLE bff_session_state FROM PUBLIC;
