ALTER TABLE demo_oidc_authorization_codes
  ADD COLUMN mfa_authenticated_at timestamptz;

UPDATE demo_oidc_authorization_codes AS code
SET mfa_authenticated_at=session.mfa_authenticated_at
FROM auth_sessions AS session
WHERE session.id=code.provider_session_id
  AND session.mfa_authenticated_at IS NOT NULL;

DO $$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM demo_oidc_authorization_codes
    WHERE mfa_authenticated_at IS NULL
  ) THEN
    RAISE EXCEPTION 'Every demo OIDC authorization code must retain provider MFA authentication time';
  END IF;
END;
$$;

ALTER TABLE demo_oidc_authorization_codes
  ALTER COLUMN mfa_authenticated_at SET NOT NULL,
  ADD CONSTRAINT demo_oidc_authorization_codes_mfa_time_check
    CHECK (mfa_authenticated_at <= created_at);
