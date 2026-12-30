ALTER TABLE bff_sessions
  ADD COLUMN IF NOT EXISTS authorization_context jsonb NOT NULL DEFAULT '{
    "applications": [],
    "application_domains": [],
    "environments": [],
    "sites": [],
    "approval_subjects": []
  }'::jsonb;
