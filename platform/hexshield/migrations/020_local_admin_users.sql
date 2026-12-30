CREATE TABLE IF NOT EXISTS local_admin_users (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  username text NOT NULL UNIQUE,
  email text NOT NULL UNIQUE,
  display_name text NOT NULL,
  password_hash text NOT NULL,
  roles jsonb NOT NULL DEFAULT '["admin"]'::jsonb,
  mfa_level text NOT NULL DEFAULT 'step_up',
  disabled_at timestamptz,
  last_login_at timestamptz,
  password_updated_at timestamptz NOT NULL DEFAULT now(),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT local_admin_users_username_format
    CHECK (username = lower(username) AND username ~ '^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$'),
  CONSTRAINT local_admin_users_email_format
    CHECK (email = lower(email) AND email ~ '^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$'),
  CONSTRAINT local_admin_users_roles_array
    CHECK (jsonb_typeof(roles) = 'array'),
  CONSTRAINT local_admin_users_mfa_level
    CHECK (mfa_level IN ('none', 'mfa', 'step_up'))
);

CREATE INDEX IF NOT EXISTS local_admin_users_enabled_idx
  ON local_admin_users (username)
  WHERE disabled_at IS NULL;
