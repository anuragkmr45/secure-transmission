-- One demo-wide generic Windows client artifact. The package contains no
-- device activation or bootstrap bearer; those remain separate one-time,
-- source/device-bound onboarding material.

CREATE TABLE demo_generic_client_package (
  singleton boolean PRIMARY KEY DEFAULT TRUE CHECK (singleton),
  filename text NOT NULL CHECK (
    filename ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$'
    AND filename !~ '\.\.'
    AND lower(filename) ~ '\.(msi|zip)$'
  ),
  relative_path text NOT NULL CHECK (
    char_length(relative_path) BETWEEN 1 AND 500
    AND relative_path ~ '^[A-Za-z0-9][A-Za-z0-9._/-]*$'
    AND relative_path !~ '(^|/)\.\.(/|$)'
    AND relative_path !~ '^/'
    AND lower(relative_path) ~ '\.(msi|zip)$'
  ),
  sha256 text NOT NULL CHECK (sha256 ~ '^[a-f0-9]{64}$'),
  size_bytes bigint NOT NULL CHECK (size_bytes > 0 AND size_bytes <= 1073741824),
  registered_by uuid NOT NULL REFERENCES identities(id) ON DELETE RESTRICT,
  registered_at timestamptz NOT NULL DEFAULT now()
);
