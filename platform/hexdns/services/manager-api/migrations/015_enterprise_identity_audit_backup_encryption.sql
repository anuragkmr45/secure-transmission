-- Slice 19: enterprise identity, audit anchoring, and backup encryption metadata.
CREATE TABLE IF NOT EXISTS identity_providers (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    provider_type TEXT NOT NULL CHECK (provider_type IN ('local', 'ldap', 'oidc')),
    name TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT false,
    profile TEXT,
    issuer_url TEXT,
    ldap_url TEXT,
    base_dn TEXT,
    bind_dn TEXT,
    config JSONB NOT NULL DEFAULT '{}'::jsonb,
    group_mappings JSONB NOT NULL DEFAULT '[]'::jsonb,
    status TEXT NOT NULL DEFAULT 'disabled',
    created_by UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS identity_providers_type_idx ON identity_providers(provider_type);
CREATE INDEX IF NOT EXISTS identity_providers_enabled_idx ON identity_providers(enabled);

CREATE TABLE IF NOT EXISTS identity_group_mappings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    provider_id UUID REFERENCES identity_providers(id) ON DELETE CASCADE,
    external_group TEXT NOT NULL,
    role_name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(provider_id, external_group)
);

CREATE TABLE IF NOT EXISTS audit_export_anchors (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    anchor_number TEXT NOT NULL UNIQUE,
    export_hash TEXT NOT NULL,
    hash_algorithm TEXT NOT NULL DEFAULT 'sha256',
    mode TEXT NOT NULL DEFAULT 'local-file',
    location TEXT NOT NULL,
    verified_events INTEGER NOT NULL DEFAULT 0,
    legacy_events INTEGER NOT NULL DEFAULT 0,
    created_by UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS audit_export_anchors_created_at_idx ON audit_export_anchors(created_at DESC);

ALTER TABLE backup_jobs
    ADD COLUMN IF NOT EXISTS encryption_key_id TEXT,
    ADD COLUMN IF NOT EXISTS encryption_algorithm TEXT,
    ADD COLUMN IF NOT EXISTS encrypted_at TIMESTAMPTZ;
