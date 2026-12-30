-- Slice 20 DNSSEC foundation for internal air-gapped zones.
-- This stores DNSSEC policy, public key metadata, validation status, and trust anchors.
-- Private DNSSEC signing keys are intentionally not modeled here.

ALTER TABLE node_desired_states
  ADD COLUMN IF NOT EXISTS dnssec_trust_anchors jsonb NOT NULL DEFAULT '[]'::jsonb;

CREATE TABLE IF NOT EXISTS dnssec_policies (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  zone_id uuid NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
  zone_name text NOT NULL,
  enabled boolean NOT NULL DEFAULT false,
  mode text NOT NULL DEFAULT 'planned',
  algorithm text NOT NULL DEFAULT 'ecdsa256',
  ksk_algorithm text,
  zsk_algorithm text,
  nsec_mode text NOT NULL DEFAULT 'nsec',
  status text NOT NULL DEFAULT 'disabled',
  provider_status text,
  warnings text[] NOT NULL DEFAULT '{}',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(zone_id),
  CHECK (mode IN ('planned', 'provider-managed', 'external-signer', 'manual')),
  CHECK (nsec_mode IN ('nsec', 'nsec3', 'unknown')),
  CHECK (status IN ('disabled', 'planned', 'enabled', 'validating', 'validated', 'failed', 'unsupported'))
);

CREATE TABLE IF NOT EXISTS dnssec_keys (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  zone_id uuid NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
  key_type text NOT NULL,
  algorithm text NOT NULL,
  key_tag integer,
  dnskey text,
  ds text,
  status text NOT NULL DEFAULT 'active',
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  activated_at timestamptz,
  retired_at timestamptz,
  CHECK (key_type IN ('ksk', 'zsk', 'csk', 'unknown')),
  CHECK (status IN ('prepublish', 'active', 'retiring', 'retired', 'revoked', 'unknown'))
);

CREATE TABLE IF NOT EXISTS dnssec_zone_status (
  zone_id uuid PRIMARY KEY REFERENCES zones(id) ON DELETE CASCADE,
  zone_name text NOT NULL,
  enabled boolean NOT NULL DEFAULT false,
  signed boolean NOT NULL DEFAULT false,
  provider_supported boolean NOT NULL DEFAULT false,
  provider_status text NOT NULL DEFAULT 'not_checked',
  trust_anchor_published boolean NOT NULL DEFAULT false,
  key_count integer NOT NULL DEFAULT 0,
  validation_status text NOT NULL DEFAULT 'not_validated',
  last_validated_at timestamptz,
  warnings text[] NOT NULL DEFAULT '{}',
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (provider_status IN ('not_checked', 'supported', 'unsupported', 'enabled', 'disabled', 'failed', 'unknown')),
  CHECK (validation_status IN ('not_validated', 'valid', 'not_signed', 'failed', 'unsupported'))
);

CREATE TABLE IF NOT EXISTS trust_anchors (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  zone_id uuid NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
  zone_name text NOT NULL,
  name text NOT NULL,
  anchor_type text NOT NULL DEFAULT 'DS',
  dnskey text,
  ds text,
  status text NOT NULL DEFAULT 'published',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(zone_id),
  CHECK (anchor_type IN ('DNSKEY', 'DS')),
  CHECK (status IN ('planned', 'published', 'retired', 'unsupported'))
);

CREATE TABLE IF NOT EXISTS rollover_plans (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  zone_id uuid NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
  zone_name text NOT NULL,
  status text NOT NULL DEFAULT 'planned',
  risk text NOT NULL DEFAULT 'high',
  steps text[] NOT NULL DEFAULT '{}',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (status IN ('planned', 'ready', 'executing', 'succeeded', 'failed', 'cancelled')),
  CHECK (risk IN ('low', 'medium', 'high', 'critical'))
);

CREATE INDEX IF NOT EXISTS dnssec_policies_status_idx
  ON dnssec_policies(status, enabled);

CREATE INDEX IF NOT EXISTS dnssec_keys_zone_status_idx
  ON dnssec_keys(zone_id, status);

CREATE INDEX IF NOT EXISTS dnssec_zone_status_validation_idx
  ON dnssec_zone_status(validation_status, updated_at DESC);

CREATE INDEX IF NOT EXISTS rollover_plans_zone_status_idx
  ON rollover_plans(zone_id, status, created_at DESC);
