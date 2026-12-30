-- Slice 13: production service reload, validation, DNS probes, and health-gated apply metadata.

ALTER TABLE node_config_applies
  ADD COLUMN IF NOT EXISTS validation_status text,
  ADD COLUMN IF NOT EXISTS dns_probe_status text;

CREATE INDEX IF NOT EXISTS idx_node_config_applies_validation_status
  ON node_config_applies (validation_status)
  WHERE validation_status IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_node_config_applies_dns_probe_status
  ON node_config_applies (dns_probe_status)
  WHERE dns_probe_status IS NOT NULL;
