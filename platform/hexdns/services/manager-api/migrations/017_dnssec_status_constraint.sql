-- Align DNSSEC validation status constraints with Slice 20 API vocabulary.

ALTER TABLE dnssec_zone_status
  DROP CONSTRAINT IF EXISTS dnssec_zone_status_validation_status_check;

UPDATE dnssec_zone_status
SET validation_status = CASE validation_status
  WHEN 'pass' THEN 'valid'
  WHEN 'warning' THEN 'not_signed'
  WHEN 'fail' THEN 'failed'
  ELSE validation_status
END;

ALTER TABLE dnssec_zone_status
  ADD CONSTRAINT dnssec_zone_status_validation_status_check
  CHECK (validation_status IN ('not_validated', 'valid', 'not_signed', 'failed', 'unsupported'));
