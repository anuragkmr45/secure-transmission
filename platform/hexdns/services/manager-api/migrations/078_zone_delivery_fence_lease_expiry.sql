-- Add a Manager-authored renewable writer-lease window to the existing
-- per-zone delivery fence sequence. Live leases remain bound to their assigned
-- auth-primary node; after expiry a replacement node can take a new zone epoch.

ALTER TABLE zone_desired_state_delivery_fence_sequences
  ADD COLUMN IF NOT EXISTS lease_expires_at timestamptz;

UPDATE zone_desired_state_delivery_fence_sequences
   SET lease_expires_at = COALESCE(lease_expires_at, updated_at)
 WHERE lease_expires_at IS NULL;

ALTER TABLE zone_desired_state_delivery_fence_sequences
  ALTER COLUMN lease_expires_at SET NOT NULL;

ALTER TABLE zone_desired_state_delivery_fence_sequences
  DROP CONSTRAINT IF EXISTS zone_desired_state_delivery_fence_sequences_lease_expires_after_epoch;

ALTER TABLE zone_desired_state_delivery_fence_sequences
  ADD CONSTRAINT zone_desired_state_delivery_fence_sequences_lease_expires_after_epoch
  CHECK (lease_expires_at > '1970-01-01 00:00:00+00'::timestamptz);

CREATE INDEX IF NOT EXISTS zone_desired_state_delivery_fence_sequences_lease_idx
  ON zone_desired_state_delivery_fence_sequences (zone_id, lease_expires_at);
