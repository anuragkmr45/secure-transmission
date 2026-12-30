-- The same high-entropy activation code is presented once to the LAN portal
-- and once to the generic client's pinned control-plane exchange.  The second
-- redemption is allowed only after password + TOTP signup completed and is
-- recorded independently so it cannot be replayed.

ALTER TABLE demo_device_activation_codes
  ADD COLUMN client_commissioning_redeemed_at timestamptz;

ALTER TABLE demo_device_activation_codes
  ADD CONSTRAINT demo_device_activation_codes_client_commissioning_time_check
  CHECK (
    client_commissioning_redeemed_at IS NULL
    OR (
      redeemed_at IS NOT NULL
      AND client_commissioning_redeemed_at >= redeemed_at
      AND client_commissioning_redeemed_at >= created_at
    )
  );

