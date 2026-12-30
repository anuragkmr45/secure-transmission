-- Add encrypted/protected ACME DNS-01 TXT value custody for later Agent
-- desired-state compilation. Existing rows may be fingerprint-only; new
-- Manager code requires encrypted payloads on create.

ALTER TABLE acme_dns01_challenge_intents
  ADD COLUMN IF NOT EXISTS protected_value jsonb,
  ADD COLUMN IF NOT EXISTS protected_value_key_id text;

ALTER TABLE acme_dns01_challenge_intents
  DROP CONSTRAINT IF EXISTS acme_dns01_challenge_intents_protected_value_check;

ALTER TABLE acme_dns01_challenge_intents
  ADD CONSTRAINT acme_dns01_challenge_intents_protected_value_check
  CHECK (
    (
      protected_value IS NULL
      AND protected_value_key_id IS NULL
    )
    OR (
      protected_value IS NOT NULL
      AND protected_value_key_id IS NOT NULL
      AND jsonb_typeof(protected_value) = 'object'
      AND protected_value->>'algorithm' = 'AES-256-GCM'
      AND protected_value ? 'keyId'
      AND protected_value ? 'nonce'
      AND protected_value ? 'ciphertext'
      AND protected_value->>'keyId' = protected_value_key_id
      AND btrim(protected_value_key_id) = protected_value_key_id
      AND protected_value_key_id <> ''
      AND char_length(protected_value_key_id) <= 256
      AND protected_value_key_id !~ '[[:cntrl:]]'
      AND btrim(protected_value->>'nonce') = protected_value->>'nonce'
      AND btrim(protected_value->>'ciphertext') = protected_value->>'ciphertext'
      AND protected_value->>'nonce' <> ''
      AND protected_value->>'ciphertext' <> ''
      AND char_length(protected_value::text) <= 8192
    )
  ) NOT VALID;

ALTER TABLE acme_dns01_challenge_intents
  VALIDATE CONSTRAINT acme_dns01_challenge_intents_protected_value_check;
