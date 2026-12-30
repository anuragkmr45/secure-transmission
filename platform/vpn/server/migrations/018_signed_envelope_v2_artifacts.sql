ALTER TABLE configuration_artifacts
  DROP CONSTRAINT IF EXISTS configuration_artifacts_signature_algorithm_check,
  ADD CONSTRAINT configuration_artifacts_signature_algorithm_check CHECK (
    signature_algorithm IN ('Ed25519', 'SignedEnvelopeV2')
  );
