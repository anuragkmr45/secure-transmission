ALTER TABLE tunnel_sessions
  ADD COLUMN transport_protocol text NOT NULL DEFAULT 'strongswan-ikev2',
  ADD COLUMN strongswan_ike_sa_id text,
  ADD COLUMN strongswan_child_sa_id text,
  ADD COLUMN strongswan_ike_spi_i text,
  ADD COLUMN strongswan_ike_spi_r text,
  ADD COLUMN xfrm_interface_id bigint,
  ADD COLUMN xfrm_interface_name text,
  ADD COLUMN negotiated_proposal text,
  ADD COLUMN security_profile_id text NOT NULL DEFAULT 'ikev2-classical-p384-aes256gcm-sha384-v1',
  ADD COLUMN pqc_evidence jsonb NOT NULL DEFAULT
    '{"profile":"classical","additional_key_exchange":null,"downgrade_rejected":false}'::jsonb,
  ADD CONSTRAINT tunnel_sessions_transport_protocol_check CHECK (
    transport_protocol = 'strongswan-ikev2'
  ),
  ADD CONSTRAINT tunnel_sessions_strongswan_ike_sa_id_check CHECK (
    strongswan_ike_sa_id IS NULL
    OR strongswan_ike_sa_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
  ),
  ADD CONSTRAINT tunnel_sessions_strongswan_child_sa_id_check CHECK (
    strongswan_child_sa_id IS NULL
    OR strongswan_child_sa_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
  ),
  ADD CONSTRAINT tunnel_sessions_strongswan_spi_check CHECK (
    (strongswan_ike_spi_i IS NULL OR strongswan_ike_spi_i ~ '^[A-Fa-f0-9]{16}$')
    AND (strongswan_ike_spi_r IS NULL OR strongswan_ike_spi_r ~ '^[A-Fa-f0-9]{16}$')
  ),
  ADD CONSTRAINT tunnel_sessions_xfrm_interface_id_check CHECK (
    xfrm_interface_id IS NULL
    OR (xfrm_interface_id >= 0 AND xfrm_interface_id <= 4294967295)
  ),
  ADD CONSTRAINT tunnel_sessions_xfrm_interface_name_check CHECK (
    xfrm_interface_name IS NULL
    OR xfrm_interface_name ~ '^[A-Za-z0-9_.:-]{1,15}$'
  ),
  ADD CONSTRAINT tunnel_sessions_negotiated_proposal_check CHECK (
    negotiated_proposal IS NULL
    OR (
      char_length(negotiated_proposal) BETWEEN 3 AND 256
      AND negotiated_proposal ~ '^[A-Za-z0-9+_,.-]+$'
    )
  ),
  ADD CONSTRAINT tunnel_sessions_security_profile_id_check CHECK (
    security_profile_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$'
  ),
  ADD CONSTRAINT tunnel_sessions_pqc_evidence_check CHECK (
    jsonb_typeof(pqc_evidence) = 'object'
    AND (pqc_evidence->>'profile') IN ('classical', 'hybrid-pqc')
    AND jsonb_typeof(pqc_evidence->'downgrade_rejected') = 'boolean'
    AND (
      pqc_evidence->'additional_key_exchange' = 'null'::jsonb
      OR (
        jsonb_typeof(pqc_evidence->'additional_key_exchange') = 'string'
        AND char_length(pqc_evidence->>'additional_key_exchange') BETWEEN 3 AND 64
      )
    )
  );

CREATE INDEX tunnel_sessions_transport_idx
  ON tunnel_sessions(gateway_id, transport_protocol, status, started_at DESC);

CREATE INDEX tunnel_sessions_strongswan_ike_sa_idx
  ON tunnel_sessions(gateway_id, strongswan_ike_sa_id)
  WHERE strongswan_ike_sa_id IS NOT NULL AND status = 'active';
