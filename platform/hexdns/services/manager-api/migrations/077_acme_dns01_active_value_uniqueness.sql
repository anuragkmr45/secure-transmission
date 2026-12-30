-- A live ACME DNS-01 TXT proof value has one durable owner intent. Historical
-- cleaned, failed and expired intents remain append-only evidence, but another
-- active intent for the same zone/challenge/value would make exact cleanup
-- ownership ambiguous.

CREATE UNIQUE INDEX IF NOT EXISTS acme_dns01_challenge_intents_active_value_uidx
  ON acme_dns01_challenge_intents(zone_id, challenge_fqdn, value_fingerprint)
  WHERE status IN (
    'requested',
    'desired',
    'queued',
    'delivered',
    'agent_acknowledged',
    'observation_pending',
    'observed',
    'cleanup_requested',
    'cleanup_desired',
    'cleanup_delivered',
    'ambiguous'
  );
