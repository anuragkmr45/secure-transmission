-- ACME DNS-01 Agent acknowledgement and observation-pending states are
-- distinct. Agent acknowledgement proves the fenced writer accepted the
-- desired-state publication; observation_pending records that independent DNS
-- observation must still prove the TXT challenge externally.

ALTER TABLE acme_dns01_challenge_intents
  DROP CONSTRAINT IF EXISTS acme_dns01_challenge_intents_requested_desired_state_check;

ALTER TABLE acme_dns01_challenge_intents
  ADD CONSTRAINT acme_dns01_challenge_intents_requested_desired_state_check
  CHECK (
    (
      status <> 'requested'
      OR (
        desired_generation IS NULL
        AND delivery_id IS NULL
        AND agent_acknowledged_at IS NULL
        AND observation_pending_at IS NULL
        AND observed_at IS NULL
        AND cleanup_requested_at IS NULL
        AND failure_code IS NULL
      )
    )
    AND (
      status NOT IN ('desired', 'queued')
      OR (
        desired_generation IS NOT NULL
        AND desired_generation > 0
        AND delivery_id IS NOT NULL
        AND btrim(delivery_id) = delivery_id
        AND char_length(delivery_id) BETWEEN 1 AND 128
        AND delivery_id !~ '[[:cntrl:]]'
        AND agent_acknowledged_at IS NULL
        AND observation_pending_at IS NULL
        AND observed_at IS NULL
        AND cleanup_requested_at IS NULL
        AND failure_code IS NULL
      )
    )
    AND (
      status <> 'agent_acknowledged'
      OR (
        desired_generation IS NOT NULL
        AND desired_generation > 0
        AND delivery_id IS NOT NULL
        AND btrim(delivery_id) = delivery_id
        AND char_length(delivery_id) BETWEEN 1 AND 128
        AND delivery_id !~ '[[:cntrl:]]'
        AND agent_acknowledged_at IS NOT NULL
        AND observation_pending_at IS NULL
        AND observed_at IS NULL
        AND cleanup_requested_at IS NULL
        AND failure_code IS NULL
      )
    )
    AND (
      status <> 'observation_pending'
      OR (
        desired_generation IS NOT NULL
        AND desired_generation > 0
        AND delivery_id IS NOT NULL
        AND btrim(delivery_id) = delivery_id
        AND char_length(delivery_id) BETWEEN 1 AND 128
        AND delivery_id !~ '[[:cntrl:]]'
        AND agent_acknowledged_at IS NOT NULL
        AND observation_pending_at IS NOT NULL
        AND observed_at IS NULL
        AND cleanup_requested_at IS NULL
        AND failure_code IS NULL
      )
    )
  ) NOT VALID;

ALTER TABLE acme_dns01_challenge_intents
  VALIDATE CONSTRAINT acme_dns01_challenge_intents_requested_desired_state_check;
