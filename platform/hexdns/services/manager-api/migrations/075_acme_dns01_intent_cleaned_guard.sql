-- Cleaned ACME DNS-01 intents require independent cleanup observation after
-- the fenced Agent cleanup delivery completed.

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
        AND cleanup_generation IS NULL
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
        AND cleanup_generation IS NULL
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
        AND cleanup_generation IS NULL
        AND failure_code IS NULL
      )
    )
    AND (
      status <> 'observed'
      OR (
        desired_generation IS NOT NULL
        AND desired_generation > 0
        AND delivery_id IS NOT NULL
        AND btrim(delivery_id) = delivery_id
        AND char_length(delivery_id) BETWEEN 1 AND 128
        AND delivery_id !~ '[[:cntrl:]]'
        AND agent_acknowledged_at IS NOT NULL
        AND observation_pending_at IS NOT NULL
        AND observed_at IS NOT NULL
        AND cleanup_requested_at IS NULL
        AND cleanup_generation IS NULL
        AND failure_code IS NULL
      )
    )
    AND (
      status <> 'cleanup_requested'
      OR (
        desired_generation IS NOT NULL
        AND desired_generation > 0
        AND delivery_id IS NOT NULL
        AND btrim(delivery_id) = delivery_id
        AND char_length(delivery_id) BETWEEN 1 AND 128
        AND delivery_id !~ '[[:cntrl:]]'
        AND agent_acknowledged_at IS NOT NULL
        AND observation_pending_at IS NOT NULL
        AND observed_at IS NOT NULL
        AND cleanup_requested_at IS NOT NULL
        AND cleanup_generation IS NULL
        AND cleanup_delivered_at IS NULL
        AND cleaned_at IS NULL
        AND failure_code IS NULL
      )
    )
    AND (
      status <> 'cleanup_desired'
      OR (
        desired_generation IS NOT NULL
        AND desired_generation > 0
        AND delivery_id IS NOT NULL
        AND btrim(delivery_id) = delivery_id
        AND char_length(delivery_id) BETWEEN 1 AND 128
        AND delivery_id !~ '[[:cntrl:]]'
        AND agent_acknowledged_at IS NOT NULL
        AND observation_pending_at IS NOT NULL
        AND observed_at IS NOT NULL
        AND cleanup_requested_at IS NOT NULL
        AND cleanup_generation IS NOT NULL
        AND cleanup_generation > 0
        AND cleanup_delivered_at IS NULL
        AND cleaned_at IS NULL
        AND failure_code IS NULL
      )
    )
    AND (
      status <> 'cleanup_delivered'
      OR (
        desired_generation IS NOT NULL
        AND desired_generation > 0
        AND delivery_id IS NOT NULL
        AND btrim(delivery_id) = delivery_id
        AND char_length(delivery_id) BETWEEN 1 AND 128
        AND delivery_id !~ '[[:cntrl:]]'
        AND agent_acknowledged_at IS NOT NULL
        AND observation_pending_at IS NOT NULL
        AND observed_at IS NOT NULL
        AND cleanup_requested_at IS NOT NULL
        AND cleanup_generation IS NOT NULL
        AND cleanup_generation > 0
        AND cleanup_delivered_at IS NOT NULL
        AND cleaned_at IS NULL
        AND failure_code IS NULL
      )
    )
    AND (
      status <> 'cleaned'
      OR (
        desired_generation IS NOT NULL
        AND desired_generation > 0
        AND delivery_id IS NOT NULL
        AND btrim(delivery_id) = delivery_id
        AND char_length(delivery_id) BETWEEN 1 AND 128
        AND delivery_id !~ '[[:cntrl:]]'
        AND agent_acknowledged_at IS NOT NULL
        AND observation_pending_at IS NOT NULL
        AND observed_at IS NOT NULL
        AND cleanup_requested_at IS NOT NULL
        AND cleanup_generation IS NOT NULL
        AND cleanup_generation > 0
        AND cleanup_delivered_at IS NOT NULL
        AND cleaned_at IS NOT NULL
        AND failure_code IS NULL
      )
    )
  ) NOT VALID;

ALTER TABLE acme_dns01_challenge_intents
  VALIDATE CONSTRAINT acme_dns01_challenge_intents_requested_desired_state_check;
