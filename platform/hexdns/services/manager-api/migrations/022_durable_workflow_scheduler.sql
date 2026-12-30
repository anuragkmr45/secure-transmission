-- Durable scheduled-work dispatch. Scheduling and queue creation share the
-- Manager transaction; workers claim with expiring leases and stable execution
-- identities so a Manager restart cannot silently lose due work.

CREATE TABLE IF NOT EXISTS workflow_schedule_jobs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  change_request_id uuid NOT NULL UNIQUE REFERENCES change_requests(id) ON DELETE CASCADE,
  zone_id uuid REFERENCES zones(id) ON DELETE SET NULL,
  scheduled_for timestamptz NOT NULL,
  status text NOT NULL DEFAULT 'queued'
    CHECK (status IN ('queued', 'claimed', 'retry', 'completed', 'dead', 'cancelled')),
  execution_key text NOT NULL UNIQUE,
  available_at timestamptz NOT NULL,
  attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
  max_attempts integer NOT NULL CHECK (max_attempts >= 1 AND max_attempts <= 20),
  claimed_by text,
  claim_token uuid,
  claim_expires_at timestamptz,
  last_error_code text,
  last_error_message text,
  last_attempt_at timestamptz,
  completed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (
    (status = 'claimed' AND claimed_by IS NOT NULL AND claim_token IS NOT NULL AND claim_expires_at IS NOT NULL)
    OR
    (status <> 'claimed' AND claimed_by IS NULL AND claim_token IS NULL AND claim_expires_at IS NULL)
  )
);

-- Preserve due work created before the durable scheduler existed. The stable
-- execution key is derived from the immutable change-request identity, matching
-- the key used by new schedules.
INSERT INTO workflow_schedule_jobs (
  change_request_id,
  zone_id,
  scheduled_for,
  status,
  execution_key,
  available_at,
  attempt_count,
  max_attempts
)
SELECT
  id,
  zone_id,
  scheduled_for,
  'queued',
  'workflow-scheduler-' || id::text,
  scheduled_for,
  0,
  5
FROM change_requests
WHERE status = 'scheduled'
  AND scheduled_for IS NOT NULL
ON CONFLICT (change_request_id) DO NOTHING;

CREATE INDEX IF NOT EXISTS workflow_schedule_jobs_due_idx
  ON workflow_schedule_jobs(available_at, scheduled_for, created_at)
  WHERE status IN ('queued', 'retry');

CREATE INDEX IF NOT EXISTS workflow_schedule_jobs_expired_claim_idx
  ON workflow_schedule_jobs(claim_expires_at)
  WHERE status = 'claimed';

CREATE INDEX IF NOT EXISTS workflow_schedule_jobs_zone_order_idx
  ON workflow_schedule_jobs(zone_id, scheduled_for, created_at)
  WHERE status IN ('queued', 'claimed', 'retry');

CREATE UNIQUE INDEX IF NOT EXISTS workflow_schedule_jobs_one_zone_claim_idx
  ON workflow_schedule_jobs(zone_id)
  WHERE status = 'claimed' AND zone_id IS NOT NULL;

DROP TRIGGER IF EXISTS workflow_schedule_jobs_touch_updated_at ON workflow_schedule_jobs;
CREATE TRIGGER workflow_schedule_jobs_touch_updated_at
BEFORE UPDATE ON workflow_schedule_jobs
FOR EACH ROW EXECUTE FUNCTION touch_updated_at();
