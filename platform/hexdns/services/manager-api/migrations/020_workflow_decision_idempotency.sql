-- Fail-closed approval/rejection idempotency before the later retained-response
-- replay ledger is introduced. Keys are scoped to the authenticated principal,
-- and reservation is committed atomically with the workflow decision.

CREATE TABLE IF NOT EXISTS workflow_decision_keys (
  actor_principal_id text NOT NULL,
  idempotency_key text NOT NULL,
  change_request_id uuid NOT NULL REFERENCES change_requests(id) ON DELETE CASCADE,
  decision text NOT NULL CHECK (decision IN ('approved', 'rejected')),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (actor_principal_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS workflow_decision_keys_change_request_id_idx
  ON workflow_decision_keys(change_request_id);

-- Preserve historical approvals without rewriting or deleting them. If an old
-- installation already accepted a duplicate principal/key pair, retain its
-- earliest decision as the reservation that blocks every future reuse.
WITH historical_decisions AS (
  SELECT
    COALESCE(NULLIF(actor_principal_id, ''), NULLIF(actor_id, '')) AS actor_principal_id,
    idempotency_key,
    change_request_id,
    COALESCE(decision, action) AS decision,
    created_at,
    id
  FROM change_approvals
  WHERE NULLIF(idempotency_key, '') IS NOT NULL
    AND COALESCE(NULLIF(actor_principal_id, ''), NULLIF(actor_id, '')) IS NOT NULL
    AND COALESCE(decision, action) IN ('approved', 'rejected')
)
INSERT INTO workflow_decision_keys (
  actor_principal_id, idempotency_key, change_request_id, decision, created_at
)
SELECT DISTINCT ON (actor_principal_id, idempotency_key)
  actor_principal_id, idempotency_key, change_request_id, decision, created_at
FROM historical_decisions
ORDER BY actor_principal_id, idempotency_key, created_at, id
ON CONFLICT (actor_principal_id, idempotency_key) DO NOTHING;
