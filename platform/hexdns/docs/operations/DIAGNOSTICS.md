# Diagnostics

Manager diagnostics are available through `GET /api/v1/ops/diagnostics` with `diagnostics:read`.

Agent diagnostics:

```bash
hexdns-agent diagnostics --config agent.json
hexdns-agent config-dump --config agent.json --redacted
```

Diagnostics are sanitized by default. Passwords, bearer tokens, API keys, private-key material, enrollment tokens, node credentials, and DB passwords must not appear in diagnostics or support bundles.

Slice 13 service-health diagnostics are recorded through:

- `POST /api/v1/agent/config-apply-result`
- `POST /api/v1/agent/service-health`
- `GET /api/v1/nodes/{id}/health`
- `GET /api/v1/nodes/{id}/config-applies`

Config apply results include validation status, service reload/status details, DNS probe status, health-gate status, and rollback status. Detailed command output is redacted before being reported.

Slice 14 topology diagnostics add site health, authoritative cluster health, resolver and edge pool health, zone replication policy/status, failover event summaries, and redacted TSIG key metadata.

Slice 15 replication diagnostics include source and target SOA serials, serial-match state, transfer mode, TSIG-required/validated flags, and safe error messages from replication checks.

Slice 16 diagnostics add TSIG custody/encryption status, replication SLO status/history, and IXFR proven or documented-not-proven status. HA installer/upgrade/rollback planning remains dry-run only.

Slice 17 diagnostics and support bundles include deployment plan summaries, validation findings, HA acceptance status, runbook check summaries, and blocked topology apply reasons. Generated deployment plans must not contain raw TSIG secrets or credentials.

Raw TSIG secrets are not returned through diagnostics or support bundles.

## Desired-state dead-letter operations

The Manager exposes an API-only bounded quarantine workflow; the console does not yet provide this operation.

1. List one node's quarantined tasks with a credential that has `nodes:read`:

   ```bash
   curl -fsS \
     -H "Authorization: Bearer $MANAGER_TOKEN" \
     "$MANAGER_URL/api/v1/nodes/$NODE_ID/desired-state-deliveries?status=dead_letter"
   ```

   The response contains delivery/generation/status/attempt/timestamps and a safe error code. It never contains a claim token or claim-token hash.

2. Before any retry, inspect node health, config-apply history, Agent-local diagnostics and available DNS/provider evidence. The Manager does not independently prove whether the missing worker activated configuration. Do not interpret `dead_letter` as proof of no side effect.

3. With `nodes:desired_state`, choose exactly one explicit action:

   ```bash
   curl -fsS -X POST \
     -H "Authorization: Bearer $MANAGER_TOKEN" \
     -H "Content-Type: application/json" \
     -H "Idempotency-Key: $UNIQUE_OPERATION_KEY" \
     "$MANAGER_URL/api/v1/nodes/$NODE_ID/desired-state-deliveries/$TASK_ID/disposition" \
     --data '{"action":"retry","reason":"operator confirmed no effective activation"}'
   ```

   `retry` resets the bounded attempt counter and returns the same task to `pending`. Use it only when external diagnosis makes another attempt safe. `supersede` terminally skips the quarantined task without replay; replace `retry` with `supersede` and provide the actual reason.

4. Re-list tasks and review `node.desired_state.delivery.dispositioned` in audit history. A second operation against a task that is no longer dead-lettered returns `409` without mutation.

Do not reproduce the lab smoke's direct PostgreSQL quarantine setup in a real environment. That update exists only to reach the constrained test state without waiting through five lease expirations. Production task transitions must use the Agent claim/result path and the authorized Manager disposition API.
