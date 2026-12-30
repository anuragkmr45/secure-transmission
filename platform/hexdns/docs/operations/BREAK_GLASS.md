# Break-Glass Access

Break-glass access is a local emergency foundation for future production operations.

Defaults:

- `HEXDNS_BREAK_GLASS_ENABLED=false`
- `HEXDNS_BREAK_GLASS_REQUIRE_LOCAL=true`
- `HEXDNS_BREAK_GLASS_TTL_MINUTES=30`

When disabled, activation returns a clear denial and writes an audit event. When enabled, activation is time-limited and visible in ops status, metrics, alerts, and compliance summaries.

## APIs

- `GET /api/v1/security/break-glass/status`
- `POST /api/v1/security/break-glass/activate`
- `POST /api/v1/security/break-glass/deactivate`

Activation and deactivation are human-principal operations. API tokens with `security:write` are denied before break-glass state changes.

Known limitation: final dual-control, incident ticket, and post-use review ceremonies are not implemented.
