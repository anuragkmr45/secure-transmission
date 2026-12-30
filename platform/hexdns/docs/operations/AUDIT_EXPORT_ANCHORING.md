# Audit Export and Anchoring

Slice 19 extends audit integrity with local export and anchoring.

## APIs

- `GET /api/v1/audit/export` returns a redacted JSON envelope with events and integrity status.
- `POST /api/v1/audit/export` returns redacted JSONL and a SHA-256 export hash.
- `POST /api/v1/audit/anchor` writes a local anchor file with the current export hash.
- `GET /api/v1/audit/anchors` lists local anchors.

All endpoints require `audit:read`. Mutating export/anchor endpoints require an idempotency key and write audit events.

## Local Anchor Directory

```text
HEXDNS_AUDIT_ANCHOR_DIR=./.hexdns-audit-anchors
```

In lab, Manager writes anchors under `/tmp/hexdns-audit-anchors`.

## Evidence Model

The local anchor records:

- export hash
- hash algorithm
- local file location
- anchor time
- verified and legacy audit event counts

## Limitations

Local file anchoring is not WORM storage. Offline notarization, removable media custody, long-term retention, and third-party attestation remain future decisions.
