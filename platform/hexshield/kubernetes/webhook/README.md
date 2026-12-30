# HexDNS DNS01 Webhook Skeleton

S13 records the webhook contract and rendered Kubernetes resources only. No live
webhook process is implemented in this directory yet.

The future webhook must:

- accept cert-manager DNS01 `Present` and `CleanUp` calls
- call only the HexDNS Manager API
- use dns01-only scopes
- send idempotency keys for mutations
- treat `propagated=false` as failed propagation
- redact raw DNS-01 TXT values, tokens, Authorization headers, passwords, and
  private-key material from logs, errors, responses, Kubernetes Events, and
  evidence
- avoid direct PowerDNS access, direct HexDNS PostgreSQL access, and zone-file
  writes

The S13 renderer in `internal/render/kubernetes.js` emits the design manifests
and a ConfigMap that records the Manager API path and required scopes.
