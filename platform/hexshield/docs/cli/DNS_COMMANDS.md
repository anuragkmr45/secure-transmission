# DNS CLI Commands

S7 adds `hexshield dns` commands for HexDNS DNS-01 lab and verification workflows.

## Supported Commands

```sh
hexshield dns capabilities --provider hexdns --config hexshield.yaml --json
hexshield dns present --provider hexdns --config hexshield.yaml --zone prod.infra.local --fqdn api.prod.infra.local --challenge-fqdn _acme-challenge.api.prod.infra.local --value-file /run/hexshield/dns01-value --ttl 60 --json
hexshield dns check --provider hexdns --config hexshield.yaml --zone prod.infra.local --challenge-fqdn _acme-challenge.api.prod.infra.local --value-file /run/hexshield/dns01-value --timeout-seconds 120 --json
hexshield dns cleanup --provider hexdns --config hexshield.yaml --zone prod.infra.local --challenge-fqdn _acme-challenge.api.prod.infra.local --value-file /run/hexshield/dns01-value --json
hexshield dns cleanup-stale --provider hexdns --config hexshield.yaml --zone prod.infra.local --older-than-seconds 3600 --json
```

All commands return JSON. `dns check` exits with status `3` when HexDNS reports `propagated=false`.

## Security Rules

- Use `--value-file` for DNS-01 TXT values.
- Do not pass raw DNS-01 TXT values on the command line.
- Raw DNS-01 TXT values are not printed in stdout or stderr.
- Service account tokens are loaded from HexShield config and are not printed.
- HexDNS integration goes through the Manager API only.
- Production Manager API URLs must pass HexShield HTTPS/mTLS policy validation.
- `--mock-response-file` is only for lab/offline verification and does not contact HexDNS.

## Lab Verification

The `--mock-response-file` option accepts a JSON response body for offline tests:

```json
{
  "provider": "hexdns",
  "scopes": ["dns01:read", "dns01:present", "dns01:cleanup", "dns01:check", "dns01:zone:prod.infra.local"],
  "supported_operations": ["capabilities", "present", "check", "cleanup", "cleanup-stale"],
  "record_types": ["TXT"],
  "ttl_range": {
    "min": 30,
    "max": 300,
    "default": 60
  },
  "supports_cleanup_stale": true
}
```

Do not use mock response files as proof of live DNS propagation or production readiness. Live HexDNS and step-ca E2E remains QA/e2e evidence.
