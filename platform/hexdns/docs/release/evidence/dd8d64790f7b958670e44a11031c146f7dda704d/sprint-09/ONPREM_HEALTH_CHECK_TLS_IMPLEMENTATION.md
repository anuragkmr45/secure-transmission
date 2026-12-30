---
title: On-prem health-check TLS validation
status: Review
owner: Security Engineer
---

# On-prem health-check TLS validation

## Scope

The on-prem health probe is an operator diagnostic. It does not issue or
rotate certificates. The approved trust plane (site PKI, SecureCommKit, or
HexShield) still stages the certificate and CA files; this script verifies that
the running endpoints can be reached with those files.

## Implementation

- Manager probes require a CA file for HTTPS, optionally present a complete
  client certificate/key pair, and reject unsupported schemes.
- The console probe uses `HEXDNS_CONSOLE_CA_FILE` or the mounted console
  `ca.crt`; it no longer bypasses certificate verification.
- PowerDNS probes honor `HEXDNS_POWERDNS_API_URL`, require a CA for HTTPS, and
  pass the configured client pair when mTLS is enabled.
- Empty and placeholder PowerDNS API keys produce an explicit warning and a
  skipped probe instead of sending placeholder material.
- Curl options are assembled as positional arguments, so certificate paths and
  host overrides are not reparsed as shell text.

Evidence:

- `deploy/onprem/scripts/health-check.sh`: `curl_manager`, `curl_powerdns`, and
  `curl_console` enforce CA validation and optional mTLS.
- `deploy/onprem/.env.example`: `HEXDNS_CONSOLE_CA_FILE` documents the
  host-side trust input.
- `scripts/quality/tests/test_onprem_health_check.py`: shell syntax and
  no-insecure-bypass contract test.
- `deploy/onprem/README.md`: operator behavior and certificate-validating probe
  guidance.

## Verification

```text
python3 scripts/quality/tests/test_onprem_health_check.py
git diff --check
```

Both checks pass for this candidate. A live on-prem endpoint run remains an
operational/UAT activity and is not claimed by this evidence.
