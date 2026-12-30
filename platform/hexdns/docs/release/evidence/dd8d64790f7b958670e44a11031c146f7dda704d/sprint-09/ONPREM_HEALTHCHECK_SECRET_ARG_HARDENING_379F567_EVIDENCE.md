---
title: On-prem PowerDNS health-check secret argument hardening
status: active
scope: Keep the PowerDNS API key out of the health-check curl child-process argv
owner_role: Security Engineer
source_commit: 379f567
---

# On-prem PowerDNS health-check secret argument hardening

## Implemented

`deploy/onprem/scripts/health-check.sh` now builds the PowerDNS probe command
without the API key in its argument vector. The key is emitted only on the
probe process stdin as a curl header file (`--header @-`), while the existing
HTTPS CA and optional client-certificate/key validation remains in the command
arguments. This keeps the key out of process listings and captured child argv
without changing the live probe result or placeholder-key skip behavior.

## Evidence

- Expected-red static coverage failed before the implementation because the
  script contained `-H "X-API-Key: $HEXDNS_POWERDNS_API_KEY"` in the curl command
  array.
- Green coverage:
  `python3 -m unittest scripts.quality.tests.test_validators.OnPremDataPlaneHardeningTests.test_onprem_health_check_does_not_pass_powerdns_key_to_curl_argv`
  passed.
- `python3 scripts/quality/tests/test_onprem_health_check.py`,
  `sh -n deploy/onprem/scripts/health-check.sh`, and `git diff --check` passed.
- A fake-curl PowerDNS probe fixture passed: the captured argv contained the
  URL and `--header @-` but not `fixture-powerdns-key`, while stdin contained
  `X-API-Key: fixture-powerdns-key`.

## Boundary

This is process-argument exposure hardening for the on-prem health-check
helper. It does not claim production PKI issuance, certificate
renewal/revocation, PowerDNS writer fencing, or the broader T0470
secret-delivery task. Manager, PowerDNS, and SecureCommKit / HexShield
certificate lifecycle ownership is unchanged.
