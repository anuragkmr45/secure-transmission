---
title: On-prem registration secret argument hardening
status: active
scope: Keep bootstrap credentials, request bodies, and bearer headers out of child-process argv
owner_role: Security Engineer
source_commit: 8a89110
---

# On-prem registration secret argument hardening

## Implemented

`deploy/onprem/scripts/register-domain.sh` now writes JSON request bodies to a
mode-0600 temporary file and passes only `--data-binary @<file>` to `curl`. The
bootstrap and login JSON documents are produced by a Node process reading
NUL-delimited stdin, so the admin password is not a Node command-line argument.
After login, the bearer header is written to a mode-0600 temporary file and
passed to curl with `-H @<file>`. All temporary files are removed by the exit
trap.

## Evidence

- Expected-red static coverage failed before the implementation because the
  script contained `--data "$body"`, a bearer header argument, and password
  arguments to Node.
- Green coverage:
  `python3 scripts/quality/tests/test_validators.py OnPremDataPlaneHardeningTests`
  passed `2/2`.
- `sh -n deploy/onprem/scripts/register-domain.sh` passed.
- A fake-curl end-to-end bootstrap/login/zone/provider/apply fixture passed and
  confirmed that neither `fixture-password` nor `bearer-fixture` appeared in
  the captured curl argv.
- Full `make quality-self-test` passed `137/137`.

## Boundary

This is process-argument exposure hardening for the on-prem registration helper.
It does not claim production PKI issuance, certificate renewal/revocation, or
the broader T0470 secret-delivery task. Manager, PowerDNS, and SecureCommKit /
HexShield certificate lifecycle ownership is unchanged.
