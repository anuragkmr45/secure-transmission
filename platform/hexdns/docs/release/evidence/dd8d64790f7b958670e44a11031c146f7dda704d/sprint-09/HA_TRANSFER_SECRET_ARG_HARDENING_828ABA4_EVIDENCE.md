---
title: HA transfer PowerDNS secret argument hardening
status: active
scope: Keep the lab HA transfer helper API key out of curl child-process argv
owner_role: Security Engineer
source_commit: 828aba4
---

# HA transfer PowerDNS secret argument hardening

## Implemented

`scripts/dev/lib/lab-ha-transfer.sh` now writes the PowerDNS API key to a
mode-0600 temporary header file and passes only that file reference to curl.
JSON request bodies are also written to mode-0600 temporary files and passed
with `--data-binary @<file>`. The helper removes the temporary files after
each request, including the API wait probe, and preserves the existing return
status behavior.

## Evidence

- Expected-red static coverage failed before the implementation because the
  helper placed `LAB_HA_POWERDNS_API_KEY` directly in curl `-H` arguments.
- Green coverage:
  `python3 -m unittest scripts.quality.tests.test_validators.OnPremDataPlaneHardeningTests.test_lab_ha_transfer_does_not_pass_powerdns_key_to_curl_argv`
  passed, and `bash -n scripts/dev/lib/lab-ha-transfer.sh` passed.
- A fake-curl `lab_ha_api` fixture passed: captured curl argv contained only
  temporary file references, while the captured header file contained the
  fixture API key and the captured body file contained the JSON request.
- `make lab-up && make lab-tsig-transfer-smoke && make lab-down` passed: the
  real HA transfer populated the secondary, no-key and wrong-key AXFR exposed
  no records, and exact teardown removed all project containers and network.
- The lab emitted the known pinned `linux/amd64` Unbound image warning on the
  ARM64 host; this is not a clean-target ARM64 qualification result.
- `git diff --check` passed.

## Boundary

This is hardening for the lab HA transfer helper only. It does not claim
production PowerDNS key custody/rotation, writer fencing, transfer-key
rotation, or the broader T0470 secret-delivery task. Manager, PowerDNS, and
SecureCommKit / HexShield certificate lifecycle ownership is unchanged.
