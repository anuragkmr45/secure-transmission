# Frontend quality evidence at `c2f6f10`

## Scope

The authorized `make frontend-quality-image` and `make frontend-quality-all`
runs were executed against the committed ACME/DNSSEC provider-fence slice.
This is bounded same-daemon `linux/arm64` contract evidence; it is not clean-
target ARM64 qualification or broad production UAT.

## Verified from the retained run

- Run: `t0395-c2f6f10d-70020`
- Source commit recorded by the runner: `c2f6f10ddef9b52c94ca672b3ffc441a597e0769`
- Source fingerprint: `06a1f66fb646367b41310f4fa9121fecffcca2f44a23ad931ae6f0d5867fc146`
- Product version: `0.22.0-rc3`
- Platform: `linux/arm64`
- BFF/PostgreSQL custody: `16/16`
- BFF/OIDC/TLS checks: `108/108`
- Browser/API/mock contracts: `146/146`, with zero skipped, flaky, or unexpected tests
- Lint: 196 files, 0 errors, 16 baseline warnings
- Client/SSR builds, artifact scans, browser-secret scans, source stability,
  version parity, and exact cleanup: passed

Retained JSON evidence:

```text
.hexdns-airgap-work/frontend-quality-evidence/t0395-c2f6f10d-70020.json
SHA-256: 3f45e6c39d350996b8a5ef24681c8e3f24685619a05e86c4573c409ae9b4c536
```

Retained image digests:

```text
quality:   sha256:2de0cbaf5f09adb7aa18294dc08afda212330811ba430d9399582c574dc50660
manager:   sha256:e57d1d17e7544eedd580dade5f7648c8678b6b896d515aedd74209f716c4a5c9
postgres:  sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777
```

## Commands

```text
make frontend-quality-image
make frontend-quality-all
```

Both commands exited successfully. The browser suite included the BFF
security contracts and the API/mock authorization and mutation suites. The
run observed the existing non-failing Vite bundle-size/code-splitting notes;
these are warnings, not test failures.

## Not proven

This run does not prove production IdP/MFA, multi-replica BFF session
continuity, production PKI or CA rollover, SecureCommKit/HexShield workload
certificate issuance/renewal/revocation, Agent-only PowerDNS publication,
independent egress, broad Dockerized UAT, clean-target `HDNS-T0398`, signed
release provenance, or GA readiness.
