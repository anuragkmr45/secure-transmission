# Manager Agent Certificate Active-Renewal Evidence

Date: 2026-07-26
Source commit: 9ae7ebb5639fc02ee2f015f8e283b8ee7c563e31
Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

When Manager requires Agent client certificates, an overlapped previous Agent
certificate can still authenticate for bounded continuity, but it can no longer
renew node identity material. Certificate renewal now requires the presented TLS
peer fingerprint to match the node's current active certificate fingerprint.

This prevents a retired overlap identity from minting a fresh active
certificate during the overlap window.

## Evidence

- `services/manager-api/internal/api/node.go` now rejects
  `POST /api/v1/agent/certificates/renew` with
  `NODE_CERTIFICATE_CURRENT_IDENTITY_REQUIRED` when the authenticated TLS peer
  is absent or does not match the current active node certificate.
- `services/manager-api/internal/api/node_certificate_security_test.go` proves
  the previous certificate remains valid for heartbeat continuity after
  renewal, but cannot call certificate renewal again or rewrite the active
  fingerprint.

## Reviewed Hashes

- `services/manager-api/internal/api/node.go`:
  `c4ba03f947a01823df34e3de197d6998191ad0c3891003b7112d01ff1a93427c`
- `services/manager-api/internal/api/node_certificate_security_test.go`:
  `941158f2c3ce59ceab8eb5ea5f0ef9647288067d4f40be59b021ed7941796f1e`

## Verification

Executed in this worktree:

```bash
docker run --rm -v /Users/anuragkumar/Desktop/hexdns/services/manager-api:/workspace -w /workspace golang:1.22-alpine go test ./internal/api -run 'TestNodeCertificate(EnrollmentAndRenewalBindCSRToNodeHostname|OverlapRevocationRequiresHumanAndRetiresOnlyPreviousIdentity|OverlapRevocationRejectsMalformedFingerprintAliases)|TestBearerHeartbeatCannotClaimNodeCertificateFingerprint' -count=1 -v
make test-manager
make fmt-check
make docs-check
make contract-check-strict
make tracker-check
make secret-scan
python3 scripts/quality/update_active_execution_index.py
git diff --check
```

## Limits

This is bounded Manager API source and test evidence only. It does not prove
live production mTLS reconnect, response-loss recovery after a renewed
certificate is committed but not received, CA rollover, production revocation
distribution, workload-certificate lifecycle, multi-replica continuity,
independent QA/UAT, release, or GA. `HDNS-B0013` remains In Progress.
