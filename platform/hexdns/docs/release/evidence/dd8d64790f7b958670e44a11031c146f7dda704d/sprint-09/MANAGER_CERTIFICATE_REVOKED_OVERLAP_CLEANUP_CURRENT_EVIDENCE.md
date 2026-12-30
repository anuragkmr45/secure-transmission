# Manager Certificate Revoked-Overlap Cleanup Evidence

Date: 2026-07-26
Source commit: 6e20a998efb48e4741bc08a89d86d09e9e188e71
Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

SeedStore certificate renewal cleanup now removes revoked same-node certificate
overlap rows instead of retaining them. Other-node overlap rows are still left
untouched, and live non-revoked same-node overlap rows remain available for the
bounded continuity window.

## Evidence

- `services/manager-api/internal/store/node_seed.go` now retains a same-node
  overlap row during certificate renewal only when it is non-revoked and still
  within its validity window.
- `services/manager-api/internal/store/node_certificate_overlap_test.go` now
  covers expired same-node cleanup, revoked same-node cleanup, other-node
  preservation, existing live overlap preservation, and retention of the
  formerly active fingerprint after renewal.

## Reviewed Hashes

- `services/manager-api/internal/store/node_seed.go`:
  `73484c37d07c0bb4295a24c138aeef87054c336a3ce12d5f4ea163a329e56707`
- `services/manager-api/internal/store/node_certificate_overlap_test.go`:
  `35bd11b96067adb4c38901b20b0ab305c32e5837995e3e7e87a719a24e61dd6a`

## Verification

Executed in this worktree:

```bash
docker run --rm -v /Users/anuragkumar/Desktop/hexdns/services/manager-api:/workspace -w /workspace golang:1.22-alpine go test ./internal/store -run 'TestSeedCertificateOverlap(CleanupRunsDuringRenewal|CleanupPurgesOnlyExpiredRows|CanBeRevokedWithoutChangingActiveIdentity|RejectsMalformedFingerprint)' -count=1 -v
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

This is bounded SeedStore metadata cleanup evidence only. PostgreSQL renewal
cleanup already uses the database overlap table path; this does not prove live
production mTLS reconnect, response-loss recovery after committed renewal, CA
rollover, production revocation distribution, workload-certificate lifecycle,
multi-replica continuity, independent QA/UAT, release, or GA. `HDNS-B0013`
remains In Progress.
