# Manager Signing Key Ownership Custody Evidence

Date: 2026-07-26
Source commit: bc243eb35129832f5a7468b899a8fd4eb7504d67
Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

Manager desired-state signing key startup custody now requires private and public signing key files to be owned by the Manager process user. Signing key ancestor directories are rejected when group/world-writable without the sticky bit.

## Evidence

- `services/manager-api/internal/signing/signing.go` now requires ownership by the current effective user for both the private signing key and public signing key bundle, in addition to the existing regular-file, size, permission, no-follow descriptor read, PEM, active-key, and overlap-bundle checks.
- `services/manager-api/internal/signing/signing.go` now rejects group/world-writable non-sticky ancestor directories before loading signing keys.
- `services/manager-api/internal/signing/signing_test.go` covers wrong-owner private/public key rejection, writable-ancestor rejection, and preserves the existing symlink/no-follow and overlap-bundle regression coverage.

## Reviewed Hashes

- `services/manager-api/internal/signing/signing.go`: `8436d3777e7310f993e748d63b812ac778599b5ce5b68145054531f8518d94fe`
- `services/manager-api/internal/signing/signing_test.go`: `6271abf7ab4bf35f7cbb51527387af164114880169a4575fcac4e6e58a6f0390`

## Verification

- `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/signing -run 'TestNewRejectsUnsafeSigningKeyFiles|TestNewRejectsSigningKeyBelowWritableAncestor|TestReadSigningKeyFileNoFollowRejectsSymlinks|TestSignerSelectsActivePublicKeyFromOverlapBundle' -count=1 -v` passed.
- `make test-manager` passed.
- `make fmt-check` passed.
- `make secret-scan` passed.
- `make docs-check` passed.
- `make tracker-check` passed with the full validator suite, 189/189 tests.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only` passed.
- `git diff --check` passed.

## Limits

This is bounded local Manager signing-key custody hardening only. It does not prove external secret-store custody, production signing-key ceremony or rotation, live production mTLS/reconnect, CA rollover, independent QA/UAT, release, or GA. `HDNS-B0013` remains In Progress.
