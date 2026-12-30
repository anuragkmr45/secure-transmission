---
title: Manager PKI dev auto-create preflight evidence
status: Review
owner: Security Engineer
---

# Manager PKI Dev Auto-Create Preflight Evidence

## Scope

This bounded HDNS-B0013/HDNS-S005 slice hardens Manager PKI initialization so
PKI mode and CA material paths are validated before dev-local CA auto-create can
write certificate or key files.

Before the fix, `pki.New` trimmed `Mode` before deciding whether PKI was
enabled. A padded `dev-local-ca` mode was accepted and generated CA material.
The dev auto-create path also ran before PKI material paths were canonicalized,
so a padded certificate path wrote a padded CA file and key before the later
read path rejected the malformed value.

This is source-test evidence only. It does not prove production CA custody,
certificate revocation distribution, CA rollover ceremony, workload
certificate lifecycle ownership, live Agent mTLS reconnect, clean-target
frontend qualification, independent UAT, release, or GA.

## Source

- Source commit:
  `a0fff83d053dc39bf875b5ec191484c6b2eaf85e`
- Changed files:
  - `services/manager-api/internal/pki/pki.go`
    SHA-256 `c980122f0b69ecd208abaccea90dd32e407203ae8349d2f5fb9c1b9d0ccb14e4`
  - `services/manager-api/internal/pki/pki_test.go`
    SHA-256 `188922a76d36a8ac4af9485822ffce3ca473379f22106d21affbf8e9b3d5c7c8`

## Expected-Red

Before implementation, the Dockerized PKI regressions failed:

```text
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/pki -run 'TestNewRejects(NonExactPKIModeBeforeAutoCreate|NonCanonicalDevAutoCreatePathsBeforeWrite)' -count=1 -v
```

Observed failures:

- `New` accepted a non-exact padded PKI mode and generated dev CA material.
- `New` wrote a padded CA certificate path before canonical path validation.

## Verification

After implementation, verification passed:

```text
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/manager-api/internal/pki/pki.go services/manager-api/internal/pki/pki_test.go
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/pki -run 'Test(DevCAIsCreatedOnlyWhenEnabledAndSignsCSR|NewRejects(NonExactPKIModeBeforeAutoCreate|NonCanonicalDevAutoCreatePathsBeforeWrite|DevAutoCreateSymlinkedParentBeforeWrite|UnsafePKIMaterialFiles|InvalidSigningCA)|SignCSRForIdentityRejectsCallerSelectedSubjectAndSAN)' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/pki -count=1 -v
make test-manager
make fmt-check
make secret-scan
git diff --check
python3 scripts/quality/validate_tracker.py
python3 scripts/quality/update_active_execution_index.py --validate-only
make contract-check-strict
```

Cleanup audit before the source commit found no generated Python cache,
coverage, air-gap work/bundle directories, lab directories, or project-scoped
HexDNS/lab Docker containers, volumes or networks.
