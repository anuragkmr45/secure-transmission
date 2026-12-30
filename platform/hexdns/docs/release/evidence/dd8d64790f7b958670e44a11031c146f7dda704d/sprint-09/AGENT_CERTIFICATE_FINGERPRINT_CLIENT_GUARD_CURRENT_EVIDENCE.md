# Agent Certificate Fingerprint Client Guard Current Evidence

Date: 2026-07-30

Source commit: `244e2c1edd06de62a0b445df45835ed05661656d`

Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Scope

This bounded HDNS-B0013/S005 slice hardens the reusable Agent certificate-renewal client boundary for Manager-supplied certificate metadata.

`Client.RenewCertificate` now rejects malformed Manager `certificateFingerprint` values before returning success. The accepted fingerprint shape is an exact uppercase SHA-256 hex digest: 64 bytes, canonical UTF-8, no padding, no control characters, and only `0-9A-F`.

This does not parse or prove the certificate chain at the reusable client boundary; the command renewal path still parses the returned certificate and verifies that Manager metadata matches the certificate before persistence. This evidence does not prove production Agent mTLS reconnect, external signing-key custody or rotation, CA rollover, rollback-resistant multi-replica Agent state, production PowerDNS/VIP behavior, independent DNS observation, clean-target HDNS-T0398, UAT, release, or GA.

## Reviewed Source Hashes

- `services/agent/internal/enrollment/enrollment.go` sha256 `27c23515711e0cc3cc13c4537ccc9aef163ac2eba9e227258503af64f8a5a99e`
- `services/agent/internal/enrollment/enrollment_test.go` sha256 `173296bd2cd62704a2e797303cb01104787b8183849db8265c51b681b2ef694a`

## Verification

Expected-red focused Dockerized client regression failed before implementation because malformed Manager fingerprints returned nil error:

```text
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^TestRenewCertificateRejectsMalformedManagerFingerprint$' -count=1 -v
```

Focused Dockerized renewal tests passed after implementation:

```text
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^(TestRenewCertificateRejectsMalformedManagerFingerprint|TestRenewCertificateRequiresCompleteManagerMetadata)$' -count=1 -v
```

Adjacent Dockerized package and Agent subsystem gates passed:

```text
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -count=1
make test-agent
```

Source gates before evidence sync passed:

```text
make fmt-check
make tracker-check
make secret-scan
git diff --check
```

`make docs-check` before this evidence sync failed only because the reviewed material hashes for the two touched Agent enrollment files changed.

## Cleanup

Post-source cleanup audit found no generated Python cache, coverage output, `.DS_Store`, Go test binaries, or project-scoped HexDNS Docker containers, volumes, or networks.
