# Agent Enrollment Certificate Metadata Client Guard Current Evidence

Date: 2026-07-30

Source commit: `1126049156513f6b3ca454c63a43c1db9a52dc91`

Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Scope

This bounded HDNS-B0013/S005 slice hardens the reusable Agent enrollment client boundary for optional Manager-supplied certificate metadata.

`Client.Enroll` now rejects optional enrollment certificate metadata when Manager supplies only a partial certificate metadata set, a malformed `certificateFingerprint`, or a non-canonical `certificateExpiresAt`. Enrollment responses with no certificate metadata remain valid for bearer-mode compatibility, while responses that include certificate material must carry complete canonical metadata before the reusable client returns success.

This does not parse the certificate chain or prove the metadata matches the leaf certificate at the reusable client boundary; the command enrollment path still parses the returned certificate and verifies metadata before persistence. This evidence does not prove production Agent mTLS reconnect, external signing-key custody or rotation, CA rollover, rollback-resistant multi-replica Agent state, production PowerDNS/VIP behavior, independent DNS observation, clean-target HDNS-T0398, UAT, release, or GA.

## Reviewed Source Hashes

- `services/agent/internal/enrollment/enrollment.go` sha256 `59bb2408243803d5319f3ca1144761cf39f4661750ca8d32b6b89f29541237a2`
- `services/agent/internal/enrollment/enrollment_test.go` sha256 `4906d4b160ebdfc671e7211bbef5e830ec46efe85f6a9bcd97afc215b747887c`

## Verification

Expected-red focused Dockerized client regression failed before implementation because partial, lowercase-fingerprint and non-canonical-expiry enrollment certificate metadata returned nil error:

```text
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^TestEnrollRejectsMalformedOptionalManagerCertificateMetadata$' -count=1 -v
```

Focused and adjacent Dockerized enrollment client tests passed after implementation:

```text
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^(TestEnrollRejectsMalformedOptionalManagerCertificateMetadata|TestEnrollRejectsMalformedManagerNodeCredential|TestEnrollRejectsMalformedManagerNodeIdentity|TestEnrollRejectsMalformedManagerCredentialPrefix|TestEnrollRejectsMalformedCredentialExpiry|TestEnrollRequiresCredentialExpiry)$' -count=1 -v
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
python3 scripts/quality/update_active_execution_index.py --validate-only
make contract-check-strict
```

`make docs-check` before this evidence sync failed only because the reviewed material hashes for the two touched Agent enrollment files changed.

## Cleanup

Post-source cleanup audit found no generated Python cache, coverage output, `.DS_Store`, Go test binaries, or project-scoped HexDNS Docker containers, volumes, or networks.
