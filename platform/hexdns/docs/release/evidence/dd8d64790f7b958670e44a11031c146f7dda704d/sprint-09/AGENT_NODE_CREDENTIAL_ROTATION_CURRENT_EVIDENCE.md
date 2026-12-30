# Agent Node Credential Rotation Current Evidence

## Scope

This evidence covers the bearer-authenticated Agent node credential rotation route, Agent client contract, Agent local-state rotation scheduler for state-owned bearer credentials, and the bounded file-custody enrollment/rotation path for an operator-provisioned node credential file. It does not accept general external secret-store plugin custody, reconnect/state-recovery after a lost rotation response beyond the bounded old-credential overlap, production mTLS lifecycle, CA rollover, production secret custody, independent UAT, release, production, or GA.

Commit: `d4740b59`

## Current Behavior

- `POST /api/v1/agent/credentials/rotate` requires the currently presented bearer node credential; mTLS-only node authentication cannot mint bearer material through this route.
- When Manager requires Agent client certificates, the rotation route accepts a request only if the presented bearer credential belongs to the same node as the authenticated client certificate.
- The route rejects request bodies and query parameters before credential mutation.
- Manager generates a replacement node bearer credential, stores only its hash and prefix, returns the raw replacement once, and sets the replacement expiry from `HEXDNS_NODE_CREDENTIAL_TTL_HOURS`.
- Manager shortens the credential used to authenticate the rotation request to `HEXDNS_NODE_CREDENTIAL_ROTATION_OVERLAP_MINUTES` or its existing earlier expiry, so a lost response has a bounded recovery window without leaving the old credential indefinitely valid.
- The Agent enrollment client includes a bodyless `RotateCredential` call that sends only the bearer authorization header and requires a returned replacement credential, prefix, replacement expiry, and previous-credential overlap expiry before callers can persist the replacement.
- The Agent rejects rotation responses before local persistence when the replacement credential equals the active credential, or when the replacement expiry does not outlive the previous-credential overlap expiry.
- Agent enrollment persists Manager-issued `credentialExpiresAt` metadata in `state.json`.
- The supervised Agent run loop checks local metadata immediately and on a bounded interval controlled by `HEXDNS_AGENT_NODE_CREDENTIAL_ROTATION_INTERVAL_SECONDS`, rotates inside `HEXDNS_AGENT_NODE_CREDENTIAL_ROTATION_WINDOW_SECONDS`, and atomically persists the replacement prefix and expiry.
- Without file custody, the Agent stores the enrolled or replacement credential, prefix and expiry in `state.json` as before.
- With `HEXDNS_AGENT_NODE_CREDENTIAL_FILE` or `nodeCredentialFile`, initial enrollment validates the protected file destination before Manager contact, atomically writes the returned credential to the credential file, and stores only non-secret prefix/expiry metadata in `state.json`.
- With the same file-custody setting during rotation, the Agent reads only a regular, non-symlink, owner-only mode-0600 credential file from a protected real parent directory, opens the credential with `O_NOFOLLOW`, accepts a single terminal newline, rejects unsafe or malformed files before Manager contact, atomically replaces the file with the returned credential, fsyncs the protected parent directory, and stores only non-secret prefix/expiry metadata in `state.json`.
- `hexdns-agent credential-rotate` uses the same validation and state persistence path for an explicit operator-triggered rotation.
- Literal `HEXDNS_AGENT_NODE_CREDENTIAL` config/env overrides are treated as operator-supplied external secret custody, are mutually exclusive with file custody, and are not rotated automatically.

## Verification

- `docker run --rm -v "$PWD":/work -w /work golang:1.22-alpine sh -c 'gofmt -w services/manager-api/internal/config/config.go services/manager-api/internal/config/network_readiness_test.go services/manager-api/internal/api/server.go services/manager-api/internal/api/node.go services/manager-api/internal/api/server_test.go services/manager-api/internal/store/store.go services/manager-api/internal/store/node_seed.go services/manager-api/internal/store/node_postgres.go services/manager-api/cmd/hexdns-manager/main.go services/agent/internal/enrollment/enrollment.go services/agent/internal/enrollment/enrollment_test.go && cd services/manager-api && go test ./internal/config ./internal/store ./internal/api ./cmd/hexdns-manager -run "Test(LoadBoundsNodeCredentialTTL|LoadBoundsNodeCredentialRotationOverlap|AgentNodeCredentialRotationCreatesReplacementWithOverlap|AgentNodeCredentialRotationRejectsQueryAndBodyBeforeMutation|NodeEnrollmentAppliesConfiguredCredentialExpiry|ExpiredNodeCredentialCannotAuthenticateAgentEndpoint|NodeCredentialDesiredStateHeartbeatAndDisable)" -count=1 -v && cd ../agent && go test ./internal/enrollment -run "Test(RotateCredentialUsesBodylessBearerContract|ClientRejectsMalformedNodeCredentialBeforeRequest)" -count=1 -v'`
- `docker run --rm -v "$PWD":/work -w /work golang:1.22-alpine sh -c 'gofmt -w services/manager-api/internal/api/node.go services/manager-api/internal/api/server_test.go && cd services/manager-api && go test ./internal/api -run "TestAgentNodeCredentialRotation(AcceptsMatchingBearerWhenMTLSRequired|CreatesReplacementWithOverlap|RejectsQueryAndBodyBeforeMutation)" -count=1 -v'`
- `docker run --rm -v "$PWD":/work -w /work golang:1.22-alpine sh -c 'gofmt -w services/agent/internal/config/config.go services/agent/internal/config/config_test.go services/agent/internal/state/state.go services/agent/internal/state/state_test.go services/agent/internal/enrollment/enrollment.go services/agent/internal/enrollment/enrollment_test.go services/agent/cmd/hexdns-agent/main.go services/agent/cmd/hexdns-agent/credential_rotation.go services/agent/cmd/hexdns-agent/credential_rotation_test.go && cd services/agent && go test ./internal/config ./internal/state ./internal/enrollment ./cmd/hexdns-agent -run "Test(DefaultPollingConfigurationIsBounded|LoadBoundsNodeCredentialRotationConfiguration|SaveLoadState|LoadRejectsInvalidReconcileMetadata|RotateCredentialUsesBodylessBearerContract|EnrollRejectsMalformedCredentialExpiry|RotateAgentCredential|CredentialRotationRunnerRetriesAfterFailure)" -count=1 -v'`
- `docker run --rm -v "$PWD":/work -w /work golang:1.22-alpine sh -c 'gofmt -w services/agent/internal/config/config.go services/agent/internal/config/config_test.go services/agent/cmd/hexdns-agent/main.go services/agent/cmd/hexdns-agent/credential_rotation.go services/agent/cmd/hexdns-agent/credential_rotation_test.go && cd services/agent && go test ./internal/config ./cmd/hexdns-agent -run "Test(LoadBoundsNodeCredentialRotationConfiguration|LoadAcceptsNodeCredentialFileAndRejectsAmbiguousCredentialCustody|RotateAgentCredential|CredentialRotationRunnerRetriesAfterFailure)" -count=1 -v'`
- `docker run --rm -v "$PWD":/work -w /work golang:1.22-alpine sh -c 'gofmt -w services/agent/cmd/hexdns-agent/credential_rotation.go services/agent/cmd/hexdns-agent/credential_rotation_test.go && cd services/agent && go test ./cmd/hexdns-agent -run "Test(RotateAgentCredentialUpdatesExternalCredentialFile|RotateAgentCredentialRejectsUnsafeExternalCredentialFileBeforeRequest|LoadStateWithConfigCredentialRejectsSymlinkedCredentialFileBeforeRead|RotateAgentCredentialRejectsWritableCredentialDirectoryBeforeRequest)" -count=1 -v'`
- `make test-agent`
- `make fmt-check`
- `docker run --rm -v "$PWD/services/agent:/app" -w /app golang:1.24.6 go test ./internal/enrollment -run 'TestRotateCredential(UsesBodylessBearerContract|RequiresReplacementExpiry)' -count=1 -v`
- `docker run --rm -v "$PWD/services/agent:/app" -w /app golang:1.24.6 go test ./cmd/hexdns-agent -run 'TestRotateAgentCredential(RejectsReusedReplacementBeforePersistence|RejectsReplacementExpiryBeforeOverlap|PersistsReplacementAndExpiry|UpdatesExternalCredentialFile)' -count=1 -v`
- `docker run --rm -v "$PWD/services/agent:/app" -w /app golang:1.24.6 go test ./cmd/hexdns-agent -run 'TestEnroll(WritesExternalCredentialFileAndMetadataOnlyState|RejectsWritableCredentialDirectoryBeforeRequest)|TestRotateAgentCredentialUpdatesExternalCredentialFile' -count=1 -v`
- `docker run --rm -v "$PWD/services/agent:/app" -w /app golang:1.24.6 go test ./cmd/hexdns-agent -run 'TestRotateAgentCredentialRejectsUnsafeExternalCredentialFileBeforeRequest|TestLoadStateWithConfigCredentialRejectsSymlinkedCredentialFileBeforeRead|TestRotateAgentCredentialRejectsWritableCredentialDirectoryBeforeRequest' -count=1 -v`
- `make secret-scan`
- `python3 scripts/quality/check_compose.py`
- `git diff --check`

## Remaining Gaps

- General external secret-store plugin rotation, cross-process two-phase secret-store ceremonies, and recovery of a lost Manager rotation response after overlap expiry are not claimed.
- No production mTLS reconnect, CA rollover, or production certificate lifecycle acceptance is claimed here.
- Independent UAT, release, production and GA remain open.
