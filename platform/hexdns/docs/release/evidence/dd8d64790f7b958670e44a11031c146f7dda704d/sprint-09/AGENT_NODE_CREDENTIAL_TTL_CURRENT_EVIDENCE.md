# Agent Node Credential TTL Current Evidence

## Scope

This evidence covers the node bearer credential returned once by `POST /api/v1/agent/enroll` and then used by Agent node-auth endpoints. It does not accept production mTLS reconnect, CA rollover, node credential rotation operations, production secret custody, independent UAT, release, production, or GA.

Commit: `d9f84f56`

## Current Behavior

- Manager configuration now accepts `HEXDNS_NODE_CREDENTIAL_TTL_HOURS` with a default of 2160 hours and a bounded range of 1 through 8760 hours.
- Enrollment generates the raw node bearer credential once, stores only its hash and prefix, and stamps `credentialExpiresAt` on the enrolled node when the server TTL is configured.
- The Agent enrollment client now fails closed when a Manager enrollment response omits `credentialExpiresAt`, so the first persisted bearer credential cannot silently lose its bounded-expiry metadata.
- Existing node-auth lookup rejects expired or disabled node credentials before Agent endpoint handlers run.
- Lab and on-prem Compose profiles expose the same 2160-hour default. Production profiles should use mTLS node identity after enrollment rather than relying on long-lived bearer-only operation.

## Verification

- `docker run --rm -v "$PWD":/work -w /work/services/manager-api golang:1.22-alpine sh -c 'gofmt -w internal/config/config.go internal/config/network_readiness_test.go internal/api/server.go internal/api/node.go internal/api/server_test.go cmd/hexdns-manager/main.go && go test ./internal/config ./internal/api ./cmd/hexdns-manager -run "Test(LoadBoundsNodeCredentialTTL|NodeEnrollmentAppliesConfiguredCredentialExpiry|ExpiredNodeCredentialCannotAuthenticateAgentEndpoint|NodeCredentialDesiredStateHeartbeatAndDisable|LoadNetworkBindAndTLSSettings)" -count=1 -v'`
- `docker run --rm -v "$PWD/services/agent:/app" -w /app golang:1.24.6 go test ./internal/enrollment -run 'TestEnroll(RequiresCredentialExpiry|RejectsMalformedCredentialExpiry)|TestRotateCredential(UsesBodylessBearerContract|RequiresReplacementExpiry)' -count=1 -v`
- `docker run --rm -v "$PWD/services/agent:/app" -w /app golang:1.24.6 go test ./cmd/hexdns-agent -run 'TestEnrollRejectsMalformed(NodeCredential|NodeID|CredentialPrefix)BeforeStatePersistence' -count=1 -v`
- `make test-agent`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

## Remaining Gaps

- No production reconnect proof, CA rollover proof, or production mTLS lifecycle acceptance is claimed here.
- There is no separately accepted node bearer credential rotation ceremony in this slice.
- Independent UAT, release, production and GA remain open.
