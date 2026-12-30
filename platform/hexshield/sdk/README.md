# HexShield SDK status

The public Node.js SDK is **deferred**. This directory contains documentation
only. The root package is private and its `hexshield` executable is a CLI.
Applications should avoid imports from `internal/` because those modules can
change with the service implementation.

| Goal | Available interface |
| --- | --- |
| Register an application or inspect activation | [REST API and OpenAPI contract](../docs/api/README.md) |
| Configure or troubleshoot a deployment | [CLI](../cmd/hexshield/README.md) |
| Place an existing application behind a gateway | [Gateway and onboarding flow](../docs/architecture/HEXSHIELD_V1_SYSTEM_ARCHITECTURE.md#data-flow) |
| Generate native transport configuration | [Native TLS helpers](../docs/native/NATIVE_TLS_HELPERS.md) |

The proposed configuration loader, HTTPS server, mTLS client and storage
helpers correspond to `SDK-NODE-001` through `SDK-NODE-004`.
See [scope and acceptance criteria](../docs/development/NODE_SDK_DEFERRED_SCOPE.md)
before planning an SDK dependency. There is no committed delivery date.
