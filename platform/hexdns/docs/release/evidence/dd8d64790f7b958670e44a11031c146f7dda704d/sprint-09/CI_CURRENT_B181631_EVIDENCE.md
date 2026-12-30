# Docker-first CI at `b181631`

Reviewed source: `b18163187acd63a77f09bd6854dafa148ac4a62e`  
Command: `make ci`  
Result: **PASS**

## Verified results

- Documentation, tracker, traceability, OpenAPI route parity, version
  consistency, and Compose validation passed.
- Validator suite passed `140/140`.
- Dockerized Manager and Agent Go 1.22 suites passed.
- API fixtures, PowerDNS/Unbound/dnsdist, governed workflow, secure-Agent,
  service-health, HA DNS, log-redaction, audit-integrity, compliance,
  identity, security-hardening, and secret scan passed.
- Workflow scheduler QA passed `61/61` scenarios across `41` migrations.
- Retained scheduler evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-b1816318-1784509843-52917.json`.
  Its SHA-256 is
  `9062974645667e30feaa772d967e3e34b3b8a828d4df253eb08c8774a5f2623b`.
- CI project cleanup reported zero labeled containers, volumes, and networks.

## Scope limits

- The run is same-daemon `linux/arm64` evidence. It does not satisfy the
  initially empty local-Unix-socket clean-target requirement of `HDNS-T0398`.
- Broad browser UAT was explicitly skipped by the CI gate.
- Unbound/HA Unbound used the repository's `linux/amd64` emulation on the
  ARM64 host; the optional Docker SBOM plugin was unavailable.
- The Compose hardening baseline reported `364` findings without failing the
  non-strict gate.
- No production PKI/CA rollover, database failover/PITR, independent DNS
  observation, or GA claim is made.
