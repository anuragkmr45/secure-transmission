# Security, Reliability, and Performance Maturity

HexShield maturity remediation is organized into four local engineering gates:

- `SP-M1`: critical trust boundaries.
- `SP-M2`: concurrency and recovery.
- `SP-M3`: bounded performance and resource behavior.
- `SP-M4`: full regression, supply-chain, Docker, browser, and evidence hardening.

These gates do not replace live HexDNS, production hardware custody, independent QA,
UAT, Product/SRE performance-target approval, or production approval.
They also do not replace production release signing authority approval,
production provenance approval, production DR/PITR approval, or production
paging/incident ownership approval.

## Local Gates

Run focused gates while implementing:

```text
npm run qa:sp:m1
npm run qa:sp:m2
npm run qa:sp:m3
npm run qa:security:full
npm run qa:failure:full
npm run qa:restore:runtime
npm run evidence:findings:validate
```

The PostgreSQL runtime gates default to the pinned repository PostgreSQL image.
In an air-gapped lab with a locally mirrored or digest-addressed copy, set
`HEXSHIELD_QA_POSTGRES_IMAGE`, or the narrower
`HEXSHIELD_RESTORE_POSTGRES_IMAGE` / `HEXSHIELD_WORKER_POSTGRES_IMAGE`, to the
approved local image reference before running the gate. These variables are image
references only and must not contain credentials.

Run the macro gate only after focused gates pass:

```text
npm run qa:sp:m4
npm run qa:production:preflight
npm run qa:browser:full
HEXSHIELD_DB_SECRET=<development-secret-reference> npm run qa:docker:hardening
npm run qa:supply-chain
```

The Docker secret shown above must be supplied through the operator's development
secret workflow. It must not be printed or retained as evidence.

## Benchmarks

Benchmark commands emit one JSON object. `PASSED`, `FAILED`, `BLOCKED`, and
`SKIPPED` are distinct. An unavailable target is `BLOCKED`, never passed.

```text
HEXSHIELD_BENCHMARK_API_BASE_URL=http://127.0.0.1:18080 npm run benchmark:api
HEXSHIELD_BENCHMARK_API_BASE_URL=http://127.0.0.1:18080 npm run benchmark:dashboard
HEXSHIELD_BENCHMARK_WORKER_URL=http://127.0.0.1:<port>/<safe-health-path> npm run benchmark:worker
HEXSHIELD_BENCHMARK_XDS_URL=https://127.0.0.1:<port>/<authorized-path> npm run benchmark:xds-sds
HEXSHIELD_BENCHMARK_OPA_URL=http://127.0.0.1:<port>/v1/data/hexshield/authz/decision npm run benchmark:opa
HEXSHIELD_BENCHMARK_ENVOY_URL=https://127.0.0.1:19443/ npm run benchmark:envoy
HEXSHIELD_BENCHMARK_CERTIFICATE_URL=http://127.0.0.1:<port>/<safe-lifecycle-path> npm run benchmark:certificate-lifecycle
HEXSHIELD_BENCHMARK_API_BASE_URL=http://127.0.0.1:18080 npm run benchmark:soak
```

Do not put credentials in benchmark URLs. Configure authenticated benchmark
profiles through scoped secret references when a target requires authentication.
Current latency and resource thresholds are provisional and require Product/SRE
approval. The current local developer baseline passed the provisional API,
dashboard, worker, and 30-minute soak thresholds at commit `3eccc62`; production
topology load and database-pool saturation evidence still require the approved
target environment.

The soak command is paced by `HEXSHIELD_BENCHMARK_SOAK_INTERVAL_MS` and
`HEXSHIELD_BENCHMARK_CONCURRENCY`. Override its
bounded workload with `HEXSHIELD_BENCHMARK_REQUESTS`,
`HEXSHIELD_BENCHMARK_CONCURRENCY`, and
`HEXSHIELD_BENCHMARK_SOAK_INTERVAL_MS`. The default 30-minute local soak measures
availability, latency, target-process RSS, CPU, file descriptors, database
connections, and queue growth from the in-process API harness. A short command
smoke must never be called the required 30-minute resource soak.

## Evidence Rules

Retain only redacted machine-readable results under
`evidence/security-performance/`. Results must identify the repository commit,
environment class, workload, p50/p95/p99, throughput, errors, memory, CPU, database
connections, threshold outcome, and blockers.

Local fixtures are not live HexDNS evidence. Automated browser tests are not human
QA or UAT. A passing local maturity gate is not production approval.

Each audit finding has one machine-readable file under `evidence/security/`,
`evidence/reliability/`, or `evidence/performance/`. The finding validator rejects
closed findings without the original reproduction, a reachable implementation
commit, verification results, and the applicable negative regression. Performance
findings additionally require before/after workloads, numeric error counts within
their accepted threshold, and a passing performance regression. Every finding
file must be referenced by a tracker row.

## Failure Response

- Authentication, policy, certificate trust, xDS/SDS controller identity, probe
  identity, generation, or replay failures are fail-closed.
- Unknown worker events enter a dead-letter state and require an explicit operator
  action.
- Known first-party worker notifications, including `application.registered`, must
  have explicit service-worker handlers so normal API workflows do not create
  avoidable dead letters.
- Stale worker leases may be reclaimed only with a new fencing token.
- Restored PostgreSQL state must arm the restore guard, verify a signed restore
  checkpoint, quarantine superseded nonterminal outbox work, reject stale xDS/SDS
  generations, and create a forward recovery generation before normal API/worker
  processing resumes.
- Missing benchmark services remain `BLOCKED`.
- Missing external scanners are reported as tool gaps and do not prove image
  security.
