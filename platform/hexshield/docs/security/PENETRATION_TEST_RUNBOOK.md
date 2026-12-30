# HexShield Local Penetration Test Runbook

Status: authorized SEC-M2/SEC-M4 procedure; execution evidence is separate

This runbook is for the HexShield repository and HexShield project-scoped local
runtime only. It is not authorization to test a production system, a public
system, a sibling Docker project, the host outside documented project ports, or
a real HexDNS/Keycloak/OPA/step-ca deployment.

## Rules of engagement

Permitted:

- current HexShield source/configuration;
- disposable databases and project-scoped containers/networks/volumes created
  from this repository;
- local Envoy, xDS, SDS, OPA, Keycloak, step-ca, backends, dashboard, APIs, and
  CLIs created for the test;
- HexDNS fixtures and manual-DNS mode with reserved test names;
- small synthetic bundles, certificates, identities, credentials, and canaries.

Forbidden:

- production/customer systems or data, public Internet targets, arbitrary IP
  ranges, third-party accounts, real credentials, real keys, or public DNS;
- probing or changing unrelated local listeners or Docker projects;
- direct PowerDNS, HexDNS PostgreSQL, or zone-file access;
- broad DNS administration, password brute force, persistence/backdoors, host
  escape, uncontrolled denial of service, or destructive database tests;
- `docker system prune`, `docker volume prune`, or deletion outside the exact
  HexShield project.

Stop an individual test immediately if target ownership is uncertain, traffic
could leave the project boundary, sensitive output could be retained, or the
test can cause uncontrolled resource use. Record the case as blocked; do not
guess around TLS, identity, DNS scope, CA trust, or custody requirements.

## Required roles and independence

- The engagement lead owns target authorization, severity consistency, evidence
  hygiene, and stop decisions.
- A specialist may reproduce and implement a finding but may not independently
  retest its own fix.
- The independent reviewer starts from the finding's recorded reproduction,
  does not rely on the implementer's summary, and records the exact current
  commit, command, expected secure result, observed result, and role.
- Human QA/UAT or owner approval stays `HUMAN_SIGNOFF_PENDING` unless a named
  human supplies the evidence. It is never inferred from developer automation.

## Safe preflight

Run from the repository root. Capture only the sanitized fields listed here.

```bash
git status --short
git rev-parse --show-toplevel
git rev-parse --abbrev-ref HEAD
git rev-parse HEAD
git rev-parse --abbrev-ref --symbolic-full-name '@{upstream}'
node --version
npm --version
docker version --format '{{.Server.Version}}'
docker compose version --short
openssl version
jq --version
task_project=hexshield-sec-m2
case "$task_project" in hexshield-sec-*) ;; *) exit 2 ;; esac
test -z "$(docker ps -aq --filter "label=com.docker.compose.project=$task_project")"
test -z "$(docker network ls -q --filter "label=com.docker.compose.project=$task_project")"
test -z "$(docker volume ls -q --filter "label=com.docker.compose.project=$task_project")"
```

Do not dump process environments, Docker environment arrays, secret mounts,
database URLs, HTTP headers, cookies, private files, or packet bodies. If a
required host port is already bound, identify only its owner/project metadata.
If it is unrelated, leave it running and select an explicitly supported
HexShield port override. Before `HS-SEC-0020` is fixed, stop the HexShield
runtime attempt and record the collision rather than editing the other project.

Record the baseline in
`evidence/security/baseline/SEC-M1-BASELINE.json`. Preserve pre-existing dirty
files and never include them in a campaign commit.

## Test identity and data controls

- Use only `.hexshield.test` names and synthetic UUIDs/users.
- Generate ephemeral credentials through existing repository setup scripts or a
  temporary directory with restrictive mode. Never paste values into evidence,
  command history, docs, or chat.
- Represent a leakage canary in evidence only by a boolean such as
  `second_origin_received_credential_body: false`. Do not retain the canary.
- For private-key isolation, record `readable: true|false`, path class, UID/GID,
  and mode only. Never read, hash, copy, diff, or print key bytes merely to prove
  access.
- For DNS-01, store operation names, status, record count, FQDN classification,
  and redacted fingerprints only. Never store a raw TXT value.
- For availability, set a fixed small request count, byte limit, concurrency,
  and wall-clock deadline before execution. Stop on unexpected growth or host
  impact.

## Finding workflow

For every `HS-SEC-*` candidate:

1. Read its JSON and verify target, prerequisites, classification, severity, and
   lifecycle status.
2. Move `SUSPECTED` to `REPRODUCING`; do not edit another specialist's record
   concurrently.
3. Prove a reachable source/configuration path, then build the smallest bounded
   local reproduction.
4. Run a positive control and a secure expected-result control to exclude test
   harness error.
5. Record sanitized command, environment class, observed result, expected
   result, blast radius, detection, and cleanup. Reject false positives rather
   than forcing a finding.
6. After confirmation, add a permanent failing regression test before or with
   the root-cause fix according to repository commit policy.
7. Re-run the original attack, focused tests, full regression, evidence
   validation, tracker validation, secret scan, and diff check.
8. Hand the original reproduction to a different role. Only that role may record
   the independent retest result.
9. Close only through the permitted lifecycle. Scanner silence or a target
   document cannot skip stages.

Validate records with:

```bash
npm run evidence:security-findings:validate
node --test test/security-finding-evidence.test.js
```

## Campaign execution order

Run P1 candidate reproductions first, then related P2/P3 cases. Combine tests by
trust boundary to avoid repeated runtime setup. The complete coverage contract
is in `SECURITY_TEST_MATRIX.md`.

### 1. Identity, sessions, authorization, and browser (Campaigns A, B, K)

Start with deterministic protocol tests:

```bash
node --test test/oidc-flow.test.js test/cp4-auth.test.js test/cp4-keycloak-runtime.test.js
node --test test/cp4-policy.test.js test/cp4-runtime-policy.test.js test/api-contract-negative.test.js
npm run qa:browser:full
```

Then use two project-local ephemeral HTTP listeners to test token/JWKS redirect,
slow response, response-size, malformed JSON, and endpoint-TLS behavior. The
second listener records only whether a credential-bearing request arrived. Test
state/nonce single use, browser-session binding, parallel login confusion,
fixation/rotation, idle/absolute expiry, logout, IdP/admin/device revocation, and
cookie/storage/history controls.

Inventory all public methods from the source/OpenAPI contract. For each protected
operation, test missing/wrong role, cross-application/site/environment resource,
stale generation, changed content with reused approval, self-approval, alternate
method, and direct API access. Verify denial plus safe audit context. This closes
or rejects `HS-SEC-0001` through `0003`, `0011`, and `0024`; it does not invent
live identity or human evidence.

### 2. API, target parsing, and bounded robustness (Campaigns C and P)

```bash
npm run api:contract:check
npm run api:negative
node --test test/api-probe-security.test.js test/security-performance.test.js
npm run qa:sp:m3
```

Use table-driven small payloads for type/schema errors, unknown/duplicate fields,
content-type confusion, duplicate JSON keys, Unicode/control characters,
idempotency reuse with changed bodies, stale generation, pagination extremes,
and safe error disclosure. Backend URL cases cover malformed HTTPS prefixes,
userinfo, fragments, loopback/link-local/documentation addresses, alternate
schemes/ports, identity mismatch, ambiguous encoding, and redirects. Do not let
the harness contact any non-project address.

For each public and internal server, prove body/header/depth/time/concurrency and
retention limits with a small predeclared budget. Confirm recovery with one valid
request afterward. Apply the same pattern to OIDC peers, probe `/run-once`, the
alert webhook, xDS/SDS management, and dependencies. This targets
`HS-SEC-0005` and `0007`.

### 3. Envoy HTTP and backend boundary (Campaigns D and H)

After confirming every selected port belongs to the HexShield project, use the
actual local Envoy rather than only generated configuration:

```bash
node --test test/cp3-gateway.test.js test/xds-sds-security.test.js
npm run cp3:admin-smoke
npm run cp3:h2-authority-smoke
npm run cp3:backend-identity-runtime-smoke
npm run cp3:backend-certificate-runtime-smoke
npm run cp3:backend-spiffe-runtime-smoke
```

Exercise missing/wrong/unknown/mixed-case/trailing-dot SNI and authority, raw IP,
explicit ports, duplicate/malformed Host, absolute form, CONNECT, path
normalization/encoding, bounded conflicting framing, hop-by-hop headers, and
HTTP/2 pseudo-header cases. Include the vendor Envoy DNS SAN advisory case only
against the project-local backend with a synthetic certificate and no sensitive
capture.

Prove no default route/filter chain, admin remains loopback/unpublished, client
identity headers are removed, and upstream identity is exact. Network evidence
must show user→backend denied, management→backend denied unless explicitly
required, and approved gateway identity/network→backend allowed. This targets
`HS-SEC-0010`, `0019`, and `0023`.

### 4. xDS/SDS state and secret delivery (Campaign E)

```bash
node --test test/xds-sds-security.test.js test/cp3-gateway.test.js
npm run cp3:xds-smoke
npm run cp3:sds-smoke
npm run cp3:sds-rotation-smoke
npm run cp3:outage-smoke
```

Use authenticated synthetic nodes to test no/wrong/expired client certificate,
spoofed or cross-boundary node, unauthorized resource, stale/out-of-order/reused
version, invented/stale/replayed/cross-node nonce, changed content with reused
metadata, excessive reconnect, disconnect, and restart.

For LKG, first establish an exact ACKed response. Deliver a normally generated
invalid candidate that Envoy NACKs, then restart control and data plane. Record
only safe response identifiers and digests. The invalid candidate must never
become current/LKG, and the prior valid served path must remain. This targets
`HS-SEC-0013` and `0014`.

### 5. PKI, ACME, key custody, and DNS provenance (Campaign F)

```bash
node --test test/cert-material.test.js test/cp2-pki.test.js test/cp5-certificate-lifecycle.test.js
node --test test/contract/hexdns-contract.test.js test/hexdns.test.js test/hexdns-application-records.test.js
```

Use repository test CAs for wrong/missing chain, expired/not-yet-valid leaf and
intermediate, DNS/SPIFFE SAN mismatch, wildcard policy, KU/EKU mismatch,
key/certificate mismatch, validity/algorithm policy, revocation/quarantine,
overlap/retirement, and issuance/persistence/SDS failure windows.

Inventory every random value used for a certificate serial, nonce, state,
transaction, token, or key. Confirm it comes from a standard-library CSPRNG,
meets the domain's size/format requirement, and remains collision-free in a
small bounded uniqueness sample. Inject entropy-source failure where the call
site permits it and prove the operation stops; never replace the source with a
predictable fallback or implement custom randomness.

Inject time at every testable certificate, ACME, approval, policy, and rotation
boundary. Exercise just-before/at/after validity, excessive skew, backward clock
movement, large forward movement, and unavailable/untrusted time. A rollback or
unknown time source must not resurrect expired/revoked/retired state or permit a
new security-sensitive transition. Production trusted-time qualification stays
external when the local harness cannot prove it.

For synthetic ACME, bind account, order, authorization, challenge, finalize,
identifiers, application, generation, and expiry. Replay a challenge and
finalize request, change identifiers between stages, retry after expiry, deliver
duplicate/out-of-order responses, present a stale DNS observation, and inject a
crash at each persistence boundary. Only the exact automation-owned TXT value
may be cleaned; another generation's or a manual value must survive.

For filesystem custody, test lexical and real-path containment, symlink/path
substitution, owner/mode/type, partial writes, crash, and complete-generation
atomicity. Record no key content. For cross-service isolation, execute boolean
read checks under each service UID.

Exercise key-reference authorization across service, application, generation,
and operation. When external custody is configured as required, provider
absence, denial, timeout, stale handle, wrong identity, or malformed response
must fail closed without falling back to an on-disk key. Record only boolean
access and reason codes. Node/JavaScript cannot generally guarantee zeroization
of every managed-memory copy; verify code minimizes lifetime/copies and does not
log or retain them, and record that limitation rather than claiming complete
zeroization.

HexDNS contract tests are `FIXTURE_ONLY`. They must prove Manager API-only,
dns01 scope, allow-list, TXT-only `_acme-challenge`, idempotency, failed
`propagated=false`, exact cleanup, sibling preservation, and redaction. Test that
caller-asserted authoritative state cannot activate an application. Live
HexDNS/step-ca issuance remains `BLOCKED_EXTERNAL`. This targets
`HS-SEC-0004`, `0012`, and `0018`.

### 6. OPA and policy bundles (Campaign G)

```bash
node --test test/cp4-opa.test.js test/cp4-policy.test.js test/cp4-runtime-policy.test.js
npm run cp4:opa-runtime-smoke
npm run cp4:opa-bundle-rollout-smoke
```

Test unavailable, timeout, malformed, undefined, explicit deny, compile failure,
missing/extra/changed signed file, invalid/wrong/retired key, scope mismatch,
stale/reused/rollback revision, incomplete input, alternate bypass route, cached
allow after revocation, and management API exposure. Protected access must deny
on uncertainty. Local HXV1-M2-042 proof is independent of the production OPA
topology, which is tracked as `HS-SEC-0021` `FIXING`. The external client and
fail-closed contract are implemented with a project-scoped synthetic HTTPS/mTLS
OPA-compatible service; production topology, credentials, signing custody, HA,
owner evidence, independent QA/UAT, and approval remain `BLOCKED_EXTERNAL`.

### 7. Workers, PostgreSQL, and restore (Campaigns I and J)

```bash
npm run qa:worker:runtime
npm run qa:restore:runtime
node --test test/worker-control-plane.test.js test/restore-reconciliation.test.js
```

Use only a disposable project database. Test duplicate/changed/unknown/malformed
events, crash before/after external effect and database commit, two workers,
lease expiry/clock skew, bounded retry, dead-letter/requeue authorization, and
restart. External effects use a synthetic counter or fixture; never call a real
CA or DNS service.

Inspect verified database TLS, role grants, `search_path`, constraints, audit
mutation, and pool/query bounds without printing connection credentials. Restore
tests independently vary stale outbox, xDS/SDS, certificate expiry/revocation,
key/trust retirement, OPA revision, activation, and site/environment state.
Service-changing paths remain blocked until new-generation forward recovery.
This targets `HS-SEC-0006` and `0015` through `0017`.

### 8. Containers, networks, and observability (Campaigns L and O)

```bash
npm run qa:docker:hardening
npm run cp3:nonroot-key-custody-smoke
node --test test/audit.test.js test/logger.test.js test/redaction.test.js test/cp6-observability.test.js
```

For every running project container, capture only name, image digest, user,
capability add/drop, no-new-privileges, read-only-root flag, PID/memory/CPU
limits, network names, publication addresses, and mount source/type/target/mode.
Check absence of privileged/host namespaces, Docker socket, broad host mounts,
public database/admin endpoints, foreign key access, and unnecessary cross-role
connectivity. Do not attempt host escape.

Exercise security-event generation, control-character injection, redaction,
correlation/order, checkpoint mutation, alert authentication, bounded body,
bounded retention, and small fixed alert burst. Verify one valid alert after the
burst. This targets `HS-SEC-0006`, `0007`, `0012`, `0019`, and `0020`.

### 9. Supply chain, release, air gap, and backup (Campaigns M and N)

```bash
npm audit --omit=dev --json
npm run qa:supply-chain
node --test test/packaging.test.js test/cp6-release-integrity.test.js
npm run cp6:release-integrity-smoke
npm run cp6:backup-restore-smoke
```

Create only small synthetic bundle directories. Mutate a normal artifact while
leaving signed metadata unchanged; add/omit/replace a file; introduce a safe
symlink inside the disposable tree; change manifest/checksum/version/source
binding; and verify each is rejected. Check exact membership, link-safe
containment, standard SBOM schema/completeness, image/Helm coverage, provenance,
and rollback before installation. Delete the disposable tree afterward.

There is no reachable archive extraction/import capability, so archive-specific
cases are `HS-SEC-0022` `NOT_APPLICABLE`, not passing. If an importer is added,
stop release qualification and reopen path/link/device/duplicate/collision/bomb
and atomic-install coverage.

Repeat the digest-pinned tools in `SECURITY_TEST_MATRIX.md` with fresh recorded
databases and sanitized retention. SEC-M1 executed the source, history,
dependency, SBOM, and ten-image subset; `HS-SEC-0025` remains `REPRODUCING`
until material results are reviewed, the bounded local dynamic subset runs, and
the gates are integrated. Production trust and independent pipeline evidence
remain external. This campaign targets `HS-SEC-0008` through `0011`, `0022`, and
`0025` through `0030`.

## Independent retest

The independent reviewer must:

1. verify the fix commit is reachable from current HEAD and the worktree changes
   in scope are known;
2. read the original reproduction and expected secure result from finding JSON;
3. recreate a fresh disposable target without using implementer runtime state;
4. run the original attack unchanged where safe, plus one adjacent bypass case;
5. run the positive control to show the target is functional;
6. record sanitized result, exact command, commit, time, and reviewer role;
7. run focused and aggregate regression;
8. move the finding to `RETEST_PASSED` only on secure behavior, or
   `RETEST_FAILED` back to `FIXING` with the observed gap.

SEC-M4 additionally runs every applicable command in
`SECURITY_TEST_MATRIX.md`, the dedicated finding validator, tracker validation,
documentation validation, build/lint/format, secret scan, and `git diff --check`.

## Cleanup and postflight

Stop and delete only the same campaign-unique HexShield Compose project that was
proved absent during preflight. Before teardown, require at least one project
container and prove from Compose's own labels that every such container belongs
to this repository's Compose working directory. If any check fails, stop and do
not delete containers, networks, or volumes.

```bash
task_project=hexshield-sec-m2
case "$task_project" in hexshield-sec-*) ;; *) exit 2 ;; esac
task_repo="$(git rev-parse --show-toplevel)"
task_ids="$(docker ps -aq --filter "label=com.docker.compose.project=$task_project")"
test -n "$task_ids"
for task_id in $task_ids; do
  test "$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' "$task_id")" = "$task_repo/deploy/compose" || exit 2
done
task_db_secret="$(openssl rand -hex 32)"
HEXSHIELD_DB_SECRET="$task_db_secret" docker compose --profile pki --profile gateway --profile observability --profile ha -f deploy/compose/docker-compose.yml -p "$task_project" down --volumes --remove-orphans
task_status=$?
unset task_db_secret
test "$task_status" = 0
test -z "$(docker ps -aq --filter "label=com.docker.compose.project=$task_project")"
test -z "$(docker network ls -q --filter "label=com.docker.compose.project=$task_project")"
test -z "$(docker volume ls -q --filter "label=com.docker.compose.project=$task_project")"
git status --short
git diff --check
npm run secret-scan
```

If a campaign uses another repository-approved project name, it must retain the
`hexshield-sec-*` campaign prefix and the identical value must be used in
preflight, creation, ownership verification, teardown, and residue checks.
Never reuse a development project name, use an empty/unresolved project name,
skip the working-directory ownership check, or use a global prune.

Remove only campaign-created temporary bundles, certificates, keys, canaries,
browser profiles, captures, and disposable database volumes. Confirm no
unexpected project port remains and no unrelated project changed. Preserve
sanitized evidence and documented pre-existing user files.
