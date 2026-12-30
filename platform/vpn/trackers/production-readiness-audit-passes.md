# Production Readiness Audit Passes

Machine-readable companion: `trackers/production-readiness-audit-passes.json`.

## Current Summary

- `AUDIT-PASS-001`: DONE - repository source custody and local baseline gates.
- `AUDIT-PASS-002`: DONE - production guard audit for deployment, governance, offline supply chain, operations, and acceptance evidence.
- `AUDIT-PASS-003`: DONE - target/live acceptance guard audit for identity, broker edge, packet path, VPN HA, Windows client, and security assurance.
- `AUDIT-PASS-004`: DONE - assurance tooling, proof-pack, demo evidence, release assembly, and script-layout audit.
- `AUDIT-PASS-005`: DONE - operational demo, LAN inventory, Windows target evidence, and client commissioning script audit.
- `AUDIT-PASS-006`: DONE - remaining server/application tests, package metadata, and uncovered repository test surface audit.
- `AUDIT-PASS-007`: DONE - dependency, package-lock, and Node package supply-chain audit.
- `AUDIT-PASS-008`: DONE - committed runtime secret exposure, rotation, and Git history purge readiness audit.
- `AUDIT-PASS-009`: DONE - PostgreSQL-backed server integration and capacity gate accountability audit.
- `AUDIT-PASS-010`: DONE - production blocker handoff and closure-arrangement audit.
- `AUDIT-PASS-011`: DONE - operator discoverability for production blocker and PostgreSQL gates.
- `AUDIT-PASS-012`: DONE - release-readiness blocker gate and saved-evidence hard-stop audit.
- `AUDIT-PASS-013`: DONE - live evidence path boundary and PostgreSQL report custody audit.

## Still Not Production-Accepted

- `BLOCKED_EXTERNAL`: `ST-PROD-001`, `ST-PROD-013`.
- `NOT_STARTED`: `ST-PROD-005`, `ST-PROD-006`, `ST-PROD-007`, `ST-PROD-008`, `ST-PROD-009`, `ST-PROD-010`, `ST-PROD-011`.
- `DEV_VERIFIED` but still needs site/customer acceptance: `ST-PROD-002`, `ST-PROD-003`, `ST-PROD-004`, `ST-PROD-012`.

## AUDIT-PASS-001 - Done

Scope: Repository source custody, runtime secret hygiene, and baseline component gates.

Done:

- Removed copied generated demo runtime material from `demo-recommission-20260809-145231/runtime`.
- Added `.gitignore` coverage for future `demo-recommission-*` runtime snapshots.
- Hardened `scripts/assurance/guard-repository-cleanliness.mjs`.
- Added regression coverage in `scripts/tests/guard-repository-cleanliness.test.mjs`.
- Adjusted server Vitest timeout handling for crypto/process-heavy production security suites.
- Verified repository preflight and main local component suites.

Not done:

- Purge removed runtime secret material from Git history and any remote mirrors.
- Rotate any certificates, MFA enrollment artifacts, passwords, HMAC keys, session secrets, and tokens that were ever committed.
- Run PostgreSQL-backed server integration suites with `TEST_DATABASE_URL`.

Evidence:

- `node scripts/assurance/run-production-repository-preflight-guard.mjs`: pass.
- `server npm run check`: pass with 536 non-Postgres tests passed and 25 Postgres tests skipped.
- `gateway-agent npm test`: 160 passed.
- `firewall-reconciler npm test`: 79 passed.
- `web npm test`: 93 passed.
- `support-assistant npm test`: 9 passed.
- `git diff --check`: pass.

## AUDIT-PASS-003 - Done

Scope: Target/live acceptance guard audit for identity, broker edge, packet path, VPN HA, Windows client, and security assurance.

Done:

- Ran target/live acceptance guards for admin control plane, broker edge mTLS/CRL, production identity/PKI, entropy/key rotation, Linux data-plane commissioning, target packet-path evidence, VPN HA traffic, Windows client release/promotion/bypass/app-guard/DNS/installer/commissioning, on-prem dependencies, OpenVPN profile, LAN MVP, systemd/DAC, and security assurance.
- Ran target packet-path evidence bundle assembly, collector, and verifier tests.
- Found expected-failure guard tests that emitted timestamped runtime evidence into source-tree `test-evidence` directories.
- Patched admin control-plane, production identity/PKI, and Windows app-guard/DNS guard tests so both success and expected-failure paths write generated evidence to disposable temp paths.
- Removed generated timestamped runtime evidence artifacts from repo-local `test-evidence` directories and verified repository preflight stays clean.

Not done:

- This pass proves static/source and fixture-level acceptance guard behavior only; it does not replace live target-host packet captures, failover runs, signed site evidence, or immutable evidence-store custody.
- External blockers `ST-PROD-001` and `ST-PROD-013` remain outside repository control.
- Production tracker rows `ST-PROD-005` through `ST-PROD-011` remain `NOT_STARTED` pending commissioned target acceptance evidence.
- PostgreSQL-backed server integration suites still need `TEST_DATABASE_URL`.
- Previously committed runtime/demo secrets still require rotation and Git history/remote mirror purge before production use.

Evidence:

- `node --test scripts/tests/run-admin-control-plane-acceptance-guard.test.mjs scripts/tests/run-broker-edge-mtls-crl-acceptance-guard.test.mjs scripts/tests/run-production-identity-pki-acceptance-guard.test.mjs scripts/tests/run-entropy-key-rotation-acceptance-guard.test.mjs`: 27 passed.
- `node --test scripts/tests/run-linux-dataplane-commissioning-guard.test.mjs scripts/tests/run-target-packet-path-acceptance-guard.test.mjs scripts/tests/run-vpn-ha-traffic-acceptance-guard.test.mjs scripts/tests/assemble-target-packet-path-evidence-bundle.test.mjs scripts/tests/verify-target-packet-path-evidence-bundle.test.mjs scripts/tests/collect-linux-target-packet-path-evidence.test.mjs`: 61 passed.
- `node --test scripts/tests/run-windows-client-release-acceptance-guard.test.mjs scripts/tests/run-windows-client-production-promotion-guard.test.mjs scripts/tests/run-windows-client-bypass-acceptance-guard.test.mjs scripts/tests/run-windows-client-app-guard-dns-acceptance-guard.test.mjs scripts/tests/run-windows-client-installer-enrollment-acceptance-guard.test.mjs scripts/tests/run-windows-client-commissioning-guard.test.mjs scripts/tests/run-windows-client-installer-scaffold-guard.test.mjs scripts/tests/generic-windows-client-release.test.mjs scripts/tests/build-windows-client-release-batch.test.mjs`: 44 passed.
- `node --test scripts/tests/run-security-assurance-acceptance-guard.test.mjs scripts/tests/run-onprem-dependencies-commissioning-guard.test.mjs scripts/tests/run-openvpn-management-profile-guard.test.mjs scripts/tests/run-lan-mvp-acceptance.test.mjs scripts/tests/run-systemd-dac-guard.test.mjs`: 28 passed.
- `node --test scripts/tests/run-admin-control-plane-acceptance-guard.test.mjs scripts/tests/run-production-identity-pki-acceptance-guard.test.mjs scripts/tests/run-windows-client-app-guard-dns-acceptance-guard.test.mjs`: 20 passed after evidence-output hygiene patches.
- No timestamped `20260830` runtime evidence files remained under `client/windows/test-evidence` or `deploy/kubernetes/test-evidence` after patched rerun.
- `node scripts/assurance/run-production-repository-preflight-guard.mjs`: pass.
- Tracker JSON parse check: pass.
- `git diff --check`: pass.

## AUDIT-PASS-007 - Done

Scope: Dependency, package-lock, and Node package supply-chain audit.

Done:

- Audited production dependencies for `server`, `web`, `gateway-agent`, `firewall-reconciler`, and `support-assistant` with `npm audit` at moderate threshold.
- Audited all dependencies including dev dependencies for the same five package islands with `npm audit` at moderate threshold.
- Found `support-assistant` had no `package-lock.json`, which made `npm audit` impossible for that package island.
- Generated `support-assistant/package-lock.json` with `npm install --package-lock-only --ignore-scripts`.
- Verified package-lock sync across all five package islands with `npm ci --ignore-scripts --dry-run`.
- Added `scripts/assurance/guard-node-package-supply-chain.mjs` to reject package islands without lockfiles, public package islands, root lifecycle scripts, and lockfile metadata drift.
- Integrated the Node package supply-chain guard into production repository preflight.
- Added regression coverage for the Node package supply-chain guard and updated repository preflight tests.

Not done:

- `npm audit` results are point-in-time registry advisory checks and must be rerun during release cut.
- This pass does not provide signed SBOM, provenance attestations, offline registry mirroring, or artifact-store custody.
- External blockers `ST-PROD-001` and `ST-PROD-013` remain outside repository control.
- PostgreSQL-backed server integration suites still need `TEST_DATABASE_URL`.
- Previously committed runtime/demo secrets still require rotation and Git history/remote mirror purge before production use.

Evidence:

- `npm --prefix server audit --omit=dev --audit-level=moderate`: found 0 vulnerabilities.
- `npm --prefix web audit --omit=dev --audit-level=moderate`: found 0 vulnerabilities.
- `npm --prefix gateway-agent audit --omit=dev --audit-level=moderate`: found 0 vulnerabilities.
- `npm --prefix firewall-reconciler audit --omit=dev --audit-level=moderate`: found 0 vulnerabilities.
- `npm audit --omit=dev --audit-level=moderate` in `support-assistant` after lockfile generation: found 0 vulnerabilities.
- `npm audit --audit-level=moderate` for `server`, `web`, `gateway-agent`, `firewall-reconciler`, and `support-assistant`: found 0 vulnerabilities in each package island.
- Package island sanity check: 5 private package islands, `lockfileVersion` 3, no root lifecycle scripts.
- `npm ci --ignore-scripts --dry-run` passed in `server`, `web`, `gateway-agent`, `firewall-reconciler`, and `support-assistant`.
- `node scripts/assurance/guard-node-package-supply-chain.mjs`: pass.
- `node --test scripts/tests/guard-node-package-supply-chain.test.mjs scripts/tests/run-production-repository-preflight-guard.test.mjs`: 6 passed.
- `node scripts/assurance/run-production-repository-preflight-guard.mjs`: pass with `node_package_supply_chain` included.
- `git diff --check`: pass.

## AUDIT-PASS-008 - Done

Scope: Committed runtime secret exposure, rotation, and Git history purge readiness audit.

Done:

- Confirmed the current tracked tree no longer contains `demo-recommission` runtime secret-bearing paths.
- Ran a focused current-tree content scan for known committed runtime/demo secret markers and found no matches outside governed source and trackers.
- Confirmed Git history still contains removed runtime material introduced by `d7153b6966d19c40c7a80be30a1233499c4b2475` and removed by `f23c6b739d58b9b4eae36b3bd66af821b9d2b93c`.
- Inventoried 26 history-resident runtime artifacts spanning TLS material, tunnel PKI material, MFA enrollment material, gateway tokens, HMAC keys, field encryption material, database credentials, session material, and trust keyrings.
- Created `trackers/runtime-secret-exposure-remediation.json` and `trackers/runtime-secret-exposure-remediation.md` as the dedicated rotation and destructive history-purge readiness tracker.
- Verified repository cleanliness and production repository preflight still pass after adding the remediation tracker.

Not done:

- All exposed certificate, token, HMAC, database credential, session, MFA enrollment, field encryption, and trust-key material must be rotated or reissued before production use.
- Git history must be rewritten to purge `demo-recommission-20260809-145231/runtime` from `main`, `origin/main`, `origin/check-01`, tags, remote mirrors, forks, and developer clones.
- Immutable evidence-store and release-custody proof must be updated after rotation and history purge.
- This pass intentionally did not perform destructive Git history rewrite or remote-force updates.
- PostgreSQL-backed server integration suites still need `TEST_DATABASE_URL`.
- External blockers `ST-PROD-001` and `ST-PROD-013` remain outside repository control.

Evidence:

- `git ls-files` path scan for runtime/demo secret-bearing names: no current tracked runtime secret path matches.
- Current-tree `rg` content scan for known runtime/demo secret markers: no matches.
- `git log --all -- demo-recommission-20260809-145231/runtime`: introduced by `d7153b6966d19c40c7a80be30a1233499c4b2475` and removed by `f23c6b739d58b9b4eae36b3bd66af821b9d2b93c`.
- `git rev-list --all --objects` history inventory: 26 exposed runtime artifact object paths recorded in `trackers/runtime-secret-exposure-remediation.json`.
- Tracker JSON parse check: pass.
- `node scripts/assurance/guard-repository-cleanliness.mjs`: pass.
- `node scripts/assurance/run-production-repository-preflight-guard.mjs`: pass.
- `git diff --check`: pass.

## AUDIT-PASS-009 - Done

Scope: PostgreSQL-backed server integration and capacity gate accountability audit.

Done:

- Inventoried the server PostgreSQL-backed test surface: six integration suites plus one explicit capacity suite.
- Confirmed `TEST_DATABASE_URL` is not set in the current environment.
- Ran `npm --prefix server run test:postgres` without `TEST_DATABASE_URL` and confirmed it exits 0 while skipping all 6 PostgreSQL files and all 24 PostgreSQL tests.
- Added `scripts/assurance/run-server-postgres-integration-gate.mjs` as a production-specific gate that fails before Vitest when `TEST_DATABASE_URL` is missing.
- The new gate requires the exact six PostgreSQL suite files, rejects skipped/failed/cancelled Vitest summaries, and never emits the database URL.
- Added `scripts/tests/run-server-postgres-integration-gate.test.mjs` coverage for the missing-URL failure, explicit capacity mode, and source-locked PostgreSQL suite selection.

Not done:

- Run `scripts/assurance/run-server-postgres-integration-gate.mjs` with `TEST_DATABASE_URL` pointed at a disposable or commissioned PostgreSQL database.
- Run `scripts/assurance/run-server-postgres-integration-gate.mjs --include-capacity` with `TEST_DATABASE_URL` and production-appropriate capacity inputs.
- The existing PowerShell capacity gate can still be used for disposable Docker-backed capacity evidence, but production evidence must use an approved immutable PostgreSQL image digest or a commissioned database.
- This pass does not provide PostgreSQL HA failover, backup/restore, PITR, TLS verify-full, RPO/RTO, live load, or site-owner acceptance evidence.
- Previously committed runtime/demo secrets still require rotation and Git history/remote mirror purge before production use.
- External blockers `ST-PROD-001` and `ST-PROD-013` remain outside repository control.

Evidence:

- PostgreSQL test surface: `postgres-tunnel-session`, `postgres-gateway-runtime`, `postgres-redemption-revocation`, `postgres-device-bootstrap-redemption`, `postgres-demo-onboarding`, `postgres-device-certificate-generation`, and `postgres-capacity`.
- `TEST_DATABASE_URL=not set`.
- `npm --prefix server run test:postgres` without `TEST_DATABASE_URL`: exited 0 with 6 files skipped and 24 tests skipped.
- `node scripts/assurance/run-server-postgres-integration-gate.mjs` without `TEST_DATABASE_URL`: expected fail with `database_url_present=false`.
- `node scripts/assurance/run-server-postgres-integration-gate.mjs --include-capacity` without `TEST_DATABASE_URL`: expected fail with `capacity_included=true`.
- `node --test scripts/tests/run-server-postgres-integration-gate.test.mjs`: 3 passed.

## AUDIT-PASS-010 - Done

Scope: Production blocker handoff and closure-arrangement audit.

Done:

- Created `Docs/STATUS.md#ref-operations-51-production-blocker-handoff-and-closure-plan` as the operator-facing closure plan for what must be arranged before the remaining blockers can be completed.
- Mapped the fast path for Git history purge and rotation, PostgreSQL integration and capacity, purchaser authority blockers, site/external service evidence, target packet-path/VPN/firewall/Windows evidence, PQ/key lifecycle, support assistant acceptance, and final dossier acceptance.
- Documented how to provide sensitive inputs safely: secrets stay in local environment variables, vaults, HSMs, or commissioned services rather than chat or issue comments.
- Added `scripts/tests/production-blocker-handoff-doc.test.mjs` to source-lock coverage of every remaining production tracker row family and the hardest closure commands.
- Verified the handoff document does not break repository cleanliness.

Not done:

- No external blocker was closed by this pass; it is an arrangement document and accountability guard.
- The runtime secret rotation/history purge from `AUDIT-PASS-008` still requires approval and external rotation proof.
- The PostgreSQL integration and capacity gates from `AUDIT-PASS-009` still require `TEST_DATABASE_URL`.
- Purchaser-owned rows `ST-PROD-001` and `ST-PROD-013` still need signed external authority evidence.
- Site and target acceptance rows `ST-PROD-002` through `ST-PROD-012` still need commissioned evidence before promotion to `SITE_VERIFIED` or `ACCEPTED`.

Evidence:

- `Docs/STATUS.md#ref-operations-51-production-blocker-handoff-and-closure-plan` created.
- `node --test scripts/tests/production-blocker-handoff-doc.test.mjs`: 3 passed.
- `node scripts/assurance/guard-repository-cleanliness.mjs`: pass.
- `git diff --check`: pass with existing CRLF warnings only.

## AUDIT-PASS-011 - Done

Scope: Operator discoverability for production blocker and PostgreSQL gates.

Done:

- Audited `scripts/assurance/README.md`, `scripts/README.md`, `README.md`, and existing script-layout tests for references to the new production blocker handoff and PostgreSQL gate.
- Found `scripts/assurance/README.md` was only a stub and did not tell operators to run the production repository preflight or the PostgreSQL integration gate.
- Found `scripts/README.md` did not link to the production blocker handoff document.
- Found `README.md` still claimed the default server test skips 15 database-gated tests even though the current database-gated surface is 25 tests when capacity is included.
- Updated `scripts/assurance/README.md` with first-check commands, PostgreSQL gate semantics, capacity mode, disposable Docker capacity helper, and secret-handling guidance.
- Updated `scripts/README.md` and `README.md` to link the blocker handoff document.
- Updated `README.md` to state the current 25 database-gated skip boundary and point production operators at the fail-closed PostgreSQL gate.
- Extended `scripts/tests/script-layout.test.mjs` to source-lock the blocker handoff link, PostgreSQL gate commands, capacity mode command, and current skip count.

Not done:

- This pass improved operator discoverability only; it did not close external evidence blockers.
- The PostgreSQL integration/capacity gates still need `TEST_DATABASE_URL`.
- The runtime secret rotation/history purge still requires approval and external rotation proof.
- Purchaser and site acceptance evidence remains outstanding for `ST-PROD-001` through `ST-PROD-013` as recorded in the production tracker.

Evidence:

- `node --test scripts/tests/script-layout.test.mjs scripts/tests/production-blocker-handoff-doc.test.mjs`: 7 passed.
- `node scripts/assurance/guard-repository-cleanliness.mjs`: pass.

## AUDIT-PASS-012 - Done

Scope: Release-readiness blocker gate and saved-evidence hard-stop audit.

Done:

- Added `scripts/assurance/run-production-readiness-blocker-gate.mjs` as a release-level hard stop separate from the source-tree preflight.
- The blocker gate fails until all production tracker rows are `ACCEPTED`, runtime secret history remediation is closed, and saved PostgreSQL integration/capacity gate evidence is present.
- The blocker gate reports the current live state as 13 non-accepted production tracker rows, runtime secret remediation still `BLOCKS_PRODUCTION`, destructive history purge not recorded, and missing saved PostgreSQL integration/capacity evidence.
- Hardened `scripts/assurance/run-server-postgres-integration-gate.mjs` so saved evidence can be written with `--output` and no longer includes raw child stdout/stderr tails.
- Added `scripts/tests/run-production-readiness-blocker-gate.test.mjs` coverage for current fail-closed behavior, synthetic fully accepted pass behavior, rejection of PostgreSQL evidence containing raw child output tails, and source-locked blocker categories.
- Extended `scripts/tests/run-server-postgres-integration-gate.test.mjs` to verify `--output` evidence and absence of raw child output tails.
- Updated `scripts/assurance/README.md` and `Docs/STATUS.md#ref-operations-51-production-blocker-handoff-and-closure-plan` to include the new release blocker gate.

Not done:

- The release blocker gate intentionally fails in the current environment and should continue to fail until external acceptance inputs are staged.
- The production tracker still has 13 rows not `ACCEPTED`.
- Runtime secret rotation/history purge still requires approval and rotation proof.
- Saved PostgreSQL integration/capacity evidence still needs `TEST_DATABASE_URL` and a successful `--include-capacity` run.
- This pass did not close purchaser, site, target packet-path, VPN/firewall, Windows client, PQ/key lifecycle, support assistant, immutable evidence-store, or final dossier acceptance blockers.

Evidence:

- `node --test scripts/tests/run-production-readiness-blocker-gate.test.mjs scripts/tests/run-server-postgres-integration-gate.test.mjs scripts/tests/script-layout.test.mjs scripts/tests/production-blocker-handoff-doc.test.mjs`: 15 passed.
- `node scripts/assurance/run-production-readiness-blocker-gate.mjs`: expected fail with `blocker_count=16`.
- `node scripts/assurance/guard-repository-cleanliness.mjs`: pass.

## AUDIT-PASS-013 - Done

Scope: Live evidence path boundary and PostgreSQL report custody audit.

Done:

- Audited the release-readiness blocker gate and PostgreSQL integration gate for saved-evidence path handling.
- Found the release blocker gate defaulted missing PostgreSQL evidence to `trackers/server-postgres-integration-evidence.json`, which could encourage generated live evidence inside the source tree.
- Changed `scripts/assurance/run-production-readiness-blocker-gate.mjs` to require `SECURE_TRANSMISSION_POSTGRES_GATE_EVIDENCE_PATH` instead of defaulting to a repo-local evidence path.
- Changed the release blocker gate to reject `SECURE_TRANSMISSION_POSTGRES_GATE_EVIDENCE_PATH` values that point inside the repository.
- Changed `scripts/assurance/run-server-postgres-integration-gate.mjs` so `--output` paths inside the source tree fail closed before writing evidence.
- Updated `scripts/assurance/README.md`, `README.md`, and `Docs/STATUS.md#ref-operations-51-production-blocker-handoff-and-closure-plan` to use an external evidence-store output path and the explicit `SECURE_TRANSMISSION_POSTGRES_GATE_EVIDENCE_PATH` variable.
- Extended tests to verify source-tree PostgreSQL evidence paths are rejected and saved PostgreSQL evidence does not retain raw child stdout/stderr tails.

Not done:

- The release blocker gate still intentionally fails because external evidence is not staged.
- A real external evidence-store path still needs to be provided through `SECURE_TRANSMISSION_POSTGRES_GATE_EVIDENCE_PATH` after running the PostgreSQL gate with `TEST_DATABASE_URL`.
- Runtime secret rotation/history purge and all purchaser/site/target acceptance blockers remain outstanding.

Evidence:

- `node --test scripts/tests/run-production-readiness-blocker-gate.test.mjs scripts/tests/run-server-postgres-integration-gate.test.mjs scripts/tests/script-layout.test.mjs scripts/tests/production-blocker-handoff-doc.test.mjs`: 17 passed.
- `node scripts/assurance/run-production-readiness-blocker-gate.mjs`: expected fail with `blocker_count=16` and missing `SECURE_TRANSMISSION_POSTGRES_GATE_EVIDENCE_PATH`.
- `node scripts/assurance/run-server-postgres-integration-gate.mjs --output=trackers/server-postgres-integration-evidence.json`: expected fail because output points inside the source tree.

## AUDIT-PASS-006 - Done

Scope: Remaining server/application tests, package metadata, and uncovered repository test surface audit.

Done:

- Inventoried package islands and confirmed there is no root `package.json`; `server`, `gateway-agent`, `firewall-reconciler`, `web`, and `support-assistant` own their own package scripts.
- Confirmed `TEST_DATABASE_URL` is not set, so PostgreSQL-backed integration suites remain an explicit blocker rather than silently passing.
- Ran focused runtime gates for control-plane capacity, gateway policy materialization, gateway revocation latency, revoke-to-firewall policy removal, firewall tuple removal, gateway ACK rotation, firewall/gateway ACK rotation, and gateway fleet lifecycle acceptance.
- Ran server typecheck and build.
- Fixed server gateway-policy materialization gate result logic so it no longer fails on stale exact child-suite pass counts after test coverage grows.
- Re-ran the slow server gateway-policy materialization gate successfully after the fix.
- Verified no timestamped `20260831` runtime evidence files remained under repo-local evidence directories and re-ran repository preflight cleanly.

Not done:

- PostgreSQL-backed server integration suites still need `TEST_DATABASE_URL`.
- PostgreSQL capacity suite still needs `TEST_DATABASE_URL` plus `RUN_CAPACITY_TEST=1` when running the heavier capacity path.
- This pass does not replace production database HA, live production load, target packet-path evidence, or site/customer acceptance.
- External blockers `ST-PROD-001` and `ST-PROD-013` remain outside repository control.
- Previously committed runtime/demo secrets still require rotation and Git history/remote mirror purge before production use.

Evidence:

- `TEST_DATABASE_URL=not set`.
- `node --test scripts/tests/run-server-gateway-policy-materialization-gate.test.mjs`: 2 passed after gate summary-parser fix.
- `node --test scripts/tests/run-control-plane-capacity-gate.test.mjs scripts/tests/run-gateway-revocation-latency-gate.test.mjs scripts/tests/run-revoke-to-firewall-policy-gate.test.mjs`: 8 passed.
- `node --test scripts/tests/run-firewall-tuple-removal-gate.test.mjs scripts/tests/run-gateway-ack-rotation-gate.test.mjs scripts/tests/run-firewall-gateway-ack-rotation-gate.test.mjs scripts/tests/run-gateway-fleet-lifecycle-acceptance-guard.test.mjs`: 13 passed.
- `npm --prefix server run typecheck`: pass.
- `npm --prefix server run build`: pass.
- No timestamped `20260831` runtime evidence files remained under `server/test-evidence`, `client/windows/test-evidence`, or `deploy/kubernetes/test-evidence`.
- `node scripts/assurance/run-production-repository-preflight-guard.mjs`: pass.
- Tracker JSON parse check: pass.
- `git diff --check`: pass.

## AUDIT-PASS-004 - Done

Scope: Assurance tooling, proof-pack, demo evidence, release assembly, and script-layout audit.

Done:

- Ran script layout, production tracker status, repository preflight, production dossier artifact assembly, production dossier verification-suite orchestration, signature report verification/writing, local proof-pack orchestration, proof-pack summary verifier source locks, PQC capability signing, backup attestation, demo evidence manifest, and demo/runbook tooling tests.
- Confirmed retained proof-pack and demo-manifest verifier cases now skip cleanly when their archived fixtures are outside the cleaned repository.
- Verified no timestamped `20260830` runtime evidence files remained under repo-local `test-evidence` directories after the pass.
- Re-ran repository preflight cleanly after the pass.

Not done:

- Retained proof-pack and demo-manifest fixture verification must be run against the immutable evidence store for live production acceptance.
- This pass does not replace live production dossier signing by approved site principals.
- External blockers `ST-PROD-001` and `ST-PROD-013` remain outside repository control.
- PostgreSQL-backed server integration suites still need `TEST_DATABASE_URL`.
- Previously committed runtime/demo secrets still require rotation and Git history/remote mirror purge before production use.

Evidence:

- `node --test scripts/tests/script-layout.test.mjs scripts/tests/guard-production-tracker-status.test.mjs scripts/tests/run-production-repository-preflight-guard.test.mjs scripts/tests/production-stop-condition-coverage.test.mjs`: 10 passed.
- `node --test scripts/tests/assemble-production-dossier-artifact-set.test.mjs scripts/tests/run-production-dossier-verification-suite.test.mjs scripts/tests/run-production-dossier-verification-suite-proof.test.mjs scripts/tests/verify-production-dossier-signature-reports.test.mjs scripts/tests/write-production-dossier-signature-report.test.mjs scripts/tests/write-production-dossier-signature-report-set.test.mjs`: 110 passed, 1 skipped.
- `node --test scripts/tests/run-local-proof-pack.test.mjs scripts/tests/verify-local-proof-pack-summary.test.mjs scripts/tests/verify-local-proof-pack-summary-node.test.mjs scripts/tests/sign-verified-pqc-capability-evidence.test.mjs scripts/tests/backup-attestation-v2.test.mjs`: 11 passed, 105 skipped.
- `node --test scripts/tests/verify-demo-evidence-manifest.test.mjs scripts/tests/write-demo-evidence-manifest.test.mjs scripts/tests/demo-runbook.test.mjs scripts/tests/three-pc-demo-runbook.test.mjs scripts/tests/lan-mvp-operator-runbook.test.mjs scripts/tests/demo-windows-network-contract.test.mjs`: 25 passed, 32 skipped.
- No timestamped `20260830` runtime evidence files remained under `client/windows/test-evidence` or `deploy/kubernetes/test-evidence`.
- `node scripts/assurance/run-production-repository-preflight-guard.mjs`: pass.
- `git diff --check`: pass.

## AUDIT-PASS-005 - Done

Scope: Operational demo, LAN inventory, Windows target evidence, and client commissioning script audit.

Done:

- Ran operational demo orchestration tests for local firewall configuration, local host preparation, demo gateway login/session binding, demo refresh, secure app setup/test, and integrated demo topology.
- Ran LAN inventory, Windows target evidence collector, demo client installer, Windows client device-control, and Windows LAN demo tests.
- Ran Windows dotnet acceptance script source-lock test.
- Verified the pass left no timestamped `20260830` runtime evidence files under repo-local `test-evidence` directories.
- Re-ran repository preflight cleanly after the pass.

Not done:

- One hydrated OneDrive TLS-reader fixture test remained skipped because the local checkout does not include hydrated generated files.
- This pass does not replace live multi-machine demo execution, target Windows host evidence collection, or customer/site acceptance.
- External blockers `ST-PROD-001` and `ST-PROD-013` remain outside repository control.
- PostgreSQL-backed server integration suites still need `TEST_DATABASE_URL`.
- Previously committed runtime/demo secrets still require rotation and Git history/remote mirror purge before production use.

Evidence:

- `node --test scripts/tests/configure-demo-firewall.test.mjs scripts/tests/configure-local-demo-host.test.mjs scripts/tests/demo-gateway-login.test.mjs scripts/tests/demo-refresh.test.mjs scripts/tests/setup-secure-app-demo.test.mjs scripts/tests/test-secure-app-demo.test.mjs scripts/tests/integrated-demo-topology.test.mjs`: 58 passed, 1 skipped.
- `node --test scripts/tests/register-lan-inventory.test.mjs scripts/tests/collect-windows-client-target-evidence.test.mjs scripts/tests/install-secure-app-client.test.mjs scripts/tests/windows-client-device-control-plane.test.mjs scripts/tests/windows-lan-demo.test.mjs`: 30 passed.
- `node --test scripts/tests/run-windows-client-dotnet-acceptance.test.mjs`: 1 passed.
- No timestamped `20260830` runtime evidence files remained under `client/windows/test-evidence` or `deploy/kubernetes/test-evidence`.
- `node scripts/assurance/run-production-repository-preflight-guard.mjs`: pass.
- Tracker JSON parse check: pass.
- `git diff --check`: pass.

## AUDIT-PASS-002 - Done

Scope: Production guard audit for deployment, governance, offline supply chain, operations, and acceptance evidence.

Done:

- Ran production-promotion, offline supply-chain, production dossier, OSS governance, operations resilience, external access, external HA services, on-prem workbook, gateway/firewall production config, Kubernetes data-plane, kubeadm HA, Helm render, integration worker, and runtime crypto contract guard suites.
- Fixed firewall production-config guard self-contained fixtures so Linux POSIX runtime path requirements are preserved while Windows audit runs resolve generated fixture files correctly.
- Fixed gateway production-config source check to tolerate CRLF line endings while still locking service-token revocation readiness withdrawal.
- Fixed Kubernetes data-plane shortcut mutation tests to inject negative fixture keys with CRLF-tolerant replacements.
- Fixed runtime crypto contract validation tests to accept CRLF line endings in YAML fixtures.
- Removed generated timestamped test-evidence JSON files from the source tree and re-ran repository preflight cleanly.

Not done:

- Production is not accepted until live on-prem/site evidence, signed purchaser approvals, and immutable evidence-store custody are complete.
- External blockers `ST-PROD-001` and `ST-PROD-013` remain outside repository control.
- Production tracker rows `ST-PROD-005` through `ST-PROD-011` remain `NOT_STARTED`.
- Production tracker rows `ST-PROD-002`, `ST-PROD-003`, `ST-PROD-004`, and `ST-PROD-012` remain `DEV_VERIFIED` and still need site/customer acceptance.
- PostgreSQL-backed server integration suites still need `TEST_DATABASE_URL`.
- Previously committed runtime/demo secrets still require rotation and Git history/remote mirror purge before production use.

Evidence:

- `node --test scripts/tests/guard-no-open-source-production.test.mjs scripts/tests/run-production-promotion-preflight-guard.test.mjs scripts/tests/run-offline-supply-chain-acceptance-guard.test.mjs scripts/tests/run-production-acceptance-dossier-guard.test.mjs`: 30 passed.
- `node --test scripts/tests/run-operations-resilience-acceptance-guard.test.mjs scripts/tests/run-external-access-contract-guard.test.mjs scripts/tests/run-external-ha-services-acceptance-guard.test.mjs scripts/tests/run-onprem-site-workbook-guard.test.mjs`: 32 passed.
- `node --test scripts/tests/run-gateway-production-config-guard.test.mjs scripts/tests/run-firewall-production-config-guard.test.mjs scripts/tests/run-kubernetes-dataplane-acceptance-guard.test.mjs scripts/tests/run-kubeadm-ha-bootstrap-guard.test.mjs`: 14 passed.
- `node --test deploy/kubernetes/validation/validate-production-guard.test.mjs deploy/kubernetes/validation/validate-ha-render.test.mjs deploy/kubernetes/validation/validate-integration-worker-render.test.mjs deploy/kubernetes/validation/validate-runtime-crypto-contract.test.mjs`: 22 passed.
- `node --test scripts/tests/write-production-dossier-live-evidence-readiness.test.mjs scripts/tests/verify-production-dossier-static-guard-evidence.test.mjs scripts/tests/verify-production-dossier-signer-policy.test.mjs scripts/tests/verify-production-dossier-artifact-custody.test.mjs`: 105 passed.
- `node --test scripts/tests/guard-repository-cleanliness.test.mjs`: 6 passed.
- `node scripts/assurance/run-production-repository-preflight-guard.mjs`: pass.
- `git diff --check`: pass.
