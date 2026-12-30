# Air-Gap Bundled Installer Helper Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: 362a934c7c0e9b812f913e764f439f68364832b2

Reviewed source file hashes:

- `scripts/airgap/installer/plan-ha-install.sh`: `8fbaf26153a85c7cbc75c46d33a288b8ed43c18c71e4be456e938b5928218f85`
- `scripts/airgap/installer/plan-ha-upgrade.sh`: `1f084e916bf5ac30db2fd7ff715d8506bc44f51ca1bffaa284bb3ba59d34f056`
- `scripts/airgap/installer/plan-ha-rollback.sh`: `c14b3da5f20134355177a887f103329134845a4b976851931d465646166f1bbf`
- `scripts/airgap/installer/ha-preflight.sh`: `4a235a3523e7747542a8e5b149f8932b08aae6243bde83c170b039f5d72122eb`
- `scripts/airgap/installer/ha-acceptance.sh`: `063defa7063a411197e93625cda43fb18144fc7c273db337e5b4505b6f916595`
- `scripts/airgap/installer/ha-failover-drill.sh`: `e8bf3fd6f34be057a5ea06a15ab9c9fb3e65b08a8944bd5a218f3a814a7428a7`
- `scripts/airgap/installer/ha-replication-drill.sh`: `3e45414b94282b96e93f238956ed2ab05a11e136970ce00ae0d1fd18a00aa43d`
- `scripts/airgap/installer/ha-cutover-plan.sh`: `393865162e277cc7fd96a994445d11c4671d96a97abb9d60cf80d4ef97fc54ee`
- `scripts/airgap/installer/acceptance.sh`: `924a430d0764f81676ee7ae21f8a26bc83d5c45d5d358feef3bf043e3dcf8899`
- `scripts/quality/tests/test_validators.py`: `6d27114ed460b81fea470fa7607479ca46899a96fdbd19e4db77d65f9eb11995`

## Summary

The installer scripts copied into an offline bundle now resolve their helper
validators from their own `scripts` directory rather than hard-coded source-tree
paths. The HA install, upgrade, rollback, preflight, acceptance, failover,
replication, and cutover scripts work in the bundle layout where helper scripts
are siblings. The top-level installer acceptance script also resolves the
HA inventory validator from the copied bundle/script directory.

The HA failover, replication, and cutover dry-run scripts now share the same
work-root custody preflight as HA preflight and acceptance, rejecting unsafe
symlinked work roots before creating runbook output.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_bundle_copied_ha_scripts_resolve_sibling_helpers scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_bundle_copied_acceptance_resolves_sibling_inventory_validator scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_ha_runbooks_reject_symlinked_work_root_before_write
```

Result before implementation:

- Bundle-copied HA scripts failed because they called
  `scripts/airgap/installer/validate-topology.sh` or
  `scripts/airgap/installer/validate-ha-inventory.sh`, which does not exist in
  the bundle layout.
- Bundle-copied `acceptance.sh` wrote a failed artifact because it could not
  resolve the sibling HA inventory validator.
- HA failover, replication, and cutover dry-run scripts accepted a symlinked
  work root and wrote through it.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_bundle_copied_ha_scripts_resolve_sibling_helpers scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_bundle_copied_acceptance_resolves_sibling_inventory_validator scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_ha_runbooks_reject_symlinked_work_root_before_write
bash -n scripts/airgap/installer/plan-ha-install.sh scripts/airgap/installer/plan-ha-upgrade.sh scripts/airgap/installer/plan-ha-rollback.sh scripts/airgap/installer/ha-preflight.sh scripts/airgap/installer/ha-acceptance.sh scripts/airgap/installer/ha-failover-drill.sh scripts/airgap/installer/ha-replication-drill.sh scripts/airgap/installer/ha-cutover-plan.sh scripts/airgap/installer/acceptance.sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests
python3 -m py_compile scripts/quality/tests/test_validators.py
make installer-ha-plan-smoke installer-ha-upgrade-plan-smoke installer-ha-rollback-plan-smoke
scripts/airgap/installer/ha-preflight.sh --inventory examples/topology/production-two-site-ha.yaml --dry-run
scripts/airgap/installer/ha-acceptance.sh --inventory examples/topology/production-two-site-ha.yaml --dry-run
scripts/airgap/installer/ha-failover-drill.sh --inventory examples/topology/production-two-site-ha.yaml --dry-run
scripts/airgap/installer/ha-replication-drill.sh --inventory examples/topology/production-two-site-ha.yaml --dry-run
scripts/airgap/installer/ha-cutover-plan.sh --inventory examples/topology/production-two-site-ha.yaml --dry-run
make airgap-bundle-smoke
make fmt-check
make secret-scan
git diff --check
python3 scripts/quality/validate_tracker.py
python3 scripts/quality/update_active_execution_index.py --validate-only
make contract-check-strict
python3 scripts/quality/check_hexshield_contract_candidate.py
```

`make airgap-bundle-smoke` generated
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-044606`
and passed with `verify-artifact-manifest: PASS 1123 artifacts`.

The production-style `make offline-bundle` command remains environment-limited
in the current Docker daemon because the configured local builder image is not
present: `No such image: golang:1.22-alpine`.

Cleanup removed generated `.hexdns-airgap-bundles`, `.hexdns-airgap-work`, and
Python cache artifacts. Docker audit found no matching project-scoped
HexDNS/HexShield/lab containers, volumes, or networks.
