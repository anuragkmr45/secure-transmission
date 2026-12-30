# Air-Gap HA Installer Custody Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: 293e5521e9b8748491b3623b058031b09c7def3b

Reviewed source file hashes:

- `scripts/airgap/installer/validate-topology.sh`: `f5087beb902381f0637de3f22dec62b1a4572896547424a3377ef5e236ac8ecc`
- `scripts/airgap/installer/validate-ha-inventory.sh`: `bb19749f1665f25cfb4d614b87a466b7131b50e77a613b9ca8b685e29db3084b`
- `scripts/airgap/installer/ha-preflight.sh`: `0ed0e080b84e04e933cf120b0bbde2808e9a5a249225511f4b6f26bf5e6f754f`
- `scripts/airgap/installer/ha-acceptance.sh`: `986b38212dbdea6d5caca37c7159d0ff452ada40f65deb68514132e86dcb9b59`
- `scripts/quality/tests/test_validators.py`: `fff2d7270ac59a8293eacd048f97006e7c51613e73d72b76dbf5cb728b89c8b2`

## Summary

The HA installer planning and runbook scripts now fail closed on unsafe local
input and output custody. `validate-topology.sh` rejects symlinked, hardlinked,
non-regular, or group/world-writable topology files before reading them.
`validate-ha-inventory.sh` applies the same guard before parsing an inventory.
`ha-preflight.sh` and `ha-acceptance.sh` reject unsafe `HEXDNS_AIRGAP_WORK_DIR`
roots before creating runbook output directories or writing JSON artifacts.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_ha_validate_topology_rejects_symlinked_topology scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_ha_validate_inventory_rejects_symlinked_inventory scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_ha_runbooks_reject_symlinked_work_root_before_write
```

Result before implementation:

- All three regressions failed. The topology and inventory validators accepted
  symlinked files, and the HA runbook scripts wrote output through a symlinked
  work root.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_ha_validate_topology_rejects_symlinked_topology scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_ha_validate_inventory_rejects_symlinked_inventory scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_ha_runbooks_reject_symlinked_work_root_before_write
bash -n scripts/airgap/installer/validate-topology.sh scripts/airgap/installer/validate-ha-inventory.sh scripts/airgap/installer/ha-preflight.sh scripts/airgap/installer/ha-acceptance.sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests
python3 -m py_compile scripts/quality/tests/test_validators.py
make installer-ha-plan-smoke installer-ha-upgrade-plan-smoke installer-ha-rollback-plan-smoke
scripts/airgap/installer/ha-preflight.sh --inventory examples/topology/production-two-site-ha.yaml --dry-run
scripts/airgap/installer/ha-acceptance.sh --inventory examples/topology/production-two-site-ha.yaml --dry-run
make fmt-check
make secret-scan
git diff --check
python3 scripts/quality/validate_tracker.py
python3 scripts/quality/update_active_execution_index.py --validate-only
make contract-check-strict
python3 scripts/quality/check_hexshield_contract_candidate.py
```

The existing HA planner smoke targets passed against
`examples/topology/two-site-ha.yaml`, and direct HA preflight/acceptance dry-runs
passed against `examples/topology/production-two-site-ha.yaml`.

Cleanup removed generated `.hexdns-airgap-work` and Python cache artifacts.
Docker audit found no matching project-scoped HexDNS/HexShield/lab containers,
volumes, or networks.
