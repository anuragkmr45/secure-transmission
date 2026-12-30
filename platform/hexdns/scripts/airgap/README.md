# Air-Gap Scripts

Slice 10 added a dev offline artifact foundation. Slice 11 adds a production-style offline bundle foundation. It is still not the final HA installer.

## Scripts

- `create-dev-offline-bundle.sh`: builds Manager and Agent binaries with the existing Docker Go image, copies migrations, OpenAPI, docs, lab configs, Makefile, and scripts into `.hexdns-airgap-bundles/<name>`, writes canonical placeholder license, package, SBOM, advisory, and vulnerability artifacts, then writes and verifies an artifact manifest.
- `create-offline-bundle.sh`: builds a production-style generated bundle with binaries, migrations, OpenAPI, docs, sanitized deploy files, observability assets, installer scripts, image/package placeholders, licenses, SBOM placeholder, manifest, checksums, and signature placeholder.
- `verify-bundle.sh`: requires an explicitly supplied trusted verifier outside the candidate bundle, validates the exact manifest/file/checksum inventory, scans text artifacts for development markers and all artifacts for credential-shaped tokens/private keys, verifies configured signatures, and then uses a hardened Docker probe to require bundle metadata plus Manager/Agent executable version parity.
- `verify-artifact-versions.py`: independently checks Manager/console image tags, OCI labels, runtime configuration, image files, package/compiled output, and offline-bundle version semantics with bounded cleanup.
- `sign-bundle.sh`: signs the manifest checksum with explicit Ed25519 signing
  configuration. `HEXDNS_BUNDLE_SIGNING_REQUIRED=true` fails closed unless
  signing is enabled; the default remains developer checksum-only mode.
- `save-images.sh`, `load-images.sh`, `verify-images.sh`: provide image mirroring foundations.
- `installer/*.sh`: conservative dry-run-first install, upgrade, rollback, uninstall, preflight, acceptance, and verify-install foundations.
- `create-artifact-manifest.sh`: writes `artifact-manifest.json` with SHA-256 checksums for every file in a bundle directory.
- `verify-artifact-manifest.sh`: verifies every artifact listed in a manifest still exists and matches its checksum.

Run:

```bash
make airgap-bundle-smoke
make offline-bundle
make verify-offline-bundle
make offline-bundle-tamper-smoke
make installer-preflight-smoke
make installer-dry-run-smoke
make installer-acceptance-smoke
```

When verifying a copied bundle directly, set `HEXDNS_TRUSTED_ARTIFACT_VERSION_VERIFIER` to a reviewed `verify-artifact-versions.py` obtained outside the candidate bundle. An unsigned bundle cannot establish the trustworthiness of its own verifier.

The generated bundles include placeholder SBOM, license notice, package mirror,
and vulnerability report files. Verification fails closed if any of those
placeholder compliance artifacts are missing from the bundle manifest, if their
source metadata does not bind to the bundle, or if they claim legal, package, or
scan completeness. Standalone semantic checks are available through
`verify-artifact-versions.py sbom-placeholder`,
`verify-artifact-versions.py vulnerability-report`,
`verify-artifact-versions.py license-placeholders`, and
`verify-artifact-versions.py package-placeholder`, plus
`verify-artifact-versions.py package-lists` for RPM/DEB placeholder package
lists. The bundled `scripts/verify-packages.sh` also rejects package-list
placeholders that omit offline metadata or claim package archive completeness.
Legal completeness and approved vulnerability scanning still remain external
release gates.
Production key custody, complete OSS notices, source-offer material,
package/image mirroring, and HA installer behavior remain future work. Set
`HEXDNS_BUNDLE_SIGNING_REQUIRED=true` for production creation and verification;
the required private/public key files must be supplied by the approved release
trust process and must not be placed in the bundle.

Slice 12 adds local Prometheus/Grafana-compatible observability assets and installer acceptance hooks to generated bundles. Slice 13 extends acceptance output with service-health, DNS probe, last-known-good, and reload-mode checks. The acceptance script remains dry-run safe and writes JSON artifacts under ignored work directories.

Slice 14 adds HA topology docs, HA lab configs, and HA smoke scripts to the source tree so future generated bundles can include topology runbooks and validation assets. Slice 15 adds AXFR/TSIG transfer validation scripts and runbooks. Slice 16 adds HA topology examples, IXFR honesty smoke, and dry-run HA install/upgrade/rollback planning scripts. Slice 21 adds secure DNS transport planning docs and `lab-secure-dns-smoke.sh`; generated bundles should carry these as operational validation assets, not as an automatic listener enablement mechanism. The offline bundle foundation is still not a final HA installer; production anycast/VRRP and automated multi-node upgrade execution remain future work.

HA planning commands:

```bash
make installer-ha-plan-smoke
make installer-ha-upgrade-plan-smoke
make installer-ha-rollback-plan-smoke
```

Slice 17 adds production HA deployment validation, dry-run runbooks, and installer HA acceptance:

```bash
make lab-production-ha-validation-smoke
make lab-deployment-plan-smoke
make lab-ha-runbook-smoke
make installer-ha-acceptance-smoke
```

The generated deployment plans and runbook artifacts must not contain raw TSIG secrets, private keys, tokens, node credentials, or database passwords.

Scripts must not assume public package repositories, public container registries, external telemetry, or online license servers at runtime.
