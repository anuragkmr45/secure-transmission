# ADR 0009: Offline Installer Bundle, Signing, and DR Drill Foundation

## Status

Accepted for Slice 11.

## Context

HexDNS Airgap must be installable and supportable in environments without public Internet access. Earlier slices added a development artifact bundle, backup/restore planning, and support bundles. Slice 11 introduces a production-style offline bundle layout and conservative installer scripts without claiming to be a final HA installer.

## Decision

Generated offline bundles live under `.hexdns-airgap-bundles/` and are ignored by Git. Each bundle contains binaries, migrations, OpenAPI, docs, sanitized deploy assets, installer scripts, image/package mirror placeholders, license notices, and an SBOM placeholder.

The bundle manifest is JSON and records product/version/build metadata, component artifact paths, file modes, sizes, SHA-256 checksums, required runtime tools, expected ports, supported install modes, resource minimums, signature metadata, and known limitations. `checksums.sha256` and `manifest.sha256` are generated for local verification.

Signing is disabled by default and produces an explicit placeholder. Dev Ed25519 signing is available only when explicitly enabled with key paths. Production signing keys are never auto-created silently and are never copied into bundles.

Installer scripts are dry-run first. Mutating install and upgrade actions require `--yes`; uninstall refuses destructive removal in this slice. Supported installer modes are `compose-lab` and `single-node-dev`. Production HA installation remains future work.

Container image mirroring is represented by an image list and save/load/verify scripts. OS package mirroring is represented by RPM/DEB package lists and verification placeholders. Final OS/package support decisions remain open.

The DR drill is lab-safe: it verifies backup creation and restore planning and confirms restore execution remains blocked by default. It does not destructively restore over a running lab.

## Consequences

- Operators can rehearse bundle verification, preflight, dry-run install, and DR planning without Internet access.
- Bundle verification fails on file tampering and scans for obvious secret markers.
- Generated bundles remain outside source control.
- Final production installer polish, HA orchestration, real package repository mirroring, and legally complete SBOM/license review are deferred.

## Known Limitations

- Bundle signing is checksum-only unless explicit dev signing is enabled.
- Container image archives are not created automatically unless the operator runs the image save script with local images available.
- RPM/DEB package mirroring is a documented placeholder.
- Installer scripts do not configure production HA, systemd units, SELinux/AppArmor policy, or enterprise PKI.
- DR drill does not perform destructive restore execution.
