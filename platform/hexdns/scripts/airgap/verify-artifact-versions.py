#!/usr/bin/env python3
"""Fail-closed semantic version checks for HexDNS images and offline bundles."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import selectors
import stat
import subprocess
import sys
import time
import uuid
from pathlib import Path, PurePosixPath
from typing import Any, Callable


PRODUCT_VERSION_RE = re.compile(
    r"^(0|[1-9][0-9]*)\."
    r"(0|[1-9][0-9]*)\."
    r"(0|[1-9][0-9]*)"
    r"(?:-((?:0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*))*))?$"
)
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
IMAGE_VERSION_LABEL = "org.opencontainers.image.version"
MANAGER_VERSION_ENV = "HEXDNS_MANAGER_VERSION"
MANIFEST_METADATA = {"manifest.json", "manifest.sha256", "manifest.sig"}
ADVISORY_MANIFEST_PATH = "security/advisories.json"
LICENSE_SUMMARY_PATH = "licenses/LICENSES_SUMMARY.md"
OSS_NOTICES_PATH = "licenses/OSS_NOTICES.md"
PACKAGE_PLACEHOLDER_PATH = "packages/README.md"
PACKAGE_RPM_LIST_PATH = "packages/package-list.rpm.txt"
PACKAGE_DEB_LIST_PATH = "packages/package-list.deb.txt"
PACKAGE_VERIFIER_PATH = "scripts/verify-packages.sh"
SBOM_PLACEHOLDER_PATH = "sbom/sbom-placeholder.json"
VULNERABILITY_REPORT_PATH = "security/vulnerability-report-placeholder.json"
MANIFEST_KEYS = {
    "schemaVersion",
    "product",
    "productVersion",
    "bundleVersion",
    "builtAt",
    "git",
    "buildHost",
    "buildInputs",
    "releaseImages",
    "antiRollback",
    "advisoryIngestion",
    "supportedInstallModes",
    "requiredRuntimeTools",
    "requiredPorts",
    "minimumResources",
    "components",
    "artifacts",
    "signature",
    "warnings",
}
REQUIRED_BUNDLE_ARTIFACTS = {
    "VERSION",
    "bin/hexdns-manager",
    "bin/hexdns-agent",
    "images/images.txt",
    LICENSE_SUMMARY_PATH,
    OSS_NOTICES_PATH,
    PACKAGE_PLACEHOLDER_PATH,
    PACKAGE_RPM_LIST_PATH,
    PACKAGE_DEB_LIST_PATH,
    PACKAGE_VERIFIER_PATH,
    SBOM_PLACEHOLDER_PATH,
    ADVISORY_MANIFEST_PATH,
    VULNERABILITY_REPORT_PATH,
    "checksums.sha256",
}
ADVISORY_SCHEMA_VERSION = "hexdns.airgap.advisories/v1"
SBOM_PLACEHOLDER_SCHEMA_VERSION = "hexdns.airgap.sbom-placeholder/v1"
VULNERABILITY_REPORT_SCHEMA_VERSION = "hexdns.airgap.vulnerability-report/v1"
ADVISORY_SOURCES = {"nvd", "ghsa", "osv", "vendor", "internal"}
ADVISORY_SEVERITIES = {"unknown", "none", "low", "medium", "high", "critical"}
ADVISORY_STATUSES = {"not_affected", "fixed", "under_investigation", "affected", "accepted_risk"}
PROBE_WORKDIR = "/verify/a/b/c/d/e"
PROBE_OUTPUT_LIMIT = 1024 * 1024
EVIDENCE_RUN_ENV = "HEXDNS_EVIDENCE_RUN_ID"
Runner = Callable[..., subprocess.CompletedProcess[bytes]]


class ArtifactVerificationError(ValueError):
    """Controlled validation failure that does not disclose candidate content."""


class _DuplicateJSONKey(ValueError):
    pass


def _json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateJSONKey("duplicate JSON key")
        result[key] = value
    return result


def _load_json_bytes(body: bytes, context: str) -> Any:
    try:
        text = body.decode("utf-8", errors="strict")
        return json.loads(text, object_pairs_hook=_json_object)
    except (UnicodeDecodeError, json.JSONDecodeError, _DuplicateJSONKey, TypeError) as exc:
        raise ArtifactVerificationError(f"{context} is not valid canonical JSON") from exc


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _canonical_relative_path(value: Any, context: str) -> str:
    if not isinstance(value, str) or not value:
        raise ArtifactVerificationError(f"{context} path is invalid")
    if "\\" in value or any(ord(character) < 32 for character in value):
        raise ArtifactVerificationError(f"{context} path is invalid")
    path = PurePosixPath(value)
    if path.is_absolute() or str(path) != value or any(part in {"", ".", ".."} for part in path.parts):
        raise ArtifactVerificationError(f"{context} path is not canonical")
    return value


def _regular_file(root: Path, relative: str, context: str) -> Path:
    path = root / relative
    try:
        mode = path.lstat().st_mode
        link_count = path.lstat().st_nlink
    except OSError as exc:
        raise ArtifactVerificationError(f"{context} file is missing") from exc
    if stat.S_ISLNK(mode) or not stat.S_ISREG(mode):
        raise ArtifactVerificationError(f"{context} must be a regular non-symlink file")
    if link_count != 1:
        raise ArtifactVerificationError(f"{context} must be a file with one link")
    try:
        path.resolve(strict=True).relative_to(root)
    except (OSError, ValueError) as exc:
        raise ArtifactVerificationError(f"{context} escapes the bundle") from exc
    return path


def _reject_group_world_writable(path: Path, context: str) -> None:
    if stat.S_IMODE(path.stat().st_mode) & 0o022:
        raise ArtifactVerificationError(f"{context} must not be group or world writable")


def _actual_bundle_files(root: Path) -> set[str]:
    files: set[str] = set()
    for current, directories, names in os.walk(root, followlinks=False):
        current_path = Path(current)
        for name in list(directories):
            path = current_path / name
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode) or not stat.S_ISDIR(mode):
                raise ArtifactVerificationError("bundle contains a symlink or special directory")
            if stat.S_IMODE(mode) & 0o022:
                raise ArtifactVerificationError(
                    "bundle directory must not be group or world writable"
                )
        for name in names:
            path = current_path / name
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode) or not stat.S_ISREG(mode):
                raise ArtifactVerificationError("bundle contains a symlink or special file")
            relative = path.relative_to(root).as_posix()
            _canonical_relative_path(relative, "bundle")
            files.add(relative)
    return files


def verify_source_tree(source: Path | str) -> None:
    supplied = Path(source).absolute()
    if supplied.is_symlink():
        raise ArtifactVerificationError("source tree must not be a symlink")
    try:
        root = supplied.resolve(strict=True)
    except OSError as exc:
        raise ArtifactVerificationError("source tree does not exist") from exc
    if not root.is_dir():
        raise ArtifactVerificationError("source tree must be a directory")
    for current, directories, names in os.walk(root, followlinks=False):
        current_path = Path(current)
        for name in directories:
            mode = (current_path / name).lstat().st_mode
            if stat.S_ISLNK(mode) or not stat.S_ISDIR(mode):
                raise ArtifactVerificationError("source tree contains a symlink or special directory")
        for name in names:
            mode = (current_path / name).lstat().st_mode
            if stat.S_ISLNK(mode) or not stat.S_ISREG(mode):
                raise ArtifactVerificationError("source tree contains a symlink or special file")


def require_product_version_bytes(body: bytes, context: str) -> str:
    try:
        text = body.decode("ascii", errors="strict")
    except UnicodeDecodeError as exc:
        raise ArtifactVerificationError(f"{context} is not an ASCII product version") from exc
    if not text.endswith("\n") or text.count("\n") != 1:
        raise ArtifactVerificationError(f"{context} must contain one line and one newline")
    value = text[:-1]
    if PRODUCT_VERSION_RE.fullmatch(value) is None:
        raise ArtifactVerificationError(f"{context} is not a canonical product version")
    return value


def require_exact_version_output(body: bytes, expected: str, context: str) -> None:
    if body != (expected + "\n").encode("ascii"):
        raise ArtifactVerificationError(f"{context} does not match the product version")


def require_manager_version_output(body: bytes, expected: str) -> None:
    require_exact_version_output(body, expected, "Manager executable output")


def require_agent_version_output(body: bytes, expected: str) -> None:
    value = _load_json_bytes(body, "Agent executable output")
    if not isinstance(value, dict) or set(value) != {"product", "component", "version"}:
        raise ArtifactVerificationError("Agent executable output has an invalid shape")
    if value.get("product") != "HexDNS Airgap" or value.get("component") != "agent":
        raise ArtifactVerificationError("Agent executable output has an invalid identity")
    if value.get("version") != expected:
        raise ArtifactVerificationError("Agent executable output does not match the product version")


def require_console_package_version(body: bytes, expected: str) -> None:
    value = _load_json_bytes(body, "console package metadata")
    if not isinstance(value, dict) or value.get("version") != expected:
        raise ArtifactVerificationError("console package metadata does not match the product version")


def require_dist_version_hit(body: bytes) -> None:
    if not body or len(body) > PROBE_OUTPUT_LIMIT:
        raise ArtifactVerificationError("console compiled output does not expose the product version")


def _valid_repository_name(name: str) -> bool:
    if (
        not name
        or name == "sha256"
        or name.startswith("/")
        or name.endswith("/")
        or "//" in name
    ):
        return False
    components = name.split("/")
    ordinary = re.compile(r"[a-z0-9]+(?:[._-][a-z0-9]+)*")
    first = components[0]
    if ":" in first:
        host, separator, port = first.rpartition(":")
        if (
            not separator
            or not port.isdigit()
            or re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", host) is None
        ):
            return False
        components = components[1:]
    return bool(components) and all(ordinary.fullmatch(component) for component in components)


def _tagged_image_reference(reference: Any) -> tuple[str, str] | None:
    if (
        not isinstance(reference, str)
        or not reference
        or len(reference) > 255
        or "@" in reference
        or any(character.isspace() or ord(character) < 32 for character in reference)
    ):
        return None
    name, separator, tag = reference.rpartition(":")
    if not separator or not _valid_repository_name(name):
        return None
    if re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", tag) is None:
        return None
    return name, tag


def _image_reference_matches(reference: str, expected: str) -> bool:
    parsed = _tagged_image_reference(reference)
    return parsed is not None and parsed[1] == expected


def _valid_builder_reference(reference: Any) -> bool:
    if not isinstance(reference, str) or not reference:
        return False
    if "@" in reference:
        name, separator, digest = reference.rpartition("@")
        return bool(
            separator
            and _valid_repository_name(name)
            and re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
        )
    parsed = _tagged_image_reference(reference)
    return parsed is not None and parsed[1] != "latest"


def verify_image_metadata(
    reference: str,
    expected: str,
    inspection: dict[str, Any],
    component: str,
) -> None:
    if component not in {"manager", "console"}:
        raise ArtifactVerificationError("unsupported image component")
    if not _image_reference_matches(reference, expected):
        raise ArtifactVerificationError(f"{component} image reference is not version-qualified")
    tags = inspection.get("RepoTags")
    if not isinstance(tags, list) or tags.count(reference) != 1:
        raise ArtifactVerificationError(f"{component} image does not own the exact requested tag")
    config = inspection.get("Config")
    if not isinstance(config, dict):
        raise ArtifactVerificationError(f"{component} image config is missing")
    labels = config.get("Labels")
    if not isinstance(labels, dict) or labels.get(IMAGE_VERSION_LABEL) != expected:
        raise ArtifactVerificationError(f"{component} image OCI version label is missing or stale")
    image_id = inspection.get("Id")
    if not isinstance(image_id, str) or not image_id.startswith("sha256:"):
        raise ArtifactVerificationError(f"{component} image has no immutable local ID")
    if component == "manager":
        environment = config.get("Env")
        if not isinstance(environment, list):
            raise ArtifactVerificationError("Manager image environment is missing")
        entries = [
            item
            for item in environment
            if isinstance(item, str) and item.startswith(MANAGER_VERSION_ENV + "=")
        ]
        if entries != [f"{MANAGER_VERSION_ENV}={expected}"]:
            raise ArtifactVerificationError("Manager image runtime version environment is missing or stale")


def _parse_checksums(body: bytes) -> dict[str, str]:
    try:
        text = body.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ArtifactVerificationError("checksums file is not UTF-8") from exc
    if not text.endswith("\n"):
        raise ArtifactVerificationError("checksums file must end with one newline")
    result: dict[str, str] = {}
    for line in text.splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        if match is None:
            raise ArtifactVerificationError("checksums file contains a malformed line")
        digest, raw_path = match.groups()
        relative = _canonical_relative_path(raw_path, "checksum")
        if relative in result:
            raise ArtifactVerificationError("checksums file contains a duplicate path")
        result[relative] = digest
    return result


def _read_inventory(path: Path) -> list[str]:
    try:
        lines = path.read_text(encoding="utf-8", errors="strict").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        raise ArtifactVerificationError("image inventory is not readable UTF-8") from exc
    entries: list[str] = []
    for line in lines:
        value = line.split("#", 1)[0].strip()
        if value:
            if any(character.isspace() for character in value):
                raise ArtifactVerificationError("image inventory contains an invalid reference")
            entries.append(value)
    return entries


def _parse_utc_timestamp(value: Any, context: str) -> dt.datetime:
    try:
        parsed = dt.datetime.fromisoformat(
            value[:-1] + "+00:00" if isinstance(value, str) and value.endswith("Z") else ""
        )
    except ValueError as exc:
        raise ArtifactVerificationError(f"{context} timestamp is invalid") from exc
    if not isinstance(value, str) or not value.endswith("Z") or parsed.utcoffset() != dt.timedelta(0):
        raise ArtifactVerificationError(f"{context} timestamp is invalid")
    return parsed


def _safe_public_text(value: Any, context: str, *, required: bool = True, maximum: int = 512) -> str:
    if value is None and not required:
        return ""
    if (
        not isinstance(value, str)
        or (required and not value)
        or len(value) > maximum
        or any(ord(character) < 32 for character in value)
    ):
        raise ArtifactVerificationError(f"{context} is invalid")
    return value


def _read_placeholder_text(path: Path | str, context: str) -> str:
    try:
        text = Path(path).read_text(encoding="utf-8", errors="strict")
    except (OSError, UnicodeDecodeError) as exc:
        raise ArtifactVerificationError(f"{context} is not readable UTF-8") from exc
    if not text.endswith("\n") or "\x00" in text:
        raise ArtifactVerificationError(f"{context} text is invalid")
    if len(text.encode("utf-8")) > 64 * 1024:
        raise ArtifactVerificationError(f"{context} is unexpectedly large")
    return text


def _require_placeholder_fields(
    text: str,
    context: str,
    *,
    heading: str,
    bundle_version: str,
    source_commit: str,
    required_lines: set[str],
    forbidden_lines: set[str],
) -> None:
    lines = {line.strip() for line in text.splitlines()}
    if not text.startswith(f"# {heading}\n"):
        raise ArtifactVerificationError(f"{context} heading is invalid")
    common_required = {
        f"Bundle version: {bundle_version}",
        f"Source commit: {source_commit}",
        "Network fetch allowed: no",
    }
    if forbidden_lines & lines:
        raise ArtifactVerificationError(f"{context} placeholder must not claim completeness")
    missing = (common_required | required_lines) - lines
    if missing:
        raise ArtifactVerificationError(f"{context} placeholder metadata is incomplete")


def verify_license_placeholders(
    licenses_summary: Path | str,
    oss_notices: Path | str,
    *,
    bundle_version: str,
    source_commit: str,
) -> dict[str, str]:
    summary = _read_placeholder_text(licenses_summary, "license summary")
    notices = _read_placeholder_text(oss_notices, "OSS notices")
    _require_placeholder_fields(
        summary,
        "license summary",
        heading="HexDNS Airgap License Summary Placeholder",
        bundle_version=bundle_version,
        source_commit=source_commit,
        required_lines={
            "License completeness: not claimed",
            "Source-offer material: not included",
            "Production release gate: legal review required",
        },
        forbidden_lines={
            "License completeness: claimed",
            "Source-offer material: included",
            "Production release gate: complete",
        },
    )
    _require_placeholder_fields(
        notices,
        "OSS notices",
        heading="HexDNS Airgap OSS Notices Placeholder",
        bundle_version=bundle_version,
        source_commit=source_commit,
        required_lines={
            "OSS notice completeness: not claimed",
            "Third-party license texts: not included",
            "Production release gate: legal review required",
        },
        forbidden_lines={
            "OSS notice completeness: claimed",
            "Third-party license texts: included",
            "Production release gate: complete",
        },
    )
    return {"licenseSummary": str(licenses_summary), "ossNotices": str(oss_notices)}


def verify_package_placeholder(
    path: Path | str, *, bundle_version: str, source_commit: str
) -> dict[str, str]:
    text = _read_placeholder_text(path, "package mirror placeholder")
    _require_placeholder_fields(
        text,
        "package mirror",
        heading="HexDNS Airgap Package Mirror Placeholder",
        bundle_version=bundle_version,
        source_commit=source_commit,
        required_lines={
            "Package mirror completeness: not claimed",
            "Package archives included: no",
            "Production release gate: approved offline package mirror required",
        },
        forbidden_lines={
            "Package mirror completeness: claimed",
            "Package archives included: yes",
            "Production release gate: complete",
        },
    )
    return {"packagePlaceholder": str(path)}


def _package_entries(text: str, context: str) -> set[str]:
    entries: set[str] = set()
    for line in text.splitlines():
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        if ":" in value:
            continue
        if any(character.isspace() for character in value) or "/" in value:
            raise ArtifactVerificationError(f"{context} package entry is invalid")
        entries.add(value)
    if not entries:
        raise ArtifactVerificationError(f"{context} package list is empty")
    return entries


def _verify_package_list_placeholder(
    path: Path | str,
    *,
    bundle_version: str,
    source_commit: str,
    package_format: str,
    required_packages: set[str],
) -> set[str]:
    context = f"{package_format} package list"
    text = _read_placeholder_text(path, context)
    _require_placeholder_fields(
        text,
        context,
        heading=f"HexDNS Airgap {package_format.upper()} Package List Placeholder",
        bundle_version=bundle_version,
        source_commit=source_commit,
        required_lines={
            "Package list completeness: bounded placeholder",
            "Package archives included: no",
            "Production release gate: approved offline package mirror required",
        },
        forbidden_lines={
            "Package list completeness: complete",
            "Package archives included: yes",
            "Production release gate: complete",
        },
    )
    entries = _package_entries(text, context)
    if not required_packages.issubset(entries):
        raise ArtifactVerificationError(f"{context} required placeholders are incomplete")
    return entries


def verify_package_list_placeholders(
    rpm_list: Path | str,
    deb_list: Path | str,
    *,
    bundle_version: str,
    source_commit: str,
) -> dict[str, int]:
    rpm_entries = _verify_package_list_placeholder(
        rpm_list,
        bundle_version=bundle_version,
        source_commit=source_commit,
        package_format="rpm",
        required_packages={"ca-certificates", "tar", "gzip", "docker", "docker-compose-plugin"},
    )
    deb_entries = _verify_package_list_placeholder(
        deb_list,
        bundle_version=bundle_version,
        source_commit=source_commit,
        package_format="deb",
        required_packages={"ca-certificates", "tar", "gzip", "docker.io", "docker-compose-plugin"},
    )
    return {"rpmPackages": len(rpm_entries), "debPackages": len(deb_entries)}


def verify_advisory_manifest(
    path: Path | str,
    *,
    bundle_version: str,
    source_commit: str,
) -> dict[str, Any]:
    advisory_path = Path(path)
    advisories = _load_json_bytes(advisory_path.read_bytes(), "security advisory manifest")
    if not isinstance(advisories, dict):
        raise ArtifactVerificationError("security advisory manifest must be an object")
    if set(advisories) != {
        "schemaVersion",
        "product",
        "bundleVersion",
        "sourceCommit",
        "generatedAt",
        "ingestionPolicy",
        "advisories",
    }:
        raise ArtifactVerificationError("security advisory manifest schema is invalid")
    if advisories.get("schemaVersion") != ADVISORY_SCHEMA_VERSION:
        raise ArtifactVerificationError("security advisory manifest schema is unsupported")
    if advisories.get("product") != "HexDNS Airgap":
        raise ArtifactVerificationError("security advisory manifest product identity is invalid")
    if advisories.get("bundleVersion") != bundle_version:
        raise ArtifactVerificationError("security advisory manifest bundle version is stale")
    if advisories.get("sourceCommit") != source_commit:
        raise ArtifactVerificationError("security advisory manifest source commit is stale")
    _parse_utc_timestamp(advisories.get("generatedAt"), "security advisory manifest generatedAt")

    policy = advisories.get("ingestionPolicy")
    if (
        not isinstance(policy, dict)
        or set(policy)
        != {
            "offlineOnly",
            "networkFetchAllowed",
            "failClosedOnInvalidAdvisory",
            "humanTriageRequiredForAffected",
            "requiredFields",
        }
        or policy.get("offlineOnly") is not True
        or policy.get("networkFetchAllowed") is not False
        or policy.get("failClosedOnInvalidAdvisory") is not True
        or policy.get("humanTriageRequiredForAffected") is not True
        or policy.get("requiredFields")
        != ["id", "source", "severity", "status", "components", "summary", "triage"]
    ):
        raise ArtifactVerificationError("security advisory ingestion policy is invalid")

    entries = advisories.get("advisories")
    if not isinstance(entries, list):
        raise ArtifactVerificationError("security advisory entries are invalid")
    seen_ids: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {
            "id",
            "source",
            "severity",
            "status",
            "publishedAt",
            "modifiedAt",
            "components",
            "summary",
            "references",
            "triage",
        }:
            raise ArtifactVerificationError("security advisory entry schema is invalid")
        advisory_id = _safe_public_text(entry.get("id"), "security advisory id", maximum=128)
        if re.fullmatch(r"(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|[A-Z0-9][A-Z0-9_.:-]{2,127})", advisory_id) is None:
            raise ArtifactVerificationError("security advisory id is invalid")
        if advisory_id in seen_ids:
            raise ArtifactVerificationError("security advisory entries contain duplicate IDs")
        seen_ids.add(advisory_id)
        if entry.get("source") not in ADVISORY_SOURCES:
            raise ArtifactVerificationError("security advisory source is invalid")
        if entry.get("severity") not in ADVISORY_SEVERITIES:
            raise ArtifactVerificationError("security advisory severity is invalid")
        status = entry.get("status")
        if status not in ADVISORY_STATUSES:
            raise ArtifactVerificationError("security advisory status is invalid")
        for key in ("publishedAt", "modifiedAt"):
            if entry.get(key) is not None:
                _parse_utc_timestamp(entry.get(key), f"security advisory {key}")
        components = entry.get("components")
        if (
            not isinstance(components, list)
            or not components
            or len(components) != len(set(components))
            or any(
                not isinstance(component, str)
                or not component
                or len(component) > 128
                or any(ord(character) < 32 for character in component)
                for component in components
            )
        ):
            raise ArtifactVerificationError("security advisory components are invalid")
        _safe_public_text(entry.get("summary"), "security advisory summary", maximum=1024)
        references = entry.get("references")
        if (
            not isinstance(references, list)
            or len(references) != len(set(references))
            or any(
                not isinstance(reference, str)
                or len(reference) > 512
                or re.fullmatch(r"https://[A-Za-z0-9][A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*", reference) is None
                for reference in references
            )
        ):
            raise ArtifactVerificationError("security advisory references are invalid")
        triage = entry.get("triage")
        if not isinstance(triage, dict) or set(triage) != {
            "owner",
            "decision",
            "decidedAt",
            "expiresAt",
            "notes",
        }:
            raise ArtifactVerificationError("security advisory triage is invalid")
        owner = _safe_public_text(
            triage.get("owner"),
            "security advisory triage owner",
            required=status in {"affected", "accepted_risk"},
            maximum=128,
        )
        decision = _safe_public_text(
            triage.get("decision"),
            "security advisory triage decision",
            required=status in {"affected", "accepted_risk"},
            maximum=512,
        )
        _safe_public_text(
            triage.get("notes"),
            "security advisory triage notes",
            required=False,
            maximum=1024,
        )
        if triage.get("decidedAt") is not None:
            _parse_utc_timestamp(triage.get("decidedAt"), "security advisory triage decidedAt")
        elif status in {"affected", "accepted_risk"}:
            raise ArtifactVerificationError("security advisory affected triage is incomplete")
        if triage.get("expiresAt") is not None:
            _parse_utc_timestamp(triage.get("expiresAt"), "security advisory triage expiresAt")
        elif status in {"affected", "accepted_risk"}:
            raise ArtifactVerificationError("security advisory affected triage is incomplete")
        if status in {"affected", "accepted_risk"} and (not owner or not decision):
            raise ArtifactVerificationError("security advisory affected triage is incomplete")
    return advisories


def verify_vulnerability_report(
    path: Path | str, *, bundle_version: str, source_commit: str
) -> dict[str, Any]:
    report = _load_json_bytes(Path(path).read_bytes(), "vulnerability report")
    if not isinstance(report, dict):
        raise ArtifactVerificationError("vulnerability report must be an object")
    if set(report) != {
        "schemaVersion",
        "product",
        "bundleVersion",
        "sourceCommit",
        "generatedAt",
        "scanner",
        "vulnerabilities",
        "limitations",
    }:
        raise ArtifactVerificationError("vulnerability report schema is invalid")
    if report.get("schemaVersion") != VULNERABILITY_REPORT_SCHEMA_VERSION:
        raise ArtifactVerificationError("vulnerability report schema is unsupported")
    if report.get("product") != "HexDNS Airgap":
        raise ArtifactVerificationError("vulnerability report product identity is invalid")
    if report.get("bundleVersion") != bundle_version:
        raise ArtifactVerificationError("vulnerability report bundle version is stale")
    if report.get("sourceCommit") != source_commit:
        raise ArtifactVerificationError("vulnerability report source commit is stale")
    _parse_utc_timestamp(report.get("generatedAt"), "vulnerability report generatedAt")
    scanner = report.get("scanner")
    if (
        not isinstance(scanner, dict)
        or set(scanner)
        != {
            "mode",
            "networkFetchAllowed",
            "humanTriageRequiredForFindings",
            "legalReviewRequired",
        }
        or scanner.get("mode") != "placeholder"
        or scanner.get("networkFetchAllowed") is not False
        or scanner.get("humanTriageRequiredForFindings") is not True
        or scanner.get("legalReviewRequired") is not True
    ):
        raise ArtifactVerificationError("vulnerability report scanner metadata is invalid")
    if report.get("vulnerabilities") != []:
        raise ArtifactVerificationError("placeholder vulnerability report must not claim findings")
    limitations = report.get("limitations")
    if (
        not isinstance(limitations, list)
        or not limitations
        or any(not isinstance(item, str) or not item for item in limitations)
    ):
        raise ArtifactVerificationError("vulnerability report limitations are invalid")
    return report


def verify_sbom_placeholder(
    path: Path | str, *, bundle_version: str, source_commit: str
) -> dict[str, Any]:
    sbom = _load_json_bytes(Path(path).read_bytes(), "SBOM placeholder")
    if not isinstance(sbom, dict):
        raise ArtifactVerificationError("SBOM placeholder must be an object")
    if set(sbom) != {
        "schemaVersion",
        "product",
        "bundleVersion",
        "sourceCommit",
        "generatedAt",
        "placeholder",
        "networkFetchAllowed",
        "limitations",
        "components",
    }:
        raise ArtifactVerificationError("SBOM placeholder schema is invalid")
    if sbom.get("schemaVersion") != SBOM_PLACEHOLDER_SCHEMA_VERSION:
        raise ArtifactVerificationError("SBOM placeholder schema is unsupported")
    if sbom.get("product") != "HexDNS Airgap":
        raise ArtifactVerificationError("SBOM placeholder product identity is invalid")
    if sbom.get("bundleVersion") != bundle_version:
        raise ArtifactVerificationError("SBOM placeholder bundle version is stale")
    if sbom.get("sourceCommit") != source_commit:
        raise ArtifactVerificationError("SBOM placeholder source commit is stale")
    _parse_utc_timestamp(sbom.get("generatedAt"), "SBOM placeholder generatedAt")
    if sbom.get("placeholder") is not True or sbom.get("networkFetchAllowed") is not False:
        raise ArtifactVerificationError("SBOM placeholder policy is invalid")
    limitations = sbom.get("limitations")
    if (
        not isinstance(limitations, list)
        or not limitations
        or any(not isinstance(item, str) or not item for item in limitations)
    ):
        raise ArtifactVerificationError("SBOM placeholder limitations are invalid")
    if sbom.get("components") != []:
        raise ArtifactVerificationError("SBOM placeholder must not claim component inventory")
    return sbom


def verify_bundle_metadata(bundle: Path | str) -> tuple[str, dict[str, Any]]:
    supplied = Path(bundle).absolute()
    if supplied.is_symlink():
        raise ArtifactVerificationError("bundle root must not be a symlink")
    try:
        root = supplied.resolve(strict=True)
    except OSError as exc:
        raise ArtifactVerificationError("bundle directory does not exist") from exc
    if not root.is_dir():
        raise ArtifactVerificationError("bundle path is not a directory")
    if stat.S_IMODE(root.stat().st_mode) & 0o022:
        raise ArtifactVerificationError("bundle root must not be group or world writable")

    actual_files = _actual_bundle_files(root)
    version_path = _regular_file(root, "VERSION", "bundle VERSION")
    version = require_product_version_bytes(version_path.read_bytes(), "bundle VERSION")
    manifest_path = _regular_file(root, "manifest.json", "bundle manifest")
    _reject_group_world_writable(manifest_path, "bundle manifest")
    manifest = _load_json_bytes(manifest_path.read_bytes(), "bundle manifest")
    if not isinstance(manifest, dict):
        raise ArtifactVerificationError("bundle manifest must be an object")
    if set(manifest) != MANIFEST_KEYS:
        raise ArtifactVerificationError("bundle manifest top-level schema is incomplete or unknown")
    if manifest.get("schemaVersion") != "hexdns.airgap.bundle/v1":
        raise ArtifactVerificationError("bundle manifest schema is unsupported")
    if manifest.get("product") != "HexDNS Airgap":
        raise ArtifactVerificationError("bundle manifest product identity is invalid")
    _parse_utc_timestamp(manifest.get("builtAt"), "bundle manifest build")
    git = manifest.get("git")
    if (
        not isinstance(git, dict)
        or set(git) != {"commit", "dirty"}
        or not isinstance(git.get("commit"), str)
        or re.fullmatch(r"[0-9a-f]{7,40}", git["commit"]) is None
        or not isinstance(git.get("dirty"), bool)
    ):
        raise ArtifactVerificationError("bundle manifest Git provenance is invalid")
    anti_rollback = manifest.get("antiRollback")
    if (
        not isinstance(anti_rollback, dict)
        or set(anti_rollback)
        != {
            "enabled",
            "policyVersion",
            "minimumAcceptedBundleVersion",
            "sourceCommit",
            "rejectOlderBundleVersion",
            "rejectUnknownInstalledVersion",
        }
        or anti_rollback.get("enabled") is not True
        or anti_rollback.get("policyVersion") != 1
        or anti_rollback.get("minimumAcceptedBundleVersion") != manifest.get("bundleVersion")
        or anti_rollback.get("sourceCommit") != git.get("commit")
        or anti_rollback.get("rejectOlderBundleVersion") is not True
        or anti_rollback.get("rejectUnknownInstalledVersion") is not True
    ):
        raise ArtifactVerificationError("bundle anti-rollback metadata is invalid")
    advisory_ingestion = manifest.get("advisoryIngestion")
    if (
        not isinstance(advisory_ingestion, dict)
        or set(advisory_ingestion)
        != {
            "enabled",
            "policyVersion",
            "advisoryFile",
            "offlineOnly",
            "networkFetchAllowed",
            "failClosedOnInvalidAdvisory",
            "humanTriageRequiredForAffected",
        }
        or advisory_ingestion.get("enabled") is not True
        or advisory_ingestion.get("policyVersion") != 1
        or advisory_ingestion.get("advisoryFile") != ADVISORY_MANIFEST_PATH
        or advisory_ingestion.get("offlineOnly") is not True
        or advisory_ingestion.get("networkFetchAllowed") is not False
        or advisory_ingestion.get("failClosedOnInvalidAdvisory") is not True
        or advisory_ingestion.get("humanTriageRequiredForAffected") is not True
    ):
        raise ArtifactVerificationError("bundle advisory-ingestion metadata is invalid")
    build_host = manifest.get("buildHost")
    if not isinstance(build_host, dict) or set(build_host) != {"os", "arch", "python"}:
        raise ArtifactVerificationError("bundle manifest build-host metadata is invalid")
    if any(
        not isinstance(build_host.get(key), str)
        or not build_host[key]
        or any(ord(character) < 32 for character in build_host[key])
        for key in ("os", "arch", "python")
    ):
        raise ArtifactVerificationError("bundle manifest build-host metadata is invalid")
    for key in ("supportedInstallModes", "requiredRuntimeTools", "components", "warnings"):
        values = manifest.get(key)
        if (
            not isinstance(values, list)
            or (key != "warnings" and not values)
            or any(not isinstance(value, str) or not value for value in values)
            or len(values) != len(set(values))
        ):
            raise ArtifactVerificationError(f"bundle manifest {key} is invalid")
    ports = manifest.get("requiredPorts")
    if (
        not isinstance(ports, list)
        or not ports
        or any(not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535 for port in ports)
        or len(ports) != len(set(ports))
    ):
        raise ArtifactVerificationError("bundle manifest required ports are invalid")
    resources = manifest.get("minimumResources")
    if not isinstance(resources, dict) or set(resources) != {"cpuCores", "memoryMiB", "diskGiB"}:
        raise ArtifactVerificationError("bundle manifest minimum resources are invalid")
    if any(
        not isinstance(resources[key], int)
        or isinstance(resources[key], bool)
        or resources[key] <= 0
        for key in resources
    ):
        raise ArtifactVerificationError("bundle manifest minimum resources are invalid")
    for key in ("productVersion", "bundleVersion"):
        value = manifest.get(key)
        if not isinstance(value, str) or PRODUCT_VERSION_RE.fullmatch(value) is None:
            raise ArtifactVerificationError(f"bundle manifest {key} is not canonical")
        if value != version:
            raise ArtifactVerificationError(f"bundle manifest {key} conflicts with bundle VERSION")

    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        raise ArtifactVerificationError("bundle manifest artifacts are missing")
    by_path: dict[str, dict[str, Any]] = {}
    for item in artifacts:
        if not isinstance(item, dict):
            raise ArtifactVerificationError("bundle manifest contains an invalid artifact")
        if set(item) != {"path", "component", "sizeBytes", "sha256", "mode"}:
            raise ArtifactVerificationError("bundle manifest artifact schema is invalid")
        relative = _canonical_relative_path(item.get("path"), "artifact")
        if relative in by_path:
            raise ArtifactVerificationError("bundle manifest contains a duplicate artifact path")
        path = _regular_file(root, relative, "artifact")
        size = item.get("sizeBytes")
        digest = item.get("sha256")
        mode = item.get("mode")
        expected_component = "metadata" if relative == "checksums.sha256" else relative.split("/", 1)[0]
        if item.get("component") != expected_component:
            raise ArtifactVerificationError("bundle manifest artifact component is invalid")
        actual_mode = stat.S_IMODE(path.stat().st_mode)
        if not isinstance(size, int) or isinstance(size, bool) or size != path.stat().st_size:
            raise ArtifactVerificationError("bundle manifest artifact size is stale")
        if not isinstance(digest, str) or SHA256_RE.fullmatch(digest) is None or digest != _sha256(path):
            raise ArtifactVerificationError("bundle manifest artifact checksum is stale")
        if mode != oct(actual_mode):
            raise ArtifactVerificationError("bundle manifest artifact mode is stale")
        if actual_mode & 0o022:
            raise ArtifactVerificationError("bundle artifact is group or world writable")
        by_path[relative] = item

    missing = REQUIRED_BUNDLE_ARTIFACTS - set(by_path)
    if missing:
        raise ArtifactVerificationError("bundle manifest omits a required release artifact")
    if set(by_path) != actual_files - MANIFEST_METADATA:
        raise ArtifactVerificationError("bundle manifest and actual file inventory differ")
    for relative in ("bin/hexdns-manager", "bin/hexdns-agent"):
        if stat.S_IMODE((root / relative).stat().st_mode) & 0o111 == 0:
            raise ArtifactVerificationError("bundled executable is not executable")
    verify_advisory_manifest(
        _regular_file(root, ADVISORY_MANIFEST_PATH, "security advisory manifest"),
        bundle_version=version,
        source_commit=git["commit"],
    )
    verify_vulnerability_report(
        _regular_file(root, VULNERABILITY_REPORT_PATH, "vulnerability report"),
        bundle_version=version,
        source_commit=git["commit"],
    )
    verify_sbom_placeholder(
        _regular_file(root, SBOM_PLACEHOLDER_PATH, "SBOM placeholder"),
        bundle_version=version,
        source_commit=git["commit"],
    )
    verify_license_placeholders(
        _regular_file(root, LICENSE_SUMMARY_PATH, "license summary"),
        _regular_file(root, OSS_NOTICES_PATH, "OSS notices"),
        bundle_version=version,
        source_commit=git["commit"],
    )
    verify_package_placeholder(
        _regular_file(root, PACKAGE_PLACEHOLDER_PATH, "package mirror placeholder"),
        bundle_version=version,
        source_commit=git["commit"],
    )
    verify_package_list_placeholders(
        _regular_file(root, PACKAGE_RPM_LIST_PATH, "RPM package list"),
        _regular_file(root, PACKAGE_DEB_LIST_PATH, "DEB package list"),
        bundle_version=version,
        source_commit=git["commit"],
    )

    checksums = _parse_checksums((root / "checksums.sha256").read_bytes())
    if set(checksums) != set(by_path) - {"checksums.sha256"}:
        raise ArtifactVerificationError("checksums and manifest artifact inventories differ")
    for relative, digest in checksums.items():
        if digest != by_path[relative]["sha256"]:
            raise ArtifactVerificationError("checksums and manifest artifact hashes differ")

    manifest_sum_path = _regular_file(root, "manifest.sha256", "manifest checksum")
    _reject_group_world_writable(manifest_sum_path, "manifest checksum")
    manifest_sum = manifest_sum_path.read_bytes()
    expected_manifest_sum = f"{_sha256(manifest_path)}  manifest.json\n".encode("ascii")
    if manifest_sum != expected_manifest_sum:
        raise ArtifactVerificationError("manifest checksum is stale")

    signature = manifest.get("signature")
    signature_path = _regular_file(root, "manifest.sig", "manifest signature")
    _reject_group_world_writable(signature_path, "manifest signature")
    if (
        not isinstance(signature, dict)
        or set(signature) != {
            "enabled",
            "algorithm",
            "keyId",
            "signatureFile",
            "publicKeyRequired",
        }
        or not isinstance(signature.get("enabled"), bool)
    ):
        raise ArtifactVerificationError("bundle signature metadata is invalid")
    if signature.get("signatureFile") != "manifest.sig":
        raise ArtifactVerificationError("bundle signature file metadata is invalid")
    if signature["enabled"]:
        if (
            signature.get("algorithm") != "Ed25519"
            or signature.get("publicKeyRequired") is not True
            or not isinstance(signature.get("keyId"), str)
            or re.fullmatch(r"[0-9a-f]{16}", signature["keyId"]) is None
            or signature_path.stat().st_size == 0
        ):
            raise ArtifactVerificationError("enabled bundle signature metadata is contradictory")
    elif (
        signature.get("algorithm") != "none"
        or signature.get("publicKeyRequired") is not False
        or signature.get("keyId") != ""
        or signature_path.read_bytes() != b"SIGNING_DISABLED\n"
    ):
        raise ArtifactVerificationError("disabled bundle signature metadata is contradictory")

    build_inputs = manifest.get("buildInputs")
    if not isinstance(build_inputs, dict) or set(build_inputs) != {
        "goImageReference",
        "goImageId",
        "goImagePlatform",
    }:
        raise ArtifactVerificationError("bundle builder metadata is missing")
    builder_reference = build_inputs.get("goImageReference")
    builder_id = build_inputs.get("goImageId")
    builder_platform = build_inputs.get("goImagePlatform")
    if not _valid_builder_reference(builder_reference):
        raise ArtifactVerificationError("bundle builder image reference is invalid or floating")
    if not isinstance(builder_id, str) or re.fullmatch(r"sha256:[0-9a-f]{64}", builder_id) is None:
        raise ArtifactVerificationError("bundle builder image ID is not immutable")
    if not isinstance(builder_platform, str) or re.fullmatch(
        r"linux/[a-z0-9][a-z0-9_.-]*", builder_platform
    ) is None:
        raise ArtifactVerificationError("bundle builder platform is invalid")

    release_images = manifest.get("releaseImages")
    if not isinstance(release_images, dict) or set(release_images) != {"manager", "console"}:
        raise ArtifactVerificationError("bundle release image metadata is missing")
    for component in ("manager", "console"):
        if not _image_reference_matches(release_images[component], version):
            raise ArtifactVerificationError("bundle release image metadata is not version-qualified")
    inventory = _read_inventory(root / "images/images.txt")
    for reference in release_images.values():
        if inventory.count(reference) != 1:
            raise ArtifactVerificationError("bundle image inventory and release image metadata differ")

    return version, manifest


def _bounded_subprocess(
    command: list[str],
    *,
    timeout: float,
    capture_output: bool = True,
    check: bool = False,
) -> subprocess.CompletedProcess[bytes]:
    del capture_output, check
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert process.stdout is not None and process.stderr is not None
    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ, "stdout")
    selector.register(process.stderr, selectors.EVENT_READ, "stderr")
    output = {"stdout": bytearray(), "stderr": bytearray()}
    deadline = time.monotonic() + timeout
    try:
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(command, timeout)
            events = selector.select(min(remaining, 0.2))
            if not events and process.poll() is not None:
                events = [(key, selectors.EVENT_READ) for key in selector.get_map().values()]
            for key, _ in events:
                chunk = os.read(key.fileobj.fileno(), 65536)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                output[key.data].extend(chunk)
                if len(output["stdout"]) + len(output["stderr"]) > PROBE_OUTPUT_LIMIT:
                    raise ArtifactVerificationError("artifact probe exceeded the output limit")
        returncode = process.wait(timeout=max(0.1, deadline - time.monotonic()))
    except BaseException:
        process.kill()
        process.wait()
        raise
    finally:
        selector.close()
    return subprocess.CompletedProcess(
        command,
        returncode,
        bytes(output["stdout"]),
        bytes(output["stderr"]),
    )


def _invoke(runner: Runner | None, command: list[str], timeout: float) -> subprocess.CompletedProcess[bytes]:
    selected = runner or _bounded_subprocess
    try:
        return selected(command, timeout=timeout, capture_output=True, check=False)
    except FileNotFoundError as exc:
        raise ArtifactVerificationError("Docker executable was not found") from exc


def _cleanup_container(runner: Runner | None, docker: str, name: str) -> bool:
    try:
        _invoke(runner, [docker, "rm", "-f", name], 5)
        remaining = _invoke(
            runner,
            [docker, "ps", "-aq", "--filter", f"name=^{name}$"],
            5,
        )
    except (ArtifactVerificationError, subprocess.TimeoutExpired):
        return False
    return remaining.returncode == 0 and not remaining.stdout.strip()


def _evidence_run_label_arguments() -> list[str]:
    value = os.environ.get(EVIDENCE_RUN_ENV, "")
    if not value:
        return []
    if len(value) > 96 or re.fullmatch(r"[a-z0-9][a-z0-9_.-]*", value) is None:
        raise ArtifactVerificationError("evidence run identifier is invalid")
    return ["--label", f"com.hexdns.evidence.run={value}"]


def _sandbox_run(
    *,
    docker: str,
    image_id: str,
    entrypoint: str,
    arguments: list[str],
    timeout_seconds: float,
    runner: Runner | None,
    mount_file: tuple[Path, str] | None = None,
) -> bytes:
    name = "hexdns-version-probe-" + uuid.uuid4().hex
    command = [
        docker,
        "run",
        "--rm",
        "--pull",
        "never",
        "--name",
        name,
        "--label",
        "com.hexdns.evidence.probe=artifact-version",
        *_evidence_run_label_arguments(),
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--pids-limit",
        "64",
        "--memory",
        "128m",
        "--cpus",
        "0.5",
        "--user",
        "65534:65534",
        "--tmpfs",
        f"{PROBE_WORKDIR}:rw,noexec,nosuid,nodev,size=64k,mode=1777",
        "--workdir",
        PROBE_WORKDIR,
    ]
    if mount_file is not None:
        source, destination = mount_file
        if "," in str(source):
            raise ArtifactVerificationError("artifact path cannot be represented as a safe Docker mount")
        command.extend(
            ["--mount", f"type=bind,src={source},dst={destination},readonly"]
        )
    command.extend(["--entrypoint", entrypoint, image_id, *arguments])
    try:
        result = _invoke(runner, command, timeout_seconds)
    except subprocess.TimeoutExpired as exc:
        cleanup_confirmed = _cleanup_container(runner, docker, name)
        message = "artifact probe timed out"
        if not cleanup_confirmed:
            message += " and cleanup could not be confirmed"
        raise ArtifactVerificationError(message) from exc
    except BaseException as exc:
        if not _cleanup_container(runner, docker, name):
            raise ArtifactVerificationError("artifact probe cleanup could not be confirmed") from exc
        raise
    if not _cleanup_container(runner, docker, name):
        raise ArtifactVerificationError("artifact probe cleanup could not be confirmed")
    if result.returncode != 0:
        raise ArtifactVerificationError("artifact probe returned a nonzero status")
    return result.stdout


def _inspect_image(
    reference: str, docker: str, timeout_seconds: float, runner: Runner | None
) -> dict[str, Any]:
    result = _invoke(runner, [docker, "image", "inspect", reference], timeout_seconds)
    if result.returncode != 0:
        raise ArtifactVerificationError("required local image could not be inspected")
    value = _load_json_bytes(result.stdout, "Docker image inspection")
    if not isinstance(value, list) or len(value) != 1 or not isinstance(value[0], dict):
        raise ArtifactVerificationError("Docker image inspection has an invalid shape")
    return value[0]


def verify_bundle(
    bundle: Path | str,
    *,
    docker: str = "docker",
    runtime_image: str = "golang:1.22-alpine",
    timeout_seconds: float = 20,
    runner: Runner | None = None,
) -> dict[str, str]:
    version, _ = verify_bundle_metadata(bundle)
    root = Path(bundle).absolute().resolve(strict=True)
    runtime = _inspect_image(runtime_image, docker, timeout_seconds, runner)
    runtime_id = runtime.get("Id")
    if not isinstance(runtime_id, str) or not runtime_id.startswith("sha256:"):
        raise ArtifactVerificationError("artifact runner has no immutable local image ID")
    manager_output = _sandbox_run(
        docker=docker,
        image_id=runtime_id,
        entrypoint="/usr/bin/env",
        arguments=[
            "-u",
            MANAGER_VERSION_ENV,
            "/artifact/hexdns-manager",
            "version",
        ],
        timeout_seconds=timeout_seconds,
        runner=runner,
        mount_file=(root / "bin/hexdns-manager", "/artifact/hexdns-manager"),
    )
    require_manager_version_output(manager_output, version)
    agent_output = _sandbox_run(
        docker=docker,
        image_id=runtime_id,
        entrypoint="/artifact/hexdns-agent",
        arguments=["version"],
        timeout_seconds=timeout_seconds,
        runner=runner,
        mount_file=(root / "bin/hexdns-agent", "/artifact/hexdns-agent"),
    )
    require_agent_version_output(agent_output, version)
    return {
        "version": version,
        "runnerImageId": runtime_id,
        "runnerOS": str(runtime.get("Os", "unknown")),
        "runnerArchitecture": str(runtime.get("Architecture", "unknown")),
    }


def verify_bundle_against_root(
    expected_file: Path | str,
    bundle: Path | str,
    *,
    manager_image: str,
    console_image: str,
) -> str:
    expected = require_product_version_bytes(Path(expected_file).read_bytes(), "root VERSION")
    bundle_version, manifest = verify_bundle_metadata(bundle)
    if bundle_version != expected:
        raise ArtifactVerificationError("bundle VERSION does not match root VERSION")
    release_images = manifest["releaseImages"]
    if release_images.get("manager") != manager_image or release_images.get("console") != console_image:
        raise ArtifactVerificationError("bundle release-image inventory does not match requested images")
    return expected


def verify_images(
    expected_file: Path | str,
    *,
    manager_image: str,
    console_image: str,
    docker: str = "docker",
    timeout_seconds: float = 20,
    runner: Runner | None = None,
) -> dict[str, str]:
    expected = require_product_version_bytes(
        Path(expected_file).read_bytes(), "root VERSION"
    )
    manager = _inspect_image(manager_image, docker, timeout_seconds, runner)
    console = _inspect_image(console_image, docker, timeout_seconds, runner)
    verify_image_metadata(manager_image, expected, manager, "manager")
    verify_image_metadata(console_image, expected, console, "console")
    manager_id = manager["Id"]
    console_id = console["Id"]

    manager_file = _sandbox_run(
        docker=docker,
        image_id=manager_id,
        entrypoint="/bin/cat",
        arguments=["/app/VERSION"],
        timeout_seconds=timeout_seconds,
        runner=runner,
    )
    require_exact_version_output(manager_file, expected, "Manager image VERSION")
    manager_output = _sandbox_run(
        docker=docker,
        image_id=manager_id,
        entrypoint="/usr/bin/env",
        arguments=[
            "-u",
            MANAGER_VERSION_ENV,
            "/usr/local/bin/hexdns-manager",
            "version",
        ],
        timeout_seconds=timeout_seconds,
        runner=runner,
    )
    require_manager_version_output(manager_output, expected)

    console_file = _sandbox_run(
        docker=docker,
        image_id=console_id,
        entrypoint="/bin/cat",
        arguments=["/app/VERSION"],
        timeout_seconds=timeout_seconds,
        runner=runner,
    )
    require_exact_version_output(console_file, expected, "console image VERSION")
    package = _sandbox_run(
        docker=docker,
        image_id=console_id,
        entrypoint="/bin/cat",
        arguments=["/app/package.json"],
        timeout_seconds=timeout_seconds,
        runner=runner,
    )
    require_console_package_version(package, expected)
    projection_pattern = (
        r"appVersion[[:space:]]*:[[:space:]]*['\"]"
        + re.escape(expected)
        + r"['\"]"
    )
    for output_root in ("/app/dist/client", "/app/dist/server"):
        projection = _sandbox_run(
            docker=docker,
            image_id=console_id,
            entrypoint="/bin/grep",
            arguments=["-R", "-l", "-E", projection_pattern, output_root],
            timeout_seconds=timeout_seconds,
            runner=runner,
        )
        require_dist_version_hit(projection)
    return {
        "version": expected,
        "managerImageId": manager_id,
        "managerOS": str(manager.get("Os", "unknown")),
        "managerArchitecture": str(manager.get("Architecture", "unknown")),
        "consoleImageId": console_id,
        "consoleOS": str(console.get("Os", "unknown")),
        "consoleArchitecture": str(console.get("Architecture", "unknown")),
    }


def verify_all(
    expected_file: Path | str,
    bundle: Path | str,
    *,
    manager_image: str,
    console_image: str,
    docker: str = "docker",
    runtime_image: str = "golang:1.22-alpine",
    timeout_seconds: float = 20,
    runner: Runner | None = None,
) -> dict[str, str]:
    expected = verify_bundle_against_root(
        expected_file,
        bundle,
        manager_image=manager_image,
        console_image=console_image,
    )
    images = verify_images(
        expected_file,
        manager_image=manager_image,
        console_image=console_image,
        docker=docker,
        timeout_seconds=timeout_seconds,
        runner=runner,
    )
    bundle_result = verify_bundle(
        bundle,
        docker=docker,
        runtime_image=runtime_image,
        timeout_seconds=timeout_seconds,
        runner=runner,
    )
    if images["version"] != expected or bundle_result["version"] != expected:
        raise ArtifactVerificationError("artifact set does not share one root product version")
    return {**images, "runnerImageId": bundle_result["runnerImageId"]}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--docker", default=os.environ.get("DOCKER", "docker"))
    parser.add_argument(
        "--timeout-seconds",
        type=float,
        default=float(os.environ.get("HEXDNS_ARTIFACT_VERIFY_TIMEOUT_SECONDS", "20")),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    bundle = subparsers.add_parser("bundle")
    bundle.add_argument("--bundle", required=True)
    bundle.add_argument(
        "--runtime-image",
        default=os.environ.get("HEXDNS_ARTIFACT_RUNTIME_IMAGE", "golang:1.22-alpine"),
    )
    metadata = subparsers.add_parser("bundle-metadata")
    metadata.add_argument("--bundle", required=True)
    advisories = subparsers.add_parser("advisories")
    advisories.add_argument("--path", required=True)
    advisories.add_argument("--bundle-version", required=True)
    advisories.add_argument("--source-commit", required=True)
    vulnerability_report = subparsers.add_parser("vulnerability-report")
    vulnerability_report.add_argument("--path", required=True)
    vulnerability_report.add_argument("--bundle-version", required=True)
    vulnerability_report.add_argument("--source-commit", required=True)
    sbom_placeholder = subparsers.add_parser("sbom-placeholder")
    sbom_placeholder.add_argument("--path", required=True)
    sbom_placeholder.add_argument("--bundle-version", required=True)
    sbom_placeholder.add_argument("--source-commit", required=True)
    license_placeholders = subparsers.add_parser("license-placeholders")
    license_placeholders.add_argument("--licenses-summary", required=True)
    license_placeholders.add_argument("--oss-notices", required=True)
    license_placeholders.add_argument("--bundle-version", required=True)
    license_placeholders.add_argument("--source-commit", required=True)
    package_placeholder = subparsers.add_parser("package-placeholder")
    package_placeholder.add_argument("--path", required=True)
    package_placeholder.add_argument("--bundle-version", required=True)
    package_placeholder.add_argument("--source-commit", required=True)
    package_lists = subparsers.add_parser("package-lists")
    package_lists.add_argument("--rpm-list", required=True)
    package_lists.add_argument("--deb-list", required=True)
    package_lists.add_argument("--bundle-version", required=True)
    package_lists.add_argument("--source-commit", required=True)
    images = subparsers.add_parser("images")
    images.add_argument("--expected-file", default="VERSION")
    images.add_argument("--manager-image", required=True)
    images.add_argument("--console-image", required=True)
    all_artifacts = subparsers.add_parser("all")
    all_artifacts.add_argument("--expected-file", default="VERSION")
    all_artifacts.add_argument("--bundle", required=True)
    all_artifacts.add_argument("--manager-image", required=True)
    all_artifacts.add_argument("--console-image", required=True)
    all_artifacts.add_argument(
        "--runtime-image",
        default=os.environ.get("HEXDNS_ARTIFACT_RUNTIME_IMAGE", "golang:1.22-alpine"),
    )
    reference = subparsers.add_parser("image-reference")
    reference.add_argument("--reference", required=True)
    reference.add_argument("--expected", required=True)
    builder_reference = subparsers.add_parser("builder-reference")
    builder_reference.add_argument("--reference", required=True)
    source_tree = subparsers.add_parser("source-tree")
    source_tree.add_argument("--path", required=True)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if not (0 < args.timeout_seconds <= 300):
        print("verify-artifact-versions: timeout must be between 0 and 300 seconds", file=sys.stderr)
        return 2
    try:
        if args.command == "builder-reference":
            if not _valid_builder_reference(args.reference):
                raise ArtifactVerificationError("builder image reference is invalid or floating")
            print("verify-artifact-versions: builder reference PASS")
        elif args.command == "source-tree":
            verify_source_tree(args.path)
            print("verify-artifact-versions: source tree PASS")
        elif args.command == "image-reference":
            if PRODUCT_VERSION_RE.fullmatch(args.expected) is None or not _image_reference_matches(
                args.reference, args.expected
            ):
                raise ArtifactVerificationError("release image reference is invalid")
            print("verify-artifact-versions: image reference PASS")
        elif args.command == "advisories":
            advisory_manifest = verify_advisory_manifest(
                args.path,
                bundle_version=args.bundle_version,
                source_commit=args.source_commit,
            )
            print(
                "verify-artifact-versions: security advisories PASS "
                f"count={len(advisory_manifest['advisories'])}"
            )
        elif args.command == "vulnerability-report":
            report = verify_vulnerability_report(
                args.path,
                bundle_version=args.bundle_version,
                source_commit=args.source_commit,
            )
            print(
                "verify-artifact-versions: vulnerability report PASS "
                f"findings={len(report['vulnerabilities'])}"
            )
        elif args.command == "sbom-placeholder":
            sbom = verify_sbom_placeholder(
                args.path,
                bundle_version=args.bundle_version,
                source_commit=args.source_commit,
            )
            print(
                "verify-artifact-versions: SBOM placeholder PASS "
                f"components={len(sbom['components'])}"
            )
        elif args.command == "license-placeholders":
            verify_license_placeholders(
                args.licenses_summary,
                args.oss_notices,
                bundle_version=args.bundle_version,
                source_commit=args.source_commit,
            )
            print("verify-artifact-versions: license placeholders PASS")
        elif args.command == "package-placeholder":
            verify_package_placeholder(
                args.path,
                bundle_version=args.bundle_version,
                source_commit=args.source_commit,
            )
            print("verify-artifact-versions: package placeholder PASS")
        elif args.command == "package-lists":
            package_counts = verify_package_list_placeholders(
                args.rpm_list,
                args.deb_list,
                bundle_version=args.bundle_version,
                source_commit=args.source_commit,
            )
            print(
                "verify-artifact-versions: package lists PASS "
                f"rpm={package_counts['rpmPackages']} deb={package_counts['debPackages']}"
            )
        elif args.command == "bundle-metadata":
            version, manifest = verify_bundle_metadata(args.bundle)
            print(
                "verify-artifact-versions: bundle metadata PASS "
                f"version={version} artifacts={len(manifest['artifacts'])}"
            )
        elif args.command == "bundle":
            result = verify_bundle(
                args.bundle,
                docker=args.docker,
                runtime_image=args.runtime_image,
                timeout_seconds=args.timeout_seconds,
            )
            print(
                "verify-artifact-versions: bundle SELF-CONSISTENCY PASS "
                f"version={result['version']} runner={result['runnerImageId']} "
                f"platform={result['runnerOS']}/{result['runnerArchitecture']}"
            )
        elif args.command == "images":
            result = verify_images(
                args.expected_file,
                manager_image=args.manager_image,
                console_image=args.console_image,
                docker=args.docker,
                timeout_seconds=args.timeout_seconds,
            )
            print(
                "verify-artifact-versions: images PASS "
                f"version={result['version']} manager={result['managerImageId']} "
                f"console={result['consoleImageId']} "
                f"platform={result['managerOS']}/{result['managerArchitecture']}"
            )
        else:
            result = verify_all(
                args.expected_file,
                args.bundle,
                manager_image=args.manager_image,
                console_image=args.console_image,
                docker=args.docker,
                runtime_image=args.runtime_image,
                timeout_seconds=args.timeout_seconds,
            )
            print(
                "verify-artifact-versions: complete artifact set PASS "
                f"version={result['version']} manager={result['managerImageId']} "
                f"console={result['consoleImageId']} runner={result['runnerImageId']}"
            )
    except ArtifactVerificationError as exc:
        print(f"verify-artifact-versions: ERROR: {exc}", file=sys.stderr)
        return 1
    except OSError:
        print("verify-artifact-versions: ERROR: artifact I/O failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
