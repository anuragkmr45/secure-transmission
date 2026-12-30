#!/usr/bin/env python3
"""Verify and transfer the bounded HexDNS frontend-quality image closure.

The manifest digest is deliberately supplied outside the candidate bundle.  This
tool does not turn an unsigned digest into release provenance; it provides a
strict content boundary for the T0398 prebuilt-artifact qualification only.
"""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import errno
import gzip
import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO


SCHEMA = "hexdns.frontend-quality.images/v1"
PLATFORM = "linux/arm64"
ROLES = ("quality", "manager", "postgres", "bun", "playwright")
BUN_VERSION = "1.3.5"
PLAYWRIGHT_VERSION = "1.60.0"
BUN_REFERENCE = (
    "oven/bun@sha256:"
    "e90cdbaf9ccdb3d4bd693aa335c3310a6004286a880f62f79b18f9b1312a8ec3"
)
PLAYWRIGHT_REFERENCE = (
    "mcr.microsoft.com/playwright@sha256:"
    "9bd26ad900bb5e0f4dee75839e957a89ae89c2b7ab1e76050e559790e946b948"
)
HEX = re.compile(r"^[0-9a-f]{64}$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
GIT_SHA = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
RUN_ID = re.compile(r"^[a-z0-9][a-z0-9.-]{0,63}$")
MAX_MANIFEST_BYTES = 64 * 1024
MAX_METADATA_BYTES = 8 * 1024 * 1024
MAX_ARCHIVE_BYTES = 16 * 1024 * 1024 * 1024
MAX_AGGREGATE_BYTES = 32 * 1024 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 4096
MAX_LAYERS = 256
MAX_UNCOMPRESSED_LAYER_BYTES = 32 * 1024 * 1024 * 1024
DOCKER_TIMEOUT_SECONDS = 1800
QUALIFICATION_TIMEOUT_SECONDS = 3600
EGRESS_ATTESTATION_MAX_WINDOW_SECONDS = 24 * 60 * 60
EGRESS_ATTESTATION_MIN_REMAINING_SECONDS = QUALIFICATION_TIMEOUT_SECONDS + 300
PROCESS_GROUP_TERMINATION_GRACE_SECONDS = 10
RUNTIME_CONFIG_KEYS = (
    "User",
    "Env",
    "Entrypoint",
    "Cmd",
    "WorkingDir",
    "ExposedPorts",
    "Volumes",
    "StopSignal",
    "Healthcheck",
    "Shell",
)
TOP_LEVEL_KEYS = {
    "schemaVersion",
    "product",
    "productVersion",
    "platform",
    "createdEpoch",
    "source",
    "acquisition",
    "images",
}
SOURCE_KEYS = {
    "sha",
    "fingerprint",
    "dirty",
    "bunLockSha256",
    "frontendContextSha256",
}
ACQUISITION_KEYS = {"mode", "signedProvenance"}
IMAGE_KEYS = {
    "role",
    "reference",
    "sourceImageId",
    "platformManifestDigest",
    "configDigest",
    "platform",
    "labels",
    "archive",
    "size",
    "sha256",
}
INDEX_KEYS = {"schemaVersion", "mediaType", "manifests"}
DESCRIPTOR_KEYS = {"mediaType", "digest", "size", "annotations", "platform"}
MANIFEST_KEYS = {"schemaVersion", "mediaType", "config", "layers", "annotations", "subject"}
CONTENT_DESCRIPTOR_KEYS = {"mediaType", "digest", "size", "annotations"}
EGRESS_ATTESTATION_KEYS = {
    "schemaVersion",
    "status",
    "scope",
    "daemonIdentitySha256",
    "dockerContextDescriptorSha256",
    "manifestSha256",
    "runId",
    "validFromEpoch",
    "validUntilEpoch",
    "issuer",
    "method",
}
IMPORT_RECEIPT_KEYS = {
    "schemaVersion",
    "manifestSha256",
    "daemonIdentitySha256",
    "dockerContextDescriptorSha256",
    "platform",
    "source",
    "images",
    "approvals",
}
IMPORT_RECEIPT_SOURCE_KEYS = {
    "sha",
    "fingerprint",
    "bunLockSha256",
    "frontendContextSha256",
}
IMPORT_RECEIPT_IMAGE_KEYS = {
    "role",
    "reference",
    "sourceImageId",
    "platformManifestDigest",
    "configDigest",
    "targetImageId",
}
IMPORT_RECEIPT_APPROVAL_KEYS = {"file", "sha256"}
DOCKER_CONTEXT_ENDPOINT_KEYS = {"Host", "SkipTLSVerify"}
INNER_EVIDENCE_KEYS = {
    "schemaVersion",
    "kind",
    "status",
    "evidenceRunId",
    "runnerRunId",
    "operation",
    "project",
    "productVersion",
    "source",
    "images",
    "runtime",
    "build",
    "lint",
    "browser",
    "contract",
    "cleanup",
    "timing",
}
INNER_SOURCE_KEYS = {"sha", "fingerprint", "bunLockSha256", "contextSha256"}
INNER_IMAGE_KEYS = {
    "quality",
    "manager",
    "postgres",
    "bun",
    "playwright",
    "platform",
}
INNER_RUNTIME_KEYS = {"dockerServerVersion"}
INNER_BUILD_KEYS = {
    "status",
    "serverEntry",
    "clientJavaScript",
    "compiledProductVersion",
    "clientJavaScriptFiles",
}
INNER_LINT_KEYS = {"status", "files", "errors", "warnings"}
INNER_BROWSER_KEYS = {
    "status",
    "productVersion",
    "bun",
    "playwright",
    "platform",
    "chromiumRevision",
    "chromiumVersion",
}
INNER_CONTRACT_KEYS = {
    "status",
    "discovered",
    "expected",
    "executed",
    "skipped",
    "unexpected",
    "flaky",
}
INNER_CLEANUP_KEYS = {
    "projectContainers",
    "projectVolumes",
    "projectNetworks",
    "runnerContainers",
    "sourceUnchanged",
    "transientRunRootRemoved",
}
INNER_TIMING_KEYS = {"startedEpoch", "completedEpoch", "durationSeconds"}


class BundleError(ValueError):
    """Controlled candidate rejection without echoing candidate contents."""


class DuplicateJSONKey(ValueError):
    pass


@dataclass(frozen=True)
class VerifiedImage:
    role: str
    reference: str
    source_image_id: str
    platform_manifest_digest: str
    config_digest: str
    archive: str
    archive_sha256: str
    archive_size: int
    labels: dict[str, str]
    rootfs_diff_ids: tuple[str, ...]
    runtime_config: dict[str, Any]


@dataclass(frozen=True)
class VerifiedBundle:
    root: Path
    manifest_sha256: str
    manifest: dict[str, Any]
    images: tuple[VerifiedImage, ...]


@dataclass(frozen=True)
class SourceImage:
    role: str
    reference: str
    source_image_id: str


@dataclass(frozen=True)
class ImportedBundle:
    manifest_sha256: str
    daemon_identity_sha256: str
    context_descriptor_sha256: str
    approval_root: Path
    target_image_ids: dict[str, str]


@dataclass(frozen=True)
class VerifiedEgressAttestation:
    sha256: str
    valid_from_epoch: int
    valid_until_epoch: int


def json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateJSONKey("duplicate JSON key")
        result[key] = value
    return result


def load_json(body: bytes, context: str) -> Any:
    try:
        text = body.decode("utf-8", errors="strict")
        return json.loads(text, object_pairs_hook=json_object)
    except (
        UnicodeDecodeError,
        json.JSONDecodeError,
        DuplicateJSONKey,
        RecursionError,
        TypeError,
    ) as exc:
        raise BundleError(f"{context} is not valid canonical JSON") from exc


def canonical_json(value: Any) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        + "\n"
    ).encode("utf-8")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def hash_stream(handle: BinaryIO, maximum: int | None = None) -> tuple[str, int]:
    digest = hashlib.sha256()
    total = 0
    while True:
        chunk = handle.read(1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if maximum is not None and total > maximum:
            raise BundleError("archive member exceeds its allowed size")
        digest.update(chunk)
    return digest.hexdigest(), total


def bounded_tar_members(
    archive: tarfile.TarFile, context: str
) -> list[tarfile.TarInfo]:
    result: list[tarfile.TarInfo] = []
    for member in archive:
        if len(result) >= MAX_ARCHIVE_MEMBERS:
            raise BundleError(f"{context} member count is invalid")
        result.append(member)
    if not result:
        raise BundleError(f"{context} member count is invalid")
    return result


def verify_zero_tar_trailer(
    path: Path, members: list[tarfile.TarInfo], context: str
) -> None:
    content_end = max(member.offset_data + member.size for member in members)
    trailer_start = ((content_end + tarfile.BLOCKSIZE - 1) // tarfile.BLOCKSIZE) * tarfile.BLOCKSIZE
    size = path.stat().st_size
    if size - trailer_start < tarfile.BLOCKSIZE * 2:
        raise BundleError(f"{context} trailer is invalid")
    with path.open("rb") as handle:
        handle.seek(trailer_start)
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            if any(chunk):
                raise BundleError(f"{context} contains nonzero trailing data")


def require_exact_keys(value: Any, expected: set[str], context: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != expected:
        raise BundleError(f"{context} schema is invalid")
    return value


def require_string(value: Any, context: str, maximum: int = 4096) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > maximum
        or any(ord(character) < 32 for character in value)
    ):
        raise BundleError(f"{context} is invalid")
    return value


def require_hex(value: Any, context: str) -> str:
    text = require_string(value, context, 64)
    if HEX.fullmatch(text) is None:
        raise BundleError(f"{context} is invalid")
    return text


def require_digest(value: Any, context: str) -> str:
    text = require_string(value, context, 71)
    if DIGEST.fullmatch(text) is None:
        raise BundleError(f"{context} is invalid")
    return text


def require_positive_int(value: Any, context: str, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value <= maximum:
        raise BundleError(f"{context} is invalid")
    return value


def require_nonnegative_int(value: Any, context: str, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= maximum:
        raise BundleError(f"{context} is invalid")
    return value


def canonical_relative(value: Any, context: str) -> str:
    text = require_string(value, f"{context} path")
    if "\\" in text or len(text.encode("utf-8")) > 4096:
        raise BundleError(f"{context} path is invalid")
    path = PurePosixPath(text)
    if (
        path.is_absolute()
        or str(path) != text
        or any(part in {"", ".", ".."} or len(part.encode("utf-8")) > 255 for part in path.parts)
    ):
        raise BundleError(f"{context} path is invalid")
    return text


def file_mode(path: Path) -> int:
    return stat.S_IMODE(path.lstat().st_mode)


def regular_file(path: Path, context: str, maximum: int) -> Path:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise BundleError(f"{context} file is missing") from exc
    if (
        stat.S_ISLNK(metadata.st_mode)
        or not stat.S_ISREG(metadata.st_mode)
        or metadata.st_nlink != 1
    ):
        raise BundleError(
            f"{context} must be a regular non-symlink file with one link"
        )
    if metadata.st_uid != os.geteuid() or file_mode(path) != 0o600:
        raise BundleError(f"{context} ownership or permissions are invalid")
    if not 0 < metadata.st_size <= maximum:
        raise BundleError(f"{context} size is invalid")
    return path


def regular_source_file(path: Path, context: str, maximum: int) -> Path:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise BundleError(f"{context} file is missing") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise BundleError(f"{context} must be a regular non-symlink file")
    if not 0 < metadata.st_size <= maximum:
        raise BundleError(f"{context} size is invalid")
    return path


def real_private_directory(path: Path, context: str) -> Path:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise BundleError(f"{context} directory is missing") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        raise BundleError(f"{context} must be a real directory")
    if metadata.st_uid != os.geteuid() or file_mode(path) != 0o700:
        raise BundleError(f"{context} ownership or permissions are invalid")
    return path.resolve(strict=True)


def run_checked(arguments: list[str], root: Path, context: str, timeout: int = 300) -> bytes:
    try:
        result = subprocess.run(
            arguments,
            cwd=root,
            check=False,
            capture_output=True,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise BundleError(f"{context} failed") from exc
    if (
        result.returncode != 0
        or len(result.stdout) > 1024 * 1024
        or len(result.stderr) > 1024 * 1024
    ):
        raise BundleError(f"{context} failed")
    return result.stdout


def run_docker(
    arguments: list[str], root: Path, context: str, timeout: int = DOCKER_TIMEOUT_SECONDS
) -> bytes:
    return run_checked(["docker", *arguments], root, context, timeout)


def run_context_docker(
    arguments: list[str],
    root: Path,
    docker_context: str,
    operation: str,
    timeout: int = DOCKER_TIMEOUT_SECONDS,
) -> bytes:
    return run_checked(
        ["docker", "--context", docker_context, *arguments],
        root,
        operation,
        timeout,
    )


def current_context_sha256(root: Path) -> str:
    work = root / ".hexdns-airgap-work"
    work.mkdir(mode=0o700, exist_ok=True)
    real_private_directory(work, "frontend quality work root")
    with tempfile.TemporaryDirectory(prefix="frontend-context-verify-", dir=work) as parent:
        output = Path(parent) / "context"
        body = run_checked(
            [
                sys.executable,
                "scripts/quality/prepare_frontend_quality_context.py",
                "--repo-root",
                str(root),
                "--output",
                str(output),
            ],
            root,
            "frontend context derivation",
        )
    try:
        value = body.decode("ascii", errors="strict").strip()
    except UnicodeDecodeError as exc:
        raise BundleError("frontend context derivation failed") from exc
    return require_hex(value, "frontend context digest")


def current_source(root: Path) -> dict[str, Any]:
    version_body = regular_source_file(root / "VERSION", "canonical VERSION", 256).read_bytes()
    try:
        version_text = version_body.decode("ascii", errors="strict")
    except UnicodeDecodeError as exc:
        raise BundleError("canonical product version is invalid") from exc
    if not version_text.endswith("\n") or version_text.count("\n") != 1:
        raise BundleError("canonical product version is invalid")
    version = version_text[:-1]
    sha = run_checked(["git", "rev-parse", "HEAD"], root, "Git SHA lookup").decode().strip()
    if GIT_SHA.fullmatch(sha) is None:
        raise BundleError("Git SHA is invalid")
    dirty = bool(
        run_checked(
            ["git", "status", "--porcelain=v1", "--untracked-files=normal"],
            root,
            "Git status lookup",
        )
    )
    fingerprint = run_checked(
        [
            sys.executable,
            "scripts/quality/incremental_worktree_fingerprint.py",
            "--root",
            str(root),
        ],
        root,
        "source fingerprint derivation",
    ).decode().strip()
    require_hex(fingerprint, "source fingerprint")
    lock = sha256_file(
        regular_source_file(
            root / "hexdns-console/bun.lock", "Bun lock", 16 * 1024 * 1024
        )
    )
    return {
        "productVersion": version,
        "sha": sha,
        "fingerprint": fingerprint,
        "dirty": dirty,
        "bunLockSha256": lock,
        "frontendContextSha256": current_context_sha256(root),
    }


def expected_references(version: str, fingerprint: str, lock: str) -> dict[str, str]:
    return {
        "quality": f"hexdns/frontend-quality:{version}-{fingerprint[:12]}-{lock[:12]}",
        "manager": f"hexdns/frontend-quality-manager:{version}-{fingerprint[:12]}",
        "postgres": "postgres:16-alpine",
        "bun": BUN_REFERENCE,
        "playwright": PLAYWRIGHT_REFERENCE,
    }


def wrapper_value(root: Path, operation: str) -> str:
    body = run_checked(
        ["scripts/quality/frontend-docker.sh", operation],
        root,
        f"frontend quality {operation}",
    )
    try:
        value = body.decode("utf-8", errors="strict").strip()
    except UnicodeDecodeError as exc:
        raise BundleError(f"frontend quality {operation} failed") from exc
    if "\n" in value:
        raise BundleError(f"frontend quality {operation} returned unexpected output")
    return value


def source_images(root: Path, current: dict[str, Any]) -> tuple[SourceImage, ...]:
    expected = expected_references(
        current["productVersion"], current["fingerprint"], current["bunLockSha256"]
    )
    quality_reference = wrapper_value(root, "image-ref")
    manager_reference = wrapper_value(root, "manager-image-ref")
    if quality_reference != expected["quality"] or manager_reference != expected["manager"]:
        raise BundleError("approved image references do not match the current source")
    quality_id = require_digest(wrapper_value(root, "image-id"), "quality source image ID")
    manager_id = require_digest(
        wrapper_value(root, "manager-image-id"), "Manager source image ID"
    )
    postgres_id = require_digest(
        wrapper_value(root, "postgres-image-id"), "PostgreSQL source image ID"
    )
    result = [
        SourceImage("quality", quality_reference, quality_id),
        SourceImage("manager", manager_reference, manager_id),
        SourceImage("postgres", expected["postgres"], postgres_id),
    ]
    for role, reference in (("bun", BUN_REFERENCE), ("playwright", PLAYWRIGHT_REFERENCE)):
        body = run_docker(
            ["image", "inspect", "--format", "{{.Id}}", reference],
            root,
            f"{role} source image inspection",
        )
        try:
            image_id = body.decode("ascii", errors="strict").strip()
        except UnicodeDecodeError as exc:
            raise BundleError(f"{role} source image inspection failed") from exc
        require_digest(image_id, f"{role} source image ID")
        platform = run_docker(
            ["image", "inspect", "--format", "{{.Os}}/{{.Architecture}}", reference],
            root,
            f"{role} source image platform inspection",
        ).decode("ascii", errors="strict").strip()
        if platform != PLATFORM:
            raise BundleError(f"{role} source image platform does not match")
        result.append(SourceImage(role, reference, image_id))
    return tuple(result)


def discover_archive_identity(path: Path) -> tuple[str, str, dict[str, str]]:
    """Derive the runnable platform/config identities from an ID-only Docker save."""

    try:
        with tarfile.open(path, mode="r:") as archive:
            sequence = bounded_tar_members(archive, "exported image archive")
            verify_zero_tar_trailer(path, sequence, "exported image archive")
            members: dict[str, tarfile.TarInfo] = {}
            for member in sequence:
                name = tar_member_name(member.name)
                if name in members:
                    raise BundleError("exported image archive contains a duplicate member")
                if member.issym() or member.islnk() or not (member.isdir() or member.isreg()):
                    raise BundleError("exported image archive contains a link or special member")
                members[name] = member
            docker_manifest = load_json(
                read_tar_member(archive, members, "manifest.json"), "exported Docker manifest"
            )
            if not isinstance(docker_manifest, list) or len(docker_manifest) != 1:
                raise BundleError("exported Docker manifest image count is invalid")
            docker_entry = require_exact_keys(
                docker_manifest[0], {"Config", "RepoTags", "Layers"}, "exported Docker manifest entry"
            )
            if docker_entry.get("RepoTags") is not None:
                raise BundleError("exported ID-only archive unexpectedly contains tags")
            config_path = canonical_relative(docker_entry.get("Config"), "exported config")
            if re.fullmatch(r"blobs/sha256/[0-9a-f]{64}", config_path) is None:
                raise BundleError("exported image config path is invalid")
            config_digest = "sha256:" + config_path.rsplit("/", 1)[1]
            layers = docker_entry.get("Layers")
            if (
                not isinstance(layers, list)
                or not 0 < len(layers) <= MAX_LAYERS
                or len(set(layers)) != len(layers)
            ):
                raise BundleError("exported image layer inventory is invalid")
            for layer in layers:
                canonical_relative(layer, "exported layer")
            index = require_exact_keys(
                load_json(read_tar_member(archive, members, "index.json"), "exported OCI index"),
                INDEX_KEYS,
                "exported OCI index",
            )
            descriptors = index.get("manifests")
            if not isinstance(descriptors, list) or not descriptors or len(descriptors) > 8:
                raise BundleError("exported OCI index is invalid")
            matches: list[str] = []
            for number, raw in enumerate(descriptors):
                item = descriptor(raw, f"exported OCI index item {number}", True)
                name = blob_name(item["digest"])
                body = read_tar_member(archive, members, name)
                if len(body) != item["size"] or hashlib.sha256(body).hexdigest() != item["digest"][7:]:
                    raise BundleError("exported OCI descriptor does not match its blob")
                candidate = validate_oci_manifest(
                    load_json(body, f"exported OCI manifest {number}"),
                    f"exported OCI image {number}",
                )
                candidate_layers = [blob_name(layer["digest"]) for layer in candidate["layers"]]
                if candidate["config"]["digest"] == config_digest and candidate_layers == layers:
                    matches.append(item["digest"])
            if len(matches) != 1:
                raise BundleError("exported archive does not contain one runnable platform manifest")
            config = load_json(read_tar_member(archive, members, config_path), "exported image config")
            if not isinstance(config, dict) or config.get("os") != "linux" or config.get("architecture") != "arm64":
                raise BundleError("exported image config platform is invalid")
            config_section = config.get("config")
            labels = config_section.get("Labels") if isinstance(config_section, dict) else None
            if labels is None:
                labels = {}
            if not isinstance(labels, dict) or any(
                not isinstance(key, str) or not isinstance(value, str) for key, value in labels.items()
            ):
                raise BundleError("exported image labels are invalid")
            return matches[0], config_digest, labels
    except (tarfile.TarError, EOFError) as exc:
        raise BundleError("exported image archive is invalid or truncated") from exc


def safe_bundle_destination(repo: Path, requested: Path) -> tuple[Path, Path]:
    work = repo / ".hexdns-airgap-work"
    work.mkdir(mode=0o700, exist_ok=True)
    work = real_private_directory(work, "frontend quality work root")
    if requested.is_symlink():
        raise BundleError("bundle destination must not be a symbolic link")
    destination = requested.absolute()
    try:
        destination.relative_to(work)
    except ValueError as exc:
        raise BundleError("bundle destination is outside the approved work root") from exc
    if destination == work or destination.exists():
        raise BundleError("bundle destination must be an absent child of the work root")
    parent = destination.parent
    parent_resolved = real_private_directory(parent, "bundle destination parent")
    try:
        destination = parent_resolved / destination.name
        destination.relative_to(work)
    except ValueError as exc:
        raise BundleError("bundle destination is outside the approved work root") from exc
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", destination.name):
        raise BundleError("bundle destination name is invalid")
    return work, destination


def export_bundle(repo_root: Path, requested: Path) -> VerifiedBundle:
    repo = repo_root.resolve(strict=True)
    work, destination = safe_bundle_destination(repo, requested)
    current = current_source(repo)
    candidates = source_images(repo, current)
    staging = work / f".{destination.name}.staging-{uuid.uuid4().hex}"
    if staging.exists() or staging.is_symlink():
        raise BundleError("generated bundle staging path already exists")
    staging.mkdir(mode=0o700)
    images_root = staging / "images"
    images_root.mkdir(mode=0o700)
    try:
        entries: list[dict[str, Any]] = []
        for candidate in candidates:
            archive = images_root / f"{candidate.role}.tar"
            run_docker(
                [
                    "image",
                    "save",
                    "--platform",
                    PLATFORM,
                    "--output",
                    str(archive),
                    candidate.source_image_id,
                ],
                repo,
                f"{candidate.role} image export",
            )
            archive.chmod(0o600)
            size = archive.stat().st_size
            if not 0 < size <= MAX_ARCHIVE_BYTES:
                raise BundleError(f"{candidate.role} image archive size is invalid")
            platform_manifest, config_digest, labels = discover_archive_identity(archive)
            entries.append(
                {
                    "role": candidate.role,
                    "reference": candidate.reference,
                    "sourceImageId": candidate.source_image_id,
                    "platformManifestDigest": platform_manifest,
                    "configDigest": config_digest,
                    "platform": PLATFORM,
                    "labels": labels,
                    "archive": f"images/{candidate.role}.tar",
                    "size": size,
                    "sha256": sha256_file(archive),
                }
            )
        manifest = {
            "schemaVersion": SCHEMA,
            "product": "HexDNS",
            "productVersion": current["productVersion"],
            "platform": PLATFORM,
            "createdEpoch": int(time.time()),
            "source": {
                key: current[key]
                for key in (
                    "sha",
                    "fingerprint",
                    "dirty",
                    "bunLockSha256",
                    "frontendContextSha256",
                )
            },
            "acquisition": {
                "mode": "approved-local-artifact-export",
                "signedProvenance": False,
            },
            "images": entries,
        }
        manifest_path = staging / "manifest.json"
        manifest_path.write_bytes(canonical_json(manifest))
        manifest_path.chmod(0o600)
        manifest_sha256 = sha256_file(manifest_path)
        verified = verify_bundle(repo, staging, manifest_sha256)
        require_absent(destination, "bundle destination")
        rename_no_replace(staging, destination, "bundle destination")
        return VerifiedBundle(destination, manifest_sha256, verified.manifest, verified.images)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise


def validate_manifest(manifest: Any, current: dict[str, Any]) -> tuple[dict[str, Any], ...]:
    value = require_exact_keys(manifest, TOP_LEVEL_KEYS, "manifest top-level")
    if value.get("schemaVersion") != SCHEMA or value.get("product") != "HexDNS":
        raise BundleError("manifest identity is invalid")
    version = require_string(value.get("productVersion"), "product version", 128)
    if version != current["productVersion"]:
        raise BundleError("product version does not match")
    if value.get("platform") != PLATFORM:
        raise BundleError("manifest platform is invalid")
    require_positive_int(value.get("createdEpoch"), "manifest creation epoch", 2**63 - 1)
    acquisition = require_exact_keys(value.get("acquisition"), ACQUISITION_KEYS, "acquisition")
    if acquisition != {
        "mode": "approved-local-artifact-export",
        "signedProvenance": False,
    }:
        raise BundleError("acquisition boundary is invalid")
    source = require_exact_keys(value.get("source"), SOURCE_KEYS, "source")
    if source.get("sha") != current["sha"]:
        raise BundleError("source SHA does not match")
    fingerprint = require_hex(source.get("fingerprint"), "source fingerprint")
    if fingerprint != current["fingerprint"]:
        raise BundleError("source fingerprint does not match")
    if source.get("dirty") is not current["dirty"]:
        raise BundleError("source dirty state does not match")
    lock = require_hex(source.get("bunLockSha256"), "Bun lock digest")
    if lock != current["bunLockSha256"]:
        raise BundleError("Bun lock digest does not match")
    context = require_hex(source.get("frontendContextSha256"), "frontend context digest")
    if context != current["frontendContextSha256"]:
        raise BundleError("frontend context digest does not match")
    images = value.get("images")
    if not isinstance(images, list) or len(images) != len(ROLES):
        raise BundleError("image roles are invalid")
    checked: list[dict[str, Any]] = []
    roles: list[str] = []
    platform_manifests: set[str] = set()
    configs: set[str] = set()
    archive_digests: set[str] = set()
    references = expected_references(version, fingerprint, lock)
    for raw in images:
        entry = require_exact_keys(raw, IMAGE_KEYS, "image entry")
        role = require_string(entry.get("role"), "image role", 32)
        roles.append(role)
        if role not in references or entry.get("reference") != references[role]:
            raise BundleError("image reference is invalid")
        require_digest(entry.get("sourceImageId"), "source image ID")
        platform_manifest = require_digest(
            entry.get("platformManifestDigest"), "platform manifest digest"
        )
        config_digest = require_digest(entry.get("configDigest"), "image config digest")
        if entry.get("platform") != PLATFORM:
            raise BundleError("image platform is invalid")
        if entry.get("archive") != f"images/{role}.tar":
            raise BundleError("image archive path is invalid")
        require_positive_int(entry.get("size"), "image archive size", MAX_ARCHIVE_BYTES)
        archive_digest = require_hex(entry.get("sha256"), "image archive digest")
        labels = entry.get("labels")
        if not isinstance(labels, dict) or any(
            not isinstance(key, str)
            or not key
            or not isinstance(label, str)
            or any(ord(character) < 32 for character in key + label)
            for key, label in labels.items()
        ):
            raise BundleError("image labels are invalid")
        if role == "quality":
            required = {
                "org.opencontainers.image.version": version,
                "com.hexdns.frontend-quality.bun": BUN_VERSION,
                "com.hexdns.frontend-quality.playwright": PLAYWRIGHT_VERSION,
                "com.hexdns.frontend-quality.bun-lock-sha256": lock,
                "com.hexdns.frontend-quality.source-fingerprint": fingerprint,
                "com.hexdns.frontend-quality.context-sha256": context,
                "com.hexdns.frontend-quality.platform": PLATFORM,
            }
            if any(labels.get(key) != label for key, label in required.items()):
                raise BundleError("quality image labels are invalid")
        if role == "manager" and labels.get("org.opencontainers.image.version") != version:
            raise BundleError("Manager image labels are invalid")
        if (
            platform_manifest in platform_manifests
            or config_digest in configs
            or archive_digest in archive_digests
        ):
            raise BundleError("portable image identities are not unique")
        platform_manifests.add(platform_manifest)
        configs.add(config_digest)
        archive_digests.add(archive_digest)
        checked.append(entry)
    if tuple(roles) != ROLES or len(set(roles)) != len(ROLES):
        raise BundleError("image roles are invalid")
    return tuple(checked)


def tar_member_name(value: str) -> str:
    if not isinstance(value, str) or not value or "\\" in value or any(ord(char) < 32 for char in value):
        raise BundleError("archive member path is invalid")
    if len(value.encode("utf-8")) > 4096:
        raise BundleError("archive member path is invalid")
    path = PurePosixPath(value)
    if (
        path.is_absolute()
        or str(path) != value
        or any(part in {"", ".", ".."} or len(part.encode("utf-8")) > 255 for part in path.parts)
    ):
        raise BundleError("archive member path is invalid")
    return value


def read_tar_member(archive: tarfile.TarFile, members: dict[str, tarfile.TarInfo], name: str) -> bytes:
    member = members.get(name)
    if member is None or not member.isreg() or not 0 < member.size <= MAX_METADATA_BYTES:
        raise BundleError("image archive metadata member is invalid")
    handle = archive.extractfile(member)
    if handle is None:
        raise BundleError("image archive metadata member is invalid")
    body = handle.read(MAX_METADATA_BYTES + 1)
    if len(body) != member.size or len(body) > MAX_METADATA_BYTES:
        raise BundleError("image archive metadata member is invalid")
    return body


def descriptor(value: Any, context: str, allow_platform: bool) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise BundleError(f"{context} descriptor is invalid")
    allowed = DESCRIPTOR_KEYS if allow_platform else CONTENT_DESCRIPTOR_KEYS
    if not set(value).issubset(allowed) or not {"mediaType", "digest", "size"}.issubset(value):
        raise BundleError(f"{context} descriptor is invalid")
    require_string(value.get("mediaType"), f"{context} media type", 256)
    require_digest(value.get("digest"), f"{context} digest")
    require_positive_int(value.get("size"), f"{context} size", MAX_ARCHIVE_BYTES)
    annotations = value.get("annotations", {})
    if not isinstance(annotations, dict) or any(
        not isinstance(key, str)
        or not key
        or len(key.encode("utf-8")) > 256
        or any(ord(character) < 32 for character in key)
        or not isinstance(label, str)
        or len(label.encode("utf-8")) > 4096
        or any(ord(character) < 32 for character in label)
        for key, label in annotations.items()
    ):
        raise BundleError(f"{context} annotations are invalid")
    try:
        if len(canonical_json(annotations)) > MAX_MANIFEST_BYTES:
            raise BundleError(f"{context} annotations are invalid")
    except (TypeError, ValueError, RecursionError) as exc:
        raise BundleError(f"{context} annotations are invalid") from exc
    platform = value.get("platform")
    if platform is not None:
        if not allow_platform or not isinstance(platform, dict):
            raise BundleError(f"{context} platform is invalid")
        selected = (
            platform.get("os") == "linux"
            and platform.get("architecture") == "arm64"
        )
        attestation = (
            platform.get("os") == "unknown"
            and platform.get("architecture") == "unknown"
            and annotations.get("vnd.docker.reference.type")
            == "attestation-manifest"
        )
        if not selected and not attestation:
            raise BundleError(f"{context} platform is invalid")
        if not set(platform).issubset({"os", "architecture", "variant"}):
            raise BundleError(f"{context} platform is invalid")
    return value


def validate_attestation_relationship(
    item: dict[str, Any], image_manifest: dict[str, Any], expected_manifest: str
) -> None:
    annotations = item.get("annotations", {})
    docker_relationship = (
        annotations.get("vnd.docker.reference.type") == "attestation-manifest"
        and annotations.get("vnd.docker.reference.digest") == expected_manifest
    )
    containerd_relationship = (
        annotations.get("io.containerd.manifest.subject") == expected_manifest
    )
    if docker_relationship == containerd_relationship:
        raise BundleError("unexpected OCI index descriptor is present")
    if containerd_relationship and item.get("platform") is not None:
        raise BundleError("containerd attestation descriptor platform is invalid")
    layers = image_manifest.get("layers")
    if not isinstance(layers, list) or not layers:
        raise BundleError("OCI attestation manifest is invalid")
    for layer in layers:
        annotations = layer.get("annotations", {})
        if (
            layer.get("mediaType") != "application/vnd.in-toto+json"
            or not isinstance(annotations, dict)
            or not isinstance(annotations.get("in-toto.io/predicate-type"), str)
            or not annotations["in-toto.io/predicate-type"]
        ):
            raise BundleError("OCI attestation manifest is invalid")


def validate_oci_manifest(value: Any, context: str) -> dict[str, Any]:
    if not isinstance(value, dict) or not set(value).issubset(MANIFEST_KEYS):
        raise BundleError(f"{context} manifest is invalid")
    if not {"schemaVersion", "mediaType", "config", "layers"}.issubset(value):
        raise BundleError(f"{context} manifest is invalid")
    if value.get("schemaVersion") != 2 or not isinstance(value.get("layers"), list):
        raise BundleError(f"{context} manifest is invalid")
    descriptor(value.get("config"), f"{context} config", False)
    layers = value["layers"]
    if len(layers) > MAX_LAYERS:
        raise BundleError(f"{context} manifest has too many layers")
    for index, layer in enumerate(layers):
        descriptor(layer, f"{context} layer {index}", False)
    return value


def blob_name(digest: str) -> str:
    return f"blobs/sha256/{digest.removeprefix('sha256:')}"


def verify_layer_diff_id(
    archive: tarfile.TarFile,
    member: tarfile.TarInfo,
    media_type: str,
    expected: str,
) -> None:
    source = archive.extractfile(member)
    if source is None:
        raise BundleError("image layer is unreadable")
    if media_type.endswith(".tar+gzip") or media_type.endswith(".tar.gzip"):
        try:
            with gzip.GzipFile(fileobj=source, mode="rb") as expanded:
                actual, _ = hash_stream(expanded, MAX_UNCOMPRESSED_LAYER_BYTES)
        except (OSError, EOFError) as exc:
            raise BundleError("image layer compression is invalid") from exc
    elif media_type.endswith(".tar"):
        actual, _ = hash_stream(source, MAX_UNCOMPRESSED_LAYER_BYTES)
    else:
        raise BundleError("image layer media type is unsupported")
    if f"sha256:{actual}" != expected:
        raise BundleError("image rootfs diff ID does not match")


def normalized_runtime_config(value: Any, context: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise BundleError(f"{context} runtime configuration is invalid")
    result: dict[str, Any] = {}
    for key in RUNTIME_CONFIG_KEYS:
        if key in value and value[key] is not None:
            candidate = value[key]
            try:
                encoded = canonical_json(candidate)
            except (TypeError, ValueError, RecursionError) as exc:
                raise BundleError(
                    f"{context} runtime configuration is invalid"
                ) from exc
            if len(encoded) > MAX_METADATA_BYTES:
                raise BundleError(f"{context} runtime configuration is invalid")
            result[key] = candidate
    return result


def verify_image_archive(path: Path, entry: dict[str, Any]) -> VerifiedImage:
    expected_size = require_positive_int(entry.get("size"), "image archive size", MAX_ARCHIVE_BYTES)
    if path.stat().st_size != expected_size:
        raise BundleError("image archive size does not match")
    expected_archive_sha = require_hex(entry.get("sha256"), "image archive digest")
    if sha256_file(path) != expected_archive_sha:
        raise BundleError("image archive digest does not match")
    verified_diff_ids: tuple[str, ...] | None = None
    verified_runtime_config: dict[str, Any] | None = None
    try:
        with tarfile.open(path, mode="r:") as archive:
            sequence = bounded_tar_members(archive, "image archive")
            verify_zero_tar_trailer(path, sequence, "image archive")
            members: dict[str, tarfile.TarInfo] = {}
            casefolded: set[str] = set()
            for member in sequence:
                name = tar_member_name(member.name)
                if name in members or name.casefold() in casefolded:
                    raise BundleError("image archive contains a duplicate member")
                members[name] = member
                casefolded.add(name.casefold())
                if member.issym() or member.islnk() or not (member.isdir() or member.isreg()):
                    raise BundleError("image archive contains a link or special member")
                if member.pax_headers:
                    raise BundleError("image archive contains unsupported PAX metadata")
                if member.isreg() and not 0 < member.size <= MAX_ARCHIVE_BYTES:
                    raise BundleError("image archive member size is invalid")
            directories = {name for name, member in members.items() if member.isdir()}
            if directories != {"blobs", "blobs/sha256"}:
                raise BundleError("image archive directory inventory is invalid")
            files = {name for name, member in members.items() if member.isreg()}
            metadata_files = {"manifest.json", "index.json", "oci-layout"}
            if not metadata_files.issubset(files):
                raise BundleError("image archive metadata inventory is invalid")
            blob_files = files - metadata_files
            if not blob_files or any(
                re.fullmatch(r"blobs/sha256/[0-9a-f]{64}", name) is None for name in blob_files
            ):
                raise BundleError("image archive blob inventory is invalid")

            layout = load_json(read_tar_member(archive, members, "oci-layout"), "OCI layout")
            if layout != {"imageLayoutVersion": "1.0.0"}:
                raise BundleError("OCI layout is invalid")
            docker_manifest = load_json(
                read_tar_member(archive, members, "manifest.json"), "Docker manifest"
            )
            if not isinstance(docker_manifest, list) or len(docker_manifest) != 1:
                raise BundleError("Docker manifest image count is invalid")
            docker_entry = require_exact_keys(
                docker_manifest[0], {"Config", "RepoTags", "Layers"}, "Docker manifest entry"
            )
            if docker_entry.get("RepoTags") is not None:
                raise BundleError("ID-only image archive unexpectedly contains tags")
            config_path = canonical_relative(docker_entry.get("Config"), "Docker config")
            layer_paths = docker_entry.get("Layers")
            if (
                not isinstance(layer_paths, list)
                or not 0 < len(layer_paths) <= MAX_LAYERS
                or len(set(layer_paths)) != len(layer_paths)
                or any(canonical_relative(item, "Docker layer") != item for item in layer_paths)
            ):
                raise BundleError("Docker manifest layer inventory is invalid")

            index = require_exact_keys(
                load_json(read_tar_member(archive, members, "index.json"), "OCI index"),
                INDEX_KEYS,
                "OCI index",
            )
            if (
                index.get("schemaVersion") != 2
                or index.get("mediaType") != "application/vnd.oci.image.index.v1+json"
                or not isinstance(index.get("manifests"), list)
                or not index["manifests"]
                or len(index["manifests"]) > 8
            ):
                raise BundleError("OCI index is invalid")

            blob_digests: dict[str, tuple[tarfile.TarInfo, int]] = {}
            for name in blob_files:
                member = members[name]
                handle = archive.extractfile(member)
                if handle is None:
                    raise BundleError("image blob is unreadable")
                actual, total = hash_stream(handle, MAX_ARCHIVE_BYTES)
                expected = name.rsplit("/", 1)[1]
                if actual != expected or total != member.size:
                    raise BundleError("image blob digest does not match")
                blob_digests[f"sha256:{expected}"] = (member, total)

            expected_manifest = require_digest(
                entry.get("platformManifestDigest"), "platform manifest digest"
            )
            expected_config = require_digest(entry.get("configDigest"), "image config digest")
            used: set[str] = set()
            runnable: dict[str, Any] | None = None
            for number, raw_descriptor in enumerate(index["manifests"]):
                item = descriptor(raw_descriptor, f"OCI index item {number}", True)
                digest = item["digest"]
                blob = blob_digests.get(digest)
                if blob is None or blob[1] != item["size"]:
                    raise BundleError("OCI index descriptor does not match its blob")
                body = read_tar_member(archive, members, blob_name(digest))
                image_manifest = validate_oci_manifest(
                    load_json(body, f"OCI image manifest {number}"), f"OCI image {number}"
                )
                used.add(digest)
                for child in [image_manifest["config"], *image_manifest["layers"]]:
                    child_digest = child["digest"]
                    child_blob = blob_digests.get(child_digest)
                    if child_blob is None or child_blob[1] != child["size"]:
                        raise BundleError("OCI content descriptor does not match its blob")
                    used.add(child_digest)
                annotations = item.get("annotations", {})
                if digest == expected_manifest:
                    if runnable is not None:
                        raise BundleError("multiple runnable platform manifests are present")
                    if annotations.get("config.digest", expected_config) != expected_config:
                        raise BundleError("platform manifest config annotation does not match")
                    runnable = image_manifest
                else:
                    validate_attestation_relationship(
                        item, image_manifest, expected_manifest
                    )
            if runnable is None:
                raise BundleError("runnable platform manifest is missing")
            if runnable["config"]["digest"] != expected_config:
                raise BundleError("platform manifest config digest does not match")
            if config_path != blob_name(expected_config):
                raise BundleError("Docker and OCI config paths do not match")
            runnable_layers = [blob_name(item["digest"]) for item in runnable["layers"]]
            if layer_paths != runnable_layers:
                raise BundleError("Docker and OCI layer inventories do not match")
            if set(blob_digests) != used:
                raise BundleError("image archive contains an unreferenced blob")

            config = load_json(
                read_tar_member(archive, members, blob_name(expected_config)), "image config"
            )
            if not isinstance(config, dict) or config.get("os") != "linux" or config.get("architecture") != "arm64":
                raise BundleError("image config platform is invalid")
            config_section = config.get("config")
            actual_labels = config_section.get("Labels") if isinstance(config_section, dict) else None
            if actual_labels is None:
                actual_labels = {}
            if actual_labels != entry.get("labels"):
                raise BundleError("image config labels do not match")
            verified_runtime_config = normalized_runtime_config(
                config_section, "image config"
            )
            rootfs = config.get("rootfs")
            if (
                not isinstance(rootfs, dict)
                or rootfs.get("type") != "layers"
                or not isinstance(rootfs.get("diff_ids"), list)
                or len(rootfs["diff_ids"]) != len(runnable["layers"])
            ):
                raise BundleError("image config rootfs is invalid")
            for layer_descriptor, diff_id in zip(runnable["layers"], rootfs["diff_ids"], strict=True):
                require_digest(diff_id, "image rootfs diff ID")
                verify_layer_diff_id(
                    archive,
                    members[blob_name(layer_descriptor["digest"])],
                    layer_descriptor["mediaType"],
                    diff_id,
                )
            verified_diff_ids = tuple(rootfs["diff_ids"])
    except (tarfile.TarError, EOFError) as exc:
        raise BundleError("image archive is invalid or truncated") from exc

    if verified_diff_ids is None or verified_runtime_config is None:
        raise BundleError("image rootfs verification did not complete")
    return VerifiedImage(
        role=entry["role"],
        reference=entry["reference"],
        source_image_id=entry["sourceImageId"],
        platform_manifest_digest=entry["platformManifestDigest"],
        config_digest=entry["configDigest"],
        archive=entry["archive"],
        archive_sha256=entry["sha256"],
        archive_size=entry["size"],
        labels=dict(entry["labels"]),
        rootfs_diff_ids=verified_diff_ids,
        runtime_config=verified_runtime_config,
    )


def bundle_file_inventory(root: Path) -> tuple[set[str], set[str]]:
    files: set[str] = set()
    directory_inventory: set[str] = set()
    for current, directories, names in os.walk(root, followlinks=False):
        current_path = Path(current)
        for name in directories:
            path = current_path / name
            if path.is_symlink() or not path.is_dir():
                raise BundleError("bundle contains a symlink or special directory")
            if path.stat().st_uid != os.geteuid() or file_mode(path) != 0o700:
                raise BundleError("bundle directory ownership or permissions are invalid")
            relative = path.relative_to(root).as_posix()
            canonical_relative(relative, "bundle directory")
            directory_inventory.add(relative)
        for name in names:
            path = current_path / name
            relative = path.relative_to(root).as_posix()
            canonical_relative(relative, "bundle")
            regular_file(path, "bundle artifact", MAX_ARCHIVE_BYTES)
            files.add(relative)
    return files, directory_inventory


def verify_bundle(repo_root: Path, bundle: Path, expected_manifest_sha256: str) -> VerifiedBundle:
    expected = require_hex(expected_manifest_sha256, "expected manifest digest")
    repo = repo_root.resolve(strict=True)
    work = repo / ".hexdns-airgap-work"
    work.mkdir(mode=0o700, exist_ok=True)
    work = real_private_directory(work, "frontend quality work root")
    candidate = real_private_directory(bundle, "frontend quality image bundle")
    try:
        candidate.relative_to(work)
    except ValueError as exc:
        raise BundleError("bundle is outside the approved work root") from exc
    if candidate == work:
        raise BundleError("bundle must be below the approved work root")
    manifest_path = regular_file(candidate / "manifest.json", "bundle manifest", MAX_MANIFEST_BYTES)
    actual_manifest_sha256 = sha256_file(manifest_path)
    if actual_manifest_sha256 != expected:
        raise BundleError("manifest digest does not match the independently supplied value")
    body = manifest_path.read_bytes()
    manifest = load_json(body, "manifest")
    if canonical_json(manifest) != body:
        raise BundleError("manifest is not valid canonical JSON")
    before = current_source(repo)
    entries = validate_manifest(manifest, before)
    expected_files = {"manifest.json", *(entry["archive"] for entry in entries)}
    actual_files, actual_directories = bundle_file_inventory(candidate)
    if actual_files != expected_files or actual_directories != {"images"}:
        raise BundleError("bundle contains missing or unexpected files")
    aggregate = sum(entry["size"] for entry in entries)
    if aggregate > MAX_AGGREGATE_BYTES:
        raise BundleError("bundle image archives exceed the aggregate size limit")
    verified = tuple(
        verify_image_archive(
            regular_file(candidate / entry["archive"], f"{entry['role']} archive", MAX_ARCHIVE_BYTES),
            entry,
        )
        for entry in entries
    )
    after = current_source(repo)
    if after != before:
        raise BundleError("reviewed source changed during bundle verification")
    return VerifiedBundle(candidate, actual_manifest_sha256, manifest, verified)


def approval_directory(repo: Path, _manifest: dict[str, Any]) -> Path:
    return repo / ".hexdns-airgap-work/frontend-quality-approvals"


def require_absent(path: Path, context: str) -> None:
    try:
        path.lstat()
    except FileNotFoundError:
        return
    except OSError as exc:
        raise BundleError(f"could not inspect {context}") from exc
    raise BundleError(f"{context} already exists")


def rename_no_replace(source: Path, destination: Path, context: str) -> None:
    library = ctypes.CDLL(None, use_errno=True)
    source_bytes = os.fsencode(source)
    destination_bytes = os.fsencode(destination)
    if sys.platform == "darwin":
        operation = library.renamex_np
        operation.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
        operation.restype = ctypes.c_int
        result = operation(source_bytes, destination_bytes, 0x00000004)
    elif sys.platform.startswith("linux"):
        operation = library.renameat2
        operation.argtypes = [
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_uint,
        ]
        operation.restype = ctypes.c_int
        result = operation(-100, source_bytes, -100, destination_bytes, 0x00000001)
    else:
        raise BundleError(f"atomic no-clobber publication is unsupported for {context}")
    if result == 0:
        return
    error_number = ctypes.get_errno()
    if error_number in {errno.EEXIST, errno.ENOTEMPTY}:
        raise BundleError(f"{context} already exists")
    raise OSError(error_number, os.strerror(error_number), destination)


def validate_docker_selection(docker_context: str, expected_daemon_id: str) -> tuple[str, str]:
    context = require_string(docker_context, "Docker context", 128)
    daemon_id = require_string(expected_daemon_id, "expected Docker daemon identity", 256)
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", context) is None:
        raise BundleError("Docker context is invalid")
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9:_.-]{0,255}", daemon_id) is None:
        raise BundleError("expected Docker daemon identity is invalid")
    if os.environ.get("DOCKER_HOST") or os.environ.get("DOCKER_CONTEXT"):
        raise BundleError("ambient Docker selection is forbidden")
    return context, daemon_id


def context_descriptor_sha256(repo: Path, docker_context: str) -> str:
    body = run_context_docker(
        [
            "context",
            "inspect",
            docker_context,
            "--format",
            "{{json .Endpoints.docker}}",
        ],
        repo,
        docker_context,
        "target Docker context inspection",
    )
    value = require_exact_keys(
        load_json(body, "target Docker context descriptor"),
        DOCKER_CONTEXT_ENDPOINT_KEYS,
        "target Docker context descriptor",
    )
    host = require_string(value.get("Host"), "target Docker context host", 4096)
    if value.get("SkipTLSVerify") is not False:
        raise BundleError("target Docker context descriptor is invalid")
    if not host.startswith("unix://"):
        raise BundleError(
            "target Docker context must use a local Unix socket on the disposable host"
        )
    socket_text = host.removeprefix("unix://")
    socket_path = PurePosixPath(socket_text)
    if (
        not socket_path.is_absolute()
        or str(socket_path) != socket_text
        or any(part in {"", ".", ".."} for part in socket_path.parts)
    ):
        raise BundleError("target Docker context descriptor is invalid")
    return hashlib.sha256(canonical_json(value)).hexdigest()


def assert_context_descriptor(
    repo: Path,
    docker_context: str,
    expected_sha256: str,
) -> None:
    if context_descriptor_sha256(repo, docker_context) != expected_sha256:
        raise BundleError("target Docker context changed during import")


def assert_target_binding(
    repo: Path,
    docker_context: str,
    expected_daemon_id: str,
    expected_context_descriptor_sha256: str,
    *,
    changed: bool,
) -> None:
    assert_daemon_identity(
        repo, docker_context, expected_daemon_id, changed=changed
    )
    assert_context_descriptor(
        repo, docker_context, expected_context_descriptor_sha256
    )


def decode_single_line(body: bytes, context: str, maximum: int = 256) -> str:
    try:
        value = body.decode("ascii", errors="strict").strip()
    except UnicodeDecodeError as exc:
        raise BundleError(f"{context} is invalid") from exc
    if "\n" in value or "\r" in value:
        raise BundleError(f"{context} is invalid")
    return require_string(value, context, maximum)


def assert_daemon_identity(
    repo: Path,
    docker_context: str,
    expected_daemon_id: str,
    *,
    changed: bool,
) -> None:
    actual = decode_single_line(
        run_context_docker(
            ["info", "--format", "{{.ID}}"],
            repo,
            docker_context,
            "target Docker daemon identity inspection",
        ),
        "target Docker daemon identity",
    )
    if actual != expected_daemon_id:
        if changed:
            raise BundleError("target Docker daemon identity changed during import")
        raise BundleError("target Docker daemon identity does not match")


def target_image_inventory(repo: Path, docker_context: str) -> set[str]:
    body = run_context_docker(
        ["image", "ls", "--all", "--quiet", "--no-trunc"],
        repo,
        docker_context,
        "target Docker image inventory",
    )
    try:
        text = body.decode("ascii", errors="strict")
    except UnicodeDecodeError as exc:
        raise BundleError("target Docker image inventory is invalid") from exc
    values = {line for line in text.splitlines() if line}
    if any(DIGEST.fullmatch(value) is None for value in values):
        raise BundleError("target Docker image inventory is invalid")
    return values


def assert_non_image_resources_clean(repo: Path, docker_context: str) -> None:
    for arguments, context in (
        (["ps", "--all", "--quiet", "--no-trunc"], "container"),
        (["volume", "ls", "--quiet"], "volume"),
    ):
        body = run_context_docker(
            arguments,
            repo,
            docker_context,
            f"target Docker {context} inventory",
        )
        if body.strip():
            raise BundleError("target Docker daemon is not clean")
    networks = run_context_docker(
        ["network", "ls", "--format", "{{.Name}}"],
        repo,
        docker_context,
        "target Docker network inventory",
    )
    try:
        names = {line for line in networks.decode("ascii", errors="strict").splitlines() if line}
    except UnicodeDecodeError as exc:
        raise BundleError("target Docker network inventory is invalid") from exc
    if names != {"bridge", "host", "none"}:
        raise BundleError("target Docker daemon is not clean")


def inspect_target_image(
    repo: Path,
    docker_context: str,
    identity: str,
    expected: VerifiedImage,
) -> str:
    body = run_context_docker(
        ["image", "inspect", "--format", "{{json .}}", identity],
        repo,
        docker_context,
        f"target {expected.role} image inspection",
    )
    value = load_json(body, f"target {expected.role} image inspection")
    if not isinstance(value, dict):
        raise BundleError(f"target {expected.role} image inspection is invalid")
    target_id = require_digest(value.get("Id"), f"target {expected.role} image ID")
    if value.get("Os") != "linux" or value.get("Architecture") != "arm64":
        raise BundleError(f"target {expected.role} image platform does not match")
    config = value.get("Config")
    labels = config.get("Labels") if isinstance(config, dict) else None
    if labels is None:
        labels = {}
    if labels != expected.labels:
        raise BundleError(f"target {expected.role} image labels do not match")
    if normalized_runtime_config(
        config, f"target {expected.role} image"
    ) != expected.runtime_config:
        raise BundleError(
            f"target {expected.role} image runtime configuration does not match"
        )
    rootfs = value.get("RootFS")
    if (
        not isinstance(rootfs, dict)
        or rootfs.get("Type") != "layers"
        or rootfs.get("Layers") != list(expected.rootfs_diff_ids)
    ):
        raise BundleError(f"target {expected.role} image rootfs does not match")
    return target_id


def open_verified_archive(path: Path, image: VerifiedImage) -> BinaryIO:
    regular_file(path, f"{image.role} archive", MAX_ARCHIVE_BYTES)
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor_number = os.open(path, flags)
    except OSError as exc:
        raise BundleError(f"{image.role} archive could not be opened safely") from exc
    handle = os.fdopen(descriptor_number, "rb")
    try:
        validate_open_archive(handle, path, image)
    except BaseException:
        handle.close()
        raise
    return handle


def validate_open_archive(
    handle: BinaryIO, path: Path, image: VerifiedImage
) -> None:
    try:
        opened = os.fstat(handle.fileno())
        current = path.lstat()
    except OSError as exc:
        raise BundleError(f"{image.role} archive identity is unavailable") from exc
    if (
        not stat.S_ISREG(opened.st_mode)
        or opened.st_uid != os.geteuid()
        or stat.S_IMODE(opened.st_mode) != 0o600
        or opened.st_nlink != 1
        or opened.st_size != image.archive_size
        or opened.st_dev != current.st_dev
        or opened.st_ino != current.st_ino
        or opened.st_mtime_ns != current.st_mtime_ns
        or opened.st_ctime_ns != current.st_ctime_ns
    ):
        raise BundleError(f"{image.role} archive identity changed during import")
    handle.seek(0)
    actual, total = hash_stream(handle, MAX_ARCHIVE_BYTES)
    handle.seek(0)
    if total != image.archive_size or actual != image.archive_sha256:
        raise BundleError(f"{image.role} archive changed during import")


def load_target_image(
    repo: Path,
    docker_context: str,
    image: VerifiedImage,
    archive: BinaryIO,
) -> None:
    archive.seek(0)
    try:
        result = subprocess.run(
            ["docker", "--context", docker_context, "image", "load"],
            cwd=repo,
            stdin=archive,
            check=False,
            capture_output=True,
            timeout=DOCKER_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise BundleError(f"target {image.role} image load failed") from exc
    if (
        result.returncode != 0
        or len(result.stdout) > 1024 * 1024
        or len(result.stderr) > 1024 * 1024
    ):
        raise BundleError(f"target {image.role} image load failed")


def source_still_matches(repo: Path, manifest: dict[str, Any]) -> None:
    current = current_source(repo)
    source = manifest["source"]
    expected = {
        "productVersion": manifest["productVersion"],
        "sha": source["sha"],
        "fingerprint": source["fingerprint"],
        "dirty": source["dirty"],
        "bunLockSha256": source["bunLockSha256"],
        "frontendContextSha256": source["frontendContextSha256"],
    }
    if current != expected:
        raise BundleError("reviewed source changed during image import")


def write_exclusive(path: Path, body: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor_number = os.open(path, flags, 0o600)
    try:
        os.fchmod(descriptor_number, 0o600)
        with os.fdopen(descriptor_number, "wb", closefd=False) as handle:
            handle.write(body)
            handle.flush()
            os.fsync(handle.fileno())
    finally:
        os.close(descriptor_number)


def legacy_approval_payloads(
    verified: VerifiedBundle, target_image_ids: dict[str, str]
) -> dict[str, bytes]:
    source = verified.manifest["source"]
    version = verified.manifest["productVersion"]
    fingerprint = source["fingerprint"]
    lock = source["bunLockSha256"]
    context = source["frontendContextSha256"]
    return {
        f"{version}-{fingerprint}-{lock}.approved": (
            f"{target_image_ids['quality']} {PLATFORM} {context}\n".encode("ascii")
        ),
        f"manager-{version}-{fingerprint}.approved": (
            f"{target_image_ids['manager']} {PLATFORM} {fingerprint}\n".encode("ascii")
        ),
        f"postgres-16-alpine-{PLATFORM.replace('/', '-')}.approved": (
            f"{target_image_ids['postgres']} {PLATFORM} postgres:16-alpine\n".encode(
                "ascii"
            )
        ),
    }


def publish_import_approvals(
    repo: Path,
    verified: VerifiedBundle,
    context_descriptor_digest: str,
    expected_daemon_id: str,
    target_image_ids: dict[str, str],
) -> Path:
    destination = approval_directory(repo, verified.manifest)
    parent = real_private_directory(destination.parent, "approval destination parent")
    destination = parent / destination.name
    require_absent(destination, "approval destination")
    staging = parent / f".{destination.name}.staging-{uuid.uuid4().hex}"
    require_absent(staging, "approval staging destination")
    staging.mkdir(mode=0o700)
    staging.chmod(0o700)
    source = verified.manifest["source"]
    fingerprint = source["fingerprint"]
    lock = source["bunLockSha256"]
    context = source["frontendContextSha256"]
    approval_payloads = legacy_approval_payloads(verified, target_image_ids)
    receipt = {
        "schemaVersion": "hexdns.frontend-quality.image-import/v1",
        "manifestSha256": verified.manifest_sha256,
        "daemonIdentitySha256": hashlib.sha256(expected_daemon_id.encode("ascii")).hexdigest(),
        "dockerContextDescriptorSha256": context_descriptor_digest,
        "platform": PLATFORM,
        "source": {
            "sha": source["sha"],
            "fingerprint": fingerprint,
            "bunLockSha256": lock,
            "frontendContextSha256": context,
        },
        "images": [
            {
                "role": image.role,
                "reference": image.reference,
                "sourceImageId": image.source_image_id,
                "platformManifestDigest": image.platform_manifest_digest,
                "configDigest": image.config_digest,
                "targetImageId": target_image_ids[image.role],
            }
            for image in verified.images
        ],
        "approvals": [
            {
                "file": name,
                "sha256": hashlib.sha256(body).hexdigest(),
            }
            for name, body in sorted(approval_payloads.items())
        ],
    }
    receipt_name = f"import-{verified.manifest_sha256}.json"
    try:
        for name, body in approval_payloads.items():
            write_exclusive(staging / name, body)
        write_exclusive(staging / receipt_name, canonical_json(receipt))
        directory_fd = os.open(staging, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        parent_fd = os.open(parent, os.O_RDONLY)
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
        require_absent(destination, "approval destination")
        rename_no_replace(staging, destination, "approval destination")
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return destination


def import_bundle(
    repo_root: Path,
    bundle: Path,
    expected_manifest_sha256: str,
    docker_context: str,
    expected_daemon_id: str,
) -> ImportedBundle:
    verified = verify_bundle(repo_root, bundle, expected_manifest_sha256)
    if os.geteuid() == 0:
        raise BundleError("frontend quality image import must not run as host root")
    repo = repo_root.resolve(strict=True)
    selected_context, daemon_id = validate_docker_selection(
        docker_context, expected_daemon_id
    )
    destination = approval_directory(repo, verified.manifest)
    require_absent(destination, "approval destination")
    with contextlib.ExitStack() as archive_stack:
        archives = {
            image.role: archive_stack.enter_context(
                open_verified_archive(verified.root / image.archive, image)
            )
            for image in verified.images
        }
        context_digest = context_descriptor_sha256(repo, selected_context)
        assert_target_binding(
            repo,
            selected_context,
            daemon_id,
            context_digest,
            changed=False,
        )
        if target_image_inventory(repo, selected_context):
            raise BundleError("target Docker daemon is not clean")
        assert_non_image_resources_clean(repo, selected_context)

        target_ids: dict[str, str] = {}
        previous: set[str] = set()
        for image in verified.images:
            assert_target_binding(
                repo,
                selected_context,
                daemon_id,
                context_digest,
                changed=True,
            )
            archive = archives[image.role]
            validate_open_archive(
                archive, verified.root / image.archive, image
            )
            load_target_image(repo, selected_context, image, archive)
            validate_open_archive(
                archive, verified.root / image.archive, image
            )
            assert_target_binding(
                repo,
                selected_context,
                daemon_id,
                context_digest,
                changed=True,
            )
            current = target_image_inventory(repo, selected_context)
            added = current - previous
            if (
                len(added) != 1
                or previous - current
                or len(current) != len(previous) + 1
            ):
                raise BundleError(
                    f"target {image.role} image load inventory is invalid"
                )
            target_id = next(iter(added))
            if (
                inspect_target_image(
                    repo, selected_context, target_id, image
                )
                != target_id
            ):
                raise BundleError(
                    f"target {image.role} image identity does not match"
                )
            target_ids[image.role] = target_id
            previous = current
            assert_non_image_resources_clean(repo, selected_context)

        if tuple(target_ids) != ROLES or len(set(target_ids.values())) != len(ROLES):
            raise BundleError("target image identity inventory is invalid")
        reverified = verify_bundle(repo, verified.root, verified.manifest_sha256)
        if reverified != verified:
            raise BundleError("image bundle changed during import")
        assert_target_binding(
            repo,
            selected_context,
            daemon_id,
            context_digest,
            changed=True,
        )
        for image in verified.images:
            target_id = target_ids[image.role]
            if (
                inspect_target_image(
                    repo, selected_context, target_id, image
                )
                != target_id
            ):
                raise BundleError(f"target {image.role} image identity changed")

        for role in ("quality", "manager", "postgres"):
            image = next(item for item in verified.images if item.role == role)
            run_context_docker(
                ["image", "tag", target_ids[role], image.reference],
                repo,
                selected_context,
                f"target {role} image tag",
            )
            assert_target_binding(
                repo,
                selected_context,
                daemon_id,
                context_digest,
                changed=True,
            )
            if (
                inspect_target_image(
                    repo, selected_context, image.reference, image
                )
                != target_ids[role]
            ):
                raise BundleError(f"target {role} image tag does not match")

        if target_image_inventory(repo, selected_context) != set(
            target_ids.values()
        ):
            raise BundleError("target image inventory changed during import")
        assert_non_image_resources_clean(repo, selected_context)
        source_still_matches(repo, verified.manifest)
        assert_target_binding(
            repo,
            selected_context,
            daemon_id,
            context_digest,
            changed=True,
        )
        approvals = publish_import_approvals(
            repo, verified, context_digest, daemon_id, target_ids
        )
    return ImportedBundle(
        manifest_sha256=verified.manifest_sha256,
        daemon_identity_sha256=hashlib.sha256(daemon_id.encode("ascii")).hexdigest(),
        context_descriptor_sha256=context_digest,
        approval_root=approvals,
        target_image_ids=dict(target_ids),
    )


def verify_egress_attestation(
    path: Path,
    expected_sha256: str,
    expected_daemon_id: str,
    expected_context_descriptor_sha256: str,
    expected_manifest_sha256: str,
    expected_run_id: str,
    *,
    minimum_remaining_seconds: int,
    now_epoch: int | None = None,
) -> VerifiedEgressAttestation:
    expected = require_hex(expected_sha256, "expected egress attestation digest")
    context_digest = require_hex(
        expected_context_descriptor_sha256,
        "expected Docker context descriptor digest",
    )
    manifest_digest = require_hex(
        expected_manifest_sha256, "expected image manifest digest"
    )
    if RUN_ID.fullmatch(expected_run_id) is None:
        raise BundleError("qualification run identifier is invalid")
    if not 0 <= minimum_remaining_seconds <= EGRESS_ATTESTATION_MAX_WINDOW_SECONDS:
        raise BundleError("external egress attestation validity requirement is invalid")
    candidate = regular_file(path, "external egress attestation", MAX_MANIFEST_BYTES)
    actual = sha256_file(candidate)
    if actual != expected:
        raise BundleError(
            "egress attestation digest does not match the independently supplied value"
        )
    body = candidate.read_bytes()
    value = require_exact_keys(
        load_json(body, "external egress attestation"),
        EGRESS_ATTESTATION_KEYS,
        "external egress attestation",
    )
    if canonical_json(value) != body:
        raise BundleError("external egress attestation is not canonical JSON")
    if (
        value.get("schemaVersion") != "hexdns.external-egress-denial/v1"
        or value.get("status") != "pass"
        or value.get("scope") != "target-host-public-egress-denied"
    ):
        raise BundleError("external egress attestation identity is invalid")
    if value.get("daemonIdentitySha256") != hashlib.sha256(
        expected_daemon_id.encode("ascii")
    ).hexdigest():
        raise BundleError("external egress attestation target does not match")
    if (
        value.get("dockerContextDescriptorSha256") != context_digest
        or value.get("manifestSha256") != manifest_digest
        or value.get("runId") != expected_run_id
    ):
        raise BundleError("external egress attestation qualification binding does not match")
    valid_from = require_positive_int(
        value.get("validFromEpoch"),
        "external egress attestation valid-from epoch",
        2**63 - 1,
    )
    valid_until = require_positive_int(
        value.get("validUntilEpoch"),
        "external egress attestation valid-until epoch",
        2**63 - 1,
    )
    now = int(time.time()) if now_epoch is None else now_epoch
    if (
        isinstance(now, bool)
        or not isinstance(now, int)
        or now <= 0
        or valid_from > now
        or valid_until <= valid_from
        or valid_until - valid_from > EGRESS_ATTESTATION_MAX_WINDOW_SECONDS
        or valid_until <= now
        or valid_until - now < minimum_remaining_seconds
    ):
        raise BundleError("external egress attestation validity window is invalid")
    require_string(value.get("issuer"), "external egress attestation issuer", 256)
    require_string(value.get("method"), "external egress attestation method", 1024)
    return VerifiedEgressAttestation(actual, valid_from, valid_until)


def process_group_exists(process_group: int) -> bool:
    try:
        os.killpg(process_group, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def terminate_process_group(process: subprocess.Popen[bytes]) -> None:
    process_group = process.pid
    try:
        os.killpg(process_group, signal.SIGTERM)
    except ProcessLookupError:
        pass
    deadline = time.monotonic() + PROCESS_GROUP_TERMINATION_GRACE_SECONDS
    while time.monotonic() < deadline and process_group_exists(process_group):
        process.poll()
        time.sleep(0.1)
    if process_group_exists(process_group):
        try:
            os.killpg(process_group, signal.SIGKILL)
        except ProcessLookupError:
            pass
    kill_deadline = time.monotonic() + 5
    while time.monotonic() < kill_deadline and process_group_exists(process_group):
        process.poll()
        time.sleep(0.1)
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass
    if process_group_exists(process_group):
        raise BundleError(
            "frontend quality qualification process group could not be terminated"
        )


def run_frontend_quality_harness(
    repo: Path, docker_context: str, run_id: str
) -> None:
    environment = os.environ.copy()
    environment.pop("DOCKER_HOST", None)
    environment["DOCKER_CONTEXT"] = docker_context
    environment["HEXDNS_EVIDENCE_RUN_ID"] = run_id
    try:
        process = subprocess.Popen(
            [
                "scripts/dev/lab-version-parity-e2e.sh",
                "frontend-quality",
                run_id,
                "all",
            ],
            cwd=repo,
            env=environment,
            start_new_session=True,
        )
    except OSError as exc:
        raise BundleError("frontend quality offline qualification failed") from exc
    try:
        return_code = process.wait(timeout=QUALIFICATION_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired as exc:
        terminate_process_group(process)
        raise BundleError("frontend quality offline qualification timed out") from exc
    except BaseException:
        terminate_process_group(process)
        raise
    if process_group_exists(process.pid):
        terminate_process_group(process)
        raise BundleError(
            "frontend quality offline qualification left descendant processes"
        )
    if return_code != 0:
        raise BundleError("frontend quality offline qualification failed")


def validate_import_receipt(
    imported: ImportedBundle, verified: VerifiedBundle
) -> tuple[Path, str]:
    approval_root = real_private_directory(
        imported.approval_root, "frontend quality approval root"
    )
    receipt = regular_file(
        approval_root / f"import-{verified.manifest_sha256}.json",
        "frontend quality import receipt",
        MAX_MANIFEST_BYTES,
    )
    body = receipt.read_bytes()
    value = require_exact_keys(
        load_json(body, "frontend quality import receipt"),
        IMPORT_RECEIPT_KEYS,
        "frontend quality import receipt",
    )
    if canonical_json(value) != body:
        raise BundleError("frontend quality import receipt is invalid")
    if (
        value.get("schemaVersion") != "hexdns.frontend-quality.image-import/v1"
        or value.get("manifestSha256") != verified.manifest_sha256
        or value.get("daemonIdentitySha256") != imported.daemon_identity_sha256
        or value.get("dockerContextDescriptorSha256")
        != imported.context_descriptor_sha256
        or value.get("platform") != PLATFORM
    ):
        raise BundleError("frontend quality import receipt does not match")
    source = require_exact_keys(
        value.get("source"),
        IMPORT_RECEIPT_SOURCE_KEYS,
        "frontend quality import receipt source",
    )
    expected_source = verified.manifest["source"]
    if source != {
        "sha": expected_source["sha"],
        "fingerprint": expected_source["fingerprint"],
        "bunLockSha256": expected_source["bunLockSha256"],
        "frontendContextSha256": expected_source["frontendContextSha256"],
    }:
        raise BundleError("frontend quality import receipt source does not match")
    images = value.get("images")
    if not isinstance(images, list) or len(images) != len(ROLES):
        raise BundleError("frontend quality import receipt image inventory is invalid")
    observed: dict[str, str] = {}
    expected_images = {image.role: image for image in verified.images}
    for raw_image in images:
        image = require_exact_keys(
            raw_image,
            IMPORT_RECEIPT_IMAGE_KEYS,
            "frontend quality import receipt image",
        )
        role = image.get("role")
        target_id = image.get("targetImageId")
        expected_image = expected_images.get(role)
        if (
            expected_image is None
            or require_digest(
                target_id, "frontend quality import receipt target image ID"
            )
            != imported.target_image_ids.get(role)
            or image
            != {
                "role": expected_image.role,
                "reference": expected_image.reference,
                "sourceImageId": expected_image.source_image_id,
                "platformManifestDigest": expected_image.platform_manifest_digest,
                "configDigest": expected_image.config_digest,
                "targetImageId": imported.target_image_ids[expected_image.role],
            }
        ):
            raise BundleError("frontend quality import receipt image inventory is invalid")
        observed[role] = target_id
    if tuple(observed) != ROLES:
        raise BundleError("frontend quality import receipt image inventory is invalid")
    approval_payloads = legacy_approval_payloads(verified, imported.target_image_ids)
    approvals = value.get("approvals")
    if not isinstance(approvals, list) or len(approvals) != len(approval_payloads):
        raise BundleError("frontend quality import receipt approvals are invalid")
    observed_approvals: set[str] = set()
    for raw_approval in approvals:
        approval = require_exact_keys(
            raw_approval,
            IMPORT_RECEIPT_APPROVAL_KEYS,
            "frontend quality import receipt approval",
        )
        name = canonical_relative(
            approval.get("file"), "frontend quality import receipt approval"
        )
        expected_body = approval_payloads.get(name)
        if (
            expected_body is None
            or name in observed_approvals
            or require_hex(
                approval.get("sha256"),
                "frontend quality import receipt approval digest",
            )
            != hashlib.sha256(expected_body).hexdigest()
        ):
            raise BundleError("frontend quality import receipt approvals are invalid")
        approval_path = regular_file(
            approval_root / name,
            "frontend quality local approval",
            MAX_MANIFEST_BYTES,
        )
        if approval_path.read_bytes() != expected_body:
            raise BundleError("frontend quality local approval does not match")
        observed_approvals.add(name)
    if observed_approvals != set(approval_payloads):
        raise BundleError("frontend quality import receipt approvals are invalid")
    return receipt, hashlib.sha256(body).hexdigest()


def validate_inner_evidence(
    path: Path,
    run_id: str,
    verified: VerifiedBundle,
    imported: ImportedBundle,
    egress: VerifiedEgressAttestation,
) -> str:
    candidate = regular_file(path, "retained frontend quality evidence", MAX_MANIFEST_BYTES)
    body = candidate.read_bytes()
    value = require_exact_keys(
        load_json(body, "retained frontend quality evidence"),
        INNER_EVIDENCE_KEYS,
        "retained frontend quality evidence",
    )
    if canonical_json(value) != body:
        raise BundleError("retained frontend quality evidence is not canonical JSON")
    expected_source = verified.manifest["source"]
    runner_run_id = require_string(
        value.get("runnerRunId"), "retained frontend quality runner run ID", 64
    )
    expected_runner_prefix = f"t0395-{expected_source['sha'][:8]}-"
    expected_project = f"hexdns_frontend_{expected_source['sha'][:8]}_{run_id}"
    if (
        value.get("schemaVersion") != 1
        or value.get("kind") != "hexdns.frontend-quality"
        or value.get("status") != "pass"
        or value.get("operation") != "all"
        or value.get("evidenceRunId") != run_id
        or RUN_ID.fullmatch(runner_run_id) is None
        or not runner_run_id.startswith(expected_runner_prefix)
        or value.get("project") != expected_project
        or value.get("productVersion") != verified.manifest["productVersion"]
    ):
        raise BundleError("retained frontend quality evidence does not match the import")

    source = require_exact_keys(
        value.get("source"), INNER_SOURCE_KEYS, "retained frontend quality source"
    )
    if source != {
        "sha": expected_source["sha"],
        "fingerprint": expected_source["fingerprint"],
        "bunLockSha256": expected_source["bunLockSha256"],
        "contextSha256": expected_source["frontendContextSha256"],
    }:
        raise BundleError("retained frontend quality source does not match")

    images = require_exact_keys(
        value.get("images"), INNER_IMAGE_KEYS, "retained frontend quality images"
    )
    if images != {
        "quality": imported.target_image_ids["quality"],
        "manager": imported.target_image_ids["manager"],
        "postgres": imported.target_image_ids["postgres"],
        "bun": BUN_REFERENCE.split("@", 1)[1],
        "playwright": PLAYWRIGHT_REFERENCE.split("@", 1)[1],
        "platform": PLATFORM,
    }:
        raise BundleError("retained frontend quality images do not match the import")

    runtime = require_exact_keys(
        value.get("runtime"), INNER_RUNTIME_KEYS, "retained frontend quality runtime"
    )
    require_string(
        runtime.get("dockerServerVersion"),
        "retained frontend quality Docker server version",
        256,
    )

    build = require_exact_keys(
        value.get("build"), INNER_BUILD_KEYS, "retained frontend quality build"
    )
    if (
        build.get("status") != "pass"
        or build.get("serverEntry") is not True
        or build.get("clientJavaScript") is not True
        or build.get("compiledProductVersion") is not True
    ):
        raise BundleError("retained frontend quality build evidence is invalid")
    require_positive_int(
        build.get("clientJavaScriptFiles"),
        "retained frontend quality client JavaScript file count",
        2**31 - 1,
    )

    lint = require_exact_keys(
        value.get("lint"), INNER_LINT_KEYS, "retained frontend quality lint"
    )
    lint_files = require_positive_int(
        lint.get("files"), "retained frontend quality lint file count", 2**31 - 1
    )
    lint_errors = require_nonnegative_int(
        lint.get("errors"), "retained frontend quality lint error count", 2**31 - 1
    )
    require_nonnegative_int(
        lint.get("warnings"), "retained frontend quality lint warning count", 2**31 - 1
    )
    if lint.get("status") != "pass" or lint_files <= 0 or lint_errors != 0:
        raise BundleError("retained frontend quality lint evidence is invalid")

    browser = require_exact_keys(
        value.get("browser"),
        INNER_BROWSER_KEYS,
        "retained frontend quality browser",
    )
    chromium_revision = require_string(
        browser.get("chromiumRevision"),
        "retained frontend quality Chromium revision",
        32,
    )
    chromium_version = require_string(
        browser.get("chromiumVersion"),
        "retained frontend quality Chromium version",
        64,
    )
    if (
        browser.get("status") != "pass"
        or browser.get("productVersion") != verified.manifest["productVersion"]
        or browser.get("bun") != BUN_VERSION
        or browser.get("playwright") != PLAYWRIGHT_VERSION
        or browser.get("platform") != PLATFORM
        or re.fullmatch(r"[0-9]+", chromium_revision) is None
        or re.fullmatch(r"[0-9.]+", chromium_version) is None
    ):
        raise BundleError("retained frontend quality browser evidence is invalid")

    contract = require_exact_keys(
        value.get("contract"),
        INNER_CONTRACT_KEYS,
        "retained frontend quality contract",
    )
    contract_values = {
        key: require_nonnegative_int(
            contract.get(key),
            f"retained frontend quality contract {key} count",
            2**31 - 1,
        )
        for key in (
            "discovered",
            "expected",
            "executed",
            "skipped",
            "unexpected",
            "flaky",
        )
    }
    if (
        contract.get("status") != "pass"
        or contract_values["discovered"] <= 0
        or contract_values["discovered"] != contract_values["expected"]
        or contract_values["executed"] != contract_values["discovered"]
        or any(
            contract_values[key] != 0
            for key in ("skipped", "unexpected", "flaky")
        )
    ):
        raise BundleError("retained frontend quality contract evidence is invalid")

    cleanup = require_exact_keys(
        value.get("cleanup"),
        INNER_CLEANUP_KEYS,
        "retained frontend quality cleanup",
    )
    if cleanup != {
        "projectContainers": 0,
        "projectVolumes": 0,
        "projectNetworks": 0,
        "runnerContainers": 0,
        "sourceUnchanged": True,
        "transientRunRootRemoved": True,
    }:
        raise BundleError("retained frontend quality cleanup evidence is invalid")

    timing = require_exact_keys(
        value.get("timing"), INNER_TIMING_KEYS, "retained frontend quality timing"
    )
    started = require_positive_int(
        timing.get("startedEpoch"),
        "retained frontend quality start epoch",
        2**63 - 1,
    )
    completed = require_positive_int(
        timing.get("completedEpoch"),
        "retained frontend quality completion epoch",
        2**63 - 1,
    )
    duration = require_nonnegative_int(
        timing.get("durationSeconds"),
        "retained frontend quality duration",
        QUALIFICATION_TIMEOUT_SECONDS,
    )
    if (
        completed < started
        or completed - started != duration
        or started < egress.valid_from_epoch
        or completed > egress.valid_until_epoch
    ):
        raise BundleError("retained frontend quality timing evidence is invalid")
    return hashlib.sha256(body).hexdigest()


def preflight_qualification_paths(
    repo: Path, verified: VerifiedBundle, run_id: str
) -> tuple[Path, Path, Path, Path]:
    work = real_private_directory(
        repo / ".hexdns-airgap-work", "frontend quality work root"
    )
    evidence_root = work / "frontend-quality-evidence"
    try:
        evidence_root.lstat()
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise BundleError("could not inspect frontend quality evidence root") from exc
    else:
        real_private_directory(evidence_root, "frontend quality evidence root")
    run_root = work / f"frontend-quality-{run_id}"
    staging = evidence_root / f".staging-{run_id}"
    inner = evidence_root / f"{run_id}.json"
    outer = evidence_root / f"{run_id}-t0398.json"
    for path, context in (
        (run_root, "frontend quality qualification run root"),
        (staging, "frontend quality evidence staging destination"),
        (inner, "retained frontend quality evidence destination"),
        (outer, "T0398 evidence destination"),
        (approval_directory(repo, verified.manifest), "approval destination"),
    ):
        require_absent(path, context)
    return run_root, staging, inner, outer


def assert_qualification_target_state(
    repo: Path,
    docker_context: str,
    expected_daemon_id: str,
    verified: VerifiedBundle,
    imported: ImportedBundle,
) -> None:
    assert_target_binding(
        repo,
        docker_context,
        expected_daemon_id,
        imported.context_descriptor_sha256,
        changed=True,
    )
    if target_image_inventory(repo, docker_context) != set(
        imported.target_image_ids.values()
    ):
        raise BundleError("qualified target image inventory changed")
    assert_non_image_resources_clean(repo, docker_context)
    for image in verified.images:
        target_id = imported.target_image_ids[image.role]
        if inspect_target_image(repo, docker_context, target_id, image) != target_id:
            raise BundleError(f"qualified target {image.role} image changed")
        if image.role in {"quality", "manager", "postgres"} and inspect_target_image(
            repo, docker_context, image.reference, image
        ) != target_id:
            raise BundleError(f"qualified target {image.role} reference changed")
    source_still_matches(repo, verified.manifest)


def qualify_bundle(
    repo_root: Path,
    bundle: Path,
    expected_manifest_sha256: str,
    docker_context: str,
    expected_daemon_id: str,
    run_id: str,
    egress_attestation: Path,
    expected_egress_attestation_sha256: str,
) -> Path:
    if RUN_ID.fullmatch(run_id) is None:
        raise BundleError("qualification run identifier is invalid")
    repo = repo_root.resolve(strict=True)
    verified_before = verify_bundle(repo, bundle, expected_manifest_sha256)
    run_root, evidence_staging, inner, outer = preflight_qualification_paths(
        repo, verified_before, run_id
    )
    selected_context, daemon_id = validate_docker_selection(
        docker_context, expected_daemon_id
    )
    context_digest = context_descriptor_sha256(repo, selected_context)
    assert_target_binding(
        repo,
        selected_context,
        daemon_id,
        context_digest,
        changed=False,
    )
    egress = verify_egress_attestation(
        egress_attestation,
        expected_egress_attestation_sha256,
        daemon_id,
        context_digest,
        verified_before.manifest_sha256,
        run_id,
        minimum_remaining_seconds=EGRESS_ATTESTATION_MIN_REMAINING_SECONDS,
    )
    imported = import_bundle(
        repo,
        bundle,
        expected_manifest_sha256,
        selected_context,
        daemon_id,
    )
    if (
        imported.manifest_sha256 != verified_before.manifest_sha256
        or imported.context_descriptor_sha256 != context_digest
        or imported.daemon_identity_sha256
        != hashlib.sha256(daemon_id.encode("ascii")).hexdigest()
    ):
        raise BundleError("imported frontend quality identity does not match preflight")
    try:
        run_frontend_quality_harness(repo, selected_context, run_id)
    except BaseException:
        try:
            assert_qualification_target_state(
                repo, selected_context, daemon_id, verified_before, imported
            )
            for path, context in (
                (run_root, "failed frontend quality qualification run root"),
                (evidence_staging, "failed frontend quality evidence staging path"),
                (inner, "failed frontend quality retained evidence path"),
                (outer, "failed T0398 evidence path"),
            ):
                require_absent(path, context)
        except (BundleError, OSError, UnicodeError) as cleanup_exc:
            raise BundleError(
                "frontend quality qualification failed and exact cleanup could not be confirmed"
            ) from cleanup_exc
        raise

    verified = verify_bundle(repo, bundle, expected_manifest_sha256)
    if verified != verified_before or verified.manifest_sha256 != imported.manifest_sha256:
        raise BundleError("qualified image manifest identity changed")
    assert_qualification_target_state(
        repo, selected_context, daemon_id, verified, imported
    )
    receipt_path, receipt_sha256 = validate_import_receipt(imported, verified)
    evidence_root = real_private_directory(
        repo / ".hexdns-airgap-work/frontend-quality-evidence",
        "frontend quality evidence root",
    )
    if inner.parent.resolve(strict=True) != evidence_root:
        raise BundleError("retained frontend quality evidence root changed")
    inner_sha256 = validate_inner_evidence(
        inner, run_id, verified, imported, egress
    )
    require_absent(outer, "T0398 evidence destination")
    completed_epoch = int(time.time())
    verified_egress = verify_egress_attestation(
        egress_attestation,
        expected_egress_attestation_sha256,
        daemon_id,
        imported.context_descriptor_sha256,
        verified.manifest_sha256,
        run_id,
        minimum_remaining_seconds=1,
        now_epoch=completed_epoch,
    )
    if verified_egress != egress:
        raise BundleError("external egress attestation changed during qualification")
    body = canonical_json(
        {
            "schemaVersion": "hexdns.frontend-quality.offline-qualification/v1",
            "kind": "hexdns.frontend-quality.offline-qualification",
            "status": "pass",
            "runId": run_id,
            "platform": PLATFORM,
            "completedEpoch": completed_epoch,
            "source": verified.manifest["source"],
            "manifest": {
                "sha256": verified.manifest_sha256,
                "signedProvenance": False,
            },
            "target": {
                "daemonIdentitySha256": imported.daemon_identity_sha256,
                "dockerContextDescriptorSha256": imported.context_descriptor_sha256,
                "images": [
                    {
                        "role": image.role,
                        "platformManifestDigest": image.platform_manifest_digest,
                        "configDigest": image.config_digest,
                        "targetImageId": imported.target_image_ids[image.role],
                    }
                    for image in verified.images
                ],
            },
            "externalEgressAttestation": {
                "sha256": egress.sha256,
                "validFromEpoch": egress.valid_from_epoch,
                "validUntilEpoch": egress.valid_until_epoch,
                "operatorSuppliedOutOfBandDigest": True,
                "signed": False,
            },
            "importReceipt": {
                "file": receipt_path.name,
                "sha256": receipt_sha256,
            },
            "innerEvidence": {"file": inner.name, "sha256": inner_sha256},
            "cleanup": {
                "containers": 0,
                "volumes": 0,
                "userNetworks": 0,
                "imagesRetained": len(imported.target_image_ids),
                "approvalsRetained": True,
                "sourceUnchanged": True,
            },
            "claimBoundary": {
                "prebuiltArtifactImportAndExecution": True,
                "offlineDependencyRebuild": False,
                "signedProvenance": False,
                "multiArchitecture": False,
                "productionReady": False,
            },
        }
    )
    if len(body) > MAX_MANIFEST_BYTES:
        raise BundleError("T0398 retained evidence exceeds its size bound")
    write_exclusive(outer, body)
    return outer


def command_verify(args: argparse.Namespace) -> int:
    result = verify_bundle(args.repo_root, args.bundle, args.expected_manifest_sha256)
    print(
        "frontend-quality-image-bundle: PASS verify "
        f"manifest_sha256={result.manifest_sha256} images={len(result.images)} platform={PLATFORM}"
    )
    return 0


def command_export(args: argparse.Namespace) -> int:
    result = export_bundle(args.repo_root, args.bundle)
    print(
        "frontend-quality-image-bundle: PASS export "
        f"bundle={result.root} manifest_sha256={result.manifest_sha256} "
        f"images={len(result.images)} platform={PLATFORM}"
    )
    return 0


def command_import(args: argparse.Namespace) -> int:
    result = import_bundle(
        args.repo_root,
        args.bundle,
        args.expected_manifest_sha256,
        args.docker_context,
        args.expected_daemon_id,
    )
    print(
        "frontend-quality-image-bundle: PASS import "
        f"manifest_sha256={result.manifest_sha256} "
        f"daemon_identity_sha256={result.daemon_identity_sha256} "
        f"images={len(result.target_image_ids)} platform={PLATFORM}"
    )
    return 0


def command_qualify(args: argparse.Namespace) -> int:
    evidence = qualify_bundle(
        args.repo_root,
        args.bundle,
        args.expected_manifest_sha256,
        args.docker_context,
        args.expected_daemon_id,
        args.run_id,
        args.egress_attestation,
        args.expected_egress_attestation_sha256,
    )
    print(
        "frontend-quality-image-bundle: PASS qualify "
        f"evidence={evidence} platform={PLATFORM}"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    export = subparsers.add_parser("export")
    export.add_argument("--repo-root", required=True, type=Path)
    export.add_argument("--bundle", required=True, type=Path)
    export.set_defaults(handler=command_export)
    verify = subparsers.add_parser("verify")
    verify.add_argument("--repo-root", required=True, type=Path)
    verify.add_argument("--bundle", required=True, type=Path)
    verify.add_argument("--expected-manifest-sha256", required=True)
    verify.set_defaults(handler=command_verify)
    import_parser = subparsers.add_parser("import")
    import_parser.add_argument("--repo-root", required=True, type=Path)
    import_parser.add_argument("--bundle", required=True, type=Path)
    import_parser.add_argument("--expected-manifest-sha256", required=True)
    import_parser.add_argument("--docker-context", required=True)
    import_parser.add_argument("--expected-daemon-id", required=True)
    import_parser.set_defaults(handler=command_import)
    qualify = subparsers.add_parser("qualify")
    qualify.add_argument("--repo-root", required=True, type=Path)
    qualify.add_argument("--bundle", required=True, type=Path)
    qualify.add_argument("--expected-manifest-sha256", required=True)
    qualify.add_argument("--docker-context", required=True)
    qualify.add_argument("--expected-daemon-id", required=True)
    qualify.add_argument("--run-id", required=True)
    qualify.add_argument("--egress-attestation", required=True, type=Path)
    qualify.add_argument("--expected-egress-attestation-sha256", required=True)
    qualify.set_defaults(handler=command_qualify)
    args = parser.parse_args()
    try:
        return args.handler(args)
    except (BundleError, OSError, UnicodeError) as exc:
        print(f"frontend-quality-image-bundle: ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
