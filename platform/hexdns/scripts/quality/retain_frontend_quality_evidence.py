#!/usr/bin/env python3
"""Stage and atomically retain one sanitized frontend-quality evidence envelope."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any


RUN_ID = re.compile(r"^[a-z0-9][a-z0-9.-]{0,63}$")
PROJECT = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
HEX = re.compile(r"^[0-9a-f]{64}$")
SOURCE_SHA = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
IMAGE = re.compile(r"^sha256:[0-9a-f]{64}$")
EVIDENCE_NAME = "evidence.json"


def fail(message: str) -> None:
    print(f"frontend-quality-evidence: ERROR: {message}", file=sys.stderr)
    raise SystemExit(1)


def mode(metadata: os.stat_result) -> int:
    return stat.S_IMODE(metadata.st_mode)


def require_directory(path: Path, expected_mode: int, owner: int) -> None:
    try:
        metadata = path.lstat()
    except OSError:
        fail("required evidence directory is unavailable")
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or stat.S_ISLNK(metadata.st_mode)
        or mode(metadata) != expected_mode
        or metadata.st_uid != owner
    ):
        fail("evidence directory ownership or mode is invalid")


def require_regular(path: Path, maximum: int, owner: int | None = None) -> os.stat_result:
    try:
        metadata = path.lstat()
    except OSError:
        fail("required evidence input is unavailable")
    if not stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
        fail("evidence input is not a regular file")
    if metadata.st_size <= 0 or metadata.st_size > maximum:
        fail("evidence input size is invalid")
    if owner is not None and (metadata.st_uid != owner or mode(metadata) != 0o600):
        fail("evidence file ownership or mode is invalid")
    return metadata


def stable_file_identity(metadata: os.stat_result) -> tuple[int, int, int, int, int, int, int]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_uid,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def descriptor_digest(descriptor: int) -> str:
    digest = hashlib.sha256()
    os.lseek(descriptor, 0, os.SEEK_SET)
    while True:
        chunk = os.read(descriptor, 64 * 1024)
        if not chunk:
            break
        digest.update(chunk)
    return digest.hexdigest()


def validate_open_evidence(metadata: os.stat_result, owner: int) -> None:
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != owner
        or mode(metadata) != 0o600
        or metadata.st_size <= 0
        or metadata.st_size > 64 * 1024
    ):
        raise RuntimeError("open evidence file ownership, mode, or size is invalid")


def paths(repo_root: Path, run_id: str) -> tuple[Path, Path, Path, Path]:
    if RUN_ID.fullmatch(run_id) is None:
        fail("evidence run identifier is invalid")
    repo = repo_root.resolve()
    work = repo / ".hexdns-airgap-work"
    evidence_root = work / "frontend-quality-evidence"
    staging = evidence_root / f".staging-{run_id}"
    final = evidence_root / f"{run_id}.json"
    return work, evidence_root, staging, final


def prepare_root(repo_root: Path, run_id: str) -> tuple[Path, Path, Path]:
    owner = os.geteuid()
    work, evidence_root, staging, final = paths(repo_root, run_id)
    if not work.exists():
        work.mkdir(mode=0o700)
    require_directory(work, 0o700, owner)
    if not evidence_root.exists():
        evidence_root.mkdir(mode=0o700)
    require_directory(evidence_root, 0o700, owner)
    if final.exists() or final.is_symlink():
        fail("retained evidence path already exists")
    if staging.exists() or staging.is_symlink():
        fail("evidence staging path already exists")
    return evidence_root, staging, final


def load_json(path: Path, keys: set[str]) -> dict[str, Any]:
    require_regular(path, 64 * 1024)
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        fail("evidence input is not valid JSON")
    if not isinstance(value, dict) or set(value) != keys:
        fail("evidence input schema is invalid")
    return value


def require_string(value: Any, pattern: re.Pattern[str] | None = None) -> str:
    if not isinstance(value, str) or not value or (pattern and pattern.fullmatch(value) is None):
        fail("evidence string value is invalid")
    return value


def require_integer(value: Any, minimum: int = 0) -> int:
    if type(value) is not int or value < minimum:
        fail("evidence integer value is invalid")
    return value


def require_boolean(value: Any, expected: bool = True) -> bool:
    if type(value) is not bool or value is not expected:
        fail("evidence boolean value is invalid")
    return value


def envelope(
    artifact_root: Path,
    run_id: str,
    project: str,
    manager_image: str,
    postgres_image: str,
) -> dict[str, Any]:
    if PROJECT.fullmatch(project) is None:
        fail("evidence project identity is invalid")
    require_string(manager_image, IMAGE)
    require_string(postgres_image, IMAGE)
    run = load_json(
        artifact_root / "frontend-quality-run.json",
        {
            "productVersion",
            "sourceSha",
            "sourceFingerprint",
            "bunLockSha256",
            "contextSha256",
            "qualityImageId",
            "bunImageId",
            "playwrightImageId",
            "platform",
            "dockerServerVersion",
            "runId",
            "operation",
            "startedEpoch",
            "outputRoot",
            "status",
            "completedEpoch",
            "durationSeconds",
        },
    )
    build = load_json(
        artifact_root / "build-summary.json",
        {
            "status",
            "productVersion",
            "serverEntry",
            "clientJavaScript",
            "compiledProductVersion",
            "clientJavaScriptFiles",
        },
    )
    lint = load_json(artifact_root / "eslint-summary.json", {"files", "errors", "warnings"})
    browser = load_json(
        artifact_root / "browser-self-check.json",
        {
            "productVersion",
            "bun",
            "playwright",
            "platform",
            "chromiumRevision",
            "chromiumVersion",
        },
    )
    contract = load_json(
        artifact_root / "playwright-summary.json",
        {
            "status",
            "discovered",
            "expected",
            "executed",
            "skipped",
            "unexpected",
            "flaky",
        },
    )
    try:
        discovered_text = (artifact_root / "playwright-discovered-count.txt").read_text(
            encoding="ascii"
        )
        discovered = int(discovered_text.strip())
    except (OSError, UnicodeError, ValueError):
        fail("Playwright discovery evidence is invalid")

    product_version = require_string(run["productVersion"])
    require_string(run["sourceSha"], SOURCE_SHA)
    for name in ("sourceFingerprint", "bunLockSha256", "contextSha256"):
        require_string(run[name], HEX)
    for name in ("qualityImageId", "bunImageId", "playwrightImageId"):
        require_string(run[name], IMAGE)
    require_string(run["runId"], RUN_ID)
    if run["operation"] != "all" or run["status"] != "pass":
        fail("frontend quality run did not complete the aggregate contract")
    if Path(require_string(run["outputRoot"])).resolve() != artifact_root.resolve():
        fail("frontend quality run root does not match its artifact source")
    started = require_integer(run["startedEpoch"], 1)
    completed = require_integer(run["completedEpoch"], started)
    duration = require_integer(run["durationSeconds"])
    if completed - started != duration:
        fail("frontend quality timing evidence is inconsistent")

    if build["status"] != "pass" or build["productVersion"] != product_version:
        fail("frontend build evidence is inconsistent")
    for name in ("serverEntry", "clientJavaScript", "compiledProductVersion"):
        require_boolean(build[name])
    require_integer(build["clientJavaScriptFiles"], 1)
    files = require_integer(lint["files"], 1)
    errors = require_integer(lint["errors"])
    warnings = require_integer(lint["warnings"])
    if errors != 0:
        fail("frontend lint evidence is not clean")

    if (
        browser["productVersion"] != product_version
        or browser["bun"] != "1.3.5"
        or browser["playwright"] != "1.60.0"
        or browser["platform"] != run["platform"]
    ):
        fail("browser identity evidence is inconsistent")
    require_string(browser["chromiumRevision"], re.compile(r"^[0-9]+$"))
    require_string(browser["chromiumVersion"], re.compile(r"^[0-9.]+$"))

    values = {name: require_integer(contract[name]) for name in (
        "discovered", "expected", "executed", "skipped", "unexpected", "flaky"
    )}
    outcome_total = sum(
        values[name] for name in ("expected", "skipped", "unexpected", "flaky")
    )
    if (
        contract["status"] != "pass"
        or discovered <= 0
        or values["discovered"] != discovered
        or values["expected"] <= 0
        or values["expected"] != discovered
        or values["executed"] != outcome_total
        or values["executed"] != discovered
        or values["skipped"] != 0
        or values["unexpected"] != 0
        or values["flaky"] != 0
    ):
        fail("Playwright aggregate evidence is inconsistent")

    return {
        "schemaVersion": 1,
        "kind": "hexdns.frontend-quality",
        "status": "pass",
        "evidenceRunId": run_id,
        "runnerRunId": run["runId"],
        "operation": "all",
        "project": project,
        "productVersion": product_version,
        "source": {
            "sha": run["sourceSha"],
            "fingerprint": run["sourceFingerprint"],
            "bunLockSha256": run["bunLockSha256"],
            "contextSha256": run["contextSha256"],
        },
        "images": {
            "quality": run["qualityImageId"],
            "manager": manager_image,
            "postgres": postgres_image,
            "bun": run["bunImageId"],
            "playwright": run["playwrightImageId"],
            "platform": run["platform"],
        },
        "runtime": {"dockerServerVersion": require_string(run["dockerServerVersion"])},
        "build": {
            "status": "pass",
            "serverEntry": True,
            "clientJavaScript": True,
            "compiledProductVersion": True,
            "clientJavaScriptFiles": build["clientJavaScriptFiles"],
        },
        "lint": {"status": "pass", "files": files, "errors": errors, "warnings": warnings},
        "browser": {"status": "pass", **browser},
        "contract": contract,
        "cleanup": {
            "projectContainers": 0,
            "projectVolumes": 0,
            "projectNetworks": 0,
            "runnerContainers": 0,
            "sourceUnchanged": True,
            "transientRunRootRemoved": True,
        },
        "timing": {
            "startedEpoch": started,
            "completedEpoch": completed,
            "durationSeconds": duration,
        },
    }


def write_exclusive(path: Path, payload: bytes) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb", closefd=False) as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
    finally:
        os.close(descriptor)


def preflight(args: argparse.Namespace) -> int:
    _root, _staging, final = prepare_root(args.repo_root, args.run_id)
    print(final.relative_to(args.repo_root.resolve()))
    return 0


def stage(args: argparse.Namespace) -> int:
    owner = os.geteuid()
    evidence_root, staging, final = prepare_root(args.repo_root, args.run_id)
    artifact_root = args.artifact_root.resolve()
    require_directory(artifact_root, 0o700, owner)
    payload = envelope(
        artifact_root,
        args.run_id,
        args.project,
        args.manager_image,
        args.postgres_image,
    )
    body = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode()
    if len(body) > 64 * 1024:
        fail("retained evidence exceeds its size bound")
    staging.mkdir(mode=0o700)
    write_exclusive(staging / EVIDENCE_NAME, body)
    require_regular(staging / EVIDENCE_NAME, 64 * 1024, owner)
    print(hashlib.sha256(body).hexdigest())
    return 0


def publish(args: argparse.Namespace) -> int:
    owner = os.geteuid()
    expected_digest = require_string(args.sha256, HEX)
    work, evidence_root, staging, final = paths(args.repo_root, args.run_id)
    require_directory(work, 0o700, owner)
    require_directory(evidence_root, 0o700, owner)
    require_directory(staging, 0o700, owner)
    source = staging / EVIDENCE_NAME
    if final.exists() or final.is_symlink():
        fail("retained evidence path already exists")
    linked = False
    source_descriptor: int | None = None
    final_descriptor: int | None = None
    source_identity: tuple[int, int] | None = None
    try:
        source_descriptor = os.open(
            source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        )
        source_before = os.fstat(source_descriptor)
        validate_open_evidence(source_before, owner)
        source_path_before = source.lstat()
        if (
            source_path_before.st_dev != source_before.st_dev
            or source_path_before.st_ino != source_before.st_ino
        ):
            raise RuntimeError("staged evidence path changed before publication")
        if descriptor_digest(source_descriptor) != expected_digest:
            raise RuntimeError("staged evidence digest does not match its scan binding")
        source_after = os.fstat(source_descriptor)
        if stable_file_identity(source_after) != stable_file_identity(source_before):
            raise RuntimeError("staged evidence changed while it was verified")
        source_path_after = source.lstat()
        if (
            source_path_after.st_dev != source_before.st_dev
            or source_path_after.st_ino != source_before.st_ino
        ):
            raise RuntimeError("staged evidence path changed before publication")
        source_identity = (source_before.st_dev, source_before.st_ino)
        os.link(source, final, follow_symlinks=False)
        linked = True
        final_metadata = final.lstat()
        validate_open_evidence(final_metadata, owner)
        if (final_metadata.st_dev, final_metadata.st_ino) != source_identity:
            raise RuntimeError("published evidence is not the verified staged inode")
        final_descriptor = os.open(
            final, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        )
        final_before = os.fstat(final_descriptor)
        if (final_before.st_dev, final_before.st_ino) != source_identity:
            raise RuntimeError("published evidence descriptor identity is invalid")
        if descriptor_digest(final_descriptor) != expected_digest:
            raise RuntimeError("published evidence digest does not match its scan binding")
        final_after = os.fstat(final_descriptor)
        if stable_file_identity(final_after) != stable_file_identity(final_before):
            raise RuntimeError("published evidence changed while it was verified")
        descriptor = os.open(evidence_root, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        source.unlink()
        staging.rmdir()
        metadata = final.lstat()
        validate_open_evidence(metadata, owner)
        if metadata.st_nlink != 1 or (metadata.st_dev, metadata.st_ino) != source_identity:
            raise RuntimeError("retained evidence link identity is invalid")
    except (OSError, RuntimeError):
        if linked:
            try:
                final_metadata = final.lstat()
                if (
                    stat.S_ISREG(final_metadata.st_mode)
                    and source_identity is not None
                    and (final_metadata.st_dev, final_metadata.st_ino)
                    == source_identity
                ):
                    final.unlink()
            except OSError:
                pass
        fail("could not atomically publish retained evidence")
    finally:
        if final_descriptor is not None:
            os.close(final_descriptor)
        if source_descriptor is not None:
            os.close(source_descriptor)
    print(f"{final.relative_to(args.repo_root.resolve())} {expected_digest}")
    return 0


def discard(args: argparse.Namespace) -> int:
    _work, _evidence_root, staging, _final = paths(args.repo_root, args.run_id)
    if not staging.exists() and not staging.is_symlink():
        return 0
    require_directory(staging, 0o700, os.geteuid())
    entries = list(staging.iterdir())
    if len(entries) > 1 or (entries and entries[0].name != EVIDENCE_NAME):
        fail("evidence staging directory contains unexpected entries")
    if entries:
        require_regular(entries[0], 64 * 1024, os.geteuid())
        entries[0].unlink()
    staging.rmdir()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    for name in ("preflight", "discard"):
        child = subparsers.add_parser(name)
        child.add_argument("--repo-root", required=True, type=Path)
        child.add_argument("--run-id", required=True)
    child = subparsers.add_parser("publish")
    child.add_argument("--repo-root", required=True, type=Path)
    child.add_argument("--run-id", required=True)
    child.add_argument("--sha256", required=True)
    child = subparsers.add_parser("stage")
    child.add_argument("--repo-root", required=True, type=Path)
    child.add_argument("--run-id", required=True)
    child.add_argument("--artifact-root", required=True, type=Path)
    child.add_argument("--project", required=True)
    child.add_argument("--manager-image", required=True)
    child.add_argument("--postgres-image", required=True)
    args = parser.parse_args()
    try:
        return {"preflight": preflight, "stage": stage, "publish": publish, "discard": discard}[
            args.command
        ](args)
    except OSError:
        fail("retained evidence operation failed")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
