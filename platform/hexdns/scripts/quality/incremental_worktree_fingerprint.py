#!/usr/bin/env python3
"""Fingerprint the exact frontend-quality runtime and build input closure.

The quality image and its approvals must change when an input that can affect the
frontend/Manager build, orchestration, scanning, or cleanup changes. Planning and
retained evidence are deliberately outside that closure so synchronizing evidence
after a successful run does not invalidate the run itself.

Git's index supplies clean blob identities without hydrating every clean file.
Only paths reported by plumbing as different from the index, plus non-ignored
untracked inputs, are read. Stat-only false positives are normalized against the
index blob and mode, keeping the fingerprint stable across harmless index refreshes.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple


INPUT_PATHS = (
    ".gitignore",
    "Makefile",
    "VERSION",
    "deploy/lab/docker-compose.frontend-quality.yml",
    "deploy/onprem/docker-compose.vm1-management.yml",
    "deploy/onprem/images/manager-api.Dockerfile",
    "deploy/onprem/images/console-server.mjs",
    "deploy/onprem/images/console.Dockerfile",
    "hexdns-console",
    "scripts/airgap/resolve-output-path.py",
    "scripts/ci/scan-browser-artifacts.sh",
    "scripts/ci/verify-project-cleanup.sh",
    "scripts/dev/lab-version-parity-e2e.sh",
    "scripts/dev/lab-workflow-decision-qa.sh",
    "scripts/dev/lab-workflow-schedule-ops.sh",
    "scripts/dev/lab-workflow-schedule-qa.sh",
    "scripts/dev/live-oidc-smoke.sh",
    "scripts/quality/copy_frontend_quality_artifacts.py",
    "scripts/quality/frontend-docker.sh",
    "scripts/quality/frontend-quality-entrypoint.sh",
    "scripts/quality/frontend_quality_image_bundle.py",
    "scripts/quality/incremental_worktree_fingerprint.py",
    "scripts/quality/prepare_frontend_quality_context.py",
    "scripts/quality/retain_frontend_quality_evidence.py",
    "scripts/quality/scan_frontend_quality_artifacts.py",
    "scripts/release/product_version.py",
    "services/manager-api",
)


class IndexEntry(NamedTuple):
    mode: bytes
    oid: bytes
    stage: bytes


class FileState(NamedTuple):
    kind: bytes
    mode: bytes
    content: bytes
    oid: bytes | None


def git_bytes(root: Path, arguments: list[str]) -> bytes:
    result = subprocess.run(
        ["git", *arguments],
        cwd=root,
        capture_output=True,
        check=False,
    )
    if result.returncode:
        detail = result.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(detail or f"git {' '.join(arguments)} failed")
    return result.stdout


def selected_index(root: Path) -> bytes:
    return git_bytes(root, ["ls-files", "--stage", "-z", "--", *INPUT_PATHS])


def validate_index_safety(root: Path, entries: dict[bytes, list[IndexEntry]]) -> None:
    for path, values in entries.items():
        if len(values) != 1 or values[0].stage != b"0":
            raise RuntimeError(
                f"frontend-quality input has unmerged index stages: {os.fsdecode(path)}"
            )
    flags = git_bytes(root, ["ls-files", "-v", "-z", "--", *INPUT_PATHS])
    for record in flags.split(b"\0"):
        if not record:
            continue
        tag, separator, path = record.partition(b" ")
        if not separator or len(tag) != 1 or not path:
            raise RuntimeError("Git returned invalid frontend-quality index flags")
        if tag == b"S" or tag.islower():
            raise RuntimeError(
                f"frontend-quality input uses a hidden index flag: {os.fsdecode(path)}"
            )


def parse_index(raw: bytes) -> dict[bytes, list[IndexEntry]]:
    result: dict[bytes, list[IndexEntry]] = {}
    for record in raw.split(b"\0"):
        if not record:
            continue
        metadata, separator, path = record.partition(b"\t")
        fields = metadata.split(b" ")
        if not separator or len(fields) != 3 or not path:
            raise RuntimeError("Git returned an invalid frontend-quality index entry")
        result.setdefault(path, []).append(IndexEntry(*fields))
    return result


def candidate_paths(root: Path) -> tuple[set[bytes], set[bytes]]:
    tracked = set(
        filter(
            None,
            git_bytes(
                root,
                [
                    "-c",
                    "core.filemode=true",
                    "diff-files",
                    "--name-only",
                    "-z",
                    "--no-renames",
                    "--ignore-submodules=all",
                    "--",
                    *INPUT_PATHS,
                ],
            ).split(b"\0"),
        )
    )
    untracked = set(
        filter(
            None,
            git_bytes(
                root,
                [
                    "ls-files",
                    "--others",
                    "--exclude-standard",
                    "-z",
                    "--",
                    *INPUT_PATHS,
                ],
            ).split(b"\0"),
        )
    )
    return tracked, untracked


def object_format(root: Path) -> str:
    value = git_bytes(root, ["rev-parse", "--show-object-format"]).strip().decode("ascii")
    if value not in {"sha1", "sha256"}:
        raise RuntimeError("unsupported Git object format")
    return value


def blob_oid(content: bytes, algorithm: str) -> bytes:
    digest = hashlib.new(algorithm)
    digest.update(f"blob {len(content)}\0".encode("ascii"))
    digest.update(content)
    return digest.hexdigest().encode("ascii")


def metadata_identity(value: os.stat_result) -> tuple[int, int, int, int, int]:
    return (
        value.st_dev,
        value.st_ino,
        value.st_mode,
        value.st_size,
        value.st_mtime_ns,
    )


def read_state(root: Path, encoded_path: bytes, algorithm: str) -> FileState:
    path = root / os.fsdecode(encoded_path)
    try:
        before = path.lstat()
    except FileNotFoundError:
        return FileState(b"missing", b"000000", b"", None)

    if stat.S_ISLNK(before.st_mode):
        content = os.fsencode(os.readlink(path))
        kind = b"symlink"
        mode = b"120000"
    elif stat.S_ISREG(before.st_mode):
        content = path.read_bytes()
        kind = b"file"
        mode = b"100755" if before.st_mode & stat.S_IXUSR else b"100644"
    else:
        raise RuntimeError("frontend-quality input is not a regular file or symbolic link")

    try:
        after = path.lstat()
    except FileNotFoundError as exc:
        raise RuntimeError("frontend-quality input changed while it was read") from exc
    if metadata_identity(after) != metadata_identity(before):
        raise RuntimeError("frontend-quality input changed while it was read")
    return FileState(kind, mode, content, blob_oid(content, algorithm))


def worktree_fingerprint(root: Path) -> str:
    root = root.resolve()
    index_before = selected_index(root)
    index_entries = parse_index(index_before)
    validate_index_safety(root, index_entries)
    tracked, untracked = candidate_paths(root)
    algorithm = object_format(root)

    digest = hashlib.sha256()
    digest.update(b"hexdns-frontend-quality-input-closure-v2\0")
    digest.update(b"paths\0")
    for path in INPUT_PATHS:
        encoded = os.fsencode(path)
        digest.update(len(encoded).to_bytes(4, "big"))
        digest.update(encoded)
    digest.update(b"index\0")
    digest.update(len(index_before).to_bytes(8, "big"))
    digest.update(index_before)

    for encoded_path in sorted(tracked | untracked):
        state = read_state(root, encoded_path, algorithm)
        entries = index_entries.get(encoded_path, [])
        if (
            encoded_path not in untracked
            and len(entries) == 1
            and entries[0].stage == b"0"
            and state.oid == entries[0].oid
            and state.mode == entries[0].mode
        ):
            continue
        digest.update(b"path\0")
        digest.update(len(encoded_path).to_bytes(8, "big"))
        digest.update(encoded_path)
        digest.update(state.kind + b"\0" + state.mode + b"\0")
        digest.update(len(state.content).to_bytes(8, "big"))
        digest.update(state.content)

    index_after = selected_index(root)
    if index_after != index_before:
        raise RuntimeError("frontend-quality index changed during fingerprinting")
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    args = parser.parse_args()
    try:
        print(worktree_fingerprint(args.root))
    except (OSError, RuntimeError) as exc:
        print(f"ERROR incremental worktree fingerprint: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
