#!/usr/bin/env python3
"""Create an exact Docker context from immutable-baseline and reviewed inputs."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import stat
import subprocess
import sys
from pathlib import Path


REVIEW_ENTRY = re.compile(
    r'(?m)^\s*- path:\s*"([^"]+)"\s*\n\s*sha256:\s*"([0-9a-f]{64})"\s*$'
)
CURRENT_SHA = re.compile(r'(?m)^current_sha:\s*"([0-9a-f]{40}|[0-9a-f]{64})"\s*$')
PATHS = {
    "frontend": (
        ".gitignore",
        "VERSION",
        "deploy/onprem/docker-compose.vm1-management.yml",
        "deploy/onprem/images/console-server.mjs",
        "deploy/onprem/images/console.Dockerfile",
        "hexdns-console",
        "scripts/quality/frontend-quality-entrypoint.sh",
    ),
    "manager": (
        ".gitignore",
        "VERSION",
        "services/manager-api",
        "deploy/onprem/images/manager-api.Dockerfile",
    ),
}


def fail(message: str) -> None:
    print(f"ERROR frontend quality context: {message}", file=sys.stderr)
    raise SystemExit(1)


def git_bytes(root: Path, arguments: list[str], error: str) -> bytes:
    result = subprocess.run(
        ["git", *arguments],
        cwd=root,
        capture_output=True,
        check=False,
    )
    if result.returncode:
        fail(error)
    return result.stdout


def git_paths(root: Path, kind: str) -> list[str]:
    result = git_bytes(
        root,
        [
            "ls-files",
            "--cached",
            "--others",
            "--exclude-standard",
            "-z",
            "--",
            *PATHS[kind],
        ],
        "could not inventory reviewed candidate paths",
    )
    return sorted({os.fsdecode(item) for item in result.split(b"\0") if item})


def review_state(root: Path) -> tuple[str, dict[str, str]]:
    state = root / "docs/planning/CODEX_EXECUTION_STATE.yaml"
    try:
        metadata = state.lstat()
        if not stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
            fail("reviewed worktree manifest is unavailable")
        text = state.read_text(encoding="utf-8")
    except OSError:
        fail("reviewed worktree manifest is unavailable")
    baseline_match = CURRENT_SHA.search(text)
    if baseline_match is None:
        fail("reviewed worktree baseline is unavailable")
    result: dict[str, str] = {}
    for match in REVIEW_ENTRY.finditer(text):
        path, digest = match.groups()
        if path in result:
            fail("reviewed worktree manifest contains a duplicate path")
        result[path] = digest
    if not result:
        fail("reviewed worktree manifest is empty")
    return baseline_match.group(1), result


def index_entries(root: Path, kind: str) -> dict[bytes, list[tuple[bytes, bytes, bytes]]]:
    raw = git_bytes(
        root,
        ["ls-files", "--stage", "-z", "--", *PATHS[kind]],
        "could not inspect reviewed candidate index",
    )
    entries: dict[bytes, list[tuple[bytes, bytes, bytes]]] = {}
    for record in raw.split(b"\0"):
        if not record:
            continue
        metadata, separator, path = record.partition(b"\t")
        fields = metadata.split(b" ")
        if not separator or len(fields) != 3 or not path:
            fail("reviewed candidate index is invalid")
        entries.setdefault(path, []).append((fields[0], fields[1], fields[2]))
    for path, values in entries.items():
        if len(values) != 1 or values[0][2] != b"0":
            fail(f"reviewed candidate has unmerged index stages: {os.fsdecode(path)}")
    flags = git_bytes(
        root,
        ["ls-files", "-v", "-z", "--", *PATHS[kind]],
        "could not inspect reviewed candidate index flags",
    )
    for record in flags.split(b"\0"):
        if not record:
            continue
        tag, separator, path = record.partition(b" ")
        if not separator or len(tag) != 1 or not path:
            fail("reviewed candidate index flags are invalid")
        if tag == b"S" or tag.islower():
            fail(f"reviewed candidate uses a hidden index flag: {os.fsdecode(path)}")
    return entries


def baseline_entries(root: Path, kind: str, baseline: str) -> dict[str, tuple[str, str]]:
    raw = git_bytes(
        root,
        ["ls-tree", "-r", "-z", baseline, "--", *PATHS[kind]],
        "could not inspect immutable reviewed baseline",
    )
    result: dict[str, tuple[str, str]] = {}
    for record in raw.split(b"\0"):
        if not record:
            continue
        metadata, separator, path = record.partition(b"\t")
        fields = metadata.split(b" ")
        if not separator or len(fields) != 3 or fields[1] != b"blob" or not path:
            fail("immutable reviewed baseline contains an unsupported input")
        result[os.fsdecode(path)] = (
            fields[0].decode("ascii"),
            fields[2].decode("ascii"),
        )
    return result


def object_format(root: Path) -> str:
    value = git_bytes(
        root,
        ["rev-parse", "--show-object-format"],
        "could not inspect Git object format",
    ).strip().decode("ascii")
    if value not in {"sha1", "sha256"}:
        fail("Git object format is unsupported")
    return value


def blob_oid(content: bytes, algorithm: str) -> str:
    digest = hashlib.new(algorithm)
    digest.update(f"blob {len(content)}\0".encode("ascii"))
    digest.update(content)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo-root", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--kind", choices=("frontend", "manager"), default="frontend")
    args = parser.parse_args()

    root = args.repo_root.resolve()
    output = args.output
    if output.exists() or output.is_symlink():
        fail("output path must be absent")

    paths = git_paths(root, args.kind)
    required = (
        {
            ".gitignore",
            "VERSION",
            "hexdns-console/package.json",
            "hexdns-console/bun.lock",
            "hexdns-console/Dockerfile.quality",
            "scripts/quality/frontend-quality-entrypoint.sh",
        }
        if args.kind == "frontend"
        else {
            ".gitignore",
            "VERSION",
            "services/manager-api/go.mod",
            "services/manager-api/go.sum",
            "services/manager-api/cmd/hexdns-manager/main.go",
            "services/manager-api/migrations/001_control_plane_foundation.sql",
            "deploy/onprem/images/manager-api.Dockerfile",
        }
    )
    if not required.issubset(paths):
        fail("required reviewed source inputs are missing")

    baseline, reviewed = review_state(root)
    index_entries(root, args.kind)
    baseline_state = baseline_entries(root, args.kind, baseline)
    deleted = sorted(set(baseline_state) - set(paths))
    if deleted:
        fail("reviewed context input was deleted from the candidate")
    algorithm = object_format(root)
    snapshots: list[tuple[str, int, bytes, str]] = []
    manifest: list[str] = []
    for relative in paths:
        source = root / relative
        try:
            metadata = source.lstat()
        except OSError:
            fail("reviewed context input disappeared during preparation")
        if not stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
            fail("reviewed context contains a non-regular input")
        try:
            content = source.read_bytes()
        except OSError:
            fail("reviewed context input could not be read")
        digest = hashlib.sha256(content).hexdigest()
        git_mode = "100755" if metadata.st_mode & stat.S_IXUSR else "100644"
        actual_state = (git_mode, blob_oid(content, algorithm))
        if baseline_state.get(relative) != actual_state:
            expected = reviewed.get(relative)
            if expected is None:
                fail("candidate input is not pinned by reviewed manifest")
            if digest != expected:
                fail("candidate input changed after review")
        snapshots.append((relative, metadata.st_mode, content, digest))
        manifest.append(f"{digest}  {relative}\n")

    output.mkdir(mode=0o700, parents=False)
    for relative, mode, content, _digest in snapshots:
        destination = output / relative
        destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        parent = destination.parent
        while parent != output:
            parent.chmod(0o755)
            parent = parent.parent
        destination.write_bytes(content)
        destination.chmod(0o555 if mode & stat.S_IXUSR else 0o444)

    manifest_path = output / "CONTEXT-MANIFEST.sha256"
    manifest_path.write_text("".join(manifest), encoding="utf-8")
    manifest_path.chmod(0o400)
    print(hashlib.sha256(manifest_path.read_bytes()).hexdigest())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
