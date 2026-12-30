#!/usr/bin/env python3
"""Fingerprint candidate source and semantic Git index state without mutation.

Tracked files (including tracked deletions), non-ignored untracked files, executable
bits, symlink targets, and index entries are covered. Git-ignored output is omitted
deliberately so release checks may create disposable build/bundle artifacts without
changing the candidate-source fingerprint.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import stat
import subprocess
import sys
from pathlib import Path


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


def candidate_paths(root: Path) -> list[bytes]:
    payload = git_bytes(
        root,
        ["ls-files", "--cached", "--others", "--exclude-standard", "-z"],
    )
    return sorted({item for item in payload.split(b"\0") if item})


def worktree_fingerprint(root: Path) -> str:
    root = root.resolve()
    digest = hashlib.sha256()
    digest.update(b"hexdns-candidate-worktree-v1\0")

    # This is the semantic index representation: path, stage, mode, and blob ID.
    # It avoids hashing .git/index metadata such as refreshable stat timestamps.
    index = git_bytes(root, ["ls-files", "--stage", "-z"])
    digest.update(b"index\0")
    digest.update(len(index).to_bytes(8, "big"))
    digest.update(index)

    for encoded_path in candidate_paths(root):
        relative = os.fsdecode(encoded_path)
        path = root / relative
        digest.update(b"path\0")
        digest.update(len(encoded_path).to_bytes(8, "big"))
        digest.update(encoded_path)
        try:
            metadata = path.lstat()
        except FileNotFoundError:
            digest.update(b"missing\0")
            continue

        if stat.S_ISLNK(metadata.st_mode):
            content = os.fsencode(os.readlink(path))
            kind = b"symlink"
            executable = b"0"
        elif stat.S_ISREG(metadata.st_mode):
            content = path.read_bytes()
            kind = b"file"
            executable = b"1" if metadata.st_mode & stat.S_IXUSR else b"0"
        else:
            content = b""
            kind = f"other:{stat.S_IFMT(metadata.st_mode):o}".encode("ascii")
            executable = b"0"
        digest.update(kind + b"\0" + executable + b"\0")
        digest.update(len(content).to_bytes(8, "big"))
        digest.update(content)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    args = parser.parse_args()
    try:
        print(worktree_fingerprint(args.root))
    except RuntimeError as exc:
        print(f"ERROR worktree fingerprint: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
