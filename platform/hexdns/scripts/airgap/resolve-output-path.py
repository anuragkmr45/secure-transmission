#!/usr/bin/env python3
"""Resolve a generated-output path beneath an explicitly approved scratch root."""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path


OUTPUT_ROOT_NAME = re.compile(r"^\.?hexdns-[A-Za-z0-9][A-Za-z0-9._-]*$")


def is_strict_descendant(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
    except ValueError:
        return False
    return path != parent


def resolve_output_root(
    repo_root: Path, output_root: Path, scope: str, kind: str = "bundle"
) -> Path:
    repo = repo_root.resolve(strict=True)
    # Do not trust TMPDIR/TEMP: callers control those variables. Custom output
    # roots are confined to the operating system's fixed /tmp boundary.
    temporary = Path("/tmp").resolve(strict=True)
    if output_root.is_symlink():
        raise ValueError("output root must not be a symbolic link")
    root = output_root.resolve(strict=False)

    if root == repo or root == repo / ".git" or is_strict_descendant(root, repo / ".git"):
        raise ValueError("output root must not be the repository or its Git metadata")

    repository_roots = {
        "bundle": {
            (repo / ".hexdns-airgap-bundles").resolve(strict=False),
            (repo / ".hexdns-rc-bundles").resolve(strict=False),
        },
        "work": {(repo / ".hexdns-airgap-work").resolve(strict=False)},
    }
    allowed = root in repository_roots[kind]
    if scope == "repo-or-temp" and kind == "bundle":
        allowed = allowed or (
            is_strict_descendant(root, temporary) and OUTPUT_ROOT_NAME.fullmatch(root.name)
            and not is_strict_descendant(root, repo)
        )
    if not allowed:
        raise ValueError(f"output root is not an approved HexDNS {kind} root")
    return root


def resolve_output_path(root: Path, candidate: Path) -> Path:
    path = candidate.resolve(strict=False)
    if not is_strict_descendant(path, root):
        raise ValueError("output path must be a strict descendant of its approved output root")

    raw_path = Path(os.path.abspath(candidate))
    current = raw_path
    while current != current.parent:
        if current.resolve(strict=False) == root:
            break
        if current.is_symlink():
            raise ValueError("output path must not contain symbolic links")
        current = current.parent
    return path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo-root", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--path", type=Path)
    parser.add_argument("--scope", choices=("repo", "repo-or-temp"), default="repo-or-temp")
    parser.add_argument("--kind", choices=("bundle", "work"), default="bundle")
    args = parser.parse_args()
    try:
        root = resolve_output_root(args.repo_root, args.root, args.scope, args.kind)
        output = resolve_output_path(root, args.path) if args.path is not None else root
    except (OSError, ValueError) as exc:
        print(f"resolve-output-path: ERROR: {exc}", file=sys.stderr)
        return 2
    print(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
