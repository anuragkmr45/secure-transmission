#!/usr/bin/env python3
"""Bound and exact-secret scan frontend quality artifacts without logging values."""

from __future__ import annotations

import argparse
import os
import stat
import sys
import zipfile
from pathlib import PurePosixPath
from pathlib import Path


def fail(message: str) -> None:
    print(f"frontend-artifact-scan: ERROR: {message}", file=sys.stderr)
    raise SystemExit(1)


def normalized_secret(path: Path) -> bytes:
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
        fail("credential input is not a regular file")
    value = path.read_bytes()
    if value.endswith(b"\r\n"):
        value = value[:-2]
    elif value.endswith(b"\n"):
        value = value[:-1]
    if len(value) < 8 or b"\x00" in value or b"\n" in value or b"\r" in value:
        fail("credential input is invalid")
    return value


def stream_contains(handle, secret: bytes) -> bool:
    overlap = len(secret) - 1
    previous = b""
    while chunk := handle.read(1024 * 1024):
        combined = previous + chunk
        if secret in combined:
            return True
        previous = combined[-overlap:] if overlap else b""
    return False


def contains(path: Path, secret: bytes) -> bool:
    with path.open("rb") as handle:
        return stream_contains(handle, secret)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--artifact-root", required=True, type=Path)
    parser.add_argument("--secret-file", action="append", default=[], type=Path)
    args = parser.parse_args()

    root = args.artifact_root
    metadata = root.lstat()
    if not stat.S_ISDIR(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
        fail("artifact root is not a regular directory")
    secrets = [normalized_secret(path) for path in args.secret_file]

    files: list[Path] = []
    total = 0
    for current, directories, names in os.walk(root, followlinks=False):
        current_path = Path(current)
        for name in directories:
            child = current_path / name
            if stat.S_ISLNK(child.lstat().st_mode):
                fail("artifact tree contains a symbolic link")
        for name in names:
            child = current_path / name
            child_metadata = child.lstat()
            if not stat.S_ISREG(child_metadata.st_mode):
                fail("artifact tree contains a non-regular file")
            files.append(child)
            total += child_metadata.st_size
            if (
                len(files) > 20_000
                or child_metadata.st_size > 256 * 1024 * 1024
                or total > 1024 * 1024 * 1024
            ):
                fail("artifact bounds were exceeded")

    archive_members = 0
    archive_bytes = 0
    for path in files:
        for secret in secrets:
            if contains(path, secret):
                fail("browser artifacts contain a contract credential")
        if not zipfile.is_zipfile(path):
            continue
        with zipfile.ZipFile(path) as archive:
            for member in archive.infolist():
                archive_members += 1
                archive_bytes += member.file_size
                member_path = PurePosixPath(member.filename)
                mode = member.external_attr >> 16
                if (
                    archive_members > 20_000
                    or member.file_size > 256 * 1024 * 1024
                    or archive_bytes > 1024 * 1024 * 1024
                    or member.flag_bits & 0x1
                    or member_path.is_absolute()
                    or ".." in member_path.parts
                    or stat.S_ISLNK(mode)
                ):
                    fail("archive artifact is unsafe or exceeds bounds")
                if member.is_dir():
                    continue
                with archive.open(member) as handle:
                    prefix = handle.read(4)
                    if prefix.startswith(b"PK\x03\x04"):
                        fail("nested archive artifact is unsupported")
                    for secret in secrets:
                        class PrefixedReader:
                            def __init__(self, first: bytes, source) -> None:
                                self.first = first
                                self.source = source

                            def read(self, size: int = -1) -> bytes:
                                if self.first:
                                    if size < 0 or len(self.first) <= size:
                                        first, self.first = self.first, b""
                                        rest = self.source.read(-1 if size < 0 else size - len(first))
                                        return first + rest
                                    first, self.first = self.first[:size], self.first[size:]
                                    return first
                                return self.source.read(size)

                        if stream_contains(PrefixedReader(prefix, handle), secret):
                            fail("browser archive contains a contract credential")
                        handle.seek(4)
    print("frontend-artifact-scan: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
