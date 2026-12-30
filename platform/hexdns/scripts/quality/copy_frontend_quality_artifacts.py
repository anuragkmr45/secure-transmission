#!/usr/bin/env python3
"""Copy bounded frontend-quality artifacts out of a container tmpfs safely."""

from __future__ import annotations

import argparse
import os
import re
import stat
import subprocess
import sys
import tarfile
import unicodedata
from pathlib import Path, PurePosixPath


CONTAINER_ID = re.compile(r"^[0-9a-f]{64}$")
MAX_ENTRIES = 20_000
MAX_FILE_BYTES = 256 * 1024 * 1024
MAX_TOTAL_BYTES = 1024 * 1024 * 1024
COPY_CHUNK_BYTES = 1024 * 1024


class CopyError(RuntimeError):
    """A fail-closed artifact-copy validation error."""


def fail(message: str) -> None:
    print(f"frontend-quality-copy: ERROR: {message}", file=sys.stderr)
    raise SystemExit(1)


def normalized_parts(name: str) -> tuple[str, ...]:
    if not name or name.startswith("/") or "\\" in name:
        raise CopyError("artifact archive contains an invalid path")
    while name.startswith("./"):
        name = name[2:]
    if name in {"", "."}:
        return ()
    if len(name.encode("utf-8", errors="surrogateescape")) > 4096:
        raise CopyError("artifact archive contains an invalid path")
    raw_parts = name.rstrip("/").split("/")
    if any(
        part in {"", ".", ".."}
        or len(part.encode("utf-8", errors="surrogateescape")) > 255
        or any(ord(character) < 32 or ord(character) == 127 for character in part)
        for part in raw_parts
    ):
        raise CopyError("artifact archive contains an invalid path")
    parts = PurePosixPath(*raw_parts).parts
    if tuple(raw_parts) != parts:
        raise CopyError("artifact archive contains an invalid path")
    return parts


def validate_directory(fd: int, owner: int) -> None:
    metadata = os.fstat(fd)
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != owner
        or stat.S_IMODE(metadata.st_mode) != 0o700
    ):
        raise CopyError("artifact output directory ownership or mode is invalid")


def open_directory_chain(
    root_fd: int,
    parts: tuple[str, ...],
    owner: int,
    created_directories: list[tuple[str, ...]] | None = None,
    *,
    create: bool = True,
) -> int:
    current_fd = os.dup(root_fd)
    walked: list[str] = []
    try:
        for part in parts:
            walked.append(part)
            try:
                next_fd = os.open(
                    part,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                    dir_fd=current_fd,
                )
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(part, mode=0o700, dir_fd=current_fd)
                next_fd = os.open(
                    part,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                    dir_fd=current_fd,
                )
                os.fchmod(next_fd, 0o700)
                if created_directories is not None:
                    created_directories.append(tuple(walked))
            validate_directory(next_fd, owner)
            os.close(current_fd)
            current_fd = next_fd
        return current_fd
    except BaseException:
        os.close(current_fd)
        raise


def filesystem_key(parts: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(unicodedata.normalize("NFC", part).casefold() for part in parts)


def existing_bounds(
    root_fd: int, owner: int
) -> tuple[
    int,
    int,
    dict[tuple[str, ...], str],
    dict[tuple[str, ...], tuple[str, ...]],
]:
    entries = 0
    total_bytes = 0
    records: dict[tuple[str, ...], str] = {}
    filesystem_keys: dict[tuple[str, ...], tuple[str, ...]] = {}
    pending = [(os.dup(root_fd), ())]
    try:
        while pending:
            current_fd, parent_parts = pending.pop()
            try:
                with os.scandir(current_fd) as directory:
                    for entry in directory:
                        if normalized_parts(entry.name) != (entry.name,):
                            raise CopyError(
                                "existing artifact tree contains an invalid path"
                            )
                        parts = (*parent_parts, entry.name)
                        key = filesystem_key(parts)
                        if parts in records or (
                            key in filesystem_keys and filesystem_keys[key] != parts
                        ):
                            raise CopyError(
                                "existing artifact tree contains a path collision"
                            )
                        metadata = entry.stat(follow_symlinks=False)
                        entries += 1
                        if entries > MAX_ENTRIES:
                            raise CopyError("existing artifact tree exceeds its entry bound")
                        if stat.S_ISDIR(metadata.st_mode):
                            child_fd = os.open(
                                entry.name,
                                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                dir_fd=current_fd,
                            )
                            validate_directory(child_fd, owner)
                            records[parts] = "directory"
                            filesystem_keys[key] = parts
                            pending.append((child_fd, parts))
                        elif stat.S_ISREG(metadata.st_mode):
                            if (
                                metadata.st_uid != owner
                                or stat.S_IMODE(metadata.st_mode) != 0o600
                            ):
                                raise CopyError(
                                    "existing artifact file ownership or mode is invalid"
                                )
                            if metadata.st_size > MAX_FILE_BYTES:
                                raise CopyError(
                                    "existing artifact file exceeds its size bound"
                                )
                            total_bytes += metadata.st_size
                            if total_bytes > MAX_TOTAL_BYTES:
                                raise CopyError(
                                    "existing artifact tree exceeds its total size bound"
                                )
                            records[parts] = "file"
                            filesystem_keys[key] = parts
                        else:
                            raise CopyError(
                                "existing artifact tree contains a link or special file"
                            )
            finally:
                os.close(current_fd)
    finally:
        for pending_fd, _parts in pending:
            os.close(pending_fd)
    return entries, total_bytes, records, filesystem_keys


def write_member(
    archive: tarfile.TarFile,
    member: tarfile.TarInfo,
    root_fd: int,
    parts: tuple[str, ...],
    owner: int,
    created_directories: list[tuple[str, ...]],
    created_files: list[tuple[str, ...]],
) -> None:
    if not parts:
        if not member.isdir():
            raise CopyError("artifact archive root entry is invalid")
        return
    if member.isdir():
        directory_fd = open_directory_chain(
            root_fd, parts, owner, created_directories
        )
        os.close(directory_fd)
        return
    if not member.isfile():
        raise CopyError("artifact archive contains a link or special file")
    parent_fd = open_directory_chain(
        root_fd, parts[:-1], owner, created_directories
    )
    output_fd = -1
    created = False
    try:
        output_fd = os.open(
            parts[-1],
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=parent_fd,
        )
        created = True
        os.fchmod(output_fd, 0o600)
        source = archive.extractfile(member)
        if source is None:
            raise CopyError("artifact archive file content is unavailable")
        remaining = member.size
        while remaining:
            chunk = source.read(min(COPY_CHUNK_BYTES, remaining))
            if not chunk:
                raise CopyError("artifact archive file is truncated")
            view = memoryview(chunk)
            while view:
                written = os.write(output_fd, view)
                if written <= 0:
                    raise CopyError("artifact output write failed")
                view = view[written:]
            remaining -= len(chunk)
        metadata = os.fstat(output_fd)
        if metadata.st_uid != owner or stat.S_IMODE(metadata.st_mode) != 0o600:
            raise CopyError("artifact output file ownership or mode is invalid")
        if metadata.st_size != member.size:
            raise CopyError("artifact output file size is invalid")
        created_files.append(parts)
    except BaseException:
        if output_fd >= 0:
            os.close(output_fd)
            output_fd = -1
        if created:
            try:
                os.unlink(parts[-1], dir_fd=parent_fd)
            except OSError:
                pass
        raise
    finally:
        if output_fd >= 0:
            os.close(output_fd)
        os.close(parent_fd)


def rollback_created(
    root_fd: int,
    owner: int,
    created_files: list[tuple[str, ...]],
    created_directories: list[tuple[str, ...]],
) -> None:
    for parts in reversed(created_files):
        try:
            parent_fd = open_directory_chain(
                root_fd, parts[:-1], owner, create=False
            )
            try:
                os.unlink(parts[-1], dir_fd=parent_fd)
            finally:
                os.close(parent_fd)
        except (CopyError, OSError):
            pass
    for parts in sorted(created_directories, key=len, reverse=True):
        try:
            parent_fd = open_directory_chain(
                root_fd, parts[:-1], owner, create=False
            )
            try:
                os.rmdir(parts[-1], dir_fd=parent_fd)
            finally:
                os.close(parent_fd)
        except (CopyError, OSError):
            pass


def stop_process(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def copy_artifacts(container_id: str, artifact_root: Path) -> tuple[int, int]:
    try:
        root_fd = os.open(
            artifact_root,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
        )
    except OSError as error:
        raise CopyError("artifact output root is unavailable") from error
    owner = os.getuid()
    try:
        validate_directory(root_fd, owner)
        entries, total_bytes, existing, existing_filesystem_keys = existing_bounds(
            root_fd, owner
        )
        process = subprocess.Popen(
            [
                "docker",
                "exec",
                container_id,
                "/usr/bin/tar",
                "-C",
                "/artifacts",
                "-cf",
                "-",
                ".",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        if process.stdout is None:
            stop_process(process)
            raise CopyError("artifact archive stream is unavailable")
        copied_files = 0
        root_seen = False
        seen: set[tuple[str, ...]] = set()
        seen_filesystem_keys: set[tuple[str, ...]] = set()
        known_directories = {
            (),
            *(parts for parts, kind in existing.items() if kind == "directory"),
        }
        created_directories: list[tuple[str, ...]] = []
        created_files: list[tuple[str, ...]] = []
        try:
            with tarfile.open(fileobj=process.stdout, mode="r|") as archive:
                for member in archive:
                    parts = normalized_parts(member.name)
                    if not parts:
                        if root_seen or not member.isdir():
                            raise CopyError("artifact archive root entry is invalid")
                        root_seen = True
                        continue
                    if not root_seen:
                        raise CopyError("artifact archive root entry is missing")
                    key = filesystem_key(parts)
                    if parts in seen or key in seen_filesystem_keys:
                        raise CopyError("artifact archive contains a duplicate path")
                    seen.add(parts)
                    seen_filesystem_keys.add(key)
                    existing_collision = existing_filesystem_keys.get(key)
                    if existing_collision is not None and existing_collision != parts:
                        raise CopyError("artifact archive contains a path collision")
                    if parts[:-1] not in known_directories:
                        raise CopyError("artifact archive parent directory is missing")
                    existing_kind = existing.get(parts)
                    if existing_kind is not None and not (
                        existing_kind == "directory" and member.isdir()
                    ):
                        raise CopyError("artifact archive would overwrite an existing path")
                    if existing_kind is None:
                        entries += 1
                        if entries > MAX_ENTRIES:
                            raise CopyError("artifact archive contains too many entries")
                    if getattr(member, "sparse", None) is not None or any(
                        key.startswith("GNU.sparse") or key == "SCHILY.realsize"
                        for key in member.pax_headers
                    ):
                        raise CopyError("artifact archive contains a sparse file")
                    if member.isfile():
                        copied_files += 1
                        if member.size < 0 or member.size > MAX_FILE_BYTES:
                            raise CopyError("artifact archive file exceeds its size bound")
                        total_bytes += member.size
                        if total_bytes > MAX_TOTAL_BYTES:
                            raise CopyError("artifact archive exceeds its total size bound")
                    elif member.isdir():
                        known_directories.add(parts)
                    write_member(
                        archive,
                        member,
                        root_fd,
                        parts,
                        owner,
                        created_directories,
                        created_files,
                    )
            if not root_seen:
                raise CopyError("artifact archive root entry is missing")
            process.stdout.close()
            if process.wait() != 0:
                raise CopyError("container artifact archive command failed")
            return copied_files, total_bytes
        except (CopyError, OSError, UnicodeError, tarfile.TarError) as error:
            stop_process(process)
            rollback_created(root_fd, owner, created_files, created_directories)
            raise CopyError("artifact archive validation or extraction failed") from error
        finally:
            if not process.stdout.closed:
                process.stdout.close()
    finally:
        os.close(root_fd)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--container-id", required=True)
    parser.add_argument("--artifact-root", required=True, type=Path)
    args = parser.parse_args()
    if CONTAINER_ID.fullmatch(args.container_id) is None:
        fail("container identity is invalid")
    try:
        files, total_bytes = copy_artifacts(args.container_id, args.artifact_root)
    except (CopyError, OSError, subprocess.SubprocessError) as error:
        fail(str(error))
    print(f"frontend-quality-copy: PASS files={files} bytes={total_bytes}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
