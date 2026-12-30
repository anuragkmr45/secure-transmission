#!/usr/bin/env python3
"""Read and validate the canonical HexDNS product version without normalization."""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path


CORE = r"(?:0|[1-9][0-9]*)"
PRERELEASE_IDENTIFIER = (
    r"(?:0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)"
)
PRODUCT_VERSION_PATTERN = re.compile(
    rf"^{CORE}\.{CORE}\.{CORE}(?:-{PRERELEASE_IDENTIFIER}(?:\.{PRERELEASE_IDENTIFIER})*)?$"
)


def validate_product_version(value: str) -> None:
    if not PRODUCT_VERSION_PATTERN.fullmatch(value):
        raise ValueError(
            "product version must be raw MAJOR.MINOR.PATCH with an optional prerelease; "
            "leading v, build metadata, whitespace, path characters, and malformed identifiers are forbidden"
        )


def read_product_version(path: Path) -> str:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ValueError("canonical VERSION is missing or unreadable") from exc
    if not text.endswith("\n") or text.count("\n") != 1:
        raise ValueError("canonical VERSION must contain exactly one line with one terminal newline")
    value = text[:-1]
    validate_product_version(value)
    return value


def require_matching_value(name: str, value: str, canonical: str) -> None:
    try:
        validate_product_version(value)
    except ValueError as exc:
        raise ValueError(f"{name} is present but invalid") from exc
    if value != canonical:
        raise ValueError(f"{name} conflicts with canonical VERSION")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--expect",
        action="append",
        default=[],
        help="require an explicit version input to exactly match canonical VERSION",
    )
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    try:
        version = read_product_version(root / "VERSION")
        for name in ("HEXDNS_PRODUCT_VERSION", "HEXDNS_RC_VERSION"):
            if name in os.environ:
                require_matching_value(name, os.environ[name], version)
        for value in args.expect:
            require_matching_value("--expect", value, version)
    except ValueError as exc:
        print(f"product-version: ERROR: {exc}", file=sys.stderr)
        return 2
    print(version)
    return 0


if __name__ == "__main__":
    sys.exit(main())
