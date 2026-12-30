#!/usr/bin/env python3
"""Reject dnsdist packet caches until HexDNS ships an invalidation adapter."""

from __future__ import annotations

import re
import sys
from pathlib import Path


PACKET_CACHE_PATTERNS = (
    re.compile(r"\bnewPacketCache\s*\("),
    re.compile(r"(?:\.|:)setCache\s*\("),
)


def main() -> int:
    root = Path(__file__).resolve().parents[2]
    findings: list[str] = []
    for path in sorted((root / "deploy").rglob("*dnsdist*.conf")):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            code = line.split("--", 1)[0]
            if any(pattern.search(code) for pattern in PACKET_CACHE_PATTERNS):
                findings.append(f"{path.relative_to(root)}:{number}")

    if findings:
        print(
            "ERROR dnsdist packet cache is unsupported until a managed invalidation adapter exists:",
            file=sys.stderr,
        )
        for finding in findings:
            print(f"  {finding}", file=sys.stderr)
        return 1

    print("dnsdist packet-cache policy: disabled in all maintained configurations")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
