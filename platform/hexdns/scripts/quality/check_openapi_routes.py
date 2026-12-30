#!/usr/bin/env python3
"""Compare registered Manager HTTP routes with OpenAPI operations."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path


PATH_RE = re.compile(r"^  (/[^:]*?(?:\{[^}]+\}[^:]*)*):\s*$")
OPENAPI_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
METHOD_RE = re.compile(
    rf"^    ({'|'.join(OPENAPI_METHODS)}):\s*$"
)
GO_ROUTE_METHODS = {method.upper() for method in OPENAPI_METHODS}
REGISTRATION_START_RE = re.compile(r"\.\s*(HandleFunc|Handle)\s*\(")
LITERAL_ROUTE_RE = re.compile(r"^([A-Z]+)\s+(/\S*)$")
METRICS_ROUTE_EXPRESSION_RE = re.compile(
    r'^"GET "\s*\+\s*s\.metricsConfig\.Path$'
)


def api_go_files(path: Path) -> list[Path]:
    """Return every non-test Go source that can register Manager API routes."""

    if path.is_file():
        return [] if path.name.endswith("_test.go") else [path]
    return sorted(
        candidate
        for candidate in path.rglob("*.go")
        if not candidate.name.endswith("_test.go")
    )


def first_call_argument(text: str, start: int) -> tuple[str | None, int]:
    """Read a Go call's first argument without being confused by nested calls."""

    stack: list[str] = []
    state = "normal"
    index = start
    while index < len(text):
        char = text[index]
        following = text[index + 1] if index + 1 < len(text) else ""
        if state == "line-comment":
            if char == "\n":
                state = "normal"
        elif state == "block-comment":
            if char == "*" and following == "/":
                state = "normal"
                index += 1
        elif state == "double-quote":
            if char == "\\":
                index += 1
            elif char == '"':
                state = "normal"
        elif state == "raw-quote":
            if char == "`":
                state = "normal"
        elif state == "rune-quote":
            if char == "\\":
                index += 1
            elif char == "'":
                state = "normal"
        else:
            if char == "/" and following == "/":
                state = "line-comment"
                index += 1
            elif char == "/" and following == "*":
                state = "block-comment"
                index += 1
            elif char == '"':
                state = "double-quote"
            elif char == "`":
                state = "raw-quote"
            elif char == "'":
                state = "rune-quote"
            elif char in "([{":
                stack.append(char)
            elif char in ")]}" and stack:
                stack.pop()
            elif char == "," and not stack:
                return text[start:index].strip(), index
            elif char == ")" and not stack:
                return None, index
        index += 1
    return None, len(text)


def go_string_literal(expression: str) -> str | None:
    expression = expression.strip()
    if len(expression) >= 2 and expression[0] == "`" and expression[-1] == "`":
        return expression[1:-1] if "`" not in expression[1:-1] else None
    if not (len(expression) >= 2 and expression[0] == '"' and expression[-1] == '"'):
        return None
    try:
        value = json.loads(expression)
    except json.JSONDecodeError:
        return None
    return value if isinstance(value, str) else None


def registrations(text: str) -> list[tuple[int, str, str]]:
    """Find Handle/HandleFunc calls outside comments and string literals."""

    found: list[tuple[int, str, str]] = []
    state = "normal"
    index = 0
    while index < len(text):
        char = text[index]
        following = text[index + 1] if index + 1 < len(text) else ""
        if state == "line-comment":
            if char == "\n":
                state = "normal"
        elif state == "block-comment":
            if char == "*" and following == "/":
                state = "normal"
                index += 1
        elif state == "double-quote":
            if char == "\\":
                index += 1
            elif char == '"':
                state = "normal"
        elif state == "raw-quote":
            if char == "`":
                state = "normal"
        elif state == "rune-quote":
            if char == "\\":
                index += 1
            elif char == "'":
                state = "normal"
        else:
            if char == "/" and following == "/":
                state = "line-comment"
                index += 1
            elif char == "/" and following == "*":
                state = "block-comment"
                index += 1
            elif char == '"':
                state = "double-quote"
            elif char == "`":
                state = "raw-quote"
            elif char == "'":
                state = "rune-quote"
            elif char == ".":
                match = REGISTRATION_START_RE.match(text, index)
                if match:
                    expression, end = first_call_argument(text, match.end())
                    line = text.count("\n", 0, index) + 1
                    found.append((line, match.group(1), expression or ""))
                    index = end
        index += 1
    return found


def scan_server_routes(path: Path) -> tuple[set[str], list[str]]:
    routes: set[str] = set()
    errors: list[str] = []
    for source in api_go_files(path):
        text = source.read_text(encoding="utf-8")
        for line, registration, expression in registrations(text):
            literal = go_string_literal(expression)
            if literal is None:
                # The current metrics path is configuration-backed. It is the only
                # reviewed dynamic registration and its documented default is fixed.
                if METRICS_ROUTE_EXPRESSION_RE.fullmatch(expression):
                    routes.add("GET /metrics")
                    continue
                errors.append(
                    f"{source}:{line}: non-literal or unrecognized {registration} route expression"
                )
                continue
            route_match = LITERAL_ROUTE_RE.fullmatch(literal)
            if route_match is None or route_match.group(1) not in GO_ROUTE_METHODS:
                errors.append(
                    f"{source}:{line}: unrecognized {registration} route literal {literal!r}"
                )
                continue
            routes.add(literal)
    return routes, errors


def server_routes(path: Path) -> set[str]:
    routes, errors = scan_server_routes(path)
    if errors:
        raise ValueError("; ".join(errors))
    return routes


def openapi_routes(path: Path) -> set[str]:
    routes: set[str] = set()
    in_paths = False
    current_path: str | None = None
    for line in path.read_text(encoding="utf-8").splitlines():
        if line == "paths:":
            in_paths = True
            continue
        if in_paths and line and not line.startswith(" "):
            break
        if not in_paths:
            continue
        path_match = PATH_RE.match(line)
        if path_match:
            current_path = path_match.group(1)
            continue
        method_match = METHOD_RE.match(line)
        if current_path and method_match:
            routes.add(f"{method_match.group(1).upper()} {current_path}")
    return routes


def load_allowlist(path: Path | None, root: Path) -> tuple[set[str], set[str], list[str]]:
    if path is None:
        return set(), set(), []
    data = json.loads(path.read_text(encoding="utf-8"))
    errors: list[str] = []
    state = (root / "docs/planning/CODEX_EXECUTION_STATE.yaml").read_text(encoding="utf-8")
    match = re.search(r'(?m)^current_sha:\s*"?([0-9a-f]{40})"?\s*$', state)
    baseline = match.group(1) if match else ""
    result = subprocess.run(
        ["git", "merge-base", "--is-ancestor", baseline, "HEAD"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    ) if baseline else None
    if not baseline or result is None or result.returncode or data.get("reviewed_sha") != baseline:
        errors.append("known-deviation reviewed_sha does not match a valid execution-state source baseline")
    inputs = [
        str(candidate.relative_to(root))
        for candidate in api_go_files(root / "services/manager-api/internal/api")
    ]
    inputs.append("services/manager-api/openapi/openapi.yaml")
    reviewed_hashes = {
        match.group(1): match.group(2)
        for match in re.finditer(
            r'(?m)^\s*- path:\s*"([^"]+)"\s*\n\s*sha256:\s*"([0-9a-f]{64})"\s*$',
            state,
        )
    }
    if baseline:
        for input_path in inputs:
            changed = subprocess.run(
                ["git", "diff", "--quiet", baseline, "--", input_path],
                cwd=root,
                capture_output=True,
                text=True,
                check=False,
            )
            dirty = subprocess.run(
                ["git", "status", "--porcelain=v1", "--", input_path],
                cwd=root,
                capture_output=True,
                text=True,
                check=False,
            )
            if not changed.returncode and not dirty.stdout.strip():
                continue
            candidate = root / input_path
            expected = reviewed_hashes.get(input_path)
            actual = hashlib.sha256(candidate.read_bytes()).hexdigest() if candidate.is_file() else ""
            if not expected or actual != expected:
                errors.append(
                    f"route/OpenAPI input changed without reviewed worktree hash: {input_path}"
                )
    if data.get("removal_gate") != "HDNS-SPRINT-01":
        errors.append("known-deviation removal_gate must be HDNS-SPRINT-01")
    return (
        set(data.get("openapi_missing_operations", [])),
        set(data.get("openapi_undocumented_operations", [])),
        errors,
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    root_default = Path(__file__).resolve().parents[2]
    parser.add_argument("--root", type=Path, default=root_default)
    parser.add_argument("--allow-known", type=Path)
    args = parser.parse_args()
    root = args.root.resolve()
    code, registration_errors = scan_server_routes(
        root / "services/manager-api/internal/api"
    )
    spec = openapi_routes(root / "services/manager-api/openapi/openapi.yaml")
    allowed_missing, allowed_extra, allowlist_errors = load_allowlist(args.allow_known, root)

    undocumented = code - spec
    stale_spec = spec - code
    unexpected_undocumented = undocumented - allowed_missing
    unexpected_stale = stale_spec - allowed_extra
    obsolete_allowlist = (allowed_missing - undocumented) | (allowed_extra - stale_spec)

    for route in sorted(undocumented):
        label = "KNOWN" if route in allowed_missing else "ERROR"
        print(f"{label} registered route absent from OpenAPI: {route}")
    for route in sorted(stale_spec):
        label = "KNOWN" if route in allowed_extra else "ERROR"
        print(f"{label} OpenAPI operation absent from route registration: {route}")
    for route in sorted(obsolete_allowlist):
        print(f"ERROR obsolete route allowlist entry: {route}")

    for error in registration_errors + allowlist_errors:
        print(f"ERROR {error}")
    errors = (
        len(unexpected_undocumented)
        + len(unexpected_stale)
        + len(obsolete_allowlist)
        + len(registration_errors)
        + len(allowlist_errors)
    )
    print(
        f"OpenAPI route parity: code={len(code)} spec={len(spec)} "
        f"known={len((undocumented & allowed_missing) | (stale_spec & allowed_extra))} errors={errors}"
    )
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
