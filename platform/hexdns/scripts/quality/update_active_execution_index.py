#!/usr/bin/env python3
"""Generate and validate the compact active HexDNS execution index.

The delivery tracker remains authoritative. This script materializes only rows
that need current attention and validates that the generated view still matches
the tracker, uses valid statuses, references existing paths, and cites commits
that exist in the local repository.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Iterable

csv.field_size_limit(sys.maxsize)


TRACKER = Path("docs/planning/HEXDNS_DELIVERY_TRACKER.csv")
EXECUTION_STATE = Path("docs/planning/CODEX_EXECUTION_STATE.yaml")
JSON_INDEX = Path("docs/planning/ACTIVE_EXECUTION_INDEX.json")
MARKDOWN_INDEX = Path("docs/planning/ACTIVE_EXECUTION_INDEX.md")

TRACKER_STATUSES = {
    "Backlog",
    "Ready",
    "In Progress",
    "Review",
    "Blocked",
    "Done",
    "Deferred",
}
ACTIVE_STATUSES = {
    "In Progress",
    "Blocked",
    "Failed",
    "QA Pending",
    "Unverified",
    "Release Blocking",
}
ACTIVE_LABELS = {
    "In Progress": "IN_PROGRESS",
    "Blocked": "BLOCKED",
    "Failed": "FAILED",
    "QA Pending": "QA_PENDING",
    "Unverified": "UNVERIFIED",
    "Release Blocking": "RELEASE_BLOCKING",
}
RELEASE_BLOCKING_PRIORITIES = {"P0"}
RELEASE_BLOCKING_RISKS = {"Critical"}

COMMIT_RE = re.compile(r"\b[0-9a-f]{7,40}\b", re.IGNORECASE)
OLD_PRODUCT_RE = re.compile(r"\bAegisDNS\b")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[2],
        help="repository root",
    )
    parser.add_argument(
        "--validate-only",
        action="store_true",
        help="validate the committed active index without regenerating files",
    )
    return parser.parse_args()


def run_git(root: Path, args: list[str]) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=root,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(
            "git "
            + " ".join(args)
            + f" failed: {result.stderr.strip() or result.stdout.strip()}"
        )
    return result.stdout.strip()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def active_goal_value(root: Path, key: str, fallback: str) -> str:
    text = (root / EXECUTION_STATE).read_text(encoding="utf-8")
    match = re.search(rf"^  {re.escape(key)}: \"(.*)\"$", text, re.MULTILINE)
    if not match:
        return fallback
    return match.group(1).replace(r"\"", '"')


def split_values(value: str) -> list[str]:
    return [item.strip() for item in value.split(";") if item.strip()]


def read_tracker(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        return [
            {key: (value or "").strip() for key, value in row.items() if key is not None}
            for row in reader
        ]


def path_entries(root: Path, row: dict[str, str]) -> list[dict[str, object]]:
    entries: list[dict[str, object]] = []
    for column in ("Code_Paths", "Test_Paths", "Doc_Paths"):
        kind = column.removesuffix("_Paths").lower()
        for relative in split_values(row.get(column, "")):
            path = root / relative
            entries.append(
                {
                    "kind": kind,
                    "path": relative,
                    "exists": path.exists(),
                    "is_dir": path.is_dir(),
                }
            )
    return entries


def commit_candidates(row: dict[str, str]) -> list[str]:
    text = " ".join(
        row.get(column, "")
        for column in (
            "Evidence",
            "Blocker",
            "Description",
            "Dev_AC",
            "QA_AC",
            "Regression_AC",
            "UAT_AC",
            "Security_AC",
        )
    )
    candidate_res = [
        re.compile(r"\bcommits?[:=]\s*([0-9a-f,\s]+)", re.IGNORECASE),
        re.compile(r"\bcommit[:=]\s*([0-9a-f]{7,40})\b", re.IGNORECASE),
        re.compile(r"\bcommit\s+([0-9a-f]{7,40})\b", re.IGNORECASE),
        re.compile(r"\bcurrent_source=([0-9a-f]{7,40})\b", re.IGNORECASE),
        re.compile(r"\bcurrent_sha=([0-9a-f]{7,40})\b", re.IGNORECASE),
        re.compile(r"\breviewed_head=([0-9a-f]{7,40})\b", re.IGNORECASE),
    ]
    refs: list[str] = []
    seen: set[str] = set()
    for pattern in candidate_res:
        for match in pattern.finditer(text):
            for ref in COMMIT_RE.findall(match.group(1)):
                normalized = ref.lower()
                if normalized not in seen:
                    seen.add(normalized)
                    refs.append(normalized)
    return refs


def verified_commit_refs(root: Path, row: dict[str, str]) -> list[str]:
    refs: list[str] = []
    for ref in commit_candidates(row):
        try:
            run_git(root, ["cat-file", "-e", f"{ref}^{{commit}}"])
        except RuntimeError:
            continue
        refs.append(ref)
    return refs


def blocker_type(row: dict[str, str]) -> str | None:
    if row.get("Status") != "Blocked":
        return None
    text = (row.get("Blocker") or row.get("Evidence") or "").lower()
    if any(term in text for term in ("docker daemon", "vm", "hardware", "arm64")):
        return "EXTERNAL_INFRASTRUCTURE"
    if "signoff" in text or "sign-off" in text:
        return "HUMAN_SIGNOFF"
    if "decision" in text or "approve" in text:
        return "HUMAN_DECISION"
    return "INTERNAL_IMPLEMENTATION"


def external_gate_type(row: dict[str, str]) -> str | None:
    text = " ".join(
        row.get(column, "")
        for column in ("Status", "Blocker", "Evidence", "Description", "UAT_AC", "QA_AC")
    ).lower()
    if not any(
        term in text
        for term in ("external_gate", "human_uat_required", "external gate", "human uat")
    ):
        return None
    if any(
        term in text
        for term in ("docker daemon", "vm", "hardware", "arm64", "production infrastructure")
    ):
        return "EXTERNAL_INFRASTRUCTURE"
    if any(
        term in text
        for term in ("legal", "customer", "signoff", "sign-off", "uat", "manual qa", "human")
    ):
        return "HUMAN_SIGNOFF"
    return "EXTERNAL_GATE"


def active_classes(row: dict[str, str]) -> list[str]:
    classes: list[str] = [ACTIVE_LABELS.get(row.get("Status", ""), row.get("Status", "").upper())]
    if row.get("Priority") in RELEASE_BLOCKING_PRIORITIES or row.get("Risk") in RELEASE_BLOCKING_RISKS:
        classes.append("RELEASE_BLOCKING")
    if row.get("Status") == "In Progress":
        classes.append("UNVERIFIED")
    result: list[str] = []
    for value in classes:
        if value and value not in result:
            result.append(value)
    return result


def evidence_tail(value: str, limit: int = 420) -> str:
    compact = " ".join(value.split())
    if len(compact) <= limit:
        return compact
    return compact[: limit - 3].rstrip() + "..."


def build_index(root: Path) -> dict[str, object]:
    tracker_path = root / TRACKER
    rows = read_tracker(tracker_path)
    active_rows = [row for row in rows if row.get("Status") in ACTIVE_STATUSES]
    active_ids = [row["ID"] for row in active_rows]
    blocked_rows = [row for row in active_rows if row.get("Status") == "Blocked"]
    external_gate_rows = [
        row
        for row in rows
        if row.get("Status") not in ACTIVE_STATUSES and external_gate_type(row)
    ]
    external_gate_entries = [
        {
            "id": row["ID"],
            "type": external_gate_type(row),
            "title": row.get("Title", ""),
        }
        for row in external_gate_rows
    ]
    external_gate_entries.extend(
        [
            {
                "id": "HUMAN-UAT",
                "type": "HUMAN_SIGNOFF",
                "title": "Human UAT, manual QA, legal/customer signoff, release and GA",
            },
            {
                "id": "PROD-INFRA",
                "type": "EXTERNAL_INFRASTRUCTURE",
                "title": "Production hardware, VIP and independent observer proof",
            },
        ]
    )

    entries: list[dict[str, object]] = []
    for row in active_rows:
        entries.append(
            {
                "id": row["ID"],
                "legacy_id": row.get("Legacy_ID", ""),
                "parent_id": row.get("Parent_ID", ""),
                "phase": row.get("Phase", ""),
                "sprint": row.get("Sprint", ""),
                "slice": row.get("Slice", ""),
                "workstream": row.get("Workstream", ""),
                "type": row.get("Type", ""),
                "title": row.get("Title", ""),
                "priority": row.get("Priority", ""),
                "risk": row.get("Risk", ""),
                "status": row.get("Status", ""),
                "active_classes": active_classes(row),
                "updated_at": row.get("Updated_At", ""),
                "blocker_type": blocker_type(row),
                "blocker": evidence_tail(row.get("Blocker", ""), 520),
                "evidence_summary": evidence_tail(row.get("Evidence", ""), 700),
                "commit_refs": verified_commit_refs(root, row),
                "paths": path_entries(root, row),
            }
        )

    return {
        "schema_version": "1.0",
        "product": "HexDNS",
        "generated_at": datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "generated_from": {
            "tracker_path": TRACKER.as_posix(),
            "tracker_sha256": sha256_file(tracker_path),
            "git_head": run_git(root, ["rev-parse", "HEAD"]),
        },
        "selection": {
            "included_tracker_statuses": sorted(ACTIVE_STATUSES),
            "included_row_ids": active_ids,
            "excluded_statuses": sorted(TRACKER_STATUSES - {"In Progress", "Blocked"}),
        },
        "counts": {
            "tracker_rows": len(rows),
            "active_rows": len(active_rows),
            "in_progress": sum(1 for row in active_rows if row.get("Status") == "In Progress"),
            "blocked": len(blocked_rows),
        },
        "active_blockers": [
            {
                "id": row["ID"],
                "type": blocker_type(row),
                "title": row.get("Title", ""),
                "blocker": evidence_tail(row.get("Blocker", ""), 700),
            }
            for row in blocked_rows
        ],
        "execution_state": {
            "current_macro_phase": active_goal_value(
                root,
                "current_macro_phase",
                "HDNS-CODEX macro-slice execution",
            ),
            "current_capability": active_goal_value(
                root,
                "current_capability",
                "Execute active HexDNS macro-slices with current tracker evidence.",
            ),
            "current_commit": active_goal_value(root, "current_commit", run_git(root, ["rev-parse", "HEAD"])),
            "last_focused_tests": [
                "docker go test ./internal/identity ./internal/security ./internal/api -run 'TestOIDCAuthenticator|TestOIDCAccessToken|TestIdentityProvider|TestIdentityProvidersAndAuditAnchoring'",
                "make test-manager",
                "OpenAPI route parity, make fmt-check, git diff --check, active-index validation, make secret-scan and make contract-check-strict",
            ],
            "last_macro_gate_tests": [
                "make contract-check-strict",
                "make fmt-check",
                "make secret-scan",
                "python3 scripts/quality/validate_tracker.py",
                "python3 scripts/quality/check_traceability.py",
                "git diff --check",
            ],
            "active_blockers": [
                {
                    "id": row["ID"],
                    "type": blocker_type(row),
                    "title": row.get("Title", ""),
                }
                for row in blocked_rows
            ],
            "external_gates": external_gate_entries,
            "next_executable_capability": "Execute HDNS-CODEX-M1 through HDNS-CODEX-M4 as feature macro-slices; keep clean-target Docker, human UAT, production infrastructure, legal/customer signoff, and manual QA as external gates.",
            "runtime_components_implemented": [
                "Manager API",
                "PostgreSQL migrations",
                "Agent desired-state delivery",
                "Agent local writer",
                "PowerDNS provider integration",
                "Console BFF session custody",
            ],
            "runtime_components_verified": [
                "Manager unit and store/API tests",
                "Agent unit and writer tests",
                "strict contract/static checks",
                "tracker and traceability validators",
            ],
            "external_evidence_pending": [
                "clean-target ARM64 frontend quality offline qualification",
                "independent human QA/UAT/security/release signoff",
                "production infrastructure proof",
            ],
        },
        "rows": entries,
    }


def write_markdown(path: Path, index: dict[str, object]) -> None:
    rows = index["rows"]
    state = index["execution_state"]
    lines = [
        "# Active Execution Index",
        "",
        "Generated from `docs/planning/HEXDNS_DELIVERY_TRACKER.csv`.",
        "",
        f"- Product: {index['product']}",
        f"- Generated at: {index['generated_at']}",
        f"- Tracker SHA-256: `{index['generated_from']['tracker_sha256']}`",
        f"- Git HEAD: `{index['generated_from']['git_head']}`",
        f"- Active rows: {index['counts']['active_rows']}",
        f"- In Progress: {index['counts']['in_progress']}",
        f"- Blocked: {index['counts']['blocked']}",
        "",
        "## Active Rows",
        "",
        "| ID | Status | Classes | Priority | Risk | Updated | Title |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for row in rows:  # type: ignore[assignment]
        classes = ", ".join(row["active_classes"])  # type: ignore[index]
        title = str(row["title"]).replace("|", "\\|")
        lines.append(
            f"| {row['id']} | {row['status']} | {classes} | {row['priority']} | "
            f"{row['risk']} | {row['updated_at']} | {title} |"
        )
    lines.extend(["", "## Blockers", ""])
    blockers = index["active_blockers"]
    if blockers:
        for blocker in blockers:  # type: ignore[assignment]
            lines.append(
                f"- `{blocker['id']}` `{blocker['type']}`: {blocker['title']} - {blocker['blocker']}"
            )
    else:
        lines.append("- None")
    lines.extend(["", "## External Gates", ""])
    external_gates = state.get("external_gates", [])  # type: ignore[union-attr]
    if external_gates:
        for gate in external_gates:  # type: ignore[assignment]
            lines.append(
                f"- `{gate['id']}` `{gate['type']}`: {gate['title']}"
            )
    else:
        lines.append("- None")
    lines.extend(["", "## Next Capability", ""])
    lines.append(str(state["next_executable_capability"]))
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def validate_index(root: Path, index: dict[str, object]) -> list[str]:
    errors: list[str] = []
    tracker_path = root / TRACKER
    rows = read_tracker(tracker_path)
    by_id = {row["ID"]: row for row in rows}
    active_ids = [row["ID"] for row in rows if row.get("Status") in ACTIVE_STATUSES]
    index_ids = list(index.get("selection", {}).get("included_row_ids", []))  # type: ignore[union-attr]
    if index_ids != active_ids:
        errors.append(
            "active index row IDs do not match tracker active rows: "
            f"index={index_ids!r} tracker={active_ids!r}"
        )
    if index.get("generated_from", {}).get("tracker_sha256") != sha256_file(tracker_path):  # type: ignore[union-attr]
        errors.append("active index tracker_sha256 does not match tracker file")
    for row in rows:
        status = row.get("Status", "")
        if status not in TRACKER_STATUSES:
            errors.append(f"{row.get('ID', '<missing>')}: invalid tracker status {status!r}")
    for entry in index.get("rows", []):  # type: ignore[assignment]
        row_id = entry.get("id", "")
        tracker_row = by_id.get(row_id)
        if tracker_row is None:
            errors.append(f"{row_id}: active index row does not exist in tracker")
            continue
        if entry.get("status") != tracker_row.get("Status"):
            errors.append(f"{row_id}: status differs between active index and tracker")
        if entry.get("status") == "Done":
            errors.append(f"{row_id}: active index must not include completed rows")
        for path_entry in entry.get("paths", []):
            relative = path_entry.get("path", "")
            if not relative:
                errors.append(f"{row_id}: blank path entry in active index")
                continue
            if Path(str(relative)).is_absolute():
                errors.append(f"{row_id}: path must be repository-relative: {relative}")
                continue
            if not (root / str(relative)).exists():
                errors.append(f"{row_id}: referenced path does not exist: {relative}")
        for ref in entry.get("commit_refs", []):
            try:
                run_git(root, ["cat-file", "-e", f"{ref}^{{commit}}"])
            except RuntimeError as exc:
                errors.append(f"{row_id}: commit reference does not exist: {ref}: {exc}")
        if entry.get("status") in {"QA Pending", "Release Blocking"}:
            evidence = str(entry.get("evidence_summary", "")).lower()
            if not any(term in evidence for term in ("black-box", "docker", "e2e", "live", "qa")):
                errors.append(
                    f"{row_id}: QA/release status lacks black-box or Docker evidence"
                )
    serialized = json.dumps(index, sort_keys=True)
    if OLD_PRODUCT_RE.search(serialized):
        errors.append("active execution index contains old product name AegisDNS")
    return errors


def main() -> int:
    args = parse_args()
    root = args.root.resolve()
    json_path = root / JSON_INDEX
    markdown_path = root / MARKDOWN_INDEX

    if args.validate_only:
        try:
            index = json.loads(json_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"active execution index validation failed: {exc}", file=sys.stderr)
            return 1
    else:
        index = build_index(root)
        json_path.write_text(json.dumps(index, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        write_markdown(markdown_path, index)

    errors = validate_index(root, index)
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print(
        "active execution index OK: "
        f"{index['counts']['active_rows']} active rows, "
        f"{index['counts']['blocked']} blocked"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
