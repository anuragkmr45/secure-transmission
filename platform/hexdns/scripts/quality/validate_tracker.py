#!/usr/bin/env python3
"""Strict validation for the canonical HexDNS delivery tracker.

The validator is intentionally read-only. It validates structure, hierarchy,
readiness/completion evidence, repository paths, and complete preservation of
the two legacy planning sources. It never repairs or rewrites the CSV.
"""

from __future__ import annotations

import argparse
import csv
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Iterable

csv.field_size_limit(sys.maxsize)


EXPECTED_COLUMNS = [
    "ID",
    "Parent_ID",
    "Legacy_ID",
    "Phase",
    "Sprint",
    "Slice",
    "Workstream",
    "Type",
    "Title",
    "Description",
    "Requirement_IDs",
    "ADR_IDs",
    "Dependencies",
    "Priority",
    "Risk",
    "Story_Points",
    "Owner_Role",
    "Status",
    "Dev_AC",
    "QA_AC",
    "Regression_AC",
    "UAT_AC",
    "Security_AC",
    "Rollback_or_Forward_Recovery",
    "Code_Paths",
    "Test_Paths",
    "Doc_Paths",
    "Evidence",
    "Blocker",
    "Target_Release",
    "Updated_At",
]

STATUS_VALUES = {
    "Backlog",
    "Ready",
    "In Progress",
    "Review",
    "Blocked",
    "Done",
    "Deferred",
}
PRIORITY_VALUES = {"P0", "P1", "P2", "P3"}
RISK_VALUES = {"Critical", "High", "Medium", "Low"}
TYPE_VALUES = {
    "Epic",
    "Slice",
    "Story",
    "Dev",
    "QA",
    "Regression",
    "UAT",
    "Security",
    "Docs",
    "Ops",
    "Migration",
    "Spike",
    "Defect",
}

EPIC_ID_RE = re.compile(r"^HDNS-E\d{3}$")
SLICE_ID_RE = re.compile(r"^HDNS-S\d{3}$")
CODEX_MACRO_SLICE_ID_RE = re.compile(r"^HDNS-CODEX-M[1-4]$")
TASK_ID_RE = re.compile(r"^HDNS-T\d{4}$")
DEFECT_ID_RE = re.compile(r"^HDNS-B\d{4}$")
LEGACY_IT_RE = re.compile(r"^LEG-IT-(\d{3})$")
LEGACY_BL_RE = re.compile(r"^LEG-BL-(\d{3})$")
RTM_ID_RE = re.compile(r"^RTM-\d{3}$")
REQUIREMENT_ID_RE = re.compile(r"^(?:BRD|PRD|FRD|NFR|TRD|GA)-[A-Z]+-\d{3}$")
REQUIREMENT_SCAN_RE = re.compile(
    r"\b(?:BRD|PRD|FRD|NFR|TRD|GA)-[A-Z]+-\d{3}\b"
)
ADR_ID_RE = re.compile(r"^ADR-\d{4}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
SHA_RE = re.compile(r"\b[0-9a-f]{40}\b", re.IGNORECASE)

FORMAL_REQUIREMENT_FILES = [
    "docs/product/BRD_HexDNS_Airgap.md",
    "docs/product/PRD_HexDNS_Airgap.md",
    "docs/product/FRD_HexDNS_Airgap.md",
    "docs/technical/NFR_HexDNS_Airgap.md",
    "docs/technical/TRD_HexDNS_Airgap.md",
    "docs/ga/PRODUCTION_GA_REQUIREMENTS_HexDNS_Airgap.md",
]
EXECUTION_STATE_FILE = "docs/planning/CODEX_EXECUTION_STATE.yaml"

AC_COLUMNS = [
    "Dev_AC",
    "QA_AC",
    "Regression_AC",
    "UAT_AC",
    "Security_AC",
    "Rollback_or_Forward_Recovery",
]
PATH_COLUMNS = ["Code_Paths", "Test_Paths", "Doc_Paths"]
ACTIVE_TASK_STATUSES = {"Ready", "In Progress", "Blocked"}
HIERARCHY_TYPES = {"Epic", "Slice"}


def is_slice_id(value: str) -> bool:
    return bool(SLICE_ID_RE.fullmatch(value) or CODEX_MACRO_SLICE_ID_RE.fullmatch(value))


def is_codex_macro_slice(row: dict[str, str]) -> bool:
    return row.get("Type") == "Slice" and bool(CODEX_MACRO_SLICE_ID_RE.fullmatch(row.get("ID", "")))


def parse_args() -> argparse.Namespace:
    default_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=default_root,
        help="repository root (default: inferred from this script)",
    )
    parser.add_argument(
        "--tracker",
        type=Path,
        default=Path("docs/planning/HEXDNS_DELIVERY_TRACKER.csv"),
        help="tracker path, relative to --root unless absolute",
    )
    return parser.parse_args()


def resolve_from_root(root: Path, value: Path) -> Path:
    return value if value.is_absolute() else root / value


def split_values(value: str) -> list[str]:
    return [item.strip() for item in value.split(";") if item.strip()]


def add_duplicate_value_errors(
    row_id: str, column: str, values: list[str], errors: list[str]
) -> None:
    duplicates = sorted(value for value, count in Counter(values).items() if count > 1)
    if duplicates:
        errors.append(
            f"{row_id}: {column} repeats values: {', '.join(duplicates)}"
        )


def load_tracker(path: Path) -> tuple[list[dict[str, str]], list[str]]:
    errors: list[str] = []
    if not path.is_file():
        return [], [f"tracker does not exist: {path}"]
    try:
        with path.open(newline="", encoding="utf-8") as handle:
            reader = csv.DictReader(handle)
            if reader.fieldnames != EXPECTED_COLUMNS:
                errors.append(
                    "tracker header mismatch; expected exactly: "
                    + ",".join(EXPECTED_COLUMNS)
                    + f"; found: {reader.fieldnames!r}"
                )
            rows: list[dict[str, str]] = []
            for line_number, raw_row in enumerate(reader, start=2):
                if None in raw_row:
                    errors.append(
                        f"CSV line {line_number}: contains extra fields: {raw_row[None]!r}"
                    )
                normalized: dict[str, str] = {"_line": str(line_number)}
                for column in EXPECTED_COLUMNS:
                    value = raw_row.get(column)
                    if value is None:
                        errors.append(
                            f"CSV line {line_number}: missing column value for {column}"
                        )
                        normalized[column] = ""
                    else:
                        normalized[column] = value.strip()
                if not any(normalized[column] for column in EXPECTED_COLUMNS):
                    errors.append(f"CSV line {line_number}: blank data row")
                rows.append(normalized)
    except (OSError, csv.Error, UnicodeError) as exc:
        return [], [f"cannot parse tracker {path}: {exc}"]
    return rows, errors


def load_formal_requirement_ids(root: Path, errors: list[str]) -> set[str]:
    result: set[str] = set()
    for relative in FORMAL_REQUIREMENT_FILES:
        path = root / relative
        if not path.is_file():
            errors.append(f"formal requirement document is missing: {relative}")
            continue
        try:
            result.update(REQUIREMENT_SCAN_RE.findall(path.read_text(encoding="utf-8")))
        except (OSError, UnicodeError) as exc:
            errors.append(f"cannot read formal requirement document {relative}: {exc}")
    return result


def parse_legacy_checklist(path: Path, errors: list[str]) -> dict[str, tuple[str, int]]:
    result: dict[str, tuple[str, int]] = {}
    if not path.is_file():
        errors.append(f"legacy checklist is missing: {path}")
        return result
    pattern = re.compile(r"^- \[[ xX]\] (.+)$")
    try:
        for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            match = pattern.match(line)
            if match:
                identifier = f"LEG-IT-{len(result) + 1:03d}"
                result[identifier] = (match.group(1).strip(), line_number)
    except (OSError, UnicodeError) as exc:
        errors.append(f"cannot read legacy checklist {path}: {exc}")
    return result


def parse_legacy_backlog(path: Path, errors: list[str]) -> dict[str, tuple[str, int]]:
    result: dict[str, tuple[str, int]] = {}
    if not path.is_file():
        errors.append(f"legacy backlog is missing: {path}")
        return result
    pattern = re.compile(r"^#### Story: (.+)$")
    try:
        for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            match = pattern.match(line)
            if match:
                identifier = f"LEG-BL-{len(result) + 1:03d}"
                result[identifier] = (match.group(1).strip(), line_number)
    except (OSError, UnicodeError) as exc:
        errors.append(f"cannot read legacy backlog {path}: {exc}")
    return result


def validate_path_token(
    *,
    root: Path,
    row: dict[str, str],
    column: str,
    token: str,
    errors: list[str],
) -> None:
    row_id = row["ID"] or f"line {row['_line']}"
    if token.startswith("N/A:"):
        if len(token.removeprefix("N/A:").strip()) < 5:
            errors.append(f"{row_id}: {column} has N/A without a meaningful reason")
        return

    future = False
    relative_text = token
    if token.startswith("FUTURE:"):
        future = True
        relative_text = token.removeprefix("FUTURE:").strip()
        active_task = (
            row["Type"] not in HIERARCHY_TYPES
            and row["Status"] in ACTIVE_TASK_STATUSES
        )
        if active_task or row["Status"] == "Done":
            errors.append(
                f"{row_id}: {column} uses FUTURE path while status is {row['Status']}"
            )
    if not relative_text:
        errors.append(f"{row_id}: {column} contains an empty path token")
        return

    relative = Path(relative_text)
    if relative.is_absolute() or ".." in relative.parts:
        errors.append(
            f"{row_id}: {column} path must be repository-relative without '..': {token}"
        )
        return
    candidate = root / relative
    try:
        candidate.resolve().relative_to(root.resolve())
    except ValueError:
        errors.append(f"{row_id}: {column} escapes repository root: {token}")
        return
    if not candidate.exists() and not future:
        errors.append(
            f"{row_id}: {column} path does not exist; prefix documented future paths with FUTURE:: {relative_text}"
        )


def meaningful_ac(value: str) -> bool:
    if not value:
        return False
    if value.startswith("N/A:"):
        return len(value.removeprefix("N/A:").strip()) >= 5
    lowered = value.lower()
    placeholders = ("tbd", "to be defined", "pending decomposition", "define later")
    return len(value) >= 12 and not any(marker in lowered for marker in placeholders)


def load_execution_evidence_context(
    root: Path, errors: list[str]
) -> tuple[str, set[str]]:
    path = root / EXECUTION_STATE_FILE
    if not path.is_file():
        errors.append(f"execution-state evidence manifest is missing: {EXECUTION_STATE_FILE}")
        return "", set()
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        errors.append(f"cannot read execution-state evidence manifest: {exc}")
        return "", set()

    current_sha_match = re.search(
        r'(?m)^current_sha:\s*"?([0-9a-f]{40})"?\s*$', text
    )
    if current_sha_match is None:
        errors.append("execution-state evidence manifest lacks a full current_sha")
        current_sha = ""
    else:
        current_sha = current_sha_match.group(1).lower()

    reviewed_artifacts = {
        match.group(1)
        for match in re.finditer(
            r'(?m)^\s*- path:\s*"([^"]+)"\s*\n\s*sha256:\s*"[0-9a-f]{64}"\s*$',
            text,
        )
    }
    return current_sha, reviewed_artifacts


def evidence_is_substantive(
    value: str,
    *,
    current_sha: str,
    acceptable_artifacts: set[str],
    hierarchy: bool,
) -> bool:
    if not value or len(value) < 12:
        return False
    lowered = value.lower()
    rejected = (
        "legacy checkbox",
        "not attached",
        "no completion evidence",
        "pending",
        "initial canonical hierarchy",
    )
    if any(marker in lowered for marker in rejected):
        return False
    evidence_shas = {match.group(0).lower() for match in SHA_RE.finditer(value)}
    if not current_sha or current_sha not in evidence_shas:
        return False
    if not acceptable_artifacts or not any(
        artifact in value for artifact in acceptable_artifacts
    ):
        return False
    if hierarchy:
        return all(
            marker in lowered
            for marker in ("result=pass", "review=accepted", "children=pass")
        )

    if "review=accepted" not in lowered:
        return False
    required_pass = ("dev", "qa", "regression", "security")
    for layer in required_pass:
        if re.search(rf"(?:^|[;\s]){layer}=pass(?:[;\s]|$)", lowered) is None:
            return False
    for layer in ("uat", "recovery"):
        match = re.search(
            rf"(?:^|[;\s]){layer}=(pass|n/a:[^;\n]{{5,}})(?:;|$)", lowered
        )
        if match is None:
            return False
    return True


def validate_cycles(
    rows_by_id: dict[str, dict[str, str]], dependencies: dict[str, list[str]]
) -> list[str]:
    errors: list[str] = []
    state: dict[str, int] = {}
    stack: list[str] = []

    def visit(identifier: str) -> None:
        current = state.get(identifier, 0)
        if current == 2:
            return
        if current == 1:
            try:
                start = stack.index(identifier)
            except ValueError:
                start = 0
            errors.append(
                "dependency cycle: " + " -> ".join(stack[start:] + [identifier])
            )
            return
        state[identifier] = 1
        stack.append(identifier)
        for dependency in dependencies.get(identifier, []):
            if dependency in rows_by_id:
                visit(dependency)
        stack.pop()
        state[identifier] = 2

    for identifier in rows_by_id:
        if state.get(identifier, 0) == 0:
            visit(identifier)
    return errors


def validate_tracker(root: Path, tracker: Path) -> tuple[list[str], dict[str, int]]:
    errors: list[str] = []
    rows, parse_errors = load_tracker(tracker)
    errors.extend(parse_errors)
    if not rows:
        return errors, {}

    ids = [row["ID"] for row in rows]
    for identifier, count in sorted(Counter(ids).items()):
        if not identifier:
            errors.append("tracker contains a row without ID")
        elif count > 1:
            errors.append(f"duplicate tracker ID {identifier}: {count} rows")
    rows_by_id = {row["ID"]: row for row in rows if row["ID"]}

    formal_ids = load_formal_requirement_ids(root, errors)
    current_sha, reviewed_artifacts = load_execution_evidence_context(root, errors)
    adr_numbers: set[str] = set()
    adr_dir = root / "docs/adr"
    if adr_dir.is_dir():
        for path in adr_dir.iterdir():
            match = re.match(r"^(\d{4})", path.name)
            if match:
                adr_numbers.add(match.group(1))

    dependency_map: dict[str, list[str]] = {}
    for row in rows:
        row_id = row["ID"] or f"line {row['_line']}"
        row_type = row["Type"]
        if row_type not in TYPE_VALUES:
            errors.append(f"{row_id}: invalid Type {row_type!r}")
        if row["Status"] not in STATUS_VALUES:
            errors.append(f"{row_id}: invalid Status {row['Status']!r}")
        if row["Priority"] and row["Priority"] not in PRIORITY_VALUES:
            errors.append(f"{row_id}: invalid Priority {row['Priority']!r}")
        if row["Risk"] and row["Risk"] not in RISK_VALUES:
            errors.append(f"{row_id}: invalid Risk {row['Risk']!r}")
        if not row["Priority"] or not row["Risk"]:
            if row["Status"] not in {"Backlog", "Review", "Blocked", "Deferred"}:
                errors.append(
                    f"{row_id}: Priority and Risk may be blank only before readiness"
                )
            if not row["Blocker"]:
                errors.append(
                    f"{row_id}: blank Priority/Risk requires a concrete Blocker"
                )
        if row["Story_Points"]:
            try:
                points = int(row["Story_Points"])
                if points <= 0:
                    raise ValueError
            except ValueError:
                errors.append(f"{row_id}: Story_Points must be a positive integer")
        if row["Updated_At"] and not DATE_RE.fullmatch(row["Updated_At"]):
            errors.append(f"{row_id}: Updated_At must be YYYY-MM-DD")

        if row_type == "Epic":
            if not EPIC_ID_RE.fullmatch(row["ID"]):
                errors.append(f"{row_id}: Epic ID must match HDNS-E###")
            if row["Parent_ID"]:
                errors.append(f"{row_id}: Epic Parent_ID must be empty")
            if row["Slice"]:
                errors.append(f"{row_id}: Epic Slice must be empty")
        elif row_type == "Slice":
            if not is_slice_id(row["ID"]):
                errors.append(
                    f"{row_id}: Slice ID must match HDNS-S### or HDNS-CODEX-M[1-4]"
                )
            if row["Slice"] != row["ID"]:
                errors.append(f"{row_id}: Slice column must equal the Slice row ID")
        elif row_type == "Defect":
            if not DEFECT_ID_RE.fullmatch(row["ID"]):
                errors.append(f"{row_id}: Defect ID must match HDNS-B####")
        elif not TASK_ID_RE.fullmatch(row["ID"]):
            errors.append(f"{row_id}: task ID must match HDNS-T####")

        if row_type != "Epic":
            parent = rows_by_id.get(row["Parent_ID"])
            if parent is None:
                errors.append(f"{row_id}: missing Parent_ID {row['Parent_ID']!r}")
            elif row_type == "Slice" and parent["Type"] != "Epic":
                errors.append(f"{row_id}: Slice parent must be an Epic")
            elif row_type != "Slice" and parent["Type"] != "Slice":
                errors.append(f"{row_id}: task/defect parent must be a Slice")
            if row_type != "Slice" and row["Slice"] != row["Parent_ID"]:
                errors.append(f"{row_id}: task Slice must equal Parent_ID")
            if not row["Sprint"]:
                errors.append(f"{row_id}: non-Epic row requires Sprint")

        dependencies = split_values(row["Dependencies"])
        add_duplicate_value_errors(row_id, "Dependencies", dependencies, errors)
        dependency_map[row["ID"]] = dependencies
        for dependency in dependencies:
            if dependency == row["ID"]:
                errors.append(f"{row_id}: self dependency")
            elif dependency not in rows_by_id:
                errors.append(f"{row_id}: nonexistent dependency {dependency}")

        requirement_ids = split_values(row["Requirement_IDs"])
        add_duplicate_value_errors(row_id, "Requirement_IDs", requirement_ids, errors)
        for requirement_id in requirement_ids:
            if not REQUIREMENT_ID_RE.fullmatch(requirement_id):
                errors.append(
                    f"{row_id}: malformed requirement ID {requirement_id!r}"
                )
            elif requirement_id not in formal_ids:
                errors.append(
                    f"{row_id}: requirement ID does not exist in formal documents: {requirement_id}"
                )

        adr_ids = split_values(row["ADR_IDs"])
        add_duplicate_value_errors(row_id, "ADR_IDs", adr_ids, errors)
        for adr_id in adr_ids:
            if not ADR_ID_RE.fullmatch(adr_id):
                errors.append(f"{row_id}: malformed ADR ID {adr_id!r}")
            elif adr_id.removeprefix("ADR-") not in adr_numbers:
                errors.append(f"{row_id}: referenced ADR does not exist: {adr_id}")

        for column in PATH_COLUMNS:
            paths = split_values(row[column])
            add_duplicate_value_errors(row_id, column, paths, errors)
            for token in paths:
                validate_path_token(
                    root=root, row=row, column=column, token=token, errors=errors
                )

        if (
            row_type not in HIERARCHY_TYPES
            and row["Status"] in ACTIVE_TASK_STATUSES
        ):
            required_values = [
                "Priority",
                "Risk",
                "Owner_Role",
                "Requirement_IDs",
                "ADR_IDs",
                "Code_Paths",
                "Test_Paths",
                "Doc_Paths",
                "Parent_ID",
                "Story_Points",
            ]
            for column in required_values:
                if not row[column]:
                    errors.append(
                        f"{row_id}: {row['Status']} active row is missing {column}"
                    )
            if row["Status"] in {"Ready", "In Progress"} and row["Blocker"]:
                errors.append(
                    f"{row_id}: {row['Status']} row cannot have a Blocker"
                )
            if row["Status"] == "Blocked" and not row["Blocker"]:
                errors.append(f"{row_id}: Blocked row requires a concrete Blocker")
            for column in AC_COLUMNS:
                if not meaningful_ac(row[column]):
                    errors.append(
                        f"{row_id}: {row['Status']} active row lacks substantive {column}"
                    )

        if row["Status"] in ACTIVE_TASK_STATUSES | {"Done"}:
            unfinished_dependencies = sorted(
                dependency
                for dependency in dependencies
                if dependency in rows_by_id
                and rows_by_id[dependency]["Status"] != "Done"
            )
            if unfinished_dependencies:
                errors.append(
                    f"{row_id}: {row['Status']} row has non-Done dependencies: "
                    + ", ".join(unfinished_dependencies)
                    + "; use Backlog until every dependency is Done"
                )

        if row["Status"] == "Done":
            if row["Blocker"]:
                errors.append(f"{row_id}: Done row cannot have a Blocker")
            for column in AC_COLUMNS:
                if not meaningful_ac(row[column]):
                    errors.append(f"{row_id}: Done row lacks substantive {column}")
            row_paths = {
                token
                for column in PATH_COLUMNS
                for token in split_values(row[column])
                if not token.startswith(("N/A:", "FUTURE:"))
            }
            relevant_reviewed_artifacts = row_paths & reviewed_artifacts
            hierarchy = row_type in HIERARCHY_TYPES
            acceptable_artifacts = (
                {EXECUTION_STATE_FILE} if hierarchy else relevant_reviewed_artifacts
            )
            if not evidence_is_substantive(
                row["Evidence"],
                current_sha=current_sha,
                acceptable_artifacts=acceptable_artifacts,
                hierarchy=hierarchy,
            ):
                if hierarchy:
                    errors.append(
                        f"{row_id}: Done hierarchy row lacks exact current_sha, "
                        "result=pass, review=accepted, children=pass and "
                        f"{EXECUTION_STATE_FILE} evidence"
                    )
                else:
                    errors.append(
                        f"{row_id}: Done task lacks exact current_sha, review=accepted, "
                        "dev/qa/regression/security results, reasoned uat/recovery result, "
                        "and a task-relevant reviewed artifact"
                    )
            if row_type not in {"Epic", "Slice"}:
                for column in [
                    "Priority",
                    "Risk",
                    "Story_Points",
                    "Owner_Role",
                    "Requirement_IDs",
                    "ADR_IDs",
                    "Code_Paths",
                    "Test_Paths",
                    "Doc_Paths",
                ]:
                    if not row[column]:
                        errors.append(f"{row_id}: Done row is missing {column}")

    errors.extend(validate_cycles(rows_by_id, dependency_map))

    children: dict[str, list[dict[str, str]]] = defaultdict(list)
    for row in rows:
        if row["Parent_ID"]:
            children[row["Parent_ID"]].append(row)
    for row in rows:
        if row["Type"] not in HIERARCHY_TYPES:
            continue
        row_children = children.get(row["ID"], [])
        if not row_children:
            if is_codex_macro_slice(row):
                continue
            errors.append(f"{row['ID']}: hierarchy row has no children")
            continue
        expected_child_type = "Slice" if row["Type"] == "Epic" else "task/defect"
        invalid_children = sorted(
            child["ID"]
            for child in row_children
            if (
                row["Type"] == "Epic" and child["Type"] != "Slice"
            )
            or (
                row["Type"] == "Slice" and child["Type"] in HIERARCHY_TYPES
            )
        )
        if invalid_children:
            errors.append(
                f"{row['ID']}: hierarchy row has children outside expected "
                f"{expected_child_type} type: {', '.join(invalid_children)}"
            )
        if row["Status"] != "Done":
            continue
        non_done = sorted(child["ID"] for child in row_children if child["Status"] != "Done")
        if non_done:
            errors.append(
                f"{row['ID']}: Done hierarchy row has non-Done children: {', '.join(non_done)}"
            )

    checklist_source = parse_legacy_checklist(
        root / "docs/IMPLEMENTATION_TASKS.md", errors
    )
    backlog_source = parse_legacy_backlog(
        root / "docs/product/07_Backlog_User_Stories_and_Acceptance_Criteria.md",
        errors,
    )
    if len(checklist_source) != 205:
        errors.append(
            f"legacy checklist source count changed: expected 205, found {len(checklist_source)}"
        )
    if len(backlog_source) != 33:
        errors.append(
            f"legacy backlog source count changed: expected 33, found {len(backlog_source)}"
        )

    legacy_rows: dict[str, list[dict[str, str]]] = defaultdict(list)
    for row in rows:
        legacy_ids = split_values(row["Legacy_ID"])
        add_duplicate_value_errors(row["ID"], "Legacy_ID", legacy_ids, errors)
        for legacy_id in legacy_ids:
            if not (
                LEGACY_IT_RE.fullmatch(legacy_id)
                or LEGACY_BL_RE.fullmatch(legacy_id)
                or RTM_ID_RE.fullmatch(legacy_id)
            ):
                errors.append(f"{row['ID']}: malformed Legacy_ID {legacy_id!r}")
            legacy_rows[legacy_id].append(row)

    expected_it = {f"LEG-IT-{number:03d}" for number in range(1, 206)}
    expected_bl = {f"LEG-BL-{number:03d}" for number in range(1, 34)}
    actual_it = {value for value in legacy_rows if LEGACY_IT_RE.fullmatch(value)}
    actual_bl = {value for value in legacy_rows if LEGACY_BL_RE.fullmatch(value)}
    for label, expected, actual in [
        ("LEG-IT", expected_it, actual_it),
        ("LEG-BL", expected_bl, actual_bl),
    ]:
        missing = sorted(expected - actual)
        unexpected = sorted(actual - expected)
        if missing:
            errors.append(f"{label} coverage missing: {', '.join(missing)}")
        if unexpected:
            errors.append(f"{label} coverage unexpected: {', '.join(unexpected)}")

    source_sets: Iterable[tuple[str, dict[str, tuple[str, int]], str]] = [
        ("checklist", checklist_source, "docs/IMPLEMENTATION_TASKS.md"),
        (
            "backlog",
            backlog_source,
            "docs/product/07_Backlog_User_Stories_and_Acceptance_Criteria.md",
        ),
    ]
    for label, source, relative_path in source_sets:
        for legacy_id, (source_title, source_line) in source.items():
            mapped = legacy_rows.get(legacy_id, [])
            if not mapped:
                continue
            preserving_rows = [
                row
                for row in mapped
                if row["Title"] == source_title
                or source_title in row["Description"]
                or source_title in row["Evidence"]
            ]
            if not preserving_rows:
                errors.append(
                    f"{legacy_id}: no mapping preserves exact {label} source title in Title, Description, or Evidence: {source_title!r}"
                )
            source_anchor = f"{relative_path}:L{source_line}"
            if not any(source_anchor in row["Evidence"] for row in mapped):
                errors.append(
                    f"{legacy_id}: no mapping preserves source evidence anchor {source_anchor}"
                )
            if len(mapped) > 1:
                for row in mapped:
                    disposition = (row["Description"] + " " + row["Evidence"]).lower()
                    if "fragment" not in disposition and "decompos" not in disposition:
                        errors.append(
                            f"{legacy_id}: repeated mapping {row['ID']} must identify its decomposition fragment"
                        )

    summary = {
        "rows": len(rows),
        "epics": sum(row["Type"] == "Epic" for row in rows),
        "slices": sum(row["Type"] == "Slice" for row in rows),
        "legacy_it": len(actual_it),
        "legacy_bl": len(actual_bl),
        "done": sum(row["Status"] == "Done" for row in rows),
        "ready": sum(row["Status"] == "Ready" for row in rows),
    }
    return errors, summary


def main() -> int:
    args = parse_args()
    root = args.root.resolve()
    tracker = resolve_from_root(root, args.tracker)
    errors, summary = validate_tracker(root, tracker)
    if summary:
        print(
            "tracker summary: "
            + " ".join(f"{key}={value}" for key, value in summary.items())
        )
    if errors:
        print(f"tracker validation FAILED with {len(errors)} error(s):", file=sys.stderr)
        for error in errors:
            print(f"- {error}", file=sys.stderr)
        return 1
    print("tracker validation PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
