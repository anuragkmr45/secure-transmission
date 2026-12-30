#!/usr/bin/env python3
"""Check formal HexDNS requirement coverage in the tracker and RTM.

All requirement identifiers declared by the canonical BRD, PRD, FRD, NFR,
TRD, and GA documents must appear in both the canonical delivery tracker and
the RTM. A tracker mapping must also provide substantive acceptance coverage.
The check is read-only and exits nonzero for every coverage or integrity gap.
"""

from __future__ import annotations

import argparse
import csv
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

csv.field_size_limit(sys.maxsize)


EXPECTED_TRACKER_COLUMNS = [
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

FORMAL_SOURCES = {
    "BRD": "docs/product/BRD_HexDNS_Airgap.md",
    "PRD": "docs/product/PRD_HexDNS_Airgap.md",
    "FRD": "docs/product/FRD_HexDNS_Airgap.md",
    "NFR": "docs/technical/NFR_HexDNS_Airgap.md",
    "TRD": "docs/technical/TRD_HexDNS_Airgap.md",
    "GA": "docs/ga/PRODUCTION_GA_REQUIREMENTS_HexDNS_Airgap.md",
}

REQUIREMENT_SCAN_RE = re.compile(
    r"\b(?:BRD|PRD|FRD|NFR|TRD|GA)-[A-Z]+-\d{3}\b"
)
REQUIREMENT_ID_RE = re.compile(
    r"^(?P<family>BRD|PRD|FRD|NFR|TRD|GA)-[A-Z]+-\d{3}$"
)
TRACE_ID_RE = re.compile(r"^RTM-\d{3}$")
AC_COLUMNS = [
    "Dev_AC",
    "QA_AC",
    "Regression_AC",
    "UAT_AC",
    "Security_AC",
    "Rollback_or_Forward_Recovery",
]
MAX_REQUIREMENTS_PER_BOUNDED_ROW = 12


def parse_args() -> argparse.Namespace:
    default_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=default_root)
    parser.add_argument(
        "--tracker",
        type=Path,
        default=Path("docs/planning/HEXDNS_DELIVERY_TRACKER.csv"),
    )
    parser.add_argument(
        "--rtm",
        type=Path,
        default=Path("docs/product/REQUIREMENTS_TRACEABILITY_MATRIX.md"),
    )
    return parser.parse_args()


def resolve_from_root(root: Path, path: Path) -> Path:
    return path if path.is_absolute() else root / path


def split_values(value: str) -> list[str]:
    return [item.strip() for item in value.split(";") if item.strip()]


def load_formal_requirements(
    root: Path, errors: list[str]
) -> tuple[dict[str, set[str]], set[str]]:
    by_family: dict[str, set[str]] = {}
    all_ids: set[str] = set()
    for family, relative in FORMAL_SOURCES.items():
        path = root / relative
        if not path.is_file():
            errors.append(f"formal requirement document is missing: {relative}")
            by_family[family] = set()
            continue
        try:
            ids = set(REQUIREMENT_SCAN_RE.findall(path.read_text(encoding="utf-8")))
        except (OSError, UnicodeError) as exc:
            errors.append(f"cannot read formal requirement document {relative}: {exc}")
            by_family[family] = set()
            continue
        wrong_family = sorted(
            identifier for identifier in ids if not identifier.startswith(f"{family}-")
        )
        if wrong_family:
            errors.append(
                f"{relative}: contains requirement IDs from other families: "
                + ", ".join(wrong_family)
            )
        family_ids = {identifier for identifier in ids if identifier.startswith(f"{family}-")}
        if not family_ids:
            errors.append(f"{relative}: contains no {family} requirement IDs")
        by_family[family] = family_ids
        overlap = all_ids & family_ids
        if overlap:
            errors.append(
                f"formal requirement IDs appear in multiple source families: {', '.join(sorted(overlap))}"
            )
        all_ids.update(family_ids)
    return by_family, all_ids


def load_tracker(path: Path, errors: list[str]) -> list[dict[str, str]]:
    if not path.is_file():
        errors.append(f"tracker is missing: {path}")
        return []
    rows: list[dict[str, str]] = []
    try:
        with path.open(newline="", encoding="utf-8") as handle:
            reader = csv.DictReader(handle)
            if reader.fieldnames != EXPECTED_TRACKER_COLUMNS:
                errors.append(
                    "tracker header mismatch; traceability requires the exact 31-column schema"
                )
            for line_number, raw in enumerate(reader, start=2):
                if None in raw:
                    errors.append(
                        f"tracker line {line_number}: extra CSV fields {raw[None]!r}"
                    )
                row = {column: (raw.get(column) or "").strip() for column in EXPECTED_TRACKER_COLUMNS}
                row["_line"] = str(line_number)
                rows.append(row)
    except (OSError, UnicodeError, csv.Error) as exc:
        errors.append(f"cannot parse tracker {path}: {exc}")
    return rows


def split_markdown_row(line: str) -> list[str]:
    """Split a simple Markdown table row, honoring escaped pipe characters."""
    text = line.strip()
    if not text.startswith("|"):
        return []
    text = text[1:-1] if text.endswith("|") else text[1:]
    cells: list[str] = []
    current: list[str] = []
    escaped = False
    for character in text:
        if escaped:
            current.append(character)
            escaped = False
        elif character == "\\":
            current.append(character)
            escaped = True
        elif character == "|":
            cells.append("".join(current).strip())
            current = []
        else:
            current.append(character)
    cells.append("".join(current).strip())
    return cells


def is_markdown_delimiter(cells: list[str]) -> bool:
    return bool(cells) and all(re.fullmatch(r":?-{3,}:?", cell) for cell in cells)


def load_rtm(path: Path, errors: list[str]) -> list[dict[str, str]]:
    if not path.is_file():
        errors.append(f"RTM is missing: {path}")
        return []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as exc:
        errors.append(f"cannot read RTM {path}: {exc}")
        return []

    header: list[str] | None = None
    rows: list[dict[str, str]] = []
    in_table = False
    for line_number, line in enumerate(lines, start=1):
        cells = split_markdown_row(line)
        if cells and "Trace ID" in cells:
            if header is not None:
                errors.append(f"RTM has multiple Trace ID table headers, including line {line_number}")
                continue
            header = cells
            in_table = True
            continue
        if not in_table:
            continue
        if not cells:
            if rows:
                break
            continue
        if is_markdown_delimiter(cells):
            continue
        if header is None:
            continue
        if len(cells) != len(header):
            errors.append(
                f"RTM line {line_number}: expected {len(header)} cells, found {len(cells)}"
            )
            continue
        row = dict(zip(header, cells))
        row["_line"] = str(line_number)
        rows.append(row)

    if header is None:
        errors.append("RTM Trace ID table was not found")
        return []
    required_headers = {"Trace ID", "Evidence / test", "Status"}
    missing_headers = sorted(required_headers - set(header))
    if missing_headers:
        errors.append("RTM table missing columns: " + ", ".join(missing_headers))
    return rows


def criterion_is_substantive(value: str) -> bool:
    if not value:
        return False
    lowered = value.lower()
    if value.startswith("N/A:"):
        reason = value.removeprefix("N/A:").strip()
        return len(reason) >= 5 and not any(
            marker in reason.lower() for marker in ("pending", "tbd", "to be defined")
        )
    rejected = (
        "tbd",
        "to be defined",
        "pending decomposition",
        "no legacy acceptance criteria were present",
    )
    return len(value) >= 12 and not any(marker in lowered for marker in rejected)


def row_has_bounded_acceptance_coverage(row: dict[str, str]) -> bool:
    if row["Type"] in {"Epic", "Slice"}:
        return False
    if row["Status"] == "Deferred":
        return False
    combined = " ".join(
        row.get(column, "")
        for column in ("Title", "Description", "Dev_AC", "Blocker")
    ).lower()
    unbounded_markers = (
        "must decompose",
        "umbrella",
        "legacy checklist mapping",
        "pending decomposition",
        "not executable work",
    )
    if any(marker in combined for marker in unbounded_markers):
        return False
    if not row["Code_Paths"] or not row["Test_Paths"] or not row["Doc_Paths"]:
        return False
    if len(split_values(row["Requirement_IDs"])) > MAX_REQUIREMENTS_PER_BOUNDED_ROW:
        return False
    return all(criterion_is_substantive(row[column]) for column in AC_COLUMNS)


def format_missing(values: set[str]) -> str:
    return ", ".join(sorted(values)) if values else "none"


def check_traceability(
    root: Path, tracker_path: Path, rtm_path: Path
) -> tuple[list[str], dict[str, dict[str, int]]]:
    errors: list[str] = []
    formal_by_family, formal_ids = load_formal_requirements(root, errors)
    tracker_rows = load_tracker(tracker_path, errors)
    rtm_rows = load_rtm(rtm_path, errors)

    tracker_ids = [row["ID"] for row in tracker_rows]
    duplicate_tracker_ids = sorted(
        identifier for identifier, count in Counter(tracker_ids).items() if count > 1
    )
    if duplicate_tracker_ids:
        errors.append("tracker has duplicate IDs: " + ", ".join(duplicate_tracker_ids))

    tracker_requirement_rows: dict[str, list[dict[str, str]]] = defaultdict(list)
    for row in tracker_rows:
        values = split_values(row["Requirement_IDs"])
        duplicates = sorted(value for value, count in Counter(values).items() if count > 1)
        if duplicates:
            errors.append(
                f"tracker {row['ID']}: duplicate Requirement_IDs: {', '.join(duplicates)}"
            )
        for identifier in values:
            if not REQUIREMENT_ID_RE.fullmatch(identifier):
                errors.append(
                    f"tracker {row['ID']}: malformed requirement ID {identifier!r}"
                )
                continue
            if identifier not in formal_ids:
                errors.append(
                    f"tracker {row['ID']}: unknown formal requirement ID {identifier}"
                )
            tracker_requirement_rows[identifier].append(row)

    trace_ids: list[str] = []
    rtm_requirement_rows: dict[str, list[dict[str, str]]] = defaultdict(list)
    for row in rtm_rows:
        trace_id = row.get("Trace ID", "").strip("` ")
        trace_ids.append(trace_id)
        if not TRACE_ID_RE.fullmatch(trace_id):
            errors.append(
                f"RTM line {row['_line']}: malformed Trace ID {trace_id!r}"
            )
        row_text = " ".join(value for key, value in row.items() if key != "_line")
        requirement_ids = set(REQUIREMENT_SCAN_RE.findall(row_text))
        if not requirement_ids:
            errors.append(f"{trace_id or 'RTM line ' + row['_line']}: maps no formal requirement ID")
        for identifier in requirement_ids:
            if identifier not in formal_ids:
                errors.append(f"{trace_id}: unknown formal requirement ID {identifier}")
            rtm_requirement_rows[identifier].append(row)
        evidence = row.get("Evidence / test", "").strip()
        status = row.get("Status", "").strip()
        if not evidence:
            errors.append(f"{trace_id}: missing Evidence / test")
        if not status:
            errors.append(f"{trace_id}: missing Status")

    duplicate_trace_ids = sorted(
        identifier for identifier, count in Counter(trace_ids).items() if count > 1
    )
    if duplicate_trace_ids:
        errors.append("RTM has duplicate Trace IDs: " + ", ".join(duplicate_trace_ids))

    tracker_ids_set = set(tracker_requirement_rows)
    rtm_ids_set = set(rtm_requirement_rows)
    tracker_missing = formal_ids - tracker_ids_set
    rtm_missing = formal_ids - rtm_ids_set
    tracker_unknown = tracker_ids_set - formal_ids
    rtm_unknown = rtm_ids_set - formal_ids
    if tracker_missing:
        errors.append(
            "formal requirement IDs missing from tracker: " + format_missing(tracker_missing)
        )
    if rtm_missing:
        errors.append("formal requirement IDs missing from RTM: " + format_missing(rtm_missing))
    if tracker_unknown:
        errors.append("tracker contains unknown requirement IDs: " + format_missing(tracker_unknown))
    if rtm_unknown:
        errors.append("RTM contains unknown requirement IDs: " + format_missing(rtm_unknown))

    acceptance_covered: set[str] = set()
    ready_covered: set[str] = set()
    acceptance_missing: set[str] = set()
    for identifier in formal_ids:
        mapped_rows = tracker_requirement_rows.get(identifier, [])
        bounded_rows = [
            row for row in mapped_rows if row_has_bounded_acceptance_coverage(row)
        ]
        if bounded_rows:
            acceptance_covered.add(identifier)
            if any(
                row["Status"] in {"Ready", "In Progress", "Review", "Done"}
                for row in bounded_rows
            ):
                ready_covered.add(identifier)
        else:
            acceptance_missing.add(identifier)
    if acceptance_missing:
        errors.append(
            "formal requirement IDs without bounded executable acceptance-task coverage: "
            + format_missing(acceptance_missing)
        )

    rtm_evidence_missing: set[str] = set()
    for identifier in formal_ids:
        rows = rtm_requirement_rows.get(identifier, [])
        if not any(
            row.get("Evidence / test", "").strip()
            and row.get("Status", "").strip()
            and row.get("GA gate", "").strip()
            for row in rows
        ):
            rtm_evidence_missing.add(identifier)
    if rtm_evidence_missing:
        errors.append(
            "formal requirement IDs without complete RTM evidence/status/GA-gate coverage: "
            + format_missing(rtm_evidence_missing)
        )

    coverage: dict[str, dict[str, int]] = {}
    for family in FORMAL_SOURCES:
        source = formal_by_family.get(family, set())
        coverage[family] = {
            "formal": len(source),
            "tracker": len(source & tracker_ids_set),
            "rtm": len(source & rtm_ids_set),
            "acceptance": len(source & acceptance_covered),
            "ready": len(source & ready_covered),
            "missing_tracker": len(source - tracker_ids_set),
            "missing_rtm": len(source - rtm_ids_set),
            "missing_acceptance": len(source - acceptance_covered),
        }
    coverage["TOTAL"] = {
        "formal": len(formal_ids),
        "tracker": len(formal_ids & tracker_ids_set),
        "rtm": len(formal_ids & rtm_ids_set),
        "acceptance": len(formal_ids & acceptance_covered),
        "ready": len(formal_ids & ready_covered),
        "missing_tracker": len(tracker_missing),
        "missing_rtm": len(rtm_missing),
        "missing_acceptance": len(acceptance_missing),
    }
    return errors, coverage


def main() -> int:
    args = parse_args()
    root = args.root.resolve()
    tracker_path = resolve_from_root(root, args.tracker)
    rtm_path = resolve_from_root(root, args.rtm)
    errors, coverage = check_traceability(root, tracker_path, rtm_path)

    print(
        "family formal inventory rtm bounded_acceptance active_or_reviewed "
        "missing_inventory missing_rtm missing_bounded_acceptance"
    )
    for family in [*FORMAL_SOURCES, "TOTAL"]:
        values = coverage.get(family)
        if values is None:
            continue
        print(
            f"{family} {values['formal']} {values['tracker']} {values['rtm']} "
            f"{values['acceptance']} {values['ready']} {values['missing_tracker']} "
            f"{values['missing_rtm']} {values['missing_acceptance']}"
        )

    if errors:
        print(f"traceability validation FAILED with {len(errors)} error(s):", file=sys.stderr)
        for error in errors:
            print(f"- {error}", file=sys.stderr)
        return 1
    print("traceability validation PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
