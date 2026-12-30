#!/usr/bin/env python3
"""Validate the current HexDNS V1 canonical documentation set.

The checker intentionally uses only the Python standard library so it can run in
an air-gapped checkout and as a non-Docker diagnostic when Docker is blocked.
It validates normative/current documents strictly and leaves historical prose to
the supersession policy rather than rewriting it.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

csv.field_size_limit(sys.maxsize)


REQUIRED_FRONT_MATTER = {
    "title",
    "status",
    "scope",
    "owner_role",
    "last_reviewed_sha",
    "last_reviewed_date",
    "supersedes",
    "related_requirements",
    "related_adrs",
}

CANONICAL_MARKDOWN = [
    "docs/product/BRD_HexDNS_Airgap.md",
    "docs/product/PRD_HexDNS_Airgap.md",
    "docs/product/FRD_HexDNS_Airgap.md",
    "docs/technical/NFR_HexDNS_Airgap.md",
    "docs/technical/TRD_HexDNS_Airgap.md",
    "docs/ga/PRODUCTION_GA_REQUIREMENTS_HexDNS_Airgap.md",
    "docs/product/REQUIREMENTS_TRACEABILITY_MATRIX.md",
    "docs/release/KNOWN_LIMITATIONS.md",
    "docs/release/RELEASE_CHECKLIST.md",
    "docs/architecture/AS_BUILT_HEXDNS_V1.md",
    "docs/architecture/TARGET_HEXDNS_V1.md",
    "docs/architecture/MIGRATION_AND_CUTOVER_PLAN.md",
    "docs/architecture/DNS_STATE_AND_LIFECYCLE.md",
    "docs/architecture/SECURITY_AND_TRUST_BOUNDARIES.md",
    "docs/architecture/DOCUMENT_SUPERSESSION_MAP.md",
    "docs/architecture/VERSION_IDENTITY_AND_PROPAGATION.md",
    "docs/quality/TEST_STRATEGY.md",
    "docs/quality/QA_REGRESSION_UAT_PLAN.md",
    "docs/operations/DOCKER_FIRST_DEVELOPMENT.md",
    "docs/operations/RECOVERY_AND_FORWARD_ROLLBACK.md",
    "docs/planning/HEXDNS_SPRINT_PLAN.md",
    "docs/planning/HEXDNS_DELIVERY_TRACKER_SCHEMA.md",
    "docs/planning/HEXDNS_DECISION_LOG.md",
    "docs/planning/PROGRESS_LOG.md",
    "docs/research/SOURCE_REGISTER.md",
    "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/planning-maturity/STATIC_VALIDATION_SUMMARY.md",
]

REQUIRED_NON_MARKDOWN = [
    "docs/planning/HEXDNS_DELIVERY_TRACKER.csv",
    "docs/planning/HEXDNS_RISK_REGISTER.csv",
    "docs/planning/CODEX_EXECUTION_STATE.yaml",
    "services/manager-api/openapi/openapi.yaml",
]

RISK_COLUMNS = [
    "Risk_ID",
    "Category",
    "Title",
    "Description",
    "Evidence_or_Trigger",
    "Impact",
    "Likelihood",
    "Priority",
    "Owner_Role",
    "Mitigation",
    "Contingency_or_Recovery",
    "Related_ADRs",
    "Related_Tracker_IDs",
    "Status",
    "Blocker",
    "Updated_At",
]

CURRENT_PREFIXES = (
    "docs/architecture/",
    "docs/quality/",
    "docs/operations/DOCKER_FIRST_DEVELOPMENT.md",
    "docs/operations/RECOVERY_AND_FORWARD_ROLLBACK.md",
    "docs/planning/",
    "docs/research/SOURCE_REGISTER.md",
)

LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
CODE_RE = re.compile(r"`([^`\n]+)`")
FENCE_RE = re.compile(
    r"```(?:bash|sh|shell|console|text)?\s*\n(.*?)```", re.DOTALL | re.IGNORECASE
)
REPO_REF_RE = re.compile(
    r"^(?:docs|services|hexdns-console|deploy|scripts|examples)/[^\s]+$|^(?:Makefile|VERSION)$"
)
MAKE_COMMAND_RE = re.compile(r"\bmake\s+([^`\n]+)")


def git_head(root: Path) -> str:
    result = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=root,
        check=False,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip() if result.returncode == 0 else ""


def execution_baseline(root: Path) -> str:
    text = (root / "docs/planning/CODEX_EXECUTION_STATE.yaml").read_text(
        encoding="utf-8"
    )
    match = re.search(r'(?m)^current_sha:\s*"?([0-9a-f]{40})"?\s*$', text)
    return match.group(1) if match else ""


def reviewed_worktree_hashes(root: Path) -> dict[str, str]:
    text = (root / "docs/planning/CODEX_EXECUTION_STATE.yaml").read_text(
        encoding="utf-8"
    )
    result: dict[str, str] = {}
    for match in re.finditer(
        r'(?m)^\s*- path:\s*"([^"]+)"\s*\n\s*sha256:\s*"([0-9a-f]{64})"\s*$',
        text,
    ):
        result[match.group(1)] = match.group(2)
    return result


def reviewed_removed_worktree_paths(root: Path) -> set[str]:
    text = (root / "docs/planning/CODEX_EXECUTION_STATE.yaml").read_text(
        encoding="utf-8"
    )
    return set(state_list(text, "reviewed_removed_worktree_files"))


def is_material_review_path(path: str) -> bool:
    return (
        path in {".dockerignore", ".gitignore", "Makefile", "VERSION"}
        or path
        in {
            "docs/architecture/AS_BUILT_HEXDNS_V1.md",
            "docs/architecture/DNS_STATE_AND_LIFECYCLE.md",
            "docs/architecture/SECURITY_AND_TRUST_BOUNDARIES.md",
            "docs/architecture/VERSION_IDENTITY_AND_PROPAGATION.md",
            "docs/ga/PRODUCTION_GA_REQUIREMENTS_HexDNS_Airgap.md",
            "docs/operations/DOCKER_FIRST_DEVELOPMENT.md",
            "docs/product/BRD_HexDNS_Airgap.md",
            "docs/product/FRD_HexDNS_Airgap.md",
            "docs/product/PRD_HexDNS_Airgap.md",
            "docs/product/REQUIREMENTS_TRACEABILITY_MATRIX.md",
            "docs/quality/QA_REGRESSION_UAT_PLAN.md",
            "docs/quality/TEST_STRATEGY.md",
            "docs/release/KNOWN_LIMITATIONS.md",
            "docs/release/RELEASE_CHECKLIST.md",
            "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/VERSION_IDENTITY_CONTRACT.md",
            "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/VERSION_SOURCE_PARITY.md",
            "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/VERSION_ARTIFACT_PARITY.md",
            "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/VERSION_PUBLIC_BROWSER_PARITY.md",
            "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/VERSION_STABLE_REGRESSION.md",
            "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/FRONTEND_DOCKER_QUALITY_CONTRACT.md",
            "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/FRONTEND_DOCKER_QUALITY_IMPLEMENTATION.md",
            "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/FRONTEND_DOCKER_QUALITY_OPERATIONS.md",
            "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/REQUEST_DETAIL_ROUTE_PARITY.md",
            "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/ACTOR_AUTHORIZATION_FIELD_CONTRACT.md",
            "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/ACTOR_AUTHORIZATION_FIELD_IMPLEMENTATION.md",
            "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/COMPLIANCE_EVIDENCE_TRUTH_IMPLEMENTATION.md",
            "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/MOCK_AUTHENTICATION_ISOLATION_IMPLEMENTATION.md",
            "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/SOURCE_FRESHNESS_BADGE_IMPLEMENTATION.md",
            "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/RECORD_PUBLICATION_SEMANTICS_CONTRACT.md",
            "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/WORKFLOW_DECISION_SECURITY_PARITY.md",
            "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/WORKFLOW_DECISION_BODY_PARITY.md",
            "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/WORKFLOW_DECISION_QA.md",
            "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/WORKFLOW_DECISION_REGRESSION.md",
            "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/WORKFLOW_ACTION_SEMANTICS_CONTRACT.md",
            "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/WORKFLOW_ACTION_SEMANTICS_IMPLEMENTATION.md",
            "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/WORKFLOW_ACTION_SEMANTICS_QA.md",
            "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/WORKFLOW_ACTION_SEMANTICS_REGRESSION.md",
            "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/WORKFLOW_SCHEDULE_SEMANTICS_CONTRACT.md",
            "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/DURABLE_WORKFLOW_SCHEDULER_IMPLEMENTATION.md",
            "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/WORKFLOW_SCHEDULE_QA.md",
            "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-02/RRSET_SIBLING_PRESERVATION_IMPLEMENTATION.md",
            "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-03/ACME_DNS01_EXACT_PROPAGATION_IMPLEMENTATION.md",
            "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-05/AGENT_CONTINUOUS_RECONCILIATION_IMPLEMENTATION.md",
            "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-05/AGENT_TRUST_AND_CERTIFICATE_ROTATION_IMPLEMENTATION.md",
            "docs/technical/NFR_HexDNS_Airgap.md",
            "docs/technical/TRD_HexDNS_Airgap.md",
        }
        or path.startswith(("services/", "hexdns-console/", "deploy/"))
        or path.startswith(
            (
                "scripts/dev/",
                "scripts/release/",
                "scripts/airgap/",
                "scripts/quality/",
                "scripts/ci/",
            )
        )
    )


def worktree_paths(root: Path) -> set[str]:
    result = subprocess.run(
        ["git", "status", "--porcelain=v1", "-z", "--untracked-files=all"],
        cwd=root,
        check=False,
        capture_output=True,
    )
    if result.returncode:
        return set()
    entries = result.stdout.decode("utf-8", errors="replace").split("\0")
    paths: set[str] = set()
    index = 0
    while index < len(entries):
        entry = entries[index]
        index += 1
        if not entry:
            continue
        status = entry[:2]
        paths.add(entry[3:])
        if "R" in status or "C" in status:
            if index < len(entries) and entries[index]:
                paths.add(entries[index])
                index += 1
    return paths


def validate_review_baseline(root: Path, baseline: str, head: str) -> list[str]:
    errors: list[str] = []
    if not baseline:
        return ["execution state lacks a full current_sha source baseline"]
    exists = subprocess.run(
        ["git", "cat-file", "-e", f"{baseline}^{{commit}}"],
        cwd=root,
        check=False,
        capture_output=True,
        text=True,
    )
    if exists.returncode:
        return [f"execution-state source baseline is not a Git commit: {baseline}"]
    ancestor = subprocess.run(
        ["git", "merge-base", "--is-ancestor", baseline, head],
        cwd=root,
        check=False,
        capture_output=True,
        text=True,
    )
    if ancestor.returncode:
        errors.append(
            f"execution-state source baseline {baseline} is not an ancestor of HEAD {head}"
        )

    changed = subprocess.run(
        ["git", "diff", "--name-only", baseline],
        cwd=root,
        check=False,
        capture_output=True,
        text=True,
    )
    if changed.returncode:
        errors.append("could not inspect changes since the documentation source baseline")
    else:
        all_changed = set(changed.stdout.splitlines()) | worktree_paths(root)
        material = sorted(path for path in all_changed if is_material_review_path(path))
        reviewed = reviewed_worktree_hashes(root)
        reviewed_removed = reviewed_removed_worktree_paths(root)
        for path in material:
            expected_hash = reviewed.get(path)
            candidate = root / path
            if path in reviewed_removed:
                if candidate.exists():
                    errors.append(f"reviewed removed material path still exists: {path}")
                continue
            if expected_hash is None:
                errors.append(
                    f"material path changed after source baseline without reviewed hash: {path}"
                )
                continue
            if not candidate.is_file():
                errors.append(f"reviewed material path is not a file: {path}")
                continue
            actual_hash = hashlib.sha256(candidate.read_bytes()).hexdigest()
            if actual_hash != expected_hash:
                errors.append(
                    f"reviewed material path hash changed: {path} expected={expected_hash} actual={actual_hash}"
                )
        obsolete = sorted(set(reviewed) - set(material))
        if obsolete:
            errors.append(
                "reviewed_worktree_files contains unchanged/obsolete paths: "
                + ", ".join(obsolete)
            )
        obsolete_removed = sorted(reviewed_removed - set(material))
        if obsolete_removed:
            errors.append(
                "reviewed_removed_worktree_files contains unchanged/obsolete paths: "
                + ", ".join(obsolete_removed)
            )
        ambiguous = sorted(set(reviewed) & reviewed_removed)
        if ambiguous:
            errors.append(
                "material paths cannot be both reviewed and reviewed-removed: "
                + ", ".join(ambiguous)
            )
    return errors


def parse_front_matter(path: Path) -> tuple[dict[str, str], str | None]:
    lines = path.read_text(encoding="utf-8").splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, "missing opening YAML front-matter delimiter"
    try:
        end = next(i for i in range(1, len(lines)) if lines[i].strip() == "---")
    except StopIteration:
        return {}, "missing closing YAML front-matter delimiter"
    values: dict[str, str] = {}
    for line in lines[1:end]:
        match = re.match(r"^([A-Za-z_][A-Za-z0-9_]*):\s*(.*)$", line)
        if match:
            values[match.group(1)] = match.group(2).strip()
    return values, None


def make_targets(root: Path) -> set[str]:
    targets: set[str] = set()
    for line in (root / "Makefile").read_text(encoding="utf-8").splitlines():
        match = re.match(r"^([A-Za-z0-9_.-]+):(?:\s|$)", line)
        if match:
            targets.add(match.group(1))
    return targets


def clean_reference(value: str) -> str:
    value = value.strip().strip("<>").rstrip(".,;)")
    value = value.split("#", 1)[0]
    value = re.sub(r":\d+(?:-\d+)?$", "", value)
    return value


def resolve_markdown_link(source: Path, raw: str, root: Path) -> Path | None:
    raw = raw.strip().strip("<>")
    if not raw or raw.startswith(("#", "http://", "https://", "mailto:")):
        return None
    raw = raw.split("#", 1)[0]
    raw = re.sub(r":\d+(?:-\d+)?$", "", raw)
    candidate = Path(raw)
    if candidate.is_absolute():
        return candidate
    return (source.parent / candidate).resolve()


def validate_make_commands(path: Path, text: str, targets: set[str]) -> list[str]:
    errors: list[str] = []
    snippets = [*CODE_RE.findall(text), *FENCE_RE.findall(text)]
    for code in snippets:
        for match in MAKE_COMMAND_RE.finditer(code):
            words = re.split(r"\s+", match.group(1).strip())
            for word in words:
                word = word.rstrip(";,.")
                if not word or word.startswith("-") or "=" in word:
                    continue
                if word in {"&&", "||", "|", "or", "equivalent"}:
                    break
                if not re.fullmatch(r"[A-Za-z0-9_.-]+", word):
                    break
                if word not in targets:
                    errors.append(f"{path}: references nonexistent Make target {word!r}")
    return errors


def validate_references(path: Path, text: str, root: Path) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    for raw in LINK_RE.findall(text):
        resolved = resolve_markdown_link(path, raw, root)
        if resolved is not None and not resolved.exists():
            errors.append(f"{path}: broken Markdown link {raw!r}")

    for raw in CODE_RE.findall(text):
        ref = clean_reference(raw)
        if not REPO_REF_RE.match(ref):
            continue
        if any(char in ref for char in "*{}[]<>"):
            continue
        candidate = root / ref
        if not candidate.exists():
            warnings.append(f"{path}: backticked repository path not found: {ref}")
    for snippet in FENCE_RE.findall(text):
        for match in re.finditer(
            r"(?P<future>FUTURE:\s*)?(?P<path>(?:docs|services|hexdns-console|deploy|scripts|examples)/[^\s'\"`]+)",
            snippet,
        ):
            ref = clean_reference(match.group("path"))
            if match.group("future") or any(char in ref for char in "*{}[]<>"):
                continue
            if not (root / ref).exists():
                warnings.append(f"{path}: fenced repository path not found: {ref}")
    return errors, warnings


def validate_front_matter_values(
    relative: Path, values: dict[str, str], baseline: str
) -> list[str]:
    errors: list[str] = []
    for key in [
        "title",
        "status",
        "scope",
        "owner_role",
        "last_reviewed_sha",
        "last_reviewed_date",
    ]:
        value = values.get(key, "").strip().strip('"\'')
        if not value or value.lower() in {"tbd", "todo", "pending"}:
            errors.append(f"{relative}: front-matter {key} must be substantive")
    status = values.get("status", "").strip().strip('"\'')
    if status and not re.fullmatch(r"[a-z][a-z0-9-]*", status):
        errors.append(f"{relative}: status must use a lowercase hyphenated token")
    reviewed_sha = values.get("last_reviewed_sha", "").strip().strip('"\'')
    if reviewed_sha and not re.fullmatch(r"[0-9a-f]{40}", reviewed_sha):
        errors.append(f"{relative}: last_reviewed_sha must be a full lowercase Git SHA")
    if baseline and reviewed_sha != baseline:
        errors.append(
            f"{relative}: last_reviewed_sha={reviewed_sha!r}, source baseline={baseline!r}"
        )
    reviewed_date = values.get("last_reviewed_date", "").strip().strip('"\'')
    try:
        parsed = dt.date.fromisoformat(reviewed_date)
        if parsed > dt.date.today():
            errors.append(f"{relative}: last_reviewed_date cannot be in the future")
    except ValueError:
        errors.append(f"{relative}: last_reviewed_date must be an ISO YYYY-MM-DD date")
    return errors


def validate_risk_register(root: Path) -> list[str]:
    errors: list[str] = []
    path = root / "docs/planning/HEXDNS_RISK_REGISTER.csv"
    tracker_path = root / "docs/planning/HEXDNS_DELIVERY_TRACKER.csv"
    try:
        with tracker_path.open(newline="", encoding="utf-8") as handle:
            tracker_ids = {row["ID"].strip() for row in csv.DictReader(handle)}
        with path.open(newline="", encoding="utf-8") as handle:
            reader = csv.DictReader(handle)
            if reader.fieldnames != RISK_COLUMNS:
                errors.append("risk register header does not match the canonical schema")
            rows = list(reader)
    except (OSError, csv.Error, KeyError) as exc:
        return [f"cannot parse risk register/tracker: {exc}"]
    ids = [row.get("Risk_ID", "").strip() for row in rows]
    if len(ids) != len(set(ids)):
        errors.append("risk register contains duplicate Risk_ID values")
    adr_ids = {
        f"ADR-{match.group(1)}"
        for candidate in (root / "docs/adr").glob("*.md")
        if (match := re.match(r"^(\d{4})", candidate.name))
    }
    for line, row in enumerate(rows, start=2):
        risk_id = row.get("Risk_ID", "").strip() or f"line {line}"
        if not re.fullmatch(r"HDNS-R\d{3}", risk_id):
            errors.append(f"risk register {risk_id}: malformed Risk_ID")
        for column in [
            "Category",
            "Title",
            "Description",
            "Evidence_or_Trigger",
            "Impact",
            "Owner_Role",
            "Mitigation",
            "Contingency_or_Recovery",
            "Status",
            "Updated_At",
        ]:
            if not row.get(column, "").strip():
                errors.append(f"risk register {risk_id}: missing {column}")
        if row.get("Likelihood", "").strip() not in {"High", "Medium", "Low"}:
            errors.append(f"risk register {risk_id}: invalid Likelihood")
        if row.get("Priority", "").strip() not in {"P0", "P1", "P2", "P3"}:
            errors.append(f"risk register {risk_id}: invalid Priority")
        if row.get("Status", "").strip() not in {"Open", "Mitigating", "Blocked", "Accepted", "Closed"}:
            errors.append(f"risk register {risk_id}: invalid Status")
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", row.get("Updated_At", "").strip()):
            errors.append(f"risk register {risk_id}: Updated_At must be YYYY-MM-DD")
        for adr in (value.strip() for value in row.get("Related_ADRs", "").split(";") if value.strip()):
            if adr not in adr_ids:
                errors.append(f"risk register {risk_id}: unknown ADR {adr}")
        for tracker_id in (
            value.strip()
            for value in row.get("Related_Tracker_IDs", "").split(";")
            if value.strip()
        ):
            if tracker_id not in tracker_ids:
                errors.append(f"risk register {risk_id}: unknown tracker ID {tracker_id}")
        if row.get("Status", "").strip() == "Blocked" and not row.get("Blocker", "").strip():
            errors.append(f"risk register {risk_id}: Blocked risk lacks Blocker")
    if not rows:
        errors.append("risk register has no data rows")
    return errors


def validate_static_deviations(root: Path, baseline: str) -> list[str]:
    path = root / "docs/planning/KNOWN_STATIC_DEVIATIONS.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [f"cannot parse known static deviations: {exc}"]
    errors: list[str] = []
    if data.get("reviewed_sha") != baseline:
        errors.append(
            "known static deviations reviewed_sha does not match the execution-state source baseline"
        )
    if data.get("removal_gate") != "HDNS-SPRINT-01":
        errors.append("known static deviations must retain the Sprint 01 removal gate")
    if not isinstance(data.get("policy"), str) or len(data["policy"].strip()) < 40:
        errors.append("known static deviations lacks a substantive policy")
    return errors


def state_scalar(text: str, key: str) -> str:
    match = re.search(rf'(?m)^{re.escape(key)}:\s*"?([^"\n]*)"?\s*$', text)
    return match.group(1).strip() if match else ""


def state_list(text: str, key: str) -> list[str]:
    match = re.search(
        rf"(?m)^{re.escape(key)}:\s*(?:\[\])?\s*\n(?P<body>(?:^[ \t][^\n]*(?:\n|$))*)",
        text,
    )
    if match is None:
        return []
    return [
        item.strip()
        for item in re.findall(r'(?m)^\s{2}-\s+"([^"]+)"\s*$', match.group("body"))
    ]


def validate_execution_state(root: Path) -> list[str]:
    errors: list[str] = []
    path = root / "docs/planning/CODEX_EXECUTION_STATE.yaml"
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        return [f"cannot read execution state: {exc}"]

    required_scalars = (
        "schema_version",
        "product",
        "current_sha",
        "current_branch",
        "current_phase",
        "current_sprint",
        "current_task",
        "status",
        "updated_at",
    )
    values = {key: state_scalar(text, key) for key in required_scalars}
    for key, value in values.items():
        if not value:
            errors.append(f"execution state lacks substantive {key}")
    if values["status"] not in {"in_progress", "blocked", "complete"}:
        errors.append(f"execution state has invalid status {values['status']!r}")
    if values["current_sha"] and not re.fullmatch(r"[0-9a-f]{40}", values["current_sha"]):
        errors.append("execution state current_sha must be a full lowercase Git SHA")
    if values["updated_at"]:
        try:
            dt.datetime.fromisoformat(values["updated_at"])
        except ValueError:
            errors.append("execution state updated_at must be an ISO-8601 timestamp")
    branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=root,
        check=False,
        capture_output=True,
        text=True,
    )
    if branch.returncode:
        errors.append("cannot determine current Git branch for execution-state validation")
    elif values["current_branch"] != branch.stdout.strip():
        errors.append(
            "execution state current_branch does not match the checked-out Git branch"
        )

    tracker_path = root / "docs/planning/HEXDNS_DELIVERY_TRACKER.csv"
    try:
        with tracker_path.open(newline="", encoding="utf-8") as handle:
            tracker_rows = list(csv.DictReader(handle))
    except (OSError, csv.Error) as exc:
        return errors + [f"cannot cross-check execution state against tracker: {exc}"]
    tracker_by_id = {row.get("ID", "").strip(): row for row in tracker_rows}
    sprints = {row.get("Sprint", "").strip() for row in tracker_rows}
    if values["current_sprint"] and values["current_sprint"] not in sprints:
        errors.append(
            f"execution state current_sprint does not exist in tracker: {values['current_sprint']}"
        )

    next_ready = state_list(text, "next_ready_ids")
    if len(next_ready) != len(set(next_ready)):
        errors.append("execution state next_ready_ids contains duplicates")
    for identifier in next_ready:
        row = tracker_by_id.get(identifier)
        if row is None:
            errors.append(f"execution state next_ready_id does not exist: {identifier}")
        elif row.get("Status", "").strip() != "Ready":
            errors.append(
                f"execution state next_ready_id is not Ready in tracker: {identifier}"
            )

    evidence_paths = state_list(text, "evidence_paths")
    if not evidence_paths:
        errors.append("execution state has no evidence_paths")
    if len(evidence_paths) != len(set(evidence_paths)):
        errors.append("execution state evidence_paths contains duplicates")
    for relative in evidence_paths:
        candidate = Path(relative)
        if candidate.is_absolute() or ".." in candidate.parts:
            errors.append(f"execution-state evidence path is not repository-relative: {relative}")
        elif not (root / candidate).exists():
            errors.append(f"execution-state evidence path does not exist: {relative}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument(
        "--strict-paths",
        action="store_true",
        help="treat missing backticked repository paths as errors instead of warnings",
    )
    args = parser.parse_args()
    root = args.root.resolve()
    errors: list[str] = []
    warnings: list[str] = []
    head = git_head(root)
    baseline = execution_baseline(root)
    targets = make_targets(root)
    errors.extend(validate_review_baseline(root, baseline, head))

    required_adrs = [
        next((p for p in (root / "docs/adr").glob(f"{number:04d}-*.md")), None)
        for number in range(20, 32)
    ]
    for number, path in zip(range(20, 32), required_adrs):
        if path is None:
            errors.append(f"missing required ADR {number:04d}")

    all_markdown = [root / rel for rel in CANONICAL_MARKDOWN]
    all_markdown.extend(path for path in required_adrs if path is not None)

    for rel in REQUIRED_NON_MARKDOWN:
        if not (root / rel).is_file():
            errors.append(f"missing required artifact: {rel}")

    errors.extend(validate_risk_register(root))
    errors.extend(validate_static_deviations(root, baseline))
    errors.extend(validate_execution_state(root))

    for path in all_markdown:
        if not path.is_file():
            errors.append(f"missing canonical document: {path.relative_to(root)}")
            continue
        values, front_error = parse_front_matter(path)
        if front_error:
            errors.append(f"{path.relative_to(root)}: {front_error}")
        else:
            missing = sorted(REQUIRED_FRONT_MATTER - values.keys())
            if missing:
                errors.append(
                    f"{path.relative_to(root)}: missing front-matter keys {', '.join(missing)}"
                )
            errors.extend(
                validate_front_matter_values(path.relative_to(root), values, baseline)
            )
        text = path.read_text(encoding="utf-8")
        ref_errors, ref_warnings = validate_references(path, text, root)
        errors.extend(ref_errors)
        warnings.extend(ref_warnings)
        errors.extend(validate_make_commands(path.relative_to(root), text, targets))

    if args.strict_paths:
        errors.extend(warnings)
        warnings = []

    for warning in sorted(set(warnings)):
        print(f"WARN {warning}")
    for error in sorted(set(errors)):
        print(f"ERROR {error}")

    print(
        "docs validation: "
        f"documents={len(all_markdown)} adrs={sum(p is not None for p in required_adrs)} "
        f"warnings={len(set(warnings))} errors={len(set(errors))}"
    )
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
