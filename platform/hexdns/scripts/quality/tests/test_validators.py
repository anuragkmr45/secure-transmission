#!/usr/bin/env python3
"""Positive and negative self-tests for HexDNS planning validators."""

from __future__ import annotations

import csv
import hashlib
import io
import importlib.util
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
import zipfile
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch


sys.dont_write_bytecode = True


ROOT = Path(__file__).resolve().parents[3]


def load_module(name: str, relative: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {relative}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


tracker_validator = load_module("hexdns_validate_tracker", "scripts/quality/validate_tracker.py")
traceability = load_module("hexdns_check_traceability", "scripts/quality/check_traceability.py")
docs_validator = load_module("hexdns_validate_docs", "scripts/quality/validate_docs.py")
route_validator = load_module("hexdns_check_routes", "scripts/quality/check_openapi_routes.py")
compose_validator = load_module("hexdns_check_compose", "scripts/quality/check_compose.py")
worktree_validator = load_module(
    "hexdns_worktree_fingerprint", "scripts/quality/worktree_fingerprint.py"
)
incremental_worktree_validator = load_module(
    "hexdns_incremental_worktree_fingerprint",
    "scripts/quality/incremental_worktree_fingerprint.py",
)
version_validator = load_module(
    "hexdns_check_version", "scripts/quality/check_version_consistency.py"
)
hexshield_candidate = load_module(
    "hexdns_check_hexshield_contract_candidate",
    "scripts/quality/check_hexshield_contract_candidate.py",
)
frontend_quality_bundle = load_module(
    "hexdns_frontend_quality_bundle",
    "scripts/quality/frontend_quality_image_bundle.py",
)


class TemporaryTrackerMixin:
    def setUp(self) -> None:
        with (ROOT / "docs/planning/HEXDNS_DELIVERY_TRACKER.csv").open(
            newline="", encoding="utf-8"
        ) as handle:
            self.rows = list(csv.DictReader(handle))

    def write_tracker(self, rows: list[dict[str, str]]) -> Path:
        handle = tempfile.NamedTemporaryFile(
            mode="w", newline="", encoding="utf-8", suffix=".csv", delete=False
        )
        with handle:
            writer = csv.DictWriter(handle, fieldnames=tracker_validator.EXPECTED_COLUMNS)
            writer.writeheader()
            writer.writerows(rows)
        self.addCleanup(Path(handle.name).unlink, missing_ok=True)
        return Path(handle.name)

    def errors_for(self, rows: list[dict[str, str]]) -> list[str]:
        errors, _ = tracker_validator.validate_tracker(ROOT, self.write_tracker(rows))
        return errors


class TrackerNegativeTests(TemporaryTrackerMixin, unittest.TestCase):
    def test_canonical_tracker_is_structurally_valid(self) -> None:
        self.assertEqual(self.errors_for(deepcopy(self.rows)), [])

    def test_duplicate_id_is_rejected(self) -> None:
        rows = deepcopy(self.rows)
        rows.append(deepcopy(rows[-1]))
        self.assertTrue(any("duplicate tracker ID" in error for error in self.errors_for(rows)))

    def test_invalid_enum_and_missing_parent_are_rejected(self) -> None:
        rows = deepcopy(self.rows)
        task = next(row for row in rows if row["Type"] not in {"Epic", "Slice"})
        task["Status"] = "Almost Done"
        task["Parent_ID"] = "HDNS-S999"
        errors = self.errors_for(rows)
        self.assertTrue(any("invalid Status" in error for error in errors))
        self.assertTrue(any("missing Parent_ID" in error for error in errors))

    def test_dependency_cycle_is_rejected(self) -> None:
        rows = deepcopy(self.rows)
        by_id = {row["ID"]: row for row in rows}
        by_id["HDNS-S001"]["Dependencies"] = "HDNS-S002"
        self.assertTrue(any("dependency cycle" in error for error in self.errors_for(rows)))

    def test_active_task_with_unfinished_dependency_is_rejected(self) -> None:
        rows = deepcopy(self.rows)
        by_id = {row["ID"]: row for row in rows}
        task = by_id["HDNS-T0271"]
        unfinished = by_id["HDNS-T0179"]
        unfinished["Status"] = "Backlog"
        task["Dependencies"] = unfinished["ID"]
        task["Status"] = "Ready"
        task["Blocker"] = ""
        errors = self.errors_for(rows)
        self.assertTrue(any("Ready row has non-Done dependencies" in error for error in errors))

    def test_future_path_in_active_task_is_rejected(self) -> None:
        rows = deepcopy(self.rows)
        task = next(row for row in rows if row["ID"] == "HDNS-B0019")
        task["Code_Paths"] = "FUTURE:services/agent/Dockerfile"
        self.assertTrue(any("uses FUTURE path" in error for error in self.errors_for(rows)))

    def test_stale_sha_cannot_prove_done(self) -> None:
        rows = deepcopy(self.rows)
        task = next(row for row in rows if row["ID"] == "HDNS-B0019")
        task["Status"] = "Done"
        task["Blocker"] = ""
        task["Evidence"] = (
            "source_sha=0000000000000000000000000000000000000000 result=pass "
            "docs/planning/CODEX_EXECUTION_STATE.yaml"
        )
        self.assertTrue(
            any("Done task lacks exact current_sha" in error for error in self.errors_for(rows))
        )

    def test_done_row_cannot_depend_on_backlog(self) -> None:
        rows = deepcopy(self.rows)
        task = next(row for row in rows if row["ID"] == "HDNS-T0271")
        task["Status"] = "Done"
        task["Blocker"] = ""
        task["Evidence"] = (
            f"source_sha={tracker_validator.load_execution_evidence_context(ROOT, [])[0]} "
            "result=pass docs/planning/CODEX_EXECUTION_STATE.yaml"
        )
        self.assertTrue(
            any("Done row has non-Done dependencies" in error for error in self.errors_for(rows))
        )

    def test_done_task_rejects_generic_state_only_evidence(self) -> None:
        rows = deepcopy(self.rows)
        task = next(row for row in rows if row["ID"] == "HDNS-B0019")
        task["Status"] = "Done"
        task["Blocker"] = ""
        current_sha = tracker_validator.load_execution_evidence_context(ROOT, [])[0]
        task["Evidence"] = (
            f"source_sha={current_sha} result=pass "
            "docs/planning/CODEX_EXECUTION_STATE.yaml"
        )
        self.assertTrue(
            any("task-relevant reviewed artifact" in error for error in self.errors_for(rows))
        )


class TraceabilityNegativeTests(TemporaryTrackerMixin, unittest.TestCase):
    def test_canonical_traceability_is_complete(self) -> None:
        errors, coverage = traceability.check_traceability(
            ROOT,
            ROOT / "docs/planning/HEXDNS_DELIVERY_TRACKER.csv",
            ROOT / "docs/product/REQUIREMENTS_TRACEABILITY_MATRIX.md",
        )
        self.assertEqual(errors, [])
        self.assertEqual(coverage["TOTAL"]["formal"], coverage["TOTAL"]["tracker"])

    def test_removed_requirement_mapping_is_rejected(self) -> None:
        rows = deepcopy(self.rows)
        target = "BRD-MAT-012"
        for row in rows:
            values = [value for value in row["Requirement_IDs"].split(";") if value != target]
            row["Requirement_IDs"] = ";".join(values)
        errors, _ = traceability.check_traceability(
            ROOT,
            self.write_tracker(rows),
            ROOT / "docs/product/REQUIREMENTS_TRACEABILITY_MATRIX.md",
        )
        self.assertTrue(any("missing from tracker" in error for error in errors))


class DocumentAndContractNegativeTests(unittest.TestCase):
    def write_dockerfile(self, content: str) -> Path:
        handle = tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", suffix=".Dockerfile", delete=False
        )
        with handle:
            handle.write(content)
        self.addCleanup(Path(handle.name).unlink, missing_ok=True)
        return Path(handle.name)

    def execution_state_fixture(
        self,
        next_ready: list[str],
        evidence_paths: list[str],
    ) -> tuple[tempfile.TemporaryDirectory[str], Path]:
        temporary = tempfile.TemporaryDirectory()
        root = Path(temporary.name)
        subprocess.run(
            ["git", "init", "-q", "-b", "fixture-branch"],
            cwd=root,
            check=True,
            capture_output=True,
        )
        planning = root / "docs/planning"
        planning.mkdir(parents=True)
        with (planning / "HEXDNS_DELIVERY_TRACKER.csv").open(
            "w", newline="", encoding="utf-8"
        ) as handle:
            writer = csv.DictWriter(handle, fieldnames=["ID", "Status", "Sprint"])
            writer.writeheader()
            writer.writerow(
                {"ID": "HDNS-T-READY", "Status": "Ready", "Sprint": "SPRINT-01"}
            )
            writer.writerow(
                {"ID": "HDNS-T-BACKLOG", "Status": "Backlog", "Sprint": "SPRINT-01"}
            )
        state = (
            'schema_version: "1.0"\n'
            'product: "HexDNS"\n'
            f'current_sha: "{"a" * 40}"\n'
            'current_branch: "fixture-branch"\n'
            'current_phase: "planning"\n'
            'current_sprint: "SPRINT-01"\n'
            'current_task: "fixture validation"\n'
            'status: "in_progress"\n'
            "next_ready_ids:\n"
            + "".join(f'  - "{item}"\n' for item in next_ready)
            + "evidence_paths:\n"
            + "".join(f'  - "{item}"\n' for item in evidence_paths)
            + 'updated_at: "2026-07-12T12:00:00+00:00"\n'
        )
        (planning / "CODEX_EXECUTION_STATE.yaml").write_text(state, encoding="utf-8")
        return temporary, root

    def test_bad_front_matter_values_are_rejected(self) -> None:
        values = {
            "title": "TBD",
            "status": "Draft Review",
            "scope": "",
            "owner_role": "TBD",
            "last_reviewed_sha": "short",
            "last_reviewed_date": "12/07/2026",
        }
        errors = docs_validator.validate_front_matter_values(
            Path("docs/example.md"), values, "d" * 40
        )
        self.assertGreaterEqual(len(errors), 5)

    def test_version_identity_contract_cannot_leave_canonical_validation(self) -> None:
        relative = "docs/architecture/VERSION_IDENTITY_AND_PROPAGATION.md"
        self.assertIn(relative, docs_validator.CANONICAL_MARKDOWN)
        values, error = docs_validator.parse_front_matter(ROOT / relative)
        self.assertIsNone(error)
        self.assertEqual(docs_validator.REQUIRED_FRONT_MATTER - values.keys(), set())

    def test_restore_plan_openapi_contracts_pin_rehearsal_obligation_fields(self) -> None:
        required = {
            "backupNumber",
            "dryRun",
            "canExecute",
            "executionEnabled",
            "databaseRestoreMode",
            "destructiveExecutionAvailable",
            "physicalRestoreRequired",
            "postgresqlPitrRequired",
            "isolatedRestoreTargetRequired",
            "preRestoreBackupRequired",
            "recoveryEpochAssignmentRequired",
            "postRestoreReconciliationRequired",
            "staleWriterRejectionRequired",
            "forwardRecoveryGenerationRequired",
            "compatibility",
            "steps",
        }
        path = "services/manager-api/openapi/openapi.yaml"
        hexshield_candidate.require_openapi_required_fields(path, {"RestorePlan": required})
        hexshield_candidate.require_openapi_property_description_fragments(
            path,
            {
                ("RestorePlan", "destructiveExecutionAvailable"): (
                    "destructive database replacement is not available",
                ),
                ("RestorePlan", "databaseRestoreMode"): (
                    "does not perform PostgreSQL physical restore or PITR",
                ),
                ("RestorePlan", "physicalRestoreRequired"): (
                    "database-native physical restore mechanism",
                ),
                ("RestorePlan", "postgresqlPitrRequired"): (
                    "PostgreSQL WAL archiving and point-in-time recovery",
                ),
                ("RestorePlan", "isolatedRestoreTargetRequired"): (
                    "restore into an isolated target",
                ),
                ("RestorePlan", "recoveryEpochAssignmentRequired"): (
                    "assign a new recovery epoch",
                ),
                ("RestorePlan", "postRestoreReconciliationRequired"): (
                    "independent authoritative observations",
                ),
                ("RestorePlan", "staleWriterRejectionRequired"): (
                    "current recovery epoch and fencing-token",
                ),
                ("RestorePlan", "forwardRecoveryGenerationRequired"): (
                    "forward-recovery generation",
                ),
            },
        )

        openapi_path = ROOT / path
        mutated = openapi_path.read_text(encoding="utf-8").replace(
            "        - recoveryEpochAssignmentRequired\n", "", 1
        )
        handle = tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", suffix=".yaml", delete=False
        )
        with handle:
            handle.write(mutated)
        mutated_path = Path(handle.name)
        self.addCleanup(mutated_path.unlink, missing_ok=True)
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_required_fields(
                str(mutated_path), {"RestorePlan": required}
            )

    def test_fake_make_target_and_broken_link_are_rejected(self) -> None:
        targets = docs_validator.make_targets(ROOT)
        errors = docs_validator.validate_make_commands(
            Path("docs/example.md"), "```bash\nmake definitely-not-a-target\n```", targets
        )
        self.assertTrue(any("nonexistent Make target" in error for error in errors))
        link_errors, _ = docs_validator.validate_references(
            ROOT / "docs/example.md", "[missing](does-not-exist.md)", ROOT
        )
        self.assertTrue(any("broken Markdown link" in error for error in link_errors))

    def test_execution_state_rejects_unknown_and_nonready_next_ids(self) -> None:
        temporary, root = self.execution_state_fixture(
            ["HDNS-T-MISSING", "HDNS-T-BACKLOG"],
            ["docs/planning/CODEX_EXECUTION_STATE.yaml"],
        )
        with temporary:
            errors = docs_validator.validate_execution_state(root)
        self.assertTrue(any("does not exist: HDNS-T-MISSING" in error for error in errors))
        self.assertTrue(any("is not Ready in tracker: HDNS-T-BACKLOG" in error for error in errors))

    def test_execution_state_rejects_missing_evidence_path(self) -> None:
        temporary, root = self.execution_state_fixture(
            ["HDNS-T-READY"], ["docs/evidence/does-not-exist.md"]
        )
        with temporary:
            errors = docs_validator.validate_execution_state(root)
        self.assertTrue(any("evidence path does not exist" in error for error in errors))

    def test_route_baseline_is_exact(self) -> None:
        code = route_validator.server_routes(
            ROOT / "services/manager-api/internal/api"
        )
        spec = route_validator.openapi_routes(
            ROOT / "services/manager-api/openapi/openapi.yaml"
        )
        self.assertEqual(
            code - spec,
            set(),
        )
        self.assertEqual(spec - code, set())
        self.assertEqual(len(code), 208)
        self.assertEqual(len(spec), 208)

    def test_hexshield_candidate_source_pin_rejects_material_drift(self) -> None:
        commit = "a" * 40

        def clean_git(args: list[str]) -> str:
            if args[:2] == ["cat-file", "-e"]:
                return ""
            if args[:2] == ["diff", "--name-only"]:
                self.assertIn("contracts/hexdns-hexshield/v1", args)
                return ""
            self.fail(f"unexpected git args: {args}")

        with patch.object(hexshield_candidate, "git_output", side_effect=clean_git):
            hexshield_candidate.require_candidate_source_pin({"hexdns_commit_sha": commit})

        def drift_git(args: list[str]) -> str:
            if args[:2] == ["cat-file", "-e"]:
                return ""
            if args[:2] == ["diff", "--name-only"]:
                return "contracts/hexdns-hexshield/v1/openapi.yaml\n"
            self.fail(f"unexpected git args: {args}")

        with patch.object(hexshield_candidate, "git_output", side_effect=drift_git):
            with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
                hexshield_candidate.require_candidate_source_pin({"hexdns_commit_sha": commit})

        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_candidate_source_pin({"hexdns_commit_sha": "51a7ac2c"})

    def test_hexshield_candidate_package_metadata_is_exact(self) -> None:
        candidate = {
            **hexshield_candidate.EXPECTED_CANDIDATE_IDENTITY,
            "route_list": list(hexshield_candidate.EXPECTED_ROUTES),
            "request_response_schema_hashes": deepcopy(
                hexshield_candidate.EXPECTED_REQUEST_RESPONSE_SCHEMA_HASHES
            ),
            "error_code_list": dict(hexshield_candidate.EXPECTED_ERROR_CODE_LIST),
            "contract_file_hashes": deepcopy(hexshield_candidate.EXPECTED_CONTRACT_FILE_HASHES),
            "fixture_hashes": deepcopy(hexshield_candidate.EXPECTED_FIXTURE_HASHES),
            "fixtures_hash": hexshield_candidate.EXPECTED_FIXTURES_HASH,
        }
        hexshield_candidate.require_candidate_package_metadata(candidate)

        stale_identity = {**candidate, "generated_at": "2026-07-26T08:23:03Z"}
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_candidate_package_metadata(stale_identity)

        missing_contract_file = {
            **candidate,
            "contract_file_hashes": [
                entry
                for entry in candidate["contract_file_hashes"]
                if entry["path"] != "contracts/hexdns-hexshield/v1/README.md"
            ],
        }
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_candidate_package_metadata(missing_contract_file)

        changed_schema_hash = deepcopy(candidate)
        changed_schema_hash["request_response_schema_hashes"]["dns01_results"]["sha256"] = "0" * 64
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_candidate_package_metadata(changed_schema_hash)

        changed_fixture_bundle = {**candidate, "fixtures_hash": "1" * 64}
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_candidate_package_metadata(changed_fixture_bundle)

    def test_hexshield_candidate_metadata_is_exact_and_non_production(self) -> None:
        candidate = {
            "capability_list": sorted(hexshield_candidate.REQUIRED_INTEGRATION_CAPABILITIES),
            "authentication_method": hexshield_candidate.EXPECTED_AUTHENTICATION_METHOD,
            "authorization_scopes": sorted(hexshield_candidate.EXPECTED_AUTHORIZATION_SCOPES),
            "required_tls_mode": hexshield_candidate.EXPECTED_REQUIRED_TLS_MODE,
            "live_evidence_level": hexshield_candidate.EXPECTED_LIVE_EVIDENCE_LEVEL,
            "release_eligibility": hexshield_candidate.EXPECTED_RELEASE_ELIGIBILITY,
        }
        hexshield_candidate.require_candidate_metadata(candidate)

        missing_scope = {
            **candidate,
            "authorization_scopes": [
                scope
                for scope in candidate["authorization_scopes"]
                if scope != "hexshield:gateway-value:<A|AAAA|CNAME>:<canonical-value>"
            ],
        }
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_candidate_metadata(missing_scope)

        missing_capability = {
            **candidate,
            "capability_list": [
                capability
                for capability in candidate["capability_list"]
                if capability != "independent_authoritative_observation"
            ],
        }
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_candidate_metadata(missing_capability)

        production_ready = {**candidate, "release_eligibility": "production_ready"}
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_candidate_metadata(production_ready)

        weak_transport = {**candidate, "required_tls_mode": "HTTP allowed in trusted networks"}
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_candidate_metadata(weak_transport)

    def test_hexshield_candidate_runtime_metadata_is_exact(self) -> None:
        candidate = {
            "test_command": list(hexshield_candidate.EXPECTED_TEST_COMMANDS),
            "test_result": "pass",
            "macro_slice_gates": {name: True for name in hexshield_candidate.EXPECTED_MACRO_SLICE_GATES},
            "limitations": sorted(hexshield_candidate.EXPECTED_LIMITATIONS),
            "runtime_evidence": dict(hexshield_candidate.EXPECTED_RUNTIME_EVIDENCE),
        }
        hexshield_candidate.require_candidate_runtime_metadata(candidate)

        missing_gate = {
            **candidate,
            "macro_slice_gates": {
                name: value
                for name, value in candidate["macro_slice_gates"].items()
                if name != "independent_observation"
            },
        }
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_candidate_runtime_metadata(missing_gate)

        missing_limitation = {
            **candidate,
            "limitations": [
                limitation
                for limitation in candidate["limitations"]
                if limitation != "Production independent observer evidence remains open."
            ],
        }
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_candidate_runtime_metadata(missing_limitation)

        weak_runtime = {
            **candidate,
            "runtime_evidence": {
                **candidate["runtime_evidence"],
                "sources": ["hidden-primary", "site-a-authoritative-vip"],
            },
        }
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_candidate_runtime_metadata(weak_runtime)

        skipped_gate_command = {
            **candidate,
            "test_command": [
                command
                for command in candidate["test_command"]
                if command != "make lab-hexshield-agent-ha-smoke"
            ],
        }
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_candidate_runtime_metadata(skipped_gate_command)

    def test_schema_fixture_validation_checks_additional_property_schema_values(self) -> None:
        schema = {
            "type": "object",
            "properties": {"links": {"type": "object", "additionalProperties": {"type": "string"}}},
        }
        hexshield_candidate.validate_schema_value(
            schema,
            schema,
            {"links": {"self": "/api/v1/integrations/hexshield/application-records/change-1"}},
            "fixture",
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_schema_value(
                schema,
                schema,
                {"links": {"self": 42}},
                "fixture",
            )

    def test_schema_fixture_validation_checks_date_time_format(self) -> None:
        schema = {
            "type": "object",
            "properties": {"createdAt": {"type": "string", "format": "date-time"}},
        }
        hexshield_candidate.validate_schema_value(
            schema,
            schema,
            {"createdAt": "2026-07-24T23:00:03Z"},
            "fixture",
        )
        for value in ("2026-07-24T23:00:03", "not-a-date"):
            with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
                hexshield_candidate.validate_schema_value(
                    schema,
                    schema,
                    {"createdAt": value},
                    "fixture",
                )

    def test_manager_acme_dns01_openapi_contracts_pin_status_vocabularies(self) -> None:
        components = {
            "ACMEDNS01RecordIntentStatus": hexshield_candidate.MANAGER_ACME_DNS01_RECORD_INTENT_STATUSES,
            "ACMEDNS01StatusIntentStatus": hexshield_candidate.MANAGER_ACME_DNS01_STATUS_INTENT_STATUSES,
            "ACMEDNS01RecordProviderStatus": hexshield_candidate.MANAGER_ACME_DNS01_RECORD_PROVIDER_STATUSES,
            "ACMEDNS01RecordPropagationState": hexshield_candidate.MANAGER_ACME_DNS01_RECORD_PROPAGATION_STATES,
            "ACMEDNS01StatusProviderStatus": hexshield_candidate.MANAGER_ACME_DNS01_STATUS_PROVIDER_STATUSES,
            "ACMEDNS01StatusAgentStatus": hexshield_candidate.MANAGER_ACME_DNS01_STATUS_AGENT_STATUSES,
            "ACMEDNS01StatusPropagationState": hexshield_candidate.MANAGER_ACME_DNS01_STATUS_PROPAGATION_STATES,
            "ACMEDNS01CleanupStaleProviderStatus": hexshield_candidate.MANAGER_ACME_DNS01_CLEANUP_STALE_PROVIDER_STATUSES,
            "ACMEDNS01CleanupStalePropagationState": hexshield_candidate.MANAGER_ACME_DNS01_CLEANUP_STALE_PROPAGATION_STATES,
        }
        refs = {
            ("ACMEDNS01RecordResult", "intentStatus"): "#/components/schemas/ACMEDNS01RecordIntentStatus",
            ("ACMEDNS01RecordResult", "providerStatus"): "#/components/schemas/ACMEDNS01RecordProviderStatus",
            ("ACMEDNS01RecordResult", "propagationState"): "#/components/schemas/ACMEDNS01RecordPropagationState",
            ("ACMEDNS01StatusResult", "intentStatus"): "#/components/schemas/ACMEDNS01StatusIntentStatus",
            ("ACMEDNS01StatusResult", "providerStatus"): "#/components/schemas/ACMEDNS01StatusProviderStatus",
            ("ACMEDNS01StatusResult", "agentStatus"): "#/components/schemas/ACMEDNS01StatusAgentStatus",
            ("ACMEDNS01StatusResult", "propagationState"): "#/components/schemas/ACMEDNS01StatusPropagationState",
            ("ACMEDNS01CleanupStaleResult", "providerStatus"): "#/components/schemas/ACMEDNS01CleanupStaleProviderStatus",
            ("ACMEDNS01CleanupStaleResult", "propagationState"): "#/components/schemas/ACMEDNS01CleanupStalePropagationState",
        }
        spec = (ROOT / "services/manager-api/openapi/openapi.yaml").read_text(encoding="utf-8")
        status_schema = spec.split("    ACMEDNS01StatusResult:\n", 1)[1].split(
            "    ACMEDNS01CleanupStaleResult:\n", 1
        )[0]
        self.assertIn("- cleanupObservationPending", status_schema)
        self.assertIn("Cleanup absence polling uses cleanupObservationPending", status_schema)
        self.assertIn("Agent-delivered cleanup is awaiting authoritative absence proof", status_schema)
        self.assertIn("retained Agent acknowledgement proof", status_schema)
        self.assertIn("retained Agent publication proof plus observedAt", status_schema)
        self.assertIn("cleanup label alone is ambiguous", status_schema)
        self.assertIn("full cleanup absence proof chain", status_schema)
        self.assertIn("non-ambiguous proof chains", status_schema)
        description_fragments = {
            ("ACMEDNS01StatusResult", "agentAcknowledged"): (
                "retained Agent acknowledgement proof",
                "positive desired generation",
                "valid delivery identity",
                "Agent ACK is not DNS convergence",
            ),
            ("ACMEDNS01StatusResult", "desiredGeneration"): (
                "Ambiguous status responses blank delivery proof markers",
                "retained desired Agent delivery proof is non-ambiguous",
            ),
            ("ACMEDNS01StatusResult", "cleanupGeneration"): (
                "Ambiguous status responses blank delivery proof markers",
                "retained cleanup Agent delivery proof is non-ambiguous",
            ),
            ("ACMEDNS01StatusResult", "deliveryId"): (
                "Ambiguous status responses blank delivery proof markers",
                "retained Agent delivery identity proof is non-ambiguous",
            ),
            ("ACMEDNS01StatusResult", "authoritativeObserved"): (
                "retained Agent publication proof plus observedAt",
                "independent authoritative observation",
            ),
            ("ACMEDNS01StatusResult", "cleanupObserved"): (
                "full cleanup absence proof chain",
                "distinct from challenge TXT present-observation proof",
            ),
            ("ACMEDNS01StatusResult", "failureCode"): (
                "Ambiguous status responses blank stale failure markers",
                "retained terminal failure proof is non-ambiguous",
            ),
            ("ACMEDNS01StatusResult", "failureReason"): (
                "Ambiguous status responses blank stale failure markers",
                "retained terminal failure proof is non-ambiguous",
            ),
            ("ACMEDNS01MutationEvidence", "cleanupAbsenceObserved"): (
                "True only when this result carries cleanup absence proof",
                "Use this field to distinguish cleanup absence from challenge TXT observation",
            ),
            ("ACMEDNS01MutationEvidence", "providerAbsenceObserved"): (
                "True only when this result carries provider proof that the exact cleanup value is absent",
                "Use this field to distinguish cleanup absence from ordinary provider readback",
            ),
            ("ACMEDNS01StatusResult", "retryable"): (
                "non-ambiguous proof chains",
                "failed, expired, ambiguous, and unknown states",
            ),
            ("ACMEDNS01CheckResult", "propagated"): (
                "independent authoritative DNS query",
                "retained Agent-published intent observation proof",
            ),
            ("ACMEDNS01CheckResult", "authoritativeObserved"): (
                "independent authoritative DNS query observed the expected TXT value",
                "does not by itself prove retained Agent intent observation",
            ),
            ("ACMEDNS01CheckResult", "failureCode"): (
                "ACME_DNS01_INTENT_NOT_OBSERVED",
                "authoritative TXT was observed but retained Agent intent proof was absent",
            ),
            ("ACMEDNS01CheckEvidence", "retainedAgentIntentObserved"): (
                "True only when a matching retained Agent-published intent observation proof was recorded",
                "Authoritative DNS query observation alone does not set this field",
            ),
        }
        hexshield_candidate.require_openapi_property_description_fragments(
            "services/manager-api/openapi/openapi.yaml",
            description_fragments,
        )
        lines = ["openapi: 3.1.0", "components:", "  schemas:"]
        for name, values in components.items():
            lines.extend([f"    {name}:", "      type: string", "      enum:"])
            lines.extend(f"        - {value}" for value in sorted(values))
        for component in (
            "ACMEDNS01RecordResult",
            "ACMEDNS01StatusResult",
            "ACMEDNS01CleanupStaleResult",
            "ACMEDNS01CheckResult",
            "ACMEDNS01MutationEvidence",
            "ACMEDNS01CheckEvidence",
        ):
            lines.extend([f"    {component}:", "      type: object", "      properties:"])
            for (ref_component, field), ref in refs.items():
                if ref_component != component:
                    continue
                lines.extend([f"        {field}:", f"          $ref: \"{ref}\""])
            if component == "ACMEDNS01StatusResult":
                lines.extend(
                    [
                        "        agentAcknowledged:",
                        "          type: boolean",
                        "          description: retained Agent acknowledgement proof, positive desired generation, valid delivery identity. Agent ACK is not DNS convergence.",
                        "        desiredGeneration:",
                        "          type: integer",
                        "          description: Ambiguous status responses blank delivery proof markers; retained desired Agent delivery proof is non-ambiguous.",
                        "        cleanupGeneration:",
                        "          type: integer",
                        "          description: Ambiguous status responses blank delivery proof markers; retained cleanup Agent delivery proof is non-ambiguous.",
                        "        deliveryId:",
                        "          type: string",
                        "          description: Ambiguous status responses blank delivery proof markers; retained Agent delivery identity proof is non-ambiguous.",
                        "        authoritativeObserved:",
                        "          type: boolean",
                        "          description: retained Agent publication proof plus observedAt independent authoritative observation.",
                        "        cleanupObserved:",
                        "          type: boolean",
                        "          description: full cleanup absence proof chain, distinct from challenge TXT present-observation proof.",
                        "        retryable:",
                        "          type: boolean",
                        "          description: non-ambiguous proof chains; failed, expired, ambiguous, and unknown states.",
                        "        failureCode:",
                        "          $ref: \"#/components/schemas/ACMEDNS01FailureCode\"",
                        "          description: Ambiguous status responses blank stale failure markers; retained terminal failure proof is non-ambiguous.",
                        "        failureReason:",
                        "          type: string",
                        "          description: Ambiguous status responses blank stale failure markers; retained terminal failure proof is non-ambiguous.",
                    ]
                )
            if component == "ACMEDNS01CheckResult":
                lines.extend(
                    [
                        "        propagated:",
                        "          type: boolean",
                        "          description: independent authoritative DNS query and retained Agent-published intent observation proof.",
                        "        authoritativeObserved:",
                        "          type: boolean",
                        "          description: independent authoritative DNS query observed the expected TXT value but does not by itself prove retained Agent intent observation.",
                        "        failureCode:",
                        "          $ref: \"#/components/schemas/ACMEDNS01FailureCode\"",
                        "          description: ACME_DNS01_INTENT_NOT_OBSERVED means authoritative TXT was observed but retained Agent intent proof was absent.",
                    ]
                )
            if component == "ACMEDNS01CheckEvidence":
                lines.extend(
                    [
                        "        retainedAgentIntentObserved:",
                        "          type: boolean",
                        "          description: True only when a matching retained Agent-published intent observation proof was recorded. Authoritative DNS query observation alone does not set this field.",
                    ]
                )
            if component == "ACMEDNS01MutationEvidence":
                lines.extend(
                    [
                        "        cleanupAbsenceObserved:",
                        "          type: boolean",
                        "          description: True only when this result carries cleanup absence proof. Use this field to distinguish cleanup absence from challenge TXT observation.",
                        "        providerAbsenceObserved:",
                        "          type: boolean",
                        "          description: True only when this result carries provider proof that the exact cleanup value is absent. Use this field to distinguish cleanup absence from ordinary provider readback.",
                    ]
                )
        openapi_fd, openapi_name = tempfile.mkstemp(suffix=".yaml")
        os.close(openapi_fd)
        openapi_path = Path(openapi_name)
        self.addCleanup(openapi_path.unlink, missing_ok=True)
        openapi = "\n".join(lines) + "\n"
        openapi_path.write_text(openapi, encoding="utf-8")

        hexshield_candidate.require_openapi_component_enums(str(openapi_path), components)
        hexshield_candidate.require_openapi_property_refs(str(openapi_path), refs)
        hexshield_candidate.require_openapi_property_description_fragments(
            str(openapi_path),
            description_fragments,
        )

        openapi_path.write_text(
            openapi.replace(
                '        providerStatus:\n          $ref: "#/components/schemas/ACMEDNS01RecordProviderStatus"',
                "        providerStatus: { type: string }",
                1,
            ),
            encoding="utf-8",
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_property_refs(str(openapi_path), refs)

        expanded = openapi.replace("        - synced\n", "        - synced\n        - provider_readback_only\n", 1)
        openapi_path.write_text(expanded, encoding="utf-8")
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_component_enums(str(openapi_path), components)

        weakened_description = openapi.replace("retained Agent publication proof plus observedAt", "lifecycle state")
        openapi_path.write_text(weakened_description, encoding="utf-8")
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_property_description_fragments(
                str(openapi_path),
                description_fragments,
            )

    def test_manager_agent_heartbeat_openapi_pins_security_posture_metadata_contract(self) -> None:
        path = "services/manager-api/openapi/openapi.yaml"
        spec = (ROOT / path).read_text(encoding="utf-8")
        route = spec.split("  /api/v1/agent/heartbeat:\n", 1)[1].split(
            "  /api/v1/agent/preflight:\n", 1
        )[0]
        self.assertIn('schema: { $ref: "#/components/schemas/AgentHeartbeatRequest" }', route)
        self.assertIn('"400": { $ref: "#/components/responses/EnvelopeResponse" }', route)
        self.assertIn('"401": { $ref: "#/components/responses/EnvelopeResponse" }', route)

        hexshield_candidate.require_openapi_closed_objects(
            path,
            {
                "AgentHeartbeatRequest",
                "AgentHeartbeatSecurityPostureMetadata",
                "AgentHeartbeatServiceHealth",
            },
        )
        hexshield_candidate.require_openapi_component_enums(
            path,
            {
                "AgentHeartbeatSignatureStatus": {"verified", "failed", "not_required", "skipped"},
                "AgentHeartbeatHealthGateStatus": {
                    "passed",
                    "failed",
                    "disabled",
                    "skipped",
                    "skipped_dry_run",
                    "blocked",
                },
                "AgentHeartbeatServiceReloadStatus": {
                    "succeeded",
                    "failed",
                    "skipped",
                    "not_run",
                    "blocked",
                    "recovered",
                },
                "AgentHeartbeatRollbackStatus": {
                    "succeeded",
                    "failed",
                    "skipped",
                    "blocked",
                    "recovered",
                },
                "AgentHeartbeatServiceHealthStatus": {
                    "healthy",
                    "warning",
                    "failed",
                    "skipped",
                    "not_reloaded",
                },
            },
        )
        hexshield_candidate.require_openapi_property_refs(
            path,
            {
                ("AgentHeartbeatRequest", "signatureStatus"): "#/components/schemas/AgentHeartbeatSignatureStatus",
                ("AgentHeartbeatRequest", "healthGateStatus"): "#/components/schemas/AgentHeartbeatHealthGateStatus",
                ("AgentHeartbeatRequest", "serviceReloadStatus"): "#/components/schemas/AgentHeartbeatServiceReloadStatus",
                ("AgentHeartbeatRequest", "rollbackStatus"): "#/components/schemas/AgentHeartbeatRollbackStatus",
                ("AgentHeartbeatRequest", "metadata"): "#/components/schemas/AgentHeartbeatSecurityPostureMetadata",
                ("AgentHeartbeatServiceHealth", "status"): "#/components/schemas/AgentHeartbeatServiceHealthStatus",
            },
        )
        metadata = spec.split("    AgentHeartbeatSecurityPostureMetadata:\n", 1)[1].split(
            "    AgentHeartbeatServiceHealth:\n", 1
        )[0]
        for field in (
            "dnsProbesEnabled",
            "validationEnabled",
            "requireMTLS",
            "allowInsecureHTTP",
            "verifyDesiredStateSignature",
            "desiredStateExpiryEnforced",
            "requireZoneDeliveryFences",
            "zoneWriterEnabled",
            "nodeCredentialRotationEnabled",
            "certificateRenewalEnabled",
            "certificateKeyRotationEnabled",
            "nodeCredentialFileConfigured",
            "desiredStateSigningPublicKeyConfigured",
        ):
            self.assertIn(f"{field}: {{ type: boolean }}", metadata)
        self.assertNotIn("nodeCredential:", metadata)
        self.assertNotIn("additionalProperties: true", metadata)

        openapi_fd, openapi_name = tempfile.mkstemp(suffix=".yaml")
        os.close(openapi_fd)
        openapi_path = Path(openapi_name)
        self.addCleanup(openapi_path.unlink, missing_ok=True)
        openapi_path.write_text(
            spec.replace(
                "    AgentHeartbeatSecurityPostureMetadata:\n      type: object\n      additionalProperties: false",
                "    AgentHeartbeatSecurityPostureMetadata:\n      type: object\n      additionalProperties: true",
                1,
            ),
            encoding="utf-8",
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_closed_objects(
                str(openapi_path), {"AgentHeartbeatSecurityPostureMetadata"}
            )

    def test_application_record_result_contracts_require_closed_refs(self) -> None:
        schema = {
            "$defs": {
                "recordSet": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {"name": {"type": "string"}},
                },
                "observedState": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {"rrsetDigest": {"type": "string"}},
                },
            },
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "desiredRecordSet": {"$ref": "#/$defs/recordSet"},
                "observedState": {"$ref": "#/$defs/observedState"},
            },
        }
        schema_fd, schema_name = tempfile.mkstemp(suffix=".json")
        os.close(schema_fd)
        schema_path = Path(schema_name)
        self.addCleanup(schema_path.unlink, missing_ok=True)
        schema_path.write_text(json.dumps(schema), encoding="utf-8")
        hexshield_candidate.require_schema_closed_objects(
            str(schema_path),
            {"$root", "recordSet", "observedState"},
            "application-record result schema",
        )
        hexshield_candidate.require_schema_property_refs(
            str(schema_path),
            {
                ("$root", "desiredRecordSet"): "#/$defs/recordSet",
                ("$root", "observedState"): "#/$defs/observedState",
            },
            "application-record result schema",
        )

        open_schema = deepcopy(schema)
        del open_schema["additionalProperties"]
        open_schema["$defs"]["observedState"].pop("additionalProperties")
        open_schema["properties"]["observedState"] = {"type": "object"}
        schema_path.write_text(json.dumps(open_schema), encoding="utf-8")
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_schema_closed_objects(
                str(schema_path),
                {"$root", "recordSet", "observedState"},
                "application-record result schema",
            )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_schema_property_refs(
                str(schema_path),
                {("$root", "observedState"): "#/$defs/observedState"},
                "application-record result schema",
            )

        openapi = """
openapi: 3.1.0
paths:
  /api/v1/integrations/hexshield/capabilities:
    get:
      responses:
        "200": { $ref: "#/components/responses/HexShieldCapabilitiesResponse" }
  /api/v1/integrations/hexshield/application-records/{changeId}/desired-state:
    get:
      responses:
        "200": { $ref: "#/components/responses/HexShieldDesiredStateEnvelopeResponse" }
  /api/v1/integrations/hexshield/application-records/{changeId}/authoritative-verification:
    get:
      responses:
        "200": { $ref: "#/components/responses/HexShieldAuthoritativeVerificationResponse" }
components:
  responses:
    HexShieldCapabilitiesResponse:
      description: capabilities
    HexShieldDesiredStateEnvelopeResponse:
      description: desired
    HexShieldAuthoritativeVerificationResponse:
      description: authoritative
  schemas:
    HexShieldApplicationRecordResult:
      type: object
      additionalProperties: false
      properties:
        desiredRecordSet:
          $ref: "#/components/schemas/HexShieldApplicationRecordSet"
        observedState:
          $ref: "#/components/schemas/HexShieldApplicationObservedState"
    HexShieldApplicationRecordSet:
      type: object
      additionalProperties: false
      properties: {}
    HexShieldApplicationObservedState:
      type: object
      additionalProperties: false
      properties: {}
""".lstrip()
        openapi_fd, openapi_name = tempfile.mkstemp(suffix=".yaml")
        os.close(openapi_fd)
        openapi_path = Path(openapi_name)
        self.addCleanup(openapi_path.unlink, missing_ok=True)
        openapi_path.write_text(openapi, encoding="utf-8")
        hexshield_candidate.require_openapi_closed_objects(
            str(openapi_path),
            {
                "HexShieldApplicationRecordResult",
                "HexShieldApplicationRecordSet",
                "HexShieldApplicationObservedState",
            },
        )
        hexshield_candidate.require_openapi_property_refs(
            str(openapi_path),
            {
                ("HexShieldApplicationRecordResult", "desiredRecordSet"): "#/components/schemas/HexShieldApplicationRecordSet",
                ("HexShieldApplicationRecordResult", "observedState"): "#/components/schemas/HexShieldApplicationObservedState",
            },
        )

        openapi_path.write_text(
            openapi.replace("      additionalProperties: false\n      properties:", "      properties:", 1).replace(
                '          $ref: "#/components/schemas/HexShieldApplicationObservedState"',
                "          type: object",
                1,
            ),
            encoding="utf-8",
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_closed_objects(
                str(openapi_path),
                {"HexShieldApplicationRecordResult"},
            )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_property_refs(
                str(openapi_path),
                {("HexShieldApplicationRecordResult", "observedState"): "#/components/schemas/HexShieldApplicationObservedState"},
            )

    def test_application_record_result_contracts_pin_lifecycle_statuses(self) -> None:
        schema = {
            "$defs": {
                "approvalState": {
                    "type": "string",
                    "enum": sorted(hexshield_candidate.HEXSHIELD_APPLICATION_APPROVAL_STATES),
                },
                "deliveryStatus": {
                    "type": "string",
                    "enum": sorted(hexshield_candidate.HEXSHIELD_APPLICATION_DELIVERY_STATUSES),
                },
                "agentStatus": {
                    "type": "string",
                    "enum": sorted(hexshield_candidate.HEXSHIELD_APPLICATION_AGENT_STATUSES),
                },
                "appliedStatus": {
                    "type": "string",
                    "enum": sorted(hexshield_candidate.HEXSHIELD_APPLICATION_APPLIED_STATUSES),
                },
                "authoritativeVerification": {
                    "type": "string",
                    "enum": sorted(hexshield_candidate.HEXSHIELD_AUTHORITATIVE_VERIFICATION_STATUSES),
                },
                "convergenceState": {
                    "type": "string",
                    "enum": sorted(hexshield_candidate.HEXSHIELD_CONVERGENCE_STATES),
                },
                "driftState": {
                    "type": "string",
                    "enum": sorted(hexshield_candidate.HEXSHIELD_DRIFT_STATES),
                },
                "observedState": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "convergenceState": {"$ref": "#/$defs/convergenceState"},
                        "driftState": {"$ref": "#/$defs/driftState"},
                    },
                },
            },
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "approvalState": {"$ref": "#/$defs/approvalState"},
                "deliveryStatus": {"$ref": "#/$defs/deliveryStatus"},
                "agentStatus": {"$ref": "#/$defs/agentStatus"},
                "appliedStatus": {"$ref": "#/$defs/appliedStatus"},
                "authoritativeVerification": {"$ref": "#/$defs/authoritativeVerification"},
                "convergenceState": {"$ref": "#/$defs/convergenceState"},
                "driftResult": {"$ref": "#/$defs/driftState"},
            },
        }
        schema_fd, schema_name = tempfile.mkstemp(suffix=".json")
        os.close(schema_fd)
        schema_path = Path(schema_name)
        self.addCleanup(schema_path.unlink, missing_ok=True)
        schema_path.write_text(json.dumps(schema), encoding="utf-8")
        expected_enums = {
            "approvalState": hexshield_candidate.HEXSHIELD_APPLICATION_APPROVAL_STATES,
            "deliveryStatus": hexshield_candidate.HEXSHIELD_APPLICATION_DELIVERY_STATUSES,
            "agentStatus": hexshield_candidate.HEXSHIELD_APPLICATION_AGENT_STATUSES,
            "appliedStatus": hexshield_candidate.HEXSHIELD_APPLICATION_APPLIED_STATUSES,
            "authoritativeVerification": hexshield_candidate.HEXSHIELD_AUTHORITATIVE_VERIFICATION_STATUSES,
            "convergenceState": hexshield_candidate.HEXSHIELD_CONVERGENCE_STATES,
            "driftState": hexshield_candidate.HEXSHIELD_DRIFT_STATES,
        }
        expected_refs = {
            ("$root", "approvalState"): "#/$defs/approvalState",
            ("$root", "deliveryStatus"): "#/$defs/deliveryStatus",
            ("$root", "agentStatus"): "#/$defs/agentStatus",
            ("$root", "appliedStatus"): "#/$defs/appliedStatus",
            ("$root", "authoritativeVerification"): "#/$defs/authoritativeVerification",
            ("$root", "convergenceState"): "#/$defs/convergenceState",
            ("$root", "driftResult"): "#/$defs/driftState",
        }
        hexshield_candidate.require_schema_definition_enums(
            str(schema_path), expected_enums, "application-record result schema"
        )
        hexshield_candidate.require_schema_property_refs(
            str(schema_path), expected_refs, "application-record result schema"
        )

        loose_schema = deepcopy(schema)
        loose_schema["properties"]["agentStatus"] = {"type": "string"}
        schema_path.write_text(json.dumps(loose_schema), encoding="utf-8")
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_schema_property_refs(
                str(schema_path), expected_refs, "application-record result schema"
            )

        expanded_schema = deepcopy(schema)
        expanded_schema["$defs"]["appliedStatus"]["enum"].append("agent_acknowledged")
        schema_path.write_text(json.dumps(expanded_schema), encoding="utf-8")
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_schema_definition_enums(
                str(schema_path), expected_enums, "application-record result schema"
            )

        openapi = """
openapi: 3.1.0
components:
  schemas:
    HexShieldApplicationApprovalState:
      type: string
      enum:
        - preapproved_by_policy
    HexShieldApplicationDeliveryStatus:
      type: string
      enum:
        - desired_state_recorded
    HexShieldApplicationAgentStatus:
      type: string
      enum:
        - agent_state_not_proven_by_observer
        - pending_agent_delivery
    HexShieldApplicationAppliedStatus:
      type: string
      enum:
        - independently_observed
        - not_applied
    HexShieldAuthoritativeVerificationStatus:
      type: string
      enum:
        - mismatch
        - not_observed
        - observed
    HexShieldConvergenceState:
      type: string
      enum:
        - CONVERGED
        - MATCHED
        - RRSET_ABSENT
        - RRSET_CONVERGED
        - RRSET_CONVERGED_SERIAL_DIVERGED
        - RRSET_DIVERGED
        - RRSET_OBSERVED_NO_EXPECTATION
        - RRSET_OBSERVATION_INCOMPLETE
        - converged
        - matched
        - not_observed
    HexShieldDriftState:
      type: string
      enum:
        - NO_DRIFT
        - NONE
        - RRSET_DRIFT
        - SOA_SERIAL_DIVERGED
        - SOA_SERIAL_UNKNOWN
        - in_sync
        - no_drift
        - unknown
    HexShieldObservationSource:
      type: string
      enum:
        - independent-authoritative-observer
    HexShieldDNSDistVIPResult:
      type: string
      enum:
        - DNSDIST_VIP_OK
        - MATCH
        - MATCHED
        - MATCHED_RRSET_SERIAL_DIVERGED
    HexShieldSecondaryTransferState:
      type: string
      enum:
        - CONVERGED
        - SECONDARIES_CONVERGED
    HexShieldApplicationRecordFailureCode:
      type: string
      enum:
        - HEXSHIELD_APP_RECORD_OBSERVED_INCOMPLETE
    HexShieldApplicationRecordResult:
      type: object
      additionalProperties: false
      required: [requestId, changeId, contractVersion, zoneId, zone, approvalState, desiredGeneration, desiredDigest, deliveryStatus, agentStatus, appliedStatus, authoritativeVerification, convergenceState, driftResult, retryable, auditEvidenceReference, createdAt, updatedAt, links]
      properties:
        approvalState:
          $ref: "#/components/schemas/HexShieldApplicationApprovalState"
        deliveryStatus:
          $ref: "#/components/schemas/HexShieldApplicationDeliveryStatus"
        agentStatus:
          $ref: "#/components/schemas/HexShieldApplicationAgentStatus"
        appliedStatus:
          $ref: "#/components/schemas/HexShieldApplicationAppliedStatus"
        authoritativeVerification:
          $ref: "#/components/schemas/HexShieldAuthoritativeVerificationStatus"
        convergenceState:
          $ref: "#/components/schemas/HexShieldConvergenceState"
        driftResult:
          $ref: "#/components/schemas/HexShieldDriftState"
        failureCode:
          $ref: "#/components/schemas/HexShieldApplicationRecordFailureCode"
    HexShieldApplicationObservedState:
      type: object
      additionalProperties: false
      properties:
        observationSource:
          $ref: "#/components/schemas/HexShieldObservationSource"
    HexShieldIndependentObserverEvidence:
      type: object
      additionalProperties: false
      properties:
        dnsdistVipResult:
          $ref: "#/components/schemas/HexShieldDNSDistVIPResult"
        observationSource:
          $ref: "#/components/schemas/HexShieldObservationSource"
        secondaryTransferState:
          $ref: "#/components/schemas/HexShieldSecondaryTransferState"
""".lstrip()
        openapi_fd, openapi_name = tempfile.mkstemp(suffix=".yaml")
        os.close(openapi_fd)
        openapi_path = Path(openapi_name)
        self.addCleanup(openapi_path.unlink, missing_ok=True)
        openapi_path.write_text(openapi, encoding="utf-8")
        expected_components = {
            "HexShieldApplicationApprovalState": hexshield_candidate.HEXSHIELD_APPLICATION_APPROVAL_STATES,
            "HexShieldApplicationDeliveryStatus": hexshield_candidate.HEXSHIELD_APPLICATION_DELIVERY_STATUSES,
            "HexShieldApplicationAgentStatus": hexshield_candidate.HEXSHIELD_APPLICATION_AGENT_STATUSES,
            "HexShieldApplicationAppliedStatus": hexshield_candidate.HEXSHIELD_APPLICATION_APPLIED_STATUSES,
            "HexShieldAuthoritativeVerificationStatus": hexshield_candidate.HEXSHIELD_AUTHORITATIVE_VERIFICATION_STATUSES,
            "HexShieldConvergenceState": hexshield_candidate.HEXSHIELD_CONVERGENCE_STATES,
            "HexShieldDriftState": hexshield_candidate.HEXSHIELD_DRIFT_STATES,
            "HexShieldObservationSource": hexshield_candidate.HEXSHIELD_OBSERVATION_SOURCES,
            "HexShieldDNSDistVIPResult": hexshield_candidate.HEXSHIELD_DNSDIST_VIP_RESULTS,
            "HexShieldSecondaryTransferState": hexshield_candidate.HEXSHIELD_SECONDARY_TRANSFER_STATES,
        }
        expected_openapi_refs = {
            ("HexShieldApplicationRecordResult", "approvalState"): "#/components/schemas/HexShieldApplicationApprovalState",
            ("HexShieldApplicationRecordResult", "deliveryStatus"): "#/components/schemas/HexShieldApplicationDeliveryStatus",
            ("HexShieldApplicationRecordResult", "agentStatus"): "#/components/schemas/HexShieldApplicationAgentStatus",
            ("HexShieldApplicationRecordResult", "appliedStatus"): "#/components/schemas/HexShieldApplicationAppliedStatus",
            (
                "HexShieldApplicationRecordResult",
                "authoritativeVerification",
            ): "#/components/schemas/HexShieldAuthoritativeVerificationStatus",
            ("HexShieldApplicationRecordResult", "convergenceState"): "#/components/schemas/HexShieldConvergenceState",
            ("HexShieldApplicationRecordResult", "driftResult"): "#/components/schemas/HexShieldDriftState",
            ("HexShieldApplicationRecordResult", "failureCode"): "#/components/schemas/HexShieldApplicationRecordFailureCode",
            ("HexShieldApplicationObservedState", "observationSource"): "#/components/schemas/HexShieldObservationSource",
            ("HexShieldIndependentObserverEvidence", "dnsdistVipResult"): "#/components/schemas/HexShieldDNSDistVIPResult",
            ("HexShieldIndependentObserverEvidence", "observationSource"): "#/components/schemas/HexShieldObservationSource",
            ("HexShieldIndependentObserverEvidence", "secondaryTransferState"): "#/components/schemas/HexShieldSecondaryTransferState",
        }
        expected_result_required_fields = {
            "requestId",
            "changeId",
            "contractVersion",
            "zoneId",
            "zone",
            "approvalState",
            "desiredGeneration",
            "desiredDigest",
            "deliveryStatus",
            "agentStatus",
            "appliedStatus",
            "authoritativeVerification",
            "convergenceState",
            "driftResult",
            "retryable",
            "auditEvidenceReference",
            "createdAt",
            "updatedAt",
            "links",
        }
        hexshield_candidate.require_openapi_component_enums(str(openapi_path), expected_components)
        hexshield_candidate.require_openapi_property_refs(str(openapi_path), expected_openapi_refs)
        hexshield_candidate.require_openapi_required_fields(
            str(openapi_path),
            {"HexShieldApplicationRecordResult": expected_result_required_fields},
        )

        openapi_path.write_text(
            openapi.replace(
                '        agentStatus:\n          $ref: "#/components/schemas/HexShieldApplicationAgentStatus"',
                "        agentStatus: { type: string }",
                1,
            ),
            encoding="utf-8",
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_property_refs(str(openapi_path), expected_openapi_refs)

        openapi_path.write_text(openapi.replace(", updatedAt", "", 1), encoding="utf-8")
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_required_fields(
                str(openapi_path),
                {"HexShieldApplicationRecordResult": expected_result_required_fields},
            )

    def test_hexshield_openapi_response_contracts_require_closed_refs(self) -> None:
        openapi = """
openapi: 3.1.0
paths:
  /api/v1/integrations/acme-dns01/capabilities:
    get:
      responses:
        "200": { $ref: "#/components/responses/ACMEDNS01CapabilitiesResponse" }
  /api/v1/integrations/acme-dns01/present:
    post:
      responses:
        "200": { $ref: "#/components/responses/ACMEDNS01RecordEnvelopeResponse" }
        "201": { $ref: "#/components/responses/ACMEDNS01RecordEnvelopeResponse" }
        "202": { $ref: "#/components/responses/ACMEDNS01RecordEnvelopeResponse" }
  /api/v1/integrations/acme-dns01/status/{intentId}:
    get:
      responses:
        "200": { $ref: "#/components/responses/ACMEDNS01StatusResponse" }
  /api/v1/integrations/acme-dns01/cleanup:
    post:
      responses:
        "200": { $ref: "#/components/responses/ACMEDNS01RecordEnvelopeResponse" }
  /api/v1/integrations/acme-dns01/check:
    post:
      responses:
        "200": { $ref: "#/components/responses/ACMEDNS01CheckResponse" }
  /api/v1/integrations/acme-dns01/cleanup-stale:
    post:
      responses:
        "200": { $ref: "#/components/responses/ACMEDNS01CleanupStaleResponse" }
        "202": { $ref: "#/components/responses/ACMEDNS01CleanupStaleResponse" }
  /api/v1/integrations/hexshield/capabilities:
    get:
      responses:
        "200": { $ref: "#/components/responses/HexShieldCapabilitiesResponse" }
  /api/v1/integrations/hexshield/application-records/{changeId}/desired-state:
    get:
      responses:
        "200": { $ref: "#/components/responses/HexShieldDesiredStateEnvelopeResponse" }
  /api/v1/integrations/hexshield/application-records/{changeId}/authoritative-verification:
    get:
      responses:
        "200": { $ref: "#/components/responses/HexShieldAuthoritativeVerificationResponse" }
components:
  responses:
    ACMEDNS01CapabilitiesResponse:
      description: acme dns01 capabilities
    ACMEDNS01RecordEnvelopeResponse:
      description: acme dns01 mutation
    ACMEDNS01StatusResponse:
      description: acme dns01 status
    ACMEDNS01CheckResponse:
      description: acme dns01 check
    ACMEDNS01CleanupStaleResponse:
      description: acme dns01 cleanup stale
    HexShieldCapabilitiesResponse:
      description: capabilities
    HexShieldDesiredStateEnvelopeResponse:
      description: desired
    HexShieldAuthoritativeVerificationResponse:
      description: authoritative
  schemas:
    HexShieldCapabilities:
      type: object
      additionalProperties: false
      properties:
        applicationRecord:
          $ref: "#/components/schemas/HexShieldCapabilitiesApplicationRecord"
        dns01:
          $ref: "#/components/schemas/HexShieldCapabilitiesDNS01"
        authorization:
          $ref: "#/components/schemas/HexShieldCapabilitiesAuthorization"
        truthModel:
          $ref: "#/components/schemas/HexShieldCapabilitiesTruthModel"
    HexShieldCapabilitiesApplicationRecord:
      type: object
      additionalProperties: false
      properties:
        ttl:
          $ref: "#/components/schemas/HexShieldCapabilitiesTTL"
    HexShieldCapabilitiesTTL:
      type: object
      additionalProperties: false
      properties: {}
    HexShieldCapabilitiesDNS01:
      type: object
      additionalProperties: false
      properties:
        routes:
          $ref: "#/components/schemas/HexShieldCapabilitiesDNS01Routes"
        truthModel:
          $ref: "#/components/schemas/HexShieldCapabilitiesDNS01TruthModel"
    HexShieldCapabilitiesDNS01Routes:
      type: object
      additionalProperties: false
      properties: {}
    HexShieldCapabilitiesDNS01TruthModel:
      type: object
      additionalProperties: false
      properties: {}
    HexShieldCapabilitiesAuthorization:
      type: object
      additionalProperties: false
      properties: {}
    HexShieldCapabilitiesTruthModel:
      type: object
      additionalProperties: false
      properties: {}
    HexShieldDesiredStateResponse:
      type: object
      additionalProperties: false
      properties:
        zoneDesiredState:
          $ref: "#/components/schemas/HexShieldZoneDesiredState"
        applicationRecord:
          $ref: "#/components/schemas/HexShieldApplicationRecordSet"
    HexShieldZoneDesiredState:
      type: object
      additionalProperties: false
      properties: {}
    HexShieldApplicationRecordSet:
      type: object
      additionalProperties: false
      properties: {}
    HexShieldAuthoritativeVerification:
      type: object
      additionalProperties: false
      properties:
        independentObserverEvidence:
          $ref: "#/components/schemas/HexShieldIndependentObserverEvidence"
    HexShieldIndependentObserverEvidence:
      type: object
      additionalProperties: false
      properties: {}
""".lstrip()
        openapi_fd, openapi_name = tempfile.mkstemp(suffix=".yaml")
        os.close(openapi_fd)
        openapi_path = Path(openapi_name)
        self.addCleanup(openapi_path.unlink, missing_ok=True)
        openapi_path.write_text(openapi, encoding="utf-8")

        closed_components = {
            "HexShieldCapabilities",
            "HexShieldCapabilitiesApplicationRecord",
            "HexShieldCapabilitiesAuthorization",
            "HexShieldCapabilitiesDNS01",
            "HexShieldCapabilitiesDNS01Routes",
            "HexShieldCapabilitiesDNS01TruthModel",
            "HexShieldCapabilitiesTTL",
            "HexShieldCapabilitiesTruthModel",
            "HexShieldDesiredStateResponse",
            "HexShieldZoneDesiredState",
            "HexShieldApplicationRecordSet",
            "HexShieldAuthoritativeVerification",
            "HexShieldIndependentObserverEvidence",
        }
        expected_refs = {
            ("HexShieldCapabilities", "applicationRecord"): "#/components/schemas/HexShieldCapabilitiesApplicationRecord",
            ("HexShieldCapabilities", "authorization"): "#/components/schemas/HexShieldCapabilitiesAuthorization",
            ("HexShieldCapabilities", "dns01"): "#/components/schemas/HexShieldCapabilitiesDNS01",
            ("HexShieldCapabilities", "truthModel"): "#/components/schemas/HexShieldCapabilitiesTruthModel",
            ("HexShieldCapabilitiesApplicationRecord", "ttl"): "#/components/schemas/HexShieldCapabilitiesTTL",
            ("HexShieldCapabilitiesDNS01", "routes"): "#/components/schemas/HexShieldCapabilitiesDNS01Routes",
            ("HexShieldCapabilitiesDNS01", "truthModel"): "#/components/schemas/HexShieldCapabilitiesDNS01TruthModel",
            ("HexShieldDesiredStateResponse", "zoneDesiredState"): "#/components/schemas/HexShieldZoneDesiredState",
            ("HexShieldDesiredStateResponse", "applicationRecord"): "#/components/schemas/HexShieldApplicationRecordSet",
            ("HexShieldAuthoritativeVerification", "independentObserverEvidence"): "#/components/schemas/HexShieldIndependentObserverEvidence",
        }
        expected_route_refs = {
            (
                "/api/v1/integrations/acme-dns01/capabilities",
                "get",
                "200",
            ): "#/components/responses/ACMEDNS01CapabilitiesResponse",
            (
                "/api/v1/integrations/acme-dns01/check",
                "post",
                "200",
            ): "#/components/responses/ACMEDNS01CheckResponse",
            (
                "/api/v1/integrations/acme-dns01/cleanup",
                "post",
                "200",
            ): "#/components/responses/ACMEDNS01RecordEnvelopeResponse",
            (
                "/api/v1/integrations/acme-dns01/cleanup-stale",
                "post",
                "200",
            ): "#/components/responses/ACMEDNS01CleanupStaleResponse",
            (
                "/api/v1/integrations/acme-dns01/cleanup-stale",
                "post",
                "202",
            ): "#/components/responses/ACMEDNS01CleanupStaleResponse",
            (
                "/api/v1/integrations/acme-dns01/present",
                "post",
                "200",
            ): "#/components/responses/ACMEDNS01RecordEnvelopeResponse",
            (
                "/api/v1/integrations/acme-dns01/present",
                "post",
                "201",
            ): "#/components/responses/ACMEDNS01RecordEnvelopeResponse",
            (
                "/api/v1/integrations/acme-dns01/present",
                "post",
                "202",
            ): "#/components/responses/ACMEDNS01RecordEnvelopeResponse",
            (
                "/api/v1/integrations/acme-dns01/status/{intentId}",
                "get",
                "200",
            ): "#/components/responses/ACMEDNS01StatusResponse",
            (
                "/api/v1/integrations/hexshield/capabilities",
                "get",
                "200",
            ): "#/components/responses/HexShieldCapabilitiesResponse",
            (
                "/api/v1/integrations/hexshield/application-records/{changeId}/desired-state",
                "get",
                "200",
            ): "#/components/responses/HexShieldDesiredStateEnvelopeResponse",
            (
                "/api/v1/integrations/hexshield/application-records/{changeId}/authoritative-verification",
                "get",
                "200",
            ): "#/components/responses/HexShieldAuthoritativeVerificationResponse",
        }
        hexshield_candidate.require_openapi_closed_objects(str(openapi_path), closed_components)
        hexshield_candidate.require_openapi_property_refs(str(openapi_path), expected_refs)
        hexshield_candidate.require_openapi_path_response_refs(str(openapi_path), expected_route_refs)

        openapi_path.write_text(
            openapi.replace("      additionalProperties: false\n      properties:", "      properties:", 1).replace(
                '          $ref: "#/components/schemas/HexShieldIndependentObserverEvidence"',
                "          type: object",
                1,
            ),
            encoding="utf-8",
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_closed_objects(str(openapi_path), {"HexShieldCapabilities"})
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_property_refs(
                str(openapi_path),
                {
                    (
                        "HexShieldAuthoritativeVerification",
                        "independentObserverEvidence",
                    ): "#/components/schemas/HexShieldIndependentObserverEvidence"
                },
            )
        openapi_path.write_text(
            openapi.replace(
                '"200": { $ref: "#/components/responses/HexShieldCapabilitiesResponse" }',
                '"200": { $ref: "#/components/responses/EnvelopeResponse" }',
                1,
            ),
            encoding="utf-8",
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_path_response_refs(str(openapi_path), expected_route_refs)
        openapi_path.write_text(
            openapi.replace(
                '"200": { $ref: "#/components/responses/ACMEDNS01CapabilitiesResponse" }',
                '"200": { $ref: "#/components/responses/EnvelopeResponse" }',
                1,
            ),
            encoding="utf-8",
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_path_response_refs(str(openapi_path), expected_route_refs)
        openapi_path.write_text(
            openapi.replace(
                '"200": { $ref: "#/components/responses/ACMEDNS01StatusResponse" }',
                '"200": { $ref: "#/components/responses/EnvelopeResponse" }',
                1,
            ),
            encoding="utf-8",
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_path_response_refs(str(openapi_path), expected_route_refs)
        openapi_path.write_text(
            openapi.replace(
                '"200": { $ref: "#/components/responses/HexShieldDesiredStateEnvelopeResponse" }',
                '"200": { $ref: "#/components/responses/EnvelopeResponse" }',
                1,
            ),
            encoding="utf-8",
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_path_response_refs(str(openapi_path), expected_route_refs)

    def test_acme_dns01_openapi_routes_require_request_body_refs(self) -> None:
        openapi = """
openapi: 3.1.0
paths:
  /api/v1/integrations/acme-dns01/present:
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema: { $ref: "#/components/schemas/ACMEDNS01PresentRequest" }
      responses:
        "200": { description: ok }
  /api/v1/integrations/acme-dns01/cleanup:
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema: { $ref: "#/components/schemas/ACMEDNS01CleanupRequest" }
      responses:
        "200": { description: ok }
  /api/v1/integrations/acme-dns01/check:
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema: { $ref: "#/components/schemas/ACMEDNS01CheckRequest" }
      responses:
        "200": { description: ok }
  /api/v1/integrations/acme-dns01/cleanup-stale:
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema: { $ref: "#/components/schemas/ACMEDNS01CleanupStaleRequest" }
      responses:
        "200": { description: ok }
""".lstrip()
        openapi_fd, openapi_name = tempfile.mkstemp(suffix=".yaml")
        os.close(openapi_fd)
        openapi_path = Path(openapi_name)
        self.addCleanup(openapi_path.unlink, missing_ok=True)
        openapi_path.write_text(openapi, encoding="utf-8")
        expected_request_refs = {
            (
                "/api/v1/integrations/acme-dns01/check",
                "post",
            ): "#/components/schemas/ACMEDNS01CheckRequest",
            (
                "/api/v1/integrations/acme-dns01/cleanup",
                "post",
            ): "#/components/schemas/ACMEDNS01CleanupRequest",
            (
                "/api/v1/integrations/acme-dns01/cleanup-stale",
                "post",
            ): "#/components/schemas/ACMEDNS01CleanupStaleRequest",
            (
                "/api/v1/integrations/acme-dns01/present",
                "post",
            ): "#/components/schemas/ACMEDNS01PresentRequest",
        }
        hexshield_candidate.require_openapi_path_request_body_refs(str(openapi_path), expected_request_refs)

        openapi_path.write_text(
            openapi.replace(
                '            schema: { $ref: "#/components/schemas/ACMEDNS01PresentRequest" }',
                '            schema: { $ref: "#/components/schemas/EnvelopeRequest" }',
                1,
            ),
            encoding="utf-8",
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_path_request_body_refs(str(openapi_path), expected_request_refs)

    def test_hexshield_package_dns01_routes_require_refs(self) -> None:
        openapi = """
openapi: 3.1.0
paths:
  /api/v1/integrations/acme-dns01/present:
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema: { $ref: "#/components/schemas/DNS01PresentRequest" }
      responses:
        "200": { $ref: "#/components/responses/DNS01RecordResponse" }
        "202": { $ref: "#/components/responses/DNS01RecordResponse" }
  /api/v1/integrations/acme-dns01/status/{intentId}:
    get:
      responses:
        "200": { $ref: "#/components/responses/DNS01IntentStatusResponse" }
  /api/v1/integrations/acme-dns01/cleanup:
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema: { $ref: "#/components/schemas/DNS01CleanupRequest" }
      responses:
        "200": { $ref: "#/components/responses/DNS01RecordResponse" }
        "202": { $ref: "#/components/responses/DNS01RecordResponse" }
  /api/v1/integrations/acme-dns01/check:
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema: { $ref: "#/components/schemas/DNS01CheckRequest" }
      responses:
        "200": { $ref: "#/components/responses/DNS01CheckResponse" }
  /api/v1/integrations/acme-dns01/cleanup-stale:
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema: { $ref: "#/components/schemas/DNS01CleanupStaleRequest" }
      responses:
        "200": { $ref: "#/components/responses/DNS01CleanupStaleResponse" }
        "202": { $ref: "#/components/responses/DNS01CleanupStaleResponse" }
""".lstrip()
        openapi_fd, openapi_name = tempfile.mkstemp(suffix=".yaml")
        os.close(openapi_fd)
        openapi_path = Path(openapi_name)
        self.addCleanup(openapi_path.unlink, missing_ok=True)
        openapi_path.write_text(openapi, encoding="utf-8")
        expected_route_refs = {
            (
                "/api/v1/integrations/acme-dns01/check",
                "post",
                "200",
            ): "#/components/responses/DNS01CheckResponse",
            (
                "/api/v1/integrations/acme-dns01/cleanup",
                "post",
                "200",
            ): "#/components/responses/DNS01RecordResponse",
            (
                "/api/v1/integrations/acme-dns01/cleanup",
                "post",
                "202",
            ): "#/components/responses/DNS01RecordResponse",
            (
                "/api/v1/integrations/acme-dns01/cleanup-stale",
                "post",
                "200",
            ): "#/components/responses/DNS01CleanupStaleResponse",
            (
                "/api/v1/integrations/acme-dns01/cleanup-stale",
                "post",
                "202",
            ): "#/components/responses/DNS01CleanupStaleResponse",
            (
                "/api/v1/integrations/acme-dns01/present",
                "post",
                "200",
            ): "#/components/responses/DNS01RecordResponse",
            (
                "/api/v1/integrations/acme-dns01/present",
                "post",
                "202",
            ): "#/components/responses/DNS01RecordResponse",
            (
                "/api/v1/integrations/acme-dns01/status/{intentId}",
                "get",
                "200",
            ): "#/components/responses/DNS01IntentStatusResponse",
        }
        expected_request_refs = {
            (
                "/api/v1/integrations/acme-dns01/check",
                "post",
            ): "#/components/schemas/DNS01CheckRequest",
            (
                "/api/v1/integrations/acme-dns01/cleanup",
                "post",
            ): "#/components/schemas/DNS01CleanupRequest",
            (
                "/api/v1/integrations/acme-dns01/cleanup-stale",
                "post",
            ): "#/components/schemas/DNS01CleanupStaleRequest",
            (
                "/api/v1/integrations/acme-dns01/present",
                "post",
            ): "#/components/schemas/DNS01PresentRequest",
        }
        hexshield_candidate.require_openapi_path_response_refs(str(openapi_path), expected_route_refs)
        hexshield_candidate.require_openapi_path_request_body_refs(str(openapi_path), expected_request_refs)

        openapi_path.write_text(
            openapi.replace(
                '"200": { $ref: "#/components/responses/DNS01IntentStatusResponse" }',
                '"200": { $ref: "#/components/responses/EnvelopeResponse" }',
                1,
            ),
            encoding="utf-8",
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_path_response_refs(str(openapi_path), expected_route_refs)

        openapi_path.write_text(
            openapi.replace(
                '            schema: { $ref: "#/components/schemas/DNS01CleanupStaleRequest" }',
                '            schema: { $ref: "#/components/schemas/EnvelopeRequest" }',
                1,
            ),
            encoding="utf-8",
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_path_request_body_refs(str(openapi_path), expected_request_refs)

    def test_hexshield_package_mutating_routes_require_idempotency_parameter(self) -> None:
        openapi = """
openapi: 3.1.0
paths:
  /api/v1/integrations/hexshield/application-records:
    post:
      parameters:
        - $ref: "#/components/parameters/IdempotencyKey"
      responses:
        "202": { description: accepted }
  /api/v1/integrations/acme-dns01/present:
    post:
      parameters:
        - $ref: "#/components/parameters/IdempotencyKey"
      responses:
        "202": { description: accepted }
  /api/v1/integrations/acme-dns01/cleanup:
    post:
      parameters:
        - $ref: "#/components/parameters/IdempotencyKey"
      responses:
        "202": { description: accepted }
  /api/v1/integrations/acme-dns01/check:
    post:
      parameters:
        - $ref: "#/components/parameters/IdempotencyKey"
      responses:
        "200": { description: ok }
  /api/v1/integrations/acme-dns01/cleanup-stale:
    post:
      parameters:
        - $ref: "#/components/parameters/IdempotencyKey"
      responses:
        "202": { description: accepted }
""".lstrip()
        openapi_fd, openapi_name = tempfile.mkstemp(suffix=".yaml")
        os.close(openapi_fd)
        openapi_path = Path(openapi_name)
        self.addCleanup(openapi_path.unlink, missing_ok=True)
        openapi_path.write_text(openapi, encoding="utf-8")
        expected_parameter_refs = {
            (
                "/api/v1/integrations/acme-dns01/check",
                "post",
            ): {"#/components/parameters/IdempotencyKey"},
            (
                "/api/v1/integrations/acme-dns01/cleanup",
                "post",
            ): {"#/components/parameters/IdempotencyKey"},
            (
                "/api/v1/integrations/acme-dns01/cleanup-stale",
                "post",
            ): {"#/components/parameters/IdempotencyKey"},
            (
                "/api/v1/integrations/acme-dns01/present",
                "post",
            ): {"#/components/parameters/IdempotencyKey"},
            (
                "/api/v1/integrations/hexshield/application-records",
                "post",
            ): {"#/components/parameters/IdempotencyKey"},
        }
        hexshield_candidate.require_openapi_path_parameter_refs(str(openapi_path), expected_parameter_refs)

        openapi_path.write_text(
            openapi.replace(
                '        - $ref: "#/components/parameters/IdempotencyKey"',
                '        - $ref: "#/components/parameters/CorrelationId"',
                1,
            ),
            encoding="utf-8",
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_path_parameter_refs(str(openapi_path), expected_parameter_refs)

        openapi_path.write_text(
            openapi.replace(
                """  /api/v1/integrations/acme-dns01/cleanup-stale:
    post:
      parameters:
        - $ref: "#/components/parameters/IdempotencyKey"
      responses:""",
                """  /api/v1/integrations/acme-dns01/cleanup-stale:
    post:
      responses:""",
                1,
            ),
            encoding="utf-8",
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_path_parameter_refs(str(openapi_path), expected_parameter_refs)

    def test_hexshield_package_requires_global_bearer_auth(self) -> None:
        openapi = """
openapi: 3.1.0
info:
  title: HexDNS HexShield Integration Contract
security:
  - BearerAuth: []
paths: {}
components:
  securitySchemes:
    BearerAuth:
      type: http
      scheme: bearer
""".lstrip()
        openapi_fd, openapi_name = tempfile.mkstemp(suffix=".yaml")
        os.close(openapi_fd)
        openapi_path = Path(openapi_name)
        self.addCleanup(openapi_path.unlink, missing_ok=True)
        openapi_path.write_text(openapi, encoding="utf-8")
        hexshield_candidate.require_openapi_global_bearer_auth(str(openapi_path))

        openapi_path.write_text(
            openapi.replace(
                """security:
  - BearerAuth: []
""",
                "",
                1,
            ),
            encoding="utf-8",
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_global_bearer_auth(str(openapi_path))

        openapi_path.write_text(
            openapi.replace("      scheme: bearer", "      scheme: basic", 1),
            encoding="utf-8",
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_global_bearer_auth(str(openapi_path))

    def test_hexshield_capabilities_openapi_contracts_pin_vocabularies(self) -> None:
        components = {
            "HexShieldCapabilityOperation": hexshield_candidate.REQUIRED_CAPABILITIES,
            "HexShieldApplicationRecordType": hexshield_candidate.HEXSHIELD_APPLICATION_RECORD_TYPES,
            "HexShieldForbiddenRecordType": hexshield_candidate.HEXSHIELD_FORBIDDEN_RECORD_TYPES,
            "HexShieldDNS01Permission": hexshield_candidate.DNS01_PERMISSIONS,
            "HexShieldDNS01AcceptedIntentExclusion": hexshield_candidate.DNS01_ACCEPTED_INTENT_DOES_NOT_MEAN,
            "HexShieldDNS01SuccessRequirement": hexshield_candidate.DNS01_SUCCESS_REQUIRES,
            "HexShieldAuthorizationPermission": hexshield_candidate.HEXSHIELD_AUTHORIZATION_PERMISSIONS,
            "HexShieldAuthorizationScopePrefix": hexshield_candidate.HEXSHIELD_AUTHORIZATION_SCOPE_PREFIXES,
            "HexShieldAuthoritativeSuccessRequirement": hexshield_candidate.HEXSHIELD_AUTHORITATIVE_SUCCESS_REQUIRES,
            "HexShieldRequestAcceptedExclusion": hexshield_candidate.HEXSHIELD_REQUEST_ACCEPTED_DOES_NOT_MEAN,
        }
        array_refs = {
            ("HexShieldCapabilities", "operations"): "#/components/schemas/HexShieldCapabilityOperation",
            (
                "HexShieldCapabilitiesApplicationRecord",
                "allowedRecordTypes",
            ): "#/components/schemas/HexShieldApplicationRecordType",
            (
                "HexShieldCapabilitiesApplicationRecord",
                "forbiddenRecordTypes",
            ): "#/components/schemas/HexShieldForbiddenRecordType",
            ("HexShieldCapabilitiesDNS01", "permissions"): "#/components/schemas/HexShieldDNS01Permission",
            (
                "HexShieldCapabilitiesDNS01TruthModel",
                "acceptedIntentDoesNotMean",
            ): "#/components/schemas/HexShieldDNS01AcceptedIntentExclusion",
            (
                "HexShieldCapabilitiesDNS01TruthModel",
                "dns01SuccessRequires",
            ): "#/components/schemas/HexShieldDNS01SuccessRequirement",
            (
                "HexShieldCapabilitiesAuthorization",
                "permissions",
            ): "#/components/schemas/HexShieldAuthorizationPermission",
            (
                "HexShieldCapabilitiesAuthorization",
                "scopePrefixes",
            ): "#/components/schemas/HexShieldAuthorizationScopePrefix",
            (
                "HexShieldCapabilitiesTruthModel",
                "authoritativeSuccessRequires",
            ): "#/components/schemas/HexShieldAuthoritativeSuccessRequirement",
            (
                "HexShieldCapabilitiesTruthModel",
                "requestAcceptedDoesNotMean",
            ): "#/components/schemas/HexShieldRequestAcceptedExclusion",
        }
        lines = ["openapi: 3.1.0", "components:", "  schemas:"]
        for name, values in components.items():
            lines.extend([f"    {name}:", "      type: string", "      enum:"])
            lines.extend(f"        - {value}" for value in sorted(values))
        for component in (
            "HexShieldCapabilities",
            "HexShieldCapabilitiesApplicationRecord",
            "HexShieldCapabilitiesDNS01",
            "HexShieldCapabilitiesDNS01TruthModel",
            "HexShieldCapabilitiesAuthorization",
            "HexShieldCapabilitiesTruthModel",
        ):
            lines.extend([f"    {component}:", "      type: object", "      properties:"])
            for (ref_component, field), ref in array_refs.items():
                if ref_component == component:
                    lines.extend(
                        [
                            f"        {field}:",
                            "          type: array",
                            "          items:",
                            f"            $ref: \"{ref}\"",
                        ]
                    )
        openapi_fd, openapi_name = tempfile.mkstemp(suffix=".yaml")
        os.close(openapi_fd)
        openapi_path = Path(openapi_name)
        self.addCleanup(openapi_path.unlink, missing_ok=True)
        openapi = "\n".join(lines) + "\n"
        openapi_path.write_text(openapi, encoding="utf-8")

        hexshield_candidate.require_openapi_component_enums(str(openapi_path), components)
        hexshield_candidate.require_openapi_array_item_refs(str(openapi_path), array_refs)

        openapi_path.write_text(
            openapi.replace(
                '        permissions:\n          type: array\n          items:\n            $ref: "#/components/schemas/HexShieldDNS01Permission"',
                "        permissions:\n          type: array\n          items:\n            type: string",
                1,
            ),
            encoding="utf-8",
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_array_item_refs(str(openapi_path), array_refs)

        expanded = openapi.replace(
            "        - CNAME\n",
            "        - CNAME\n        - TXT\n",
            1,
        )
        openapi_path.write_text(expanded, encoding="utf-8")
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_component_enums(str(openapi_path), components)

    def test_hexshield_application_record_value_contracts_use_exact_record_value_items(self) -> None:
        record_value = {
            "type": "string",
            "minLength": 1,
            "maxLength": hexshield_candidate.HEXSHIELD_RECORD_VALUE_MAX_LENGTH,
            "pattern": hexshield_candidate.HEXSHIELD_EXACT_TEXT_PATTERN,
        }
        request_schema = {
            "$defs": {"recordValue": record_value},
            "type": "object",
            "properties": {
                "approvedGatewayVIPs": {"type": "array", "items": {"$ref": "#/$defs/recordValue"}},
                "values": {"type": "array", "items": {"$ref": "#/$defs/recordValue"}},
            },
        }
        result_schema = {
            "$defs": {
                "recordValue": record_value,
                "observedState": {
                    "type": "object",
                    "properties": {"values": {"type": "array", "items": {"$ref": "#/$defs/recordValue"}}},
                },
                "recordSet": {
                    "type": "object",
                    "properties": {"values": {"type": "array", "items": {"$ref": "#/$defs/recordValue"}}},
                },
            },
            "type": "object",
            "properties": {"values": {"type": "array", "items": {"$ref": "#/$defs/recordValue"}}},
        }

        request_fd, request_name = tempfile.mkstemp(suffix=".json")
        result_fd, result_name = tempfile.mkstemp(suffix=".json")
        os.close(request_fd)
        os.close(result_fd)
        request_path = Path(request_name)
        result_path = Path(result_name)
        self.addCleanup(request_path.unlink, missing_ok=True)
        self.addCleanup(result_path.unlink, missing_ok=True)
        request_path.write_text(json.dumps(request_schema), encoding="utf-8")
        result_path.write_text(json.dumps(result_schema), encoding="utf-8")

        hexshield_candidate.require_hexshield_record_value_schema(
            str(request_path),
            {
                ("$root", "approvedGatewayVIPs"): "#/$defs/recordValue",
                ("$root", "values"): "#/$defs/recordValue",
            },
            "request schema",
        )
        hexshield_candidate.require_hexshield_record_value_schema(
            str(result_path),
            {
                ("$root", "values"): "#/$defs/recordValue",
                ("observedState", "values"): "#/$defs/recordValue",
                ("recordSet", "values"): "#/$defs/recordValue",
            },
            "result schema",
        )

        broken_request = deepcopy(request_schema)
        broken_request["properties"]["values"]["items"] = {"type": "string"}
        request_path.write_text(json.dumps(broken_request), encoding="utf-8")
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_hexshield_record_value_schema(
                str(request_path),
                {
                    ("$root", "approvedGatewayVIPs"): "#/$defs/recordValue",
                    ("$root", "values"): "#/$defs/recordValue",
                },
                "request schema",
            )

        openapi = f"""
openapi: 3.1.0
components:
  schemas:
    HexShieldRecordValue:
      type: string
      minLength: 1
      maxLength: {hexshield_candidate.HEXSHIELD_RECORD_VALUE_MAX_LENGTH}
      pattern: "{hexshield_candidate.HEXSHIELD_EXACT_TEXT_PATTERN}"
    HexShieldApplicationRecordRequest:
      type: object
      properties:
        approvedGatewayVIPs:
          type: array
          items:
            $ref: "#/components/schemas/HexShieldRecordValue"
        values:
          type: array
          items:
            $ref: "#/components/schemas/HexShieldRecordValue"
    HexShieldApplicationRecordResult:
      type: object
      properties:
        values:
          type: array
          items:
            $ref: "#/components/schemas/HexShieldRecordValue"
    HexShieldApplicationRecordSet:
      type: object
      properties:
        values:
          type: array
          items:
            $ref: "#/components/schemas/HexShieldRecordValue"
    HexShieldApplicationObservedState:
      type: object
      properties:
        values:
          type: array
          items:
            $ref: "#/components/schemas/HexShieldRecordValue"
    HexShieldIndependentObserverEvidence:
      type: object
      properties:
        values:
          type: array
          items:
            $ref: "#/components/schemas/HexShieldRecordValue"
""".lstrip()
        openapi_fd, openapi_name = tempfile.mkstemp(suffix=".yaml")
        os.close(openapi_fd)
        openapi_path = Path(openapi_name)
        self.addCleanup(openapi_path.unlink, missing_ok=True)
        openapi_path.write_text(openapi, encoding="utf-8")
        array_refs = {
            ("HexShieldApplicationRecordRequest", "approvedGatewayVIPs"): "#/components/schemas/HexShieldRecordValue",
            ("HexShieldApplicationRecordRequest", "values"): "#/components/schemas/HexShieldRecordValue",
            ("HexShieldApplicationRecordResult", "values"): "#/components/schemas/HexShieldRecordValue",
            ("HexShieldApplicationRecordSet", "values"): "#/components/schemas/HexShieldRecordValue",
            ("HexShieldApplicationObservedState", "values"): "#/components/schemas/HexShieldRecordValue",
            ("HexShieldIndependentObserverEvidence", "values"): "#/components/schemas/HexShieldRecordValue",
        }
        hexshield_candidate.require_openapi_hexshield_record_value_schema(str(openapi_path))
        hexshield_candidate.require_openapi_array_item_refs(str(openapi_path), array_refs)

        openapi_path.write_text(
            openapi.replace(
                '        values:\n          type: array\n          items:\n            $ref: "#/components/schemas/HexShieldRecordValue"',
                "        values:\n          type: array\n          items:\n            type: string",
                1,
            ),
            encoding="utf-8",
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_array_item_refs(str(openapi_path), array_refs)

    def test_dns01_result_contracts_reject_unknown_members(self) -> None:
        schema = {
            "$defs": {
                "recordResult": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {"providerStatus": {"type": "string"}},
                },
                "intentStatus": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {"intentId": {"type": "string"}},
                },
            }
        }
        schema_fd, schema_name = tempfile.mkstemp(suffix=".json")
        os.close(schema_fd)
        schema_path = Path(schema_name)
        self.addCleanup(schema_path.unlink, missing_ok=True)
        schema_path.write_text(json.dumps(schema), encoding="utf-8")
        hexshield_candidate.require_schema_closed_objects(
            str(schema_path),
            {"recordResult", "intentStatus"},
            "DNS-01 result schema",
        )

        open_schema = deepcopy(schema)
        del open_schema["$defs"]["intentStatus"]["additionalProperties"]
        schema_path.write_text(json.dumps(open_schema), encoding="utf-8")
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_schema_closed_objects(
                str(schema_path),
                {"recordResult", "intentStatus"},
                "DNS-01 result schema",
            )

        openapi = """
openapi: 3.1.0
components:
  schemas:
    DNS01RecordResult:
      type: object
      additionalProperties: false
      properties: {}
    DNS01IntentStatus:
      type: object
      additionalProperties: false
      properties: {}
""".lstrip()
        openapi_fd, openapi_name = tempfile.mkstemp(suffix=".yaml")
        os.close(openapi_fd)
        openapi_path = Path(openapi_name)
        self.addCleanup(openapi_path.unlink, missing_ok=True)
        openapi_path.write_text(openapi, encoding="utf-8")
        hexshield_candidate.require_openapi_closed_objects(
            str(openapi_path),
            {"DNS01RecordResult", "DNS01IntentStatus"},
        )

        openapi_path.write_text(
            openapi.replace("      additionalProperties: false\n      properties: {}", "      properties: {}", 1),
            encoding="utf-8",
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_closed_objects(
                str(openapi_path),
                {"DNS01RecordResult", "DNS01IntentStatus"},
            )

    def test_dns01_result_contracts_pin_status_vocabularies(self) -> None:
        schema = {
            "$defs": {
                "recordProviderStatus": {
                    "type": "string",
                    "enum": sorted(hexshield_candidate.DNS01_RECORD_PROVIDER_STATUSES),
                },
                "intentProviderStatus": {
                    "type": "string",
                    "enum": sorted(hexshield_candidate.DNS01_INTENT_PROVIDER_STATUSES),
                },
                "agentStatus": {
                    "type": "string",
                    "enum": sorted(hexshield_candidate.DNS01_AGENT_STATUSES),
                },
                "cleanupStaleProviderStatus": {
                    "type": "string",
                    "enum": sorted(hexshield_candidate.DNS01_CLEANUP_STALE_PROVIDER_STATUSES),
                },
                "recordResult": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {"providerStatus": {"$ref": "#/$defs/recordProviderStatus"}},
                },
                "intentStatus": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "providerStatus": {"$ref": "#/$defs/intentProviderStatus"},
                        "agentStatus": {"$ref": "#/$defs/agentStatus"},
                    },
                },
                "cleanupStaleResult": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {"providerStatus": {"$ref": "#/$defs/cleanupStaleProviderStatus"}},
                },
            }
        }
        schema_fd, schema_name = tempfile.mkstemp(suffix=".json")
        os.close(schema_fd)
        schema_path = Path(schema_name)
        self.addCleanup(schema_path.unlink, missing_ok=True)
        schema_path.write_text(json.dumps(schema), encoding="utf-8")
        expected_enums = {
            "recordProviderStatus": hexshield_candidate.DNS01_RECORD_PROVIDER_STATUSES,
            "intentProviderStatus": hexshield_candidate.DNS01_INTENT_PROVIDER_STATUSES,
            "agentStatus": hexshield_candidate.DNS01_AGENT_STATUSES,
            "cleanupStaleProviderStatus": hexshield_candidate.DNS01_CLEANUP_STALE_PROVIDER_STATUSES,
        }
        expected_refs = {
            ("recordResult", "providerStatus"): "#/$defs/recordProviderStatus",
            ("intentStatus", "providerStatus"): "#/$defs/intentProviderStatus",
            ("intentStatus", "agentStatus"): "#/$defs/agentStatus",
            ("cleanupStaleResult", "providerStatus"): "#/$defs/cleanupStaleProviderStatus",
        }
        hexshield_candidate.require_schema_definition_enums(str(schema_path), expected_enums, "DNS-01 result schema")
        hexshield_candidate.require_schema_property_refs(str(schema_path), expected_refs, "DNS-01 result schema")
        package_schema = json.loads(
            (ROOT / "contracts/hexdns-hexshield/v1/schemas/dns01-results.schema.json").read_text(
                encoding="utf-8"
            )
        )
        cleanup_stale_properties = package_schema["$defs"]["cleanupStaleResult"]["properties"]
        cleanup_stale_required = set(package_schema["$defs"]["cleanupStaleResult"]["required"])
        self.assertIn("evidence", cleanup_stale_required)
        self.assertEqual(
            cleanup_stale_properties["evidence"]["$ref"],
            "#/$defs/mutationEvidence",
        )
        self.assertIn(
            "`no_stale_intents` is a terminal no-op with `retryable=false`",
            cleanup_stale_properties["providerStatus"]["description"],
        )
        self.assertIn(
            "Neither status is provider cleanup proof or authoritative DNS absence proof",
            cleanup_stale_properties["providerStatus"]["description"],
        )
        self.assertIn(
            "terminal `no_stale_intents` no-op result returns false",
            cleanup_stale_properties["retryable"]["description"],
        )
        check_properties = package_schema["$defs"]["checkResult"]["properties"]
        self.assertIn(
            "expected TXT value was independently observed on an authoritative server",
            check_properties["propagated"]["description"],
        )
        self.assertIn(
            "Provider readback or Agent delivery alone must not set this true",
            check_properties["authoritativeObserved"]["description"],
        )
        self.assertIn(
            "bounded polling may continue",
            check_properties["retryable"]["description"],
        )

        loose_schema = deepcopy(schema)
        loose_schema["$defs"]["recordResult"]["properties"]["providerStatus"] = {"type": "string"}
        schema_path.write_text(json.dumps(loose_schema), encoding="utf-8")
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_schema_property_refs(str(schema_path), expected_refs, "DNS-01 result schema")

        expanded_schema = deepcopy(schema)
        expanded_schema["$defs"]["agentStatus"]["enum"].append("dns_live")
        schema_path.write_text(json.dumps(expanded_schema), encoding="utf-8")
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_schema_definition_enums(str(schema_path), expected_enums, "DNS-01 result schema")

    def test_dns01_openapi_contracts_pin_status_vocabularies(self) -> None:
        openapi = """
openapi: 3.0.3
components:
  schemas:
    DNS01RecordProviderStatus:
      type: string
      enum:
        - cleanup_intent_recorded
        - cleanup_observed
        - intent_recorded
    DNS01IntentProviderStatus:
      type: string
      enum:
        - agent_applied
        - ambiguous
        - authoritative_observed
        - cleanup_agent_applied
        - cleanup_intent_recorded
        - cleanup_observed
        - expired
        - failed
        - intent_recorded
        - unknown
    DNS01AgentStatus:
      type: string
      enum:
        - agent_applied
        - ambiguous
        - cleaned
        - cleanup_agent_applied
        - expired
        - failed
        - observed
        - pending_agent_cleanup
        - pending_agent_delivery
        - unknown
    DNS01CleanupStaleProviderStatus:
      type: string
      enum:
        - cleanup_intent_recorded
        - no_stale_intents
    DNS01RecordResult:
      type: object
      additionalProperties: false
      properties:
        providerStatus:
          $ref: "#/components/schemas/DNS01RecordProviderStatus"
    DNS01IntentStatus:
      type: object
      additionalProperties: false
      properties:
        providerStatus:
          $ref: "#/components/schemas/DNS01IntentProviderStatus"
        agentStatus:
          $ref: "#/components/schemas/DNS01AgentStatus"
    DNS01CleanupStaleResult:
      type: object
      additionalProperties: false
      properties:
        providerStatus:
          $ref: "#/components/schemas/DNS01CleanupStaleProviderStatus"
""".lstrip()
        openapi_fd, openapi_name = tempfile.mkstemp(suffix=".yaml")
        os.close(openapi_fd)
        openapi_path = Path(openapi_name)
        self.addCleanup(openapi_path.unlink, missing_ok=True)
        openapi_path.write_text(openapi, encoding="utf-8")
        expected_enums = {
            "DNS01RecordProviderStatus": hexshield_candidate.DNS01_RECORD_PROVIDER_STATUSES,
            "DNS01IntentProviderStatus": hexshield_candidate.DNS01_INTENT_PROVIDER_STATUSES,
            "DNS01AgentStatus": hexshield_candidate.DNS01_AGENT_STATUSES,
            "DNS01CleanupStaleProviderStatus": hexshield_candidate.DNS01_CLEANUP_STALE_PROVIDER_STATUSES,
        }
        expected_refs = {
            ("DNS01RecordResult", "providerStatus"): "#/components/schemas/DNS01RecordProviderStatus",
            ("DNS01IntentStatus", "providerStatus"): "#/components/schemas/DNS01IntentProviderStatus",
            ("DNS01IntentStatus", "agentStatus"): "#/components/schemas/DNS01AgentStatus",
            ("DNS01CleanupStaleResult", "providerStatus"): "#/components/schemas/DNS01CleanupStaleProviderStatus",
        }
        hexshield_candidate.require_openapi_component_enums(str(openapi_path), expected_enums)
        hexshield_candidate.require_openapi_property_refs(str(openapi_path), expected_refs)
        package_openapi = (ROOT / "contracts/hexdns-hexshield/v1/openapi.yaml").read_text(
            encoding="utf-8"
        )
        self.assertIn("`no_stale_intents` is a terminal no-op with `retryable=false`", package_openapi)
        self.assertIn("Neither status is provider cleanup proof or authoritative DNS absence proof", package_openapi)
        self.assertIn("terminal `no_stale_intents` no-op result returns false", package_openapi)
        self.assertIn('evidence:\n          $ref: "#/components/schemas/DNS01MutationEvidence"', package_openapi)
        self.assertIn("expected TXT value was independently observed on an authoritative server", package_openapi)
        self.assertIn("Provider readback or Agent delivery alone must not set this true", package_openapi)
        self.assertIn("bounded polling may continue", package_openapi)

        loose_openapi = openapi.replace(
            '        providerStatus:\n          $ref: "#/components/schemas/DNS01RecordProviderStatus"',
            "        providerStatus: { type: string }",
            1,
        )
        openapi_path.write_text(loose_openapi, encoding="utf-8")
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_property_refs(str(openapi_path), expected_refs)

        expanded_openapi = openapi.replace(
            "        - unknown\n    DNS01CleanupStaleProviderStatus:",
            "        - unknown\n        - dns_live\n    DNS01CleanupStaleProviderStatus:",
            1,
        )
        openapi_path.write_text(expanded_openapi, encoding="utf-8")
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_component_enums(str(openapi_path), expected_enums)

    def test_dns01_nested_result_contracts_require_closed_refs(self) -> None:
        schema = {
            "$defs": {
                "mutationEvidence": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {"source": {"type": "string"}},
                },
                "truthModel": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {"means": {"type": "string"}},
                },
                "recordResult": {
                    "type": "object",
                    "properties": {
                        "evidence": {"$ref": "#/$defs/mutationEvidence"},
                        "truthModel": {"$ref": "#/$defs/truthModel"},
                    },
                },
            }
        }
        schema_fd, schema_name = tempfile.mkstemp(suffix=".json")
        os.close(schema_fd)
        schema_path = Path(schema_name)
        self.addCleanup(schema_path.unlink, missing_ok=True)
        schema_path.write_text(json.dumps(schema), encoding="utf-8")
        hexshield_candidate.require_schema_closed_objects(
            str(schema_path),
            {"mutationEvidence", "truthModel"},
            "DNS-01 nested result schema",
        )
        hexshield_candidate.require_schema_property_refs(
            str(schema_path),
            {
                ("recordResult", "evidence"): "#/$defs/mutationEvidence",
                ("recordResult", "truthModel"): "#/$defs/truthModel",
            },
            "DNS-01 result schema",
        )

        open_schema = deepcopy(schema)
        del open_schema["$defs"]["truthModel"]["additionalProperties"]
        open_schema["$defs"]["recordResult"]["properties"]["evidence"] = {"type": "object"}
        schema_path.write_text(json.dumps(open_schema), encoding="utf-8")
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_schema_closed_objects(
                str(schema_path),
                {"mutationEvidence", "truthModel"},
                "DNS-01 nested result schema",
            )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_schema_property_refs(
                str(schema_path),
                {("recordResult", "evidence"): "#/$defs/mutationEvidence"},
                "DNS-01 result schema",
            )

        openapi = """
openapi: 3.1.0
components:
  schemas:
    DNS01RecordResult:
      type: object
      properties:
        evidence:
          $ref: "#/components/schemas/DNS01MutationEvidence"
        truthModel:
          $ref: "#/components/schemas/DNS01TruthModel"
    DNS01MutationEvidence:
      type: object
      additionalProperties: false
      properties: {}
    DNS01TruthModel:
      type: object
      additionalProperties: false
      properties: {}
""".lstrip()
        openapi_fd, openapi_name = tempfile.mkstemp(suffix=".yaml")
        os.close(openapi_fd)
        openapi_path = Path(openapi_name)
        self.addCleanup(openapi_path.unlink, missing_ok=True)
        openapi_path.write_text(openapi, encoding="utf-8")
        hexshield_candidate.require_openapi_closed_objects(
            str(openapi_path),
            {"DNS01MutationEvidence", "DNS01TruthModel"},
        )
        hexshield_candidate.require_openapi_property_refs(
            str(openapi_path),
            {
                ("DNS01RecordResult", "evidence"): "#/components/schemas/DNS01MutationEvidence",
                ("DNS01RecordResult", "truthModel"): "#/components/schemas/DNS01TruthModel",
            },
        )

        openapi_path.write_text(
            openapi.replace(
                '          $ref: "#/components/schemas/DNS01MutationEvidence"',
                "          type: object",
                1,
            ),
            encoding="utf-8",
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_property_refs(
                str(openapi_path),
                {("DNS01RecordResult", "evidence"): "#/components/schemas/DNS01MutationEvidence"},
            )

    def test_manager_dns01_result_contracts_reject_unknown_members(self) -> None:
        openapi = """
openapi: 3.1.0
components:
  schemas:
    ACMEDNS01RecordResult:
      type: object
      additionalProperties: false
      properties: {}
    ACMEDNS01StatusResult:
      type: object
      additionalProperties: false
      properties: {}
    ACMEDNS01CleanupStaleResult:
      type: object
      additionalProperties: false
      properties: {}
    ACMEDNS01CheckResult:
      type: object
      additionalProperties: false
      properties: {}
""".lstrip()
        openapi_fd, openapi_name = tempfile.mkstemp(suffix=".yaml")
        os.close(openapi_fd)
        openapi_path = Path(openapi_name)
        self.addCleanup(openapi_path.unlink, missing_ok=True)
        openapi_path.write_text(openapi, encoding="utf-8")
        components = {
            "ACMEDNS01RecordResult",
            "ACMEDNS01StatusResult",
            "ACMEDNS01CleanupStaleResult",
            "ACMEDNS01CheckResult",
        }
        hexshield_candidate.require_openapi_closed_objects(str(openapi_path), components)

        openapi_path.write_text(
            openapi.replace("      additionalProperties: false\n      properties: {}", "      properties: {}", 1),
            encoding="utf-8",
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_closed_objects(str(openapi_path), components)

    def test_manager_dns01_evidence_contracts_reject_unknown_members(self) -> None:
        openapi = """
openapi: 3.1.0
components:
  schemas:
    ACMEDNS01MutationEvidence:
      type: object
      additionalProperties: false
      properties: {}
    ACMEDNS01CheckEvidence:
      type: object
      additionalProperties: false
      properties: {}
""".lstrip()
        openapi_fd, openapi_name = tempfile.mkstemp(suffix=".yaml")
        os.close(openapi_fd)
        openapi_path = Path(openapi_name)
        self.addCleanup(openapi_path.unlink, missing_ok=True)
        openapi_path.write_text(openapi, encoding="utf-8")
        components = {"ACMEDNS01MutationEvidence", "ACMEDNS01CheckEvidence"}
        hexshield_candidate.require_openapi_closed_objects(str(openapi_path), components)

        openapi_path.write_text(
            openapi.replace("      additionalProperties: false\n      properties: {}", "      properties: {}", 1),
            encoding="utf-8",
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_closed_objects(str(openapi_path), components)

    def test_manager_dns01_evidence_contracts_pin_status_vocabularies(self) -> None:
        components = {
            "ACMEDNS01MutationEvidenceSource": hexshield_candidate.MANAGER_ACME_DNS01_MUTATION_EVIDENCE_SOURCES,
            "ACMEDNS01MutationEvidenceMode": hexshield_candidate.MANAGER_ACME_DNS01_MUTATION_EVIDENCE_MODES,
            "ACMEDNS01CheckEvidenceSource": hexshield_candidate.MANAGER_ACME_DNS01_CHECK_EVIDENCE_SOURCES,
            "ACMEDNS01CheckEvidenceMode": hexshield_candidate.MANAGER_ACME_DNS01_CHECK_EVIDENCE_MODES,
            "ACMEDNS01EvidenceFreshness": hexshield_candidate.MANAGER_ACME_DNS01_EVIDENCE_FRESHNESS,
            "ACMEDNS01CertificateRole": hexshield_candidate.MANAGER_ACME_DNS01_CERTIFICATE_ROLES,
            "ACMEDNS01CertificateLifecycleOwner": hexshield_candidate.MANAGER_ACME_DNS01_CERTIFICATE_LIFECYCLE_OWNERS,
        }
        refs = {
            ("ACMEDNS01MutationEvidence", "source"): "#/components/schemas/ACMEDNS01MutationEvidenceSource",
            ("ACMEDNS01MutationEvidence", "mode"): "#/components/schemas/ACMEDNS01MutationEvidenceMode",
            ("ACMEDNS01MutationEvidence", "freshness"): "#/components/schemas/ACMEDNS01EvidenceFreshness",
            ("ACMEDNS01MutationEvidence", "hexDNSCertificateRole"): "#/components/schemas/ACMEDNS01CertificateRole",
            (
                "ACMEDNS01MutationEvidence",
                "certificateLifecycleOwner",
            ): "#/components/schemas/ACMEDNS01CertificateLifecycleOwner",
            ("ACMEDNS01CheckEvidence", "source"): "#/components/schemas/ACMEDNS01CheckEvidenceSource",
            ("ACMEDNS01CheckEvidence", "mode"): "#/components/schemas/ACMEDNS01CheckEvidenceMode",
            ("ACMEDNS01CheckEvidence", "freshness"): "#/components/schemas/ACMEDNS01EvidenceFreshness",
        }
        mutation_evidence_required = {
            "source",
            "mode",
            "freshness",
            "providerReadbackObserved",
            "providerAbsenceObserved",
            "observedSoaSerial",
            "independentAuthoritativeObserved",
            "cleanupAbsenceObserved",
            "hexDNSCertificateRole",
            "certificateLifecycleOwner",
        }
        check_evidence_required = {
            "source",
            "mode",
            "freshness",
            "providerExportObserved",
            "authoritativeDNSQueryConfigured",
            "authoritativeDNSQueryRequired",
            "authoritativeDNSQueryObserved",
            "retainedAgentIntentObserved",
        }
        lines = ["openapi: 3.1.0", "components:", "  schemas:"]
        for name, values in components.items():
            lines.extend([f"    {name}:", "      type: string", "      enum:"])
            lines.extend(f"        - {value}" for value in sorted(values))
        for component in ("ACMEDNS01MutationEvidence", "ACMEDNS01CheckEvidence"):
            lines.extend([f"    {component}:", "      type: object", "      properties:"])
            if component == "ACMEDNS01MutationEvidence":
                lines.extend(["      required:"])
                lines.extend(f"        - {field}" for field in sorted(mutation_evidence_required))
            if component == "ACMEDNS01CheckEvidence":
                lines.extend(["      required:"])
                lines.extend(f"        - {field}" for field in sorted(check_evidence_required))
            for (ref_component, field), ref in refs.items():
                if ref_component != component:
                    continue
                lines.extend([f"        {field}:", f"          $ref: \"{ref}\""])
        openapi_fd, openapi_name = tempfile.mkstemp(suffix=".yaml")
        os.close(openapi_fd)
        openapi_path = Path(openapi_name)
        self.addCleanup(openapi_path.unlink, missing_ok=True)
        openapi = "\n".join(lines) + "\n"
        openapi_path.write_text(openapi, encoding="utf-8")

        hexshield_candidate.require_openapi_component_enums(str(openapi_path), components)
        hexshield_candidate.require_openapi_property_refs(str(openapi_path), refs)
        hexshield_candidate.require_openapi_required_fields(
            str(openapi_path),
            {
                "ACMEDNS01MutationEvidence": mutation_evidence_required,
                "ACMEDNS01CheckEvidence": check_evidence_required,
            },
        )

        openapi_path.write_text(
            openapi.replace(
                '        mode:\n          $ref: "#/components/schemas/ACMEDNS01MutationEvidenceMode"',
                "        mode: { type: string }",
                1,
            ),
            encoding="utf-8",
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_property_refs(str(openapi_path), refs)

        openapi_path.write_text(
            openapi.replace("        - cleanupAbsenceObserved\n", "", 1),
            encoding="utf-8",
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_required_fields(
                str(openapi_path),
                {"ACMEDNS01MutationEvidence": mutation_evidence_required},
            )

        openapi_path.write_text(
            openapi.replace("        - retainedAgentIntentObserved\n", "", 1),
            encoding="utf-8",
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_required_fields(
                str(openapi_path),
                {"ACMEDNS01CheckEvidence": check_evidence_required},
            )

        expanded = openapi.replace(
            "        - manager-provider-compatibility\n",
            "        - manager-provider-compatibility\n        - unreviewed-provider-mode\n",
            1,
        )
        openapi_path.write_text(expanded, encoding="utf-8")
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_component_enums(str(openapi_path), components)

    def test_manager_dns01_capabilities_contracts_pin_status_vocabularies(self) -> None:
        components = {
            "ACMEDNS01CapabilitiesIntegration": hexshield_candidate.MANAGER_ACME_DNS01_CAPABILITIES_INTEGRATIONS,
            "ACMEDNS01CapabilitiesStatus": hexshield_candidate.MANAGER_ACME_DNS01_CAPABILITIES_STATUSES,
            "ACMEDNS01CapabilitiesPermission": hexshield_candidate.MANAGER_ACME_DNS01_CAPABILITIES_PERMISSIONS,
            "ACMEDNS01CapabilitiesZoneScopePattern": hexshield_candidate.MANAGER_ACME_DNS01_CAPABILITIES_ZONE_SCOPE_PATTERNS,
            "ACMEDNS01CapabilitiesRecordType": hexshield_candidate.MANAGER_ACME_DNS01_CAPABILITIES_RECORD_TYPES,
            "ACMEDNS01CapabilitiesNamePrefix": hexshield_candidate.MANAGER_ACME_DNS01_CAPABILITIES_NAME_PREFIXES,
            "ACMEDNS01CapabilitiesProviderExportRequirement": hexshield_candidate.MANAGER_ACME_DNS01_CAPABILITIES_PROVIDER_EXPORT_REQUIREMENTS,
            "ACMEDNS01CapabilitiesMutationPath": hexshield_candidate.MANAGER_ACME_DNS01_CAPABILITIES_MUTATION_PATHS,
            "ACMEDNS01CapabilitiesBlockingRequirement": hexshield_candidate.MANAGER_ACME_DNS01_CAPABILITIES_BLOCKING_REQUIREMENTS,
            "ACMEDNS01AgentPublicationStatusValue": hexshield_candidate.MANAGER_ACME_DNS01_AGENT_PUBLICATION_STATUSES,
            "ACMEDNS01AgentPublicationBlockingRequirement": hexshield_candidate.MANAGER_ACME_DNS01_AGENT_PUBLICATION_BLOCKING_REQUIREMENTS,
            "ACMEDNS01CapabilitiesEvidenceSource": hexshield_candidate.MANAGER_ACME_DNS01_CAPABILITIES_EVIDENCE_SOURCES,
            "ACMEDNS01EvidenceFreshness": hexshield_candidate.MANAGER_ACME_DNS01_EVIDENCE_FRESHNESS,
            "ACMEDNS01CertificateRole": hexshield_candidate.MANAGER_ACME_DNS01_CERTIFICATE_ROLES,
            "ACMEDNS01CertificateLifecycleOwner": hexshield_candidate.MANAGER_ACME_DNS01_CERTIFICATE_LIFECYCLE_OWNERS,
        }
        refs = {
            ("ACMEDNS01Capabilities", "integration"): "#/components/schemas/ACMEDNS01CapabilitiesIntegration",
            ("ACMEDNS01Capabilities", "status"): "#/components/schemas/ACMEDNS01CapabilitiesStatus",
            ("ACMEDNS01Capabilities", "zoneScopePattern"): "#/components/schemas/ACMEDNS01CapabilitiesZoneScopePattern",
            ("ACMEDNS01Capabilities", "allowedRecordType"): "#/components/schemas/ACMEDNS01CapabilitiesRecordType",
            ("ACMEDNS01Capabilities", "allowedNamePrefix"): "#/components/schemas/ACMEDNS01CapabilitiesNamePrefix",
            ("ACMEDNS01Capabilities", "ttl"): "#/components/schemas/ACMEDNS01CapabilitiesTTL",
            ("ACMEDNS01Capabilities", "mutationPath"): "#/components/schemas/ACMEDNS01CapabilitiesMutationPath",
            ("ACMEDNS01PropagationVerification", "providerExport"): "#/components/schemas/ACMEDNS01CapabilitiesProviderExportRequirement",
            ("ACMEDNS01AgentPublicationStatus", "status"): "#/components/schemas/ACMEDNS01AgentPublicationStatusValue",
            ("ACMEDNS01AgentPublicationStatus", "hexDNSCertificateRole"): "#/components/schemas/ACMEDNS01CertificateRole",
            (
                "ACMEDNS01AgentPublicationStatus",
                "certificateLifecycleOwner",
            ): "#/components/schemas/ACMEDNS01CertificateLifecycleOwner",
            ("ACMEDNS01CapabilitiesEvidence", "source"): "#/components/schemas/ACMEDNS01CapabilitiesEvidenceSource",
            ("ACMEDNS01CapabilitiesEvidence", "status"): "#/components/schemas/ACMEDNS01CapabilitiesStatus",
            ("ACMEDNS01CapabilitiesEvidence", "mode"): "#/components/schemas/ACMEDNS01CapabilitiesMutationPath",
            ("ACMEDNS01CapabilitiesEvidence", "freshness"): "#/components/schemas/ACMEDNS01EvidenceFreshness",
            ("ACMEDNS01CapabilitiesEvidence", "hexDNSCertificateRole"): "#/components/schemas/ACMEDNS01CertificateRole",
            (
                "ACMEDNS01CapabilitiesEvidence",
                "certificateLifecycleOwner",
            ): "#/components/schemas/ACMEDNS01CertificateLifecycleOwner",
        }
        array_refs = {
            ("ACMEDNS01Capabilities", "allowedZoneScopes"): "#/components/schemas/ACMEDNS01ZoneScope",
            ("ACMEDNS01Capabilities", "permissions"): "#/components/schemas/ACMEDNS01CapabilitiesPermission",
            ("ACMEDNS01Capabilities", "mutationModes"): "#/components/schemas/ACMEDNS01CapabilitiesMutationPath",
            ("ACMEDNS01Capabilities", "blockingRequirements"): "#/components/schemas/ACMEDNS01CapabilitiesBlockingRequirement",
            (
                "ACMEDNS01AgentPublicationStatus",
                "blockingRequirements",
            ): "#/components/schemas/ACMEDNS01AgentPublicationBlockingRequirement",
            ("ACMEDNS01CapabilitiesEvidence", "mutationModes"): "#/components/schemas/ACMEDNS01CapabilitiesMutationPath",
            ("ACMEDNS01CapabilitiesEvidence", "blockingRequirements"): "#/components/schemas/ACMEDNS01CapabilitiesBlockingRequirement",
        }
        lines = ["openapi: 3.1.0", "components:", "  schemas:"]
        for name, values in components.items():
            lines.extend([f"    {name}:", "      type: string", "      enum:"])
            lines.extend(f"        - {value}" for value in sorted(values))
        lines.extend(
            [
                "    ACMEDNS01ZoneScope:",
                "      type: string",
                "      minLength: 13",
                '      pattern: "^dns01:zone:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\\\\.$"',
            ]
        )
        for component in (
            "ACMEDNS01Capabilities",
            "ACMEDNS01PropagationVerification",
            "ACMEDNS01AgentPublicationStatus",
            "ACMEDNS01CapabilitiesEvidence",
        ):
            lines.extend([f"    {component}:", "      type: object", "      properties:"])
            for (ref_component, field), ref in refs.items():
                if ref_component == component:
                    lines.extend([f"        {field}:", f"          $ref: \"{ref}\""])
            for (ref_component, field), ref in array_refs.items():
                if ref_component == component:
                    lines.extend([f"        {field}:", "          type: array", "          items:", f"            $ref: \"{ref}\""])
        openapi_fd, openapi_name = tempfile.mkstemp(suffix=".yaml")
        os.close(openapi_fd)
        openapi_path = Path(openapi_name)
        self.addCleanup(openapi_path.unlink, missing_ok=True)
        openapi = "\n".join(lines) + "\n"
        openapi_path.write_text(openapi, encoding="utf-8")

        hexshield_candidate.require_openapi_component_enums(str(openapi_path), components)
        hexshield_candidate.require_openapi_property_refs(str(openapi_path), refs)
        hexshield_candidate.require_openapi_array_item_refs(str(openapi_path), array_refs)
        hexshield_candidate.require_manager_openapi_dns01_zone_scope_schema(str(openapi_path))

        openapi_path.write_text(
            openapi.replace(
                '        mutationPath:\n          $ref: "#/components/schemas/ACMEDNS01CapabilitiesMutationPath"',
                "        mutationPath: { type: string }",
                1,
            ),
            encoding="utf-8",
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_property_refs(str(openapi_path), refs)

        openapi_path.write_text(
            openapi.replace(
                '        blockingRequirements:\n          type: array\n          items:\n            $ref: "#/components/schemas/ACMEDNS01CapabilitiesBlockingRequirement"',
                "        blockingRequirements:\n          type: array\n          items:\n            type: string",
                1,
            ),
            encoding="utf-8",
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_array_item_refs(str(openapi_path), array_refs)

        openapi_path.write_text(openapi.replace("\\\\.$", ".*", 1), encoding="utf-8")
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_manager_openapi_dns01_zone_scope_schema(str(openapi_path))

        expanded = openapi.replace(
            "        - encrypted_challenge_value_custody\n",
            "        - encrypted_challenge_value_custody\n        - unreviewed_agent_blocker\n",
            1,
        )
        openapi_path.write_text(expanded, encoding="utf-8")
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_component_enums(str(openapi_path), components)

    def test_manager_dns01_capabilities_contracts_reject_unknown_members(self) -> None:
        components = {
            "ACMEDNS01Capabilities",
            "ACMEDNS01CapabilitiesTTL",
            "ACMEDNS01PropagationVerification",
            "ACMEDNS01AgentPublicationStatus",
            "ACMEDNS01ZoneMutation",
            "ACMEDNS01CapabilitiesEvidence",
        }
        lines = ["openapi: 3.1.0", "components:", "  schemas:"]
        for component in sorted(components):
            lines.extend(
                [
                    f"    {component}:",
                    "      type: object",
                    "      additionalProperties: false",
                    "      properties: {}",
                ]
            )
        openapi_fd, openapi_name = tempfile.mkstemp(suffix=".yaml")
        os.close(openapi_fd)
        openapi_path = Path(openapi_name)
        self.addCleanup(openapi_path.unlink, missing_ok=True)
        openapi = "\n".join(lines) + "\n"
        openapi_path.write_text(openapi, encoding="utf-8")

        hexshield_candidate.require_openapi_closed_objects(str(openapi_path), components)

        openapi_path.write_text(
            openapi.replace("      additionalProperties: false\n      properties: {}", "      properties: {}", 1),
            encoding="utf-8",
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_openapi_closed_objects(str(openapi_path), components)

    def test_hexshield_desired_state_fixture_requires_rrset_linkage(self) -> None:
        fixture = {
            "changeId": "change-1",
            "contractVersion": "hexdns-hexshield-application-record-v1",
            "desiredGeneration": 3,
            "desiredDigest": "a" * 64,
            "applicationRecord": {
                "name": "app",
                "type": "A",
                "ttl": 60,
                "values": ["10.20.30.40"],
            },
            "zoneDesiredState": {
                "zoneName": "example.internal.",
                "recordSets": [
                    {"name": "app", "type": "A", "ttl": 60, "values": ["10.20.30.40"]}
                ],
            },
        }
        hexshield_candidate.validate_hexshield_desired_state_fixture(fixture, "fixture")

        broken = deepcopy(fixture)
        broken["zoneDesiredState"]["recordSets"] = []
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_hexshield_desired_state_fixture(broken, "fixture")

    def test_hexshield_authoritative_verification_fixture_requires_observed_truth(self) -> None:
        fixture = {
            "changeId": "change-1",
            "contractVersion": "hexdns-hexshield-application-record-v1",
            "authoritativeVerification": "observed",
            "convergenceState": "CONVERGED",
            "driftResult": "NONE",
            "observedDigest": "b" * 64,
            "retryable": False,
            "auditEvidenceReference": "zone_change_set:change-1",
            "independentObserverEvidence": {
                "convergenceState": "CONVERGED",
                "dnsdistVipResult": "MATCH",
                "driftState": "NONE",
                "observationSource": "independent-authoritative-observer",
                "rrsetDigest": "b" * 64,
                "secondaryTransferState": "CONVERGED",
            },
        }
        hexshield_candidate.validate_hexshield_authoritative_verification_fixture(fixture, "fixture")

        retryable = deepcopy(fixture)
        retryable["retryable"] = True
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_hexshield_authoritative_verification_fixture(retryable, "fixture")

        mismatched_digest = deepcopy(fixture)
        mismatched_digest["independentObserverEvidence"]["rrsetDigest"] = "c" * 64
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_hexshield_authoritative_verification_fixture(mismatched_digest, "fixture")

    def test_hexshield_application_record_observed_fixture_requires_consistent_observed_state(self) -> None:
        fixture = {
            "requestId": "request-1",
            "changeId": "change-1",
            "contractVersion": "hexdns-hexshield-application-record-v1",
            "zoneId": "zone-1",
            "zone": "example.internal.",
            "fqdn": "app.example.internal.",
            "recordName": "app",
            "recordType": "A",
            "ttl": 60,
            "values": ["10.20.30.40", "10.20.30.41"],
            "approvalState": "preapproved_by_policy",
            "desiredGeneration": 3,
            "desiredDigest": "c" * 64,
            "deliveryStatus": "desired_state_recorded",
            "agentStatus": "agent_state_not_proven_by_observer",
            "appliedStatus": "independently_observed",
            "observedGeneration": "3",
            "observedDigest": "c" * 64,
            "authoritativeVerification": "observed",
            "convergenceState": "CONVERGED",
            "driftResult": "NONE",
            "retryable": False,
            "auditEvidenceReference": "zone_change_set:change-1",
            "createdAt": "2026-07-24T23:00:03Z",
            "updatedAt": "2026-07-24T23:00:03Z",
            "links": {"self": "/api/v1/integrations/hexshield/application-records/change-1"},
            "desiredRecordSet": {
                "name": "app",
                "type": "A",
                "ttl": 60,
                "values": ["10.20.30.40", "10.20.30.41"],
            },
            "observedState": {
                "fqdn": "app.example.internal.",
                "recordType": "A",
                "rrsetDigest": "c" * 64,
                "convergenceState": "CONVERGED",
                "driftState": "NONE",
                "observationSource": "independent-authoritative-observer",
                "values": ["10.20.30.40", "10.20.30.41"],
            },
        }
        hexshield_candidate.validate_hexshield_application_record_result_fixture(fixture, "fixture")

        mismatched_observed_digest = deepcopy(fixture)
        mismatched_observed_digest["observedState"]["rrsetDigest"] = "d" * 64
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_hexshield_application_record_result_fixture(
                mismatched_observed_digest, "fixture"
            )

        pending_with_observed_proof = {
            "authoritativeVerification": "not_observed",
            "observedState": {"rrsetDigest": "c" * 64},
        }
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_hexshield_application_record_result_fixture(
                pending_with_observed_proof, "fixture"
            )

    def test_dns01_check_fixture_requires_independent_authoritative_observation(self) -> None:
        fixture = {
            "propagated": True,
            "authoritativeObserved": True,
            "retryable": False,
            "auditEvidenceReference": "acme_dns01_audit:acme_dns01.check:zone:_acme-challenge.app",
            "evidence": {
                "authoritativeServer": "lab-authoritative-vip",
                "independentAuthoritativeQuery": "observed",
                "providerReadback": "observed",
                "source": "request-time-authoritative-observation",
            },
        }
        hexshield_candidate.validate_dns01_check_fixture(fixture, "fixture")

        provider_readback_only = deepcopy(fixture)
        provider_readback_only["evidence"].pop("independentAuthoritativeQuery")
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_dns01_check_fixture(provider_readback_only, "fixture")

        propagated_without_observation = deepcopy(fixture)
        propagated_without_observation["authoritativeObserved"] = False
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_dns01_check_fixture(propagated_without_observation, "fixture")

        raw_txt_leak = deepcopy(fixture)
        raw_txt_leak["evidence"]["rawTXTValue"] = "sensitive-challenge-value"
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_dns01_check_fixture(raw_txt_leak, "fixture")

        pending_fixture = {
            "propagated": False,
            "authoritativeObserved": False,
            "retryable": True,
            "failureCode": "ACME_DNS01_PROPAGATION_NOT_VERIFIED",
            "auditEvidenceReference": "acme_dns01_audit:acme_dns01.check:zone:_acme-challenge.app",
            "evidence": {
                "authoritativeServer": "lab-authoritative-vip",
                "independentAuthoritativeQuery": "not_observed",
                "providerReadback": "observed",
                "source": "request-time-authoritative-observation",
            },
        }
        hexshield_candidate.validate_dns01_check_fixture(pending_fixture, "fixture")

        pending_not_retryable = deepcopy(pending_fixture)
        pending_not_retryable["retryable"] = False
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_dns01_check_fixture(pending_not_retryable, "fixture")

        pending_claims_observation = deepcopy(pending_fixture)
        pending_claims_observation["evidence"]["independentAuthoritativeQuery"] = "observed"
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_dns01_check_fixture(pending_claims_observation, "fixture")

        missing_agent_intent = deepcopy(fixture)
        missing_agent_intent["propagated"] = False
        missing_agent_intent["failureCode"] = "ACME_DNS01_INTENT_NOT_OBSERVED"
        hexshield_candidate.validate_dns01_check_fixture(missing_agent_intent, "fixture")

        missing_agent_retryable = deepcopy(missing_agent_intent)
        missing_agent_retryable["retryable"] = True
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_dns01_check_fixture(missing_agent_retryable, "fixture")

        missing_agent_wrong_code = deepcopy(missing_agent_intent)
        missing_agent_wrong_code["failureCode"] = "ACME_DNS01_PROPAGATION_NOT_VERIFIED"
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_dns01_check_fixture(missing_agent_wrong_code, "fixture")

    def test_dns01_record_result_fixture_preserves_intent_recorded_truth_model(self) -> None:
        requirements = {
            "provider_status": "intent_recorded",
            "retryable": True,
            "means": "Agent publication pending",
            "does_not_mean": {"agent_applied", "authoritative_dns_live", "dns01_propagated"},
            "evidence": {
                "authoritativeObservation": "pending",
                "mutationPath": "fenced-agent-publication",
                "source": "manager-durable-intent",
                "truth": "agent-publication-pending",
            },
        }
        fixture = {
            "intentId": "dns01-intent-present-1",
            "providerStatus": "intent_recorded",
            "retryable": True,
            "auditEvidenceReference": "acme_dns01_intent:dns01-intent-present-1",
            "truthModel": {
                "means": "Agent publication pending",
                "doesNotMean": ["agent_applied", "authoritative_dns_live", "dns01_propagated"],
            },
            "evidence": {
                "authoritativeObservation": "pending",
                "mutationPath": "fenced-agent-publication",
                "source": "manager-durable-intent",
                "truth": "agent-publication-pending",
            },
        }
        hexshield_candidate.validate_dns01_record_result_fixture(fixture, "fixture", requirements)

        cleanup_observed_requirements = {
            "provider_status": "cleanup_observed",
            "retryable": False,
            "means": "Agent cleanup delivery and authoritative absence observed",
            "does_not_mean": {"certificate_issued", "certificate_validated"},
            "evidence": {
                "authoritativeAbsenceProof": "observed",
                "exactTXTMatchRequired": True,
                "providerAbsenceProof": "observed",
                "siblingTXTPreservation": True,
                "source": "manager-dns-provider-readback-and-authoritative-query",
            },
        }
        cleanup_observed = {
            "intentId": "dns01-intent-cleanup-1",
            "providerStatus": "cleanup_observed",
            "retryable": False,
            "auditEvidenceReference": "acme_dns01_intent:dns01-intent-cleanup-1",
            "truthModel": {
                "means": "Agent cleanup delivery and authoritative absence observed",
                "doesNotMean": ["certificate_issued", "certificate_validated"],
            },
            "evidence": {
                "authoritativeAbsenceProof": "observed",
                "exactTXTMatchRequired": True,
                "providerAbsenceProof": "observed",
                "siblingTXTPreservation": True,
                "source": "manager-dns-provider-readback-and-authoritative-query",
            },
        }
        hexshield_candidate.validate_dns01_record_result_fixture(
            cleanup_observed, "cleanup observed fixture", cleanup_observed_requirements
        )

        cleanup_retryable = deepcopy(cleanup_observed)
        cleanup_retryable["retryable"] = True
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_dns01_record_result_fixture(
                cleanup_retryable, "cleanup observed fixture", cleanup_observed_requirements
            )

        cleanup_missing_absence = deepcopy(cleanup_observed)
        del cleanup_missing_absence["evidence"]["authoritativeAbsenceProof"]
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_dns01_record_result_fixture(
                cleanup_missing_absence, "cleanup observed fixture", cleanup_observed_requirements
            )

        dns_live_claim = deepcopy(fixture)
        dns_live_claim["truthModel"]["doesNotMean"].remove("authoritative_dns_live")
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_dns01_record_result_fixture(dns_live_claim, "fixture", requirements)

        mismatched_audit_reference = deepcopy(fixture)
        mismatched_audit_reference["auditEvidenceReference"] = "acme_dns01_intent:other"
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_dns01_record_result_fixture(
                mismatched_audit_reference, "fixture", requirements
            )

        raw_txt_leak = deepcopy(fixture)
        raw_txt_leak["evidence"]["challengeValue"] = "sensitive-challenge-value"
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_dns01_record_result_fixture(raw_txt_leak, "fixture", requirements)

    def test_dns01_status_fixture_binds_intent_and_rejects_overclaiming_evidence(self) -> None:
        requirements = {
            "agent_status": "pending_agent_delivery",
            "provider_status": "intent_recorded",
            "retryable": True,
            "source": "manager-durable-intent",
            "forbidden_evidence": {
                "authoritativeObservation",
                "independentAuthoritativeQuery",
                "providerAbsenceProof",
            },
        }
        fixture = {
            "intentId": "dns01-intent-present-1",
            "providerStatus": "intent_recorded",
            "agentStatus": "pending_agent_delivery",
            "retryable": True,
            "auditEvidenceReference": "acme_dns01_intent:dns01-intent-present-1",
            "evidence": {
                "rawTXTValueReturned": False,
                "source": "manager-durable-intent",
            },
        }
        hexshield_candidate.validate_dns01_status_fixture(fixture, "fixture", requirements)

        observation_pending_requirements = {
            "agent_status": "agent_applied",
            "provider_status": "agent_applied",
            "retryable": True,
            "source": "manager-durable-intent",
            "forbidden_evidence": {
                "authoritativeObservation",
                "independentAuthoritativeQuery",
                "providerReadback",
            },
        }
        observation_pending = {
            "intentId": "dns01-intent-present-applied-1",
            "providerStatus": "agent_applied",
            "agentStatus": "agent_applied",
            "retryable": True,
            "auditEvidenceReference": "acme_dns01_intent:dns01-intent-present-applied-1",
            "evidence": {
                "rawTXTValueReturned": False,
                "source": "manager-durable-intent",
            },
        }
        hexshield_candidate.validate_dns01_status_fixture(
            observation_pending,
            "observation pending fixture",
            observation_pending_requirements,
        )

        observation_overclaim = deepcopy(observation_pending)
        observation_overclaim["evidence"]["authoritativeObservation"] = "observed"
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_dns01_status_fixture(
                observation_overclaim,
                "observation pending fixture",
                observation_pending_requirements,
            )

        cleanup_pending_requirements = {
            "agent_status": "cleanup_agent_applied",
            "provider_status": "cleanup_agent_applied",
            "retryable": True,
            "source": "manager-durable-cleanup-intent",
            "forbidden_evidence": {
                "authoritativeObservation",
                "independentAuthoritativeQuery",
                "providerReadback",
            },
        }
        cleanup_pending = {
            "intentId": "dns01-intent-cleanup-1",
            "providerStatus": "cleanup_agent_applied",
            "agentStatus": "cleanup_agent_applied",
            "retryable": True,
            "auditEvidenceReference": "acme_dns01_intent:dns01-intent-cleanup-1",
            "evidence": {
                "rawTXTValueReturned": False,
                "source": "manager-durable-cleanup-intent",
            },
        }
        hexshield_candidate.validate_dns01_status_fixture(
            cleanup_pending, "cleanup pending fixture", cleanup_pending_requirements
        )

        cleanup_absence_overclaim = deepcopy(cleanup_pending)
        cleanup_absence_overclaim["evidence"]["providerReadback"] = "observed"
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_dns01_status_fixture(
                cleanup_absence_overclaim,
                "cleanup pending fixture",
                cleanup_pending_requirements,
            )

        mismatched_audit_reference = deepcopy(fixture)
        mismatched_audit_reference["auditEvidenceReference"] = "acme_dns01_intent:other"
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_dns01_status_fixture(mismatched_audit_reference, "fixture", requirements)

        overclaimed = deepcopy(fixture)
        overclaimed["evidence"]["authoritativeObservation"] = "observed"
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_dns01_status_fixture(overclaimed, "fixture", requirements)

        raw_txt_leak = deepcopy(fixture)
        raw_txt_leak["evidence"]["txtValue"] = "sensitive-challenge-value"
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_dns01_status_fixture(raw_txt_leak, "fixture", requirements)

    def test_securecommkit_dns01_cleanup_docs_separate_delivery_and_absence_proof(self) -> None:
        adapter = (ROOT / "docs/integrations/SECURECOMMKIT_ADAPTER_CONTRACT.md").read_text(
            encoding="utf-8"
        )
        acme = (ROOT / "docs/integrations/SECURECOMMKIT_ACME_DNS01.md").read_text(
            encoding="utf-8"
        )
        for label, source in {
            "adapter contract": adapter,
            "acme guide": acme,
        }.items():
            with self.subTest(label=label):
                self.assertIn("Do not treat", source)
                self.assertIn("cleanup_delivered", source)
                self.assertIn("authoritative absence proof", source)
                self.assertIn('providerStatus: "cleanup_observed"', source)
                self.assertIn('providerStatus: "no_stale_intents"', source)
                self.assertIn("retryable=false", source)
                self.assertIn("no-op result", source)
                self.assertIn("source=manager-durable-cleanup-intent", source)
                self.assertIn("source=manager-store", source)
                self.assertIn("cleanupObserved: true", source)
                self.assertIn("Use `cleanupObserved`, not `authoritativeObserved`", source)
                self.assertIn("challenge TXT present-observation evidence", source)

    def test_securecommkit_dns01_capabilities_docs_require_authoritative_readiness(self) -> None:
        adapter = (ROOT / "docs/integrations/SECURECOMMKIT_ADAPTER_CONTRACT.md").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            "Example ready response when an independent authoritative query is configured",
            adapter,
        )
        self.assertIn('"propagationVerification"', adapter)
        self.assertIn('"authoritativeDNSQuery": true', adapter)
        self.assertIn('"authoritativeDNSQueryConfigured": true', adapter)
        self.assertIn('"authoritativeDNSQueryValid": true', adapter)
        self.assertIn('"authoritativeDNSQueryRequired": true', adapter)
        self.assertIn('"blockingRequirements": []', adapter)
        self.assertIn("status=configuration_required", adapter)
        self.assertIn("authoritative_dns_query_configuration", adapter)
        self.assertIn(
            "Provider export read-back alone is not DNS-01 propagation readiness",
            " ".join(adapter.split()),
        )

    def test_dns01_cleanup_stale_fixture_preserves_agent_intent_truth_model(self) -> None:
        fixture = {
            "cleaned": 2,
            "intents": ["dns01-stale-cleanup-intent-1", "dns01-stale-cleanup-intent-2"],
            "preserved": 3,
            "providerStatus": "cleanup_intent_recorded",
            "retryable": True,
            "auditEvidenceReference": (
                "acme_dns01_audit:acme_dns01.cleanup_stale.intent:"
                "zone-hexshield-lab:_acme-challenge"
            ),
            "evidence": {
                "exactTXTMatchRequired": True,
                "providerAbsenceProof": "pending",
                "siblingTXTPreservation": True,
                "source": "manager-durable-cleanup-intent",
            },
            "truthModel": {
                "doesNotMean": ["provider_cleanup_observed", "authoritative_absence_observed"],
                "freshManualAndSiblingTXTValuesPreserved": True,
                "means": "Stale automation-owned cleanup intents recorded for Agent delivery",
            },
        }
        hexshield_candidate.validate_dns01_cleanup_stale_fixture(fixture, "fixture")

        noop_requirements = {
            "provider_status": "no_stale_intents",
            "retryable": False,
            "cleaned_min": 0,
            "intents_required": False,
            "means": "No stale automation-owned cleanup intents were present",
            "evidence": {"source": "manager-store"},
        }
        noop_fixture = {
            "cleaned": 0,
            "preserved": 0,
            "providerStatus": "no_stale_intents",
            "retryable": False,
            "auditEvidenceReference": (
                "acme_dns01_audit:acme_dns01.cleanup_stale.noop:"
                "zone-hexshield-lab:_acme-challenge"
            ),
            "evidence": {"source": "manager-store"},
            "truthModel": {
                "doesNotMean": ["provider_cleanup_observed", "authoritative_absence_observed"],
                "freshManualAndSiblingTXTValuesPreserved": True,
                "means": "No stale automation-owned cleanup intents were present",
            },
        }
        hexshield_candidate.validate_dns01_cleanup_stale_fixture(
            noop_fixture, "noop fixture", noop_requirements
        )

        missing_intent = deepcopy(fixture)
        missing_intent["intents"] = ["dns01-stale-cleanup-intent-1"]
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_dns01_cleanup_stale_fixture(missing_intent, "fixture")

        duplicate_intent = deepcopy(fixture)
        duplicate_intent["intents"] = ["dns01-stale-cleanup-intent-1", "dns01-stale-cleanup-intent-1"]
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_dns01_cleanup_stale_fixture(duplicate_intent, "fixture")

        overclaimed = deepcopy(fixture)
        overclaimed["providerAbsenceProof"] = "observed"
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_dns01_cleanup_stale_fixture(overclaimed, "fixture")

        raw_txt_leak = deepcopy(fixture)
        raw_txt_leak["txtValue"] = "sensitive-challenge-value"
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_dns01_cleanup_stale_fixture(raw_txt_leak, "fixture")

        missing_evidence = deepcopy(fixture)
        del missing_evidence["evidence"]
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_dns01_cleanup_stale_fixture(missing_evidence, "fixture")

        noop_overclaim = deepcopy(noop_fixture)
        noop_overclaim["evidence"]["providerAbsenceProof"] = "observed"
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_dns01_cleanup_stale_fixture(
                noop_overclaim,
                "noop fixture",
                noop_requirements,
            )

        noop_retryable = deepcopy(noop_fixture)
        noop_retryable["retryable"] = True
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_dns01_cleanup_stale_fixture(
                noop_retryable, "noop fixture", noop_requirements
            )

        noop_with_intents = deepcopy(noop_fixture)
        noop_with_intents["intents"] = ["dns01-stale-cleanup-intent-1"]
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_dns01_cleanup_stale_fixture(
                noop_with_intents, "noop fixture", noop_requirements
            )

        missing_truth = deepcopy(fixture)
        missing_truth["truthModel"]["doesNotMean"].remove("provider_cleanup_observed")
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_dns01_cleanup_stale_fixture(missing_truth, "fixture")

    def test_hexshield_capabilities_fixture_preserves_dns01_truth_model(self) -> None:
        fixture = {
            "applicationRecord": {
                "allowedRecordTypes": sorted(hexshield_candidate.HEXSHIELD_APPLICATION_RECORD_TYPES),
                "approvedGatewayVIPRequired": True,
                "broadZoneAdministration": False,
                "cnameRequiresApproval": True,
                "completeRRSetRequired": True,
                "forbiddenRecordTypes": sorted(hexshield_candidate.HEXSHIELD_FORBIDDEN_RECORD_TYPES),
                "ttl": {"min": 30, "max": 3600},
            },
            "authorization": {
                "permissions": sorted(hexshield_candidate.HEXSHIELD_AUTHORIZATION_PERMISSIONS),
                "scopePrefixes": sorted(hexshield_candidate.HEXSHIELD_AUTHORIZATION_SCOPE_PREFIXES),
            },
            "contractVersion": "hexdns-hexshield-application-record-v1",
            "dns01": {
                "integration": "acme-dns01",
                "permissions": ["dns01:read", "dns01:present", "dns01:cleanup", "dns01:check"],
                "routes": deepcopy(hexshield_candidate.EXPECTED_DNS01_ROUTES),
                "truthModel": {
                    "acceptedIntentDoesNotMean": [
                        "agent_applied",
                        "authoritative_dns_live",
                        "dns01_propagated",
                    ],
                    "acceptedIntentStatus": "intent_recorded",
                    "authoritativePollingIsBounded": True,
                    "cleanupPreservesSiblingTXT": True,
                    "cleanupRequiresExactTXTMatch": True,
                    "dns01SuccessRequires": [
                        "fenced_agent_publication",
                        "authoritative_txt_observation",
                    ],
                    "rawTXTValueReturnedInStatus": False,
                },
                "zoneScopePattern": "dns01:zone:<zone-name>",
            },
            "operations": sorted(hexshield_candidate.REQUIRED_CAPABILITIES),
            "product": "HexDNS",
            "truthModel": {
                "authoritativeSuccessRequires": sorted(
                    hexshield_candidate.HEXSHIELD_AUTHORITATIVE_SUCCESS_REQUIRES
                ),
                "requestAccepted": "desired_state_recorded",
                "requestAcceptedDoesNotMean": sorted(
                    hexshield_candidate.HEXSHIELD_REQUEST_ACCEPTED_DOES_NOT_MEAN
                ),
            },
        }
        hexshield_candidate.validate_capabilities_fixture(
            fixture, set(fixture["operations"]), "fixture"
        )

        dns_live_claim = deepcopy(fixture)
        dns_live_claim["dns01"]["truthModel"]["acceptedIntentDoesNotMean"].remove(
            "authoritative_dns_live"
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_capabilities_fixture(
                dns_live_claim, set(fixture["operations"]), "fixture"
            )

        missing_agent_success = deepcopy(fixture)
        missing_agent_success["dns01"]["truthModel"]["dns01SuccessRequires"].remove(
            "fenced_agent_publication"
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_capabilities_fixture(
                missing_agent_success, set(fixture["operations"]), "fixture"
            )

        raw_txt_status = deepcopy(fixture)
        raw_txt_status["dns01"]["truthModel"]["rawTXTValueReturnedInStatus"] = True
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_capabilities_fixture(
                raw_txt_status, set(fixture["operations"]), "fixture"
            )

        route_drift = deepcopy(fixture)
        route_drift["dns01"]["routes"]["GetDNS01Status"] = "/api/v1/status/{intentId}"
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_capabilities_fixture(
                route_drift, set(fixture["operations"]), "fixture"
            )

        missing_permission = deepcopy(fixture)
        missing_permission["dns01"]["permissions"].remove("dns01:check")
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_capabilities_fixture(
                missing_permission, set(fixture["operations"]), "fixture"
            )

        unreviewed_record_type = deepcopy(fixture)
        unreviewed_record_type["applicationRecord"]["allowedRecordTypes"].append("TXT")
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_capabilities_fixture(
                unreviewed_record_type, set(fixture["operations"]), "fixture"
            )

        broad_scope = deepcopy(fixture)
        broad_scope["authorization"]["scopePrefixes"].append("hexshield:*")
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_capabilities_fixture(
                broad_scope, set(fixture["operations"]), "fixture"
            )

        dns_live_acceptance = deepcopy(fixture)
        dns_live_acceptance["truthModel"]["requestAcceptedDoesNotMean"].remove(
            "authoritative_dns_live"
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.validate_capabilities_fixture(
                dns_live_acceptance, set(fixture["operations"]), "fixture"
            )

    def test_hexshield_fixture_validation_coverage_rejects_uncovered_entries(self) -> None:
        covered = hexshield_candidate.schema_covered_fixture_paths() | hexshield_candidate.SEMANTIC_FIXTURES
        hexshield_candidate.require_fixture_validation_coverage(set(covered))

        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_fixture_validation_coverage(
                set(covered) | {"contracts/hexdns-hexshield/v1/fixtures/unreviewed.json"}
            )

        missing_semantic = set(covered)
        missing_semantic.remove(
            "contracts/hexdns-hexshield/v1/fixtures/application-record-desired-state-response.json"
        )
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            hexshield_candidate.require_fixture_validation_coverage(missing_semantic)

    def test_workflow_action_descriptions_separate_approval_and_execution(self) -> None:
        spec = (
            ROOT / "services/manager-api/openapi/openapi.yaml"
        ).read_text(encoding="utf-8")
        approve = spec.split("  /api/v1/change-requests/{id}/approve:\n", 1)[1].split(
            "  /api/v1/change-requests/{id}/reject:\n", 1
        )[0]
        reject = spec.split("  /api/v1/change-requests/{id}/reject:\n", 1)[1].split(
            "  /api/v1/change-requests/{id}/cancel:\n", 1
        )[0]
        schedule = spec.split("  /api/v1/change-requests/{id}/schedule:\n", 1)[1].split(
            "  /api/v1/change-requests/{id}/unschedule:\n", 1
        )[0]
        execute = spec.split("  /api/v1/change-requests/{id}/execute:\n", 1)[1].split(
            "  /api/v1/change-requests/{id}/rollback:\n", 1
        )[0]
        self.assertIn("records approval only", approve)
        self.assertIn("does not schedule or execute", approve)
        self.assertIn("records rejection only", reject)
        self.assertIn("does not schedule or execute", reject)
        self.assertIn("does not execute inline", schedule)
        self.assertIn("Approved state", schedule)
        self.assertIn("scheduledFor", schedule)
        self.assertIn("durable-worker feature flags are enabled", schedule)
        self.assertIn("claim and execute the request after it becomes due", schedule)
        self.assertIn("separate from approval and scheduling", execute)
        self.assertIn("accepts only zero request-body bytes", execute)
        self.assertIn("REQUEST_BODY_NOT_ALLOWED", execute)
        self.assertNotIn("\n      requestBody:", execute)
        schedule_schema = spec.split("    ChangeRequestScheduleRequest:\n", 1)[1].split(
            "    ChangeRequest:\n", 1
        )[0]
        self.assertIn("additionalProperties: false", schedule_schema)

        lifecycle = (
            ROOT / "docs/architecture/DNS_STATE_AND_LIFECYCLE.md"
        ).read_text(encoding="utf-8")
        prd = (ROOT / "docs/product/PRD_HexDNS_Airgap.md").read_text(
            encoding="utf-8"
        )
        frd = (ROOT / "docs/product/FRD_HexDNS_Airgap.md").read_text(
            encoding="utf-8"
        )
        nfr = (ROOT / "docs/technical/NFR_HexDNS_Airgap.md").read_text(
            encoding="utf-8"
        )
        limitations = (ROOT / "docs/release/KNOWN_LIMITATIONS.md").read_text(
            encoding="utf-8"
        )
        schedule_contract = (
            ROOT
            / "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/WORKFLOW_SCHEDULE_SEMANTICS_CONTRACT.md"
        ).read_text(encoding="utf-8")
        request_detail = (
            ROOT / "hexdns-console/src/routes/_app.requests.$id.tsx"
        ).read_text(encoding="utf-8")
        self.assertIn(
            "Approval, rejection, scheduling and execution are separate commands",
            lifecycle,
        )
        self.assertIn(
            "Scheduling atomically stores timing plus a durable job", prd
        )
        self.assertIn("Execute remains separate from approval and scheduling", frd)
        self.assertIn(
            "Approval, rejection, scheduling and execution labels", nfr
        )
        self.assertIn("unsupported requester-notification claim", limitations)
        self.assertIn(
            "Scheduling is a control-plane metadata command", schedule_contract
        )
        self.assertIn(
            "Time passing does not execute a scheduled request", schedule_contract
        )
        self.assertIn(
            "no background scheduler exists", schedule_contract
        )
        self.assertIn("single due Scheduled request", schedule_contract)
        self.assertIn("ignores supplied body bytes", schedule_contract)
        self.assertIn("Unschedule", schedule_contract)
        self.assertIn("after a successful due-list scan", schedule_contract)
        self.assertIn("no request-size limit", schedule_contract)
        self.assertIn("no durable idempotency reservation", schedule_contract)
        self.assertIn("pre-start failures are not reserved", schedule_contract)
        self.assertIn("approval summary is present", schedule_contract)
        self.assertIn("HEXDNS_BLOCK_STALE_DIFF_EXECUTION=true", schedule_contract)
        self.assertIn("does not enable `HEXDNS_ENABLE_WORKFLOW_SCHEDULER`", schedule_contract)
        self.assertIn(
            "does not claim the console already conforms", schedule_contract
        )
        self.assertIn("Approve this change request?", request_detail)
        self.assertIn("Approval does not schedule, execute, or publish", request_detail)
        self.assertIn("Approve request", request_detail)
        self.assertIn("Approval recorded", request_detail)
        self.assertIn("Closes this request without applying the change", request_detail)
        self.assertIn("rejection recorded in audit trail", request_detail)
        self.assertNotIn("Approve & execute", request_detail)
        self.assertNotIn("Approve and execute this change?", request_detail)
        self.assertNotIn("queued for execution", request_detail)
        self.assertNotIn("requester will be notified", request_detail.lower())

        with (ROOT / "docs/planning/HEXDNS_DELIVERY_TRACKER.csv").open(
            newline="", encoding="utf-8"
        ) as handle:
            rows = {row["ID"]: row for row in csv.DictReader(handle)}
        self.assertEqual(rows["HDNS-B0002"]["Status"], "Done")

    def test_record_crud_descriptions_separate_persistence_from_publication(self) -> None:
        spec = (
            ROOT / "services/manager-api/openapi/openapi.yaml"
        ).read_text(encoding="utf-8")
        create = spec.split("  /api/v1/zones/{id}/records:\n", 1)[1].split(
            "  /api/v1/zones/{id}/engine/export:\n", 1
        )[0]
        update_delete = spec.split("  /api/v1/records/{id}:\n", 1)[1].split(
            "  /api/v1/records/search:\n", 1
        )[0]
        for operation in (create, update_delete):
            self.assertIn("Manager control-plane state only", operation)
            self.assertIn("does not create a change request", operation)
            self.assertIn("does not call the DNS provider", operation)
            self.assertIn("does not prove DNS publication", operation)

        lifecycle = (
            ROOT / "docs/architecture/DNS_STATE_AND_LIFECYCLE.md"
        ).read_text(encoding="utf-8")
        as_built = (
            ROOT / "docs/architecture/AS_BUILT_HEXDNS_V1.md"
        ).read_text(encoding="utf-8")
        prd = (ROOT / "docs/product/PRD_HexDNS_Airgap.md").read_text(
            encoding="utf-8"
        )
        frd = (ROOT / "docs/product/FRD_HexDNS_Airgap.md").read_text(
            encoding="utf-8"
        )
        limitations = (ROOT / "docs/release/KNOWN_LIMITATIONS.md").read_text(
            encoding="utf-8"
        )
        contract = (
            ROOT
            / "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/RECORD_PUBLICATION_SEMANTICS_CONTRACT.md"
        ).read_text(encoding="utf-8")
        record_editor = (
            ROOT / "hexdns-console/src/routes/_app.zones.$id.tsx"
        ).read_text(encoding="utf-8")

        self.assertIn("Manager record `active` is not serving-state Active", lifecycle)
        self.assertIn("CRUD response proves only Manager persistence", lifecycle)
        self.assertIn("separate `/api/v1/dns/apply`", as_built)
        self.assertIn("must not claim approval, propagation, verification, or Active state", prd)
        self.assertIn("must not claim workflow creation, publication or propagation", frd)
        self.assertIn("Record applied", limitations)
        self.assertIn("Propagated to authoritative servers", limitations)
        self.assertIn("Manager persistence is not DNS publication", contract)
        self.assertIn("Direct apply is a separate compatibility path", contract)
        self.assertIn("Target governed publication", contract)

        self.assertIn('"Manager record created"', record_editor)
        self.assertIn('"Manager record updated"', record_editor)
        self.assertIn('"Manager record disabled"', record_editor)
        self.assertIn("Stores Manager control-plane state only", record_editor)
        self.assertIn("DNS publication is a separate authorized action", record_editor)
        self.assertIn("does not create a change request or remove the value from DNS", record_editor)
        self.assertNotIn('"Record applied"', record_editor)
        self.assertNotIn('"Propagated to authoritative servers."', record_editor)
        self.assertNotIn('"Submitted for approval"', record_editor)
        self.assertNotIn('"Change request submitted"', record_editor)

    def test_acme_dns01_schema_advertises_agent_cleanup_truth_states(self) -> None:
        spec = (
            ROOT / "services/manager-api/openapi/openapi.yaml"
        ).read_text(encoding="utf-8")
        schema = spec.split("    ACMEDNS01RecordResult:\n", 1)[1].split(
            "    ACMEDNS01CleanupStaleResult:\n", 1
        )[0]
        evidence_schema = spec.split("    ACMEDNS01MutationEvidence:\n", 1)[1].split(
            "    ACMEDNS01CheckResult:\n", 1
        )[0]
        hexshield_candidate.require_openapi_component_enums(
            "services/manager-api/openapi/openapi.yaml",
            {
                "ACMEDNS01RecordIntentStatus": hexshield_candidate.MANAGER_ACME_DNS01_RECORD_INTENT_STATUSES,
                "ACMEDNS01RecordProviderStatus": hexshield_candidate.MANAGER_ACME_DNS01_RECORD_PROVIDER_STATUSES,
                "ACMEDNS01RecordPropagationState": hexshield_candidate.MANAGER_ACME_DNS01_RECORD_PROPAGATION_STATES,
                "ACMEDNS01CleanupStaleProviderStatus": hexshield_candidate.MANAGER_ACME_DNS01_CLEANUP_STALE_PROVIDER_STATUSES,
                "ACMEDNS01CleanupStalePropagationState": hexshield_candidate.MANAGER_ACME_DNS01_CLEANUP_STALE_PROPAGATION_STATES,
            },
        )
        hexshield_candidate.require_openapi_property_refs(
            "services/manager-api/openapi/openapi.yaml",
            {
                ("ACMEDNS01RecordResult", "intentStatus"): "#/components/schemas/ACMEDNS01RecordIntentStatus",
                ("ACMEDNS01RecordResult", "providerStatus"): "#/components/schemas/ACMEDNS01RecordProviderStatus",
                ("ACMEDNS01RecordResult", "propagationState"): "#/components/schemas/ACMEDNS01RecordPropagationState",
                (
                    "ACMEDNS01CleanupStaleResult",
                    "providerStatus",
                ): "#/components/schemas/ACMEDNS01CleanupStaleProviderStatus",
                (
                    "ACMEDNS01CleanupStaleResult",
                    "propagationState",
                ): "#/components/schemas/ACMEDNS01CleanupStalePropagationState",
            },
        )
        for value in (
            "requested",
            "desired",
            "queued",
            "delivered",
            "agent_acknowledged",
            "cleanup_requested",
            "cleanup_desired",
            "cleaned",
            "intent_recorded",
            "cleanup_intent_recorded",
            "cleanup_observed",
            "no_stale_intents",
            "awaiting_agent_publication",
            "awaiting_agent_cleanup",
        ):
            self.assertIn(value, spec)
        self.assertIn("providerStatus=no_stale_intents", spec)
        self.assertIn("retryable=false", spec)
        self.assertIn("no-op result", spec)
        self.assertIn("not provider cleanup proof or authoritative DNS absence proof", spec)
        for ref in (
            "#/components/schemas/ACMEDNS01RecordIntentStatus",
            "#/components/schemas/ACMEDNS01RecordProviderStatus",
            "#/components/schemas/ACMEDNS01RecordPropagationState",
        ):
            self.assertIn(ref, schema)
        self.assertIn("manager-dns-provider-readback-and-authoritative-query", spec)
        self.assertIn("fenced-agent-cleanup-observation", spec)
        for ref in (
            "#/components/schemas/ACMEDNS01MutationEvidenceSource",
            "#/components/schemas/ACMEDNS01MutationEvidenceMode",
            "#/components/schemas/ACMEDNS01EvidenceFreshness",
            "#/components/schemas/ACMEDNS01CertificateRole",
            "#/components/schemas/ACMEDNS01CertificateLifecycleOwner",
        ):
            self.assertIn(ref, evidence_schema)

    def test_manager_dns01_status_contract_documents_non_ambiguous_proof_booleans(self) -> None:
        spec = (
            ROOT / "services/manager-api/openapi/openapi.yaml"
        ).read_text(encoding="utf-8")
        status_schema = spec.split("    ACMEDNS01StatusResult:\n", 1)[1].split(
            "    ACMEDNS01CleanupStaleResult:\n", 1
        )[0]
        evidence_schema = spec.split("    ACMEDNS01MutationEvidence:\n", 1)[1].split(
            "    ACMEDNS01CheckResult:\n", 1
        )[0]

        for fragment in (
            "non-ambiguous retained proof chain",
            "Contradictory terminal failed, expired, or ambiguous labels suppress this field",
            "Terminal failed, expired, or ambiguous labels with contradictory success proof suppress this field",
            "Use providerStatus, agentStatus, and propagationState when any retained proof chain is ambiguous",
            "Ambiguous status responses blank proof and progress timestamps",
            "Ambiguous status responses blank delivery proof markers",
            "Ambiguous status responses blank stale failure markers",
        ):
            self.assertIn(fragment, status_schema)
        self.assertIn(
            "Uses only non-ambiguous authoritative or cleanup proof projected by the status result",
            evidence_schema,
        )

    def test_request_detail_distinguishes_loading_failure_and_unknown_id(self) -> None:
        detail = (
            ROOT / "hexdns-console/src/routes/_app.requests.$id.tsx"
        ).read_text(encoding="utf-8")
        spec = (
            ROOT / "hexdns-console/e2e/specs/request-detail-state-contract.spec.ts"
        ).read_text(encoding="utf-8")
        playwright = (ROOT / "hexdns-console/playwright.config.ts").read_text(
            encoding="utf-8"
        )
        package = (ROOT / "hexdns-console/package.json").read_text(
            encoding="utf-8"
        )
        limitations = (ROOT / "docs/release/KNOWN_LIMITATIONS.md").read_text(
            encoding="utf-8"
        )

        self.assertIn('dataSource === "api-loading"', detail)
        self.assertIn("Loading request details", detail)
        self.assertIn("isApiMode && changeRequestsQuery.isError", detail)
        self.assertIn("Request details unavailable", detail)
        self.assertIn("apiErrorMessage(changeRequestsQuery.error)", detail)
        self.assertIn("Retry loading request", detail)
        self.assertIn("The Manager request collection loaded successfully", detail)
        self.assertIn("Back to requests", detail)
        self.assertIn("distinguishes loading from a loaded request", spec)
        self.assertIn("sanitized API failure and recovers only after retry", spec)
        self.assertIn("unknown ID only after a successful collection response", spec)
        self.assertIn("request-detail-state-contract.spec.ts", playwright)
        self.assertIn("request-detail-state-contract.spec.ts", package)
        self.assertIn("B0024 loading/failure/unknown-ID states", limitations)
        self.assertNotIn(
            "Request detail still conflates loading, API failure and unknown ID",
            limitations,
        )

    def test_actor_authorization_field_contract_separates_scope_from_permissions(self) -> None:
        openapi = (
            ROOT / "services/manager-api/openapi/openapi.yaml"
        ).read_text(encoding="utf-8")
        actor_schema = openapi.split("    Actor:\n", 1)[1].split(
            "    AuthUser:\n", 1
        )[0]
        trust = (
            ROOT / "docs/architecture/SECURITY_AND_TRUST_BOUNDARIES.md"
        ).read_text(encoding="utf-8")
        contract = (
            ROOT
            / "docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/ACTOR_AUTHORIZATION_FIELD_CONTRACT.md"
        ).read_text(encoding="utf-8")
        manager_actor = (
            ROOT / "services/manager-api/internal/auth/auth.go"
        ).read_text(encoding="utf-8")
        manager_rbac = (
            ROOT / "services/manager-api/internal/rbac/rbac.go"
        ).read_text(encoding="utf-8")
        manager_api = (
            ROOT / "services/manager-api/internal/api/server.go"
        ).read_text(encoding="utf-8")
        frontend_auth = (
            ROOT / "hexdns-console/src/lib/api/auth.tsx"
        ).read_text(encoding="utf-8")
        frontend_role = (
            ROOT / "hexdns-console/src/lib/role.tsx"
        ).read_text(encoding="utf-8")
        browser_contract = (
            ROOT / "hexdns-console/e2e/specs/actor-contract.spec.ts"
        ).read_text(encoding="utf-8")

        self.assertIn("Canonical runtime actor projection", actor_schema)
        self.assertIn("credential restrictions", actor_schema)
        self.assertIn("Manager-computed intersection", actor_schema)
        self.assertIn(
            "required: [id, type, displayName, roles, scopes, permissions]",
            actor_schema,
        )
        self.assertIn("permissions:", actor_schema)
        self.assertIn("`type` is the actor-kind field", trust)
        self.assertIn("`scopes` is a credential restriction", trust)
        self.assertIn("`permissions` is the effective-grant projection", trust)
        self.assertIn("Manager RBAC remains authoritative", trust)
        self.assertIn('Permissions []string `json:"permissions"`', manager_actor)
        self.assertIn("func EffectivePermissions", manager_rbac)
        self.assertIn("rbac.EffectivePermissions(user.Roles, scopes)", manager_api)
        self.assertIn('type: "user" | "api_token" | "node" | "system"', frontend_auth)
        self.assertIn("const permissions = requiredActorStringArray", frontend_auth)
        self.assertIn("useRoleCapability", frontend_role)
        self.assertIn("malformed actor projection fails", browser_contract)
        self.assertIn("Baseline executable contradiction", contract)
        self.assertIn("Target actor response", contract)
        self.assertIn("intersection of role grants and token scopes", contract)
        self.assertIn("T0385", contract)

    def test_route_inventory_covers_every_openapi_verb_and_api_go_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            api_dir = Path(directory)
            verbs = ("GET", "PUT", "POST", "DELETE", "OPTIONS", "HEAD", "PATCH", "TRACE")
            (api_dir / "routes.go").write_text(
                "package fixture\n"
                + "\n".join(
                    f'mux.HandleFunc("{verb} /{verb.lower()}", handler)'
                    for verb in verbs[:4]
                ),
                encoding="utf-8",
            )
            (api_dir / "more.go").write_text(
                "package fixture\n"
                + "\n".join(
                    f'mux.Handle("{verb} /{verb.lower()}", handler)'
                    for verb in verbs[4:]
                ),
                encoding="utf-8",
            )
            (api_dir / "ignored_test.go").write_text(
                'package fixture\nmux.HandleFunc("GET /test-only", handler)\n',
                encoding="utf-8",
            )
            routes, errors = route_validator.scan_server_routes(api_dir)
        self.assertEqual(errors, [])
        self.assertEqual(routes, {f"{verb} /{verb.lower()}" for verb in verbs})

    def test_nonliteral_route_registration_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            api_dir = Path(directory)
            (api_dir / "routes.go").write_text(
                "package fixture\n"
                "mux.HandleFunc(routePattern, handler)\n"
                'mux.HandleFunc("CONNECT /tunnel", handler)\n',
                encoding="utf-8",
            )
            routes, errors = route_validator.scan_server_routes(api_dir)
        self.assertEqual(routes, set())
        self.assertEqual(len(errors), 2)
        self.assertTrue(any("non-literal" in error for error in errors))
        self.assertTrue(any("unrecognized" in error for error in errors))

    def test_compose_parser_detects_missing_controls(self) -> None:
        blocks = compose_validator.service_blocks(
            "services:\n  unsafe:\n    image: example.invalid/test:1\n"
        )
        self.assertEqual(blocks[0][0], "unsafe")
        findings = compose_validator.static_findings(
            ROOT, [("fixture", "services:\n  unsafe:\n    image: example.invalid/test:1\n")], []
        )
        self.assertTrue(any("missing read-only root" in finding for finding in findings))

    def test_compose_source_rejects_latest_and_release_placeholders(self) -> None:
        handle = tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", suffix=".yml", delete=False
        )
        with handle:
            handle.write(
                "services:\n"
                "  floating:\n"
                "    image: example.invalid/runtime:latest\n"
                "  placeholder:\n"
                "    image: registry.invalid/runtime:REPLACE_ME\n"
            )
        path = Path(handle.name)
        self.addCleanup(path.unlink, missing_ok=True)
        findings = compose_validator.static_findings(ROOT, [], [path])
        joined = "\n".join(findings)
        self.assertIn("floating latest image tag", joined)
        self.assertIn("unresolved release/configuration placeholder", joined)

    def test_compose_environment_and_command_ignore_ambient_overrides(self) -> None:
        environment = compose_validator.controlled_environment(
            {
                "PATH": "/usr/bin",
                "HOME": "/tmp/home",
                "HEXDNS_MANAGER_IMAGE": "attacker.invalid/override:latest",
                "HEXDNS_MANAGER_DB_PASSWORD": "ambient-secret",
            }
        )
        self.assertEqual(
            environment["HEXDNS_MANAGER_IMAGE"],
            compose_validator.VALIDATION_IMAGES["HEXDNS_MANAGER_IMAGE"],
        )
        self.assertEqual(
            environment["HEXDNS_FRONTEND_QUALITY_IMAGE_ID"],
            "sha256:" + "3" * 64,
        )
        self.assertNotIn("HEXDNS_MANAGER_DB_PASSWORD", environment)
        command = compose_validator.compose_command(
            "docker", "fixture", [Path("/tmp/compose.yml")]
        )
        self.assertIn("--env-file", command)
        self.assertEqual(command[command.index("--env-file") + 1], os.devnull)

    def test_compose_hardening_detects_obvious_boundaries_without_secret_leak(self) -> None:
        secret = "do-not-print-this-value"
        rendered = (
            "services:\n"
            "  unsafe:\n"
            "    image: example.invalid/unsafe:latest\n"
            "    privileged: true\n"
            "    network_mode: host\n"
            "    cap_add:\n"
            "      - SYS_ADMIN\n"
            "    environment:\n"
            f"      DATABASE_PASSWORD: {secret}\n"
            "    ports:\n"
            "      - mode: ingress\n"
            "        target: 5432\n"
            "        published: '5432'\n"
            "        protocol: tcp\n"
            "    volumes:\n"
            "      - type: bind\n"
            "        source: /var/run/docker.sock\n"
            "        target: /var/run/docker.sock\n"
        )
        findings = compose_validator.static_findings(ROOT, [("fixture", rendered)], [])
        joined = "\n".join(findings)
        for marker in (
            "privileged container",
            "Docker socket mount",
            "rendered image identity is unpinned or uses latest",
            "host network namespace",
            "adds Linux capabilities",
            "inline sensitive environment value for DATABASE_PASSWORD",
            "sensitive host bind mount",
            "wildcard host exposure",
        ):
            self.assertIn(marker, joined)
        self.assertNotIn(secret, joined)

    def test_manager_image_rejects_unpropagated_version_tokens(self) -> None:
        dockerfile = self.write_dockerfile(
            "FROM golang:1 AS build\n"
            "ARG VERSION\n"
            "COPY VERSION /src/VERSION\n"
            "FROM scratch\n"
            "# HEXDNS_MANAGER_VERSION is intentionally only a comment\n"
            "COPY --from=build /out/server /server\n"
        )
        self.assertFalse(version_validator.manager_image_has_version_source(dockerfile))

    def test_manager_image_accepts_concrete_runtime_version_sources(self) -> None:
        copied = self.write_dockerfile(
            "FROM scratch\nCOPY VERSION /app/VERSION\n"
        )
        injected = self.write_dockerfile(
            "FROM scratch\nARG VERSION\nENV HEXDNS_MANAGER_VERSION=${VERSION}\n"
        )
        self.assertFalse(version_validator.manager_image_has_version_source(copied))
        self.assertTrue(version_validator.manager_image_has_version_source(injected))


class VersionIdentityContractMixin:
    CONTRACT_INPUTS = (
        ".dockerignore",
        "VERSION",
        "Makefile",
        "services/manager-api/cmd/hexdns-manager/main.go",
        "services/manager-api/internal/config/config.go",
        "services/manager-api/openapi/openapi.yaml",
        "services/agent/cmd/hexdns-agent/main.go",
        "services/agent/internal/diagnostics/diagnostics.go",
        "hexdns-console/src/lib/api/config.ts",
        "hexdns-console/vite.config.ts",
        "hexdns-console/src/components/app/SidebarNav.tsx",
        "hexdns-console/src/components/app/TopBar.tsx",
        "hexdns-console/src/routes/login.tsx",
        "hexdns-console/package.json",
        "hexdns-console/.env.example",
        "deploy/onprem/images/manager-api.Dockerfile",
        "deploy/onprem/images/console.Dockerfile",
        "deploy/onprem/scripts/build-dev-images.sh",
        "deploy/onprem/scripts/configure-single-host-dev.sh",
        "deploy/onprem/scripts/reset-single-host-dev.sh",
        "deploy/lab/docker-compose.yml",
        "deploy/lab/docker-compose.private.yml",
        "scripts/dev/lab-agent-smoke.sh",
        "scripts/dev/lab-agent-secure-smoke.sh",
        "scripts/dev/lab-service-health-smoke.sh",
        "scripts/dev/log-redaction-smoke.sh",
        "scripts/airgap/create-offline-bundle.sh",
        "scripts/airgap/create-dev-offline-bundle.sh",
        "scripts/release/create-rc-bundle.sh",
        "scripts/release/rc-validate.sh",
    )

    def contract_fixture(self) -> tuple[tempfile.TemporaryDirectory[str], Path]:
        temporary = tempfile.TemporaryDirectory()
        root = Path(temporary.name)
        for relative in self.CONTRACT_INPUTS:
            destination = root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / relative, destination)
        return temporary, root

    def test_product_version_reader_fails_closed(self) -> None:
        product_version = load_module(
            "hexdns_product_version", "scripts/release/product_version.py"
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "VERSION"
            path.write_text("9.8.7-test.1\n", encoding="utf-8")
            self.assertEqual(product_version.read_product_version(path), "9.8.7-test.1")
            product_version.require_matching_value("explicit", "9.8.7-test.1", "9.8.7-test.1")

            for value in (
                "",
                "   \n",
                "v9.8.7-test.1\n",
                "9.8\n",
                "01.8.7\n",
                "9.8.7-01\n",
                "9.8.7+local\n",
                "9.8.7 test\n",
                "9.8.7-test.1",
                "9.8.7\nsecond\n",
            ):
                path.write_text(value, encoding="utf-8")
                with self.subTest(value=value), self.assertRaises(ValueError):
                    product_version.read_product_version(path)

            path.unlink()
            with self.assertRaises(ValueError):
                product_version.read_product_version(path)
            for override in ("", "v9.8.7-test.1", "9.8.7-other"):
                with self.subTest(override=override), self.assertRaises(ValueError):
                    product_version.require_matching_value(
                        "explicit", override, "9.8.7-test.1"
                    )


class VersionAndArtifactIdentityTests(VersionIdentityContractMixin, unittest.TestCase):
    VERSION = "9.8.7-test.1"

    def verifier(self):
        return load_module(
            "hexdns_verify_artifact_versions",
            "scripts/airgap/verify-artifact-versions.py",
        )

    def rewrite_manifest(self, bundle: Path, manifest: dict) -> None:
        manifest_path = bundle / "manifest.json"
        manifest_path.write_text(json.dumps(manifest) + "\n", encoding="utf-8")
        manifest_hash = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
        (bundle / "manifest.sha256").write_text(
            f"{manifest_hash}  manifest.json\n", encoding="ascii"
        )

    def rewrite_bundle_artifact(self, bundle: Path, relative: str, body: bytes) -> None:
        path = bundle / relative
        path.write_bytes(body)
        manifest_path = bundle / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        for item in manifest["artifacts"]:
            if item["path"] == relative:
                item["sizeBytes"] = len(body)
                item["sha256"] = hashlib.sha256(body).hexdigest()
                break
        checksum_body = "".join(
            f"{item['sha256']}  {item['path']}\n"
            for item in manifest["artifacts"]
            if item["path"] != "checksums.sha256"
        ).encode()
        (bundle / "checksums.sha256").write_bytes(checksum_body)
        for item in manifest["artifacts"]:
            if item["path"] == "checksums.sha256":
                item["sizeBytes"] = len(checksum_body)
                item["sha256"] = hashlib.sha256(checksum_body).hexdigest()
                break
        self.rewrite_manifest(bundle, manifest)

    def advisory_manifest_fixture(self, *, source_commit: str = "abcdef0") -> dict:
        return {
            "schemaVersion": "hexdns.airgap.advisories/v1",
            "product": "HexDNS Airgap",
            "bundleVersion": self.VERSION,
            "sourceCommit": source_commit,
            "generatedAt": "2026-07-12T00:00:00Z",
            "ingestionPolicy": {
                "offlineOnly": True,
                "networkFetchAllowed": False,
                "failClosedOnInvalidAdvisory": True,
                "humanTriageRequiredForAffected": True,
                "requiredFields": [
                    "id",
                    "source",
                    "severity",
                    "status",
                    "components",
                    "summary",
                    "triage",
                ],
            },
            "advisories": [],
        }

    def vulnerability_report_fixture(self, *, source_commit: str = "abcdef0") -> dict:
        return {
            "schemaVersion": "hexdns.airgap.vulnerability-report/v1",
            "product": "HexDNS Airgap",
            "bundleVersion": self.VERSION,
            "sourceCommit": source_commit,
            "generatedAt": "2026-07-12T00:00:00Z",
            "scanner": {
                "mode": "placeholder",
                "networkFetchAllowed": False,
                "humanTriageRequiredForFindings": True,
                "legalReviewRequired": True,
            },
            "vulnerabilities": [],
            "limitations": [
                "Placeholder only; run approved offline vulnerability scanning and human triage before production release."
            ],
        }

    def sbom_placeholder_fixture(self, *, source_commit: str = "abcdef0") -> dict:
        return {
            "schemaVersion": "hexdns.airgap.sbom-placeholder/v1",
            "product": "HexDNS Airgap",
            "bundleVersion": self.VERSION,
            "sourceCommit": source_commit,
            "generatedAt": "2026-07-12T00:00:00Z",
            "placeholder": True,
            "networkFetchAllowed": False,
            "limitations": [
                "Placeholder only; generate SPDX or CycloneDX before production release."
            ],
            "components": [],
        }

    def license_summary_fixture(self, *, source_commit: str = "abcdef0") -> bytes:
        return (
            "# HexDNS Airgap License Summary Placeholder\n"
            "\n"
            f"Bundle version: {self.VERSION}\n"
            f"Source commit: {source_commit}\n"
            "Network fetch allowed: no\n"
            "License completeness: not claimed\n"
            "Source-offer material: not included\n"
            "Production release gate: legal review required\n"
            "\n"
            "Placeholder only; complete legal review remains external.\n"
        ).encode()

    def oss_notices_fixture(self, *, source_commit: str = "abcdef0") -> bytes:
        return (
            "# HexDNS Airgap OSS Notices Placeholder\n"
            "\n"
            f"Bundle version: {self.VERSION}\n"
            f"Source commit: {source_commit}\n"
            "Network fetch allowed: no\n"
            "OSS notice completeness: not claimed\n"
            "Third-party license texts: not included\n"
            "Production release gate: legal review required\n"
            "\n"
            "Placeholder only; complete third-party notices remain external.\n"
        ).encode()

    def package_placeholder_fixture(self, *, source_commit: str = "abcdef0") -> bytes:
        return (
            "# HexDNS Airgap Package Mirror Placeholder\n"
            "\n"
            f"Bundle version: {self.VERSION}\n"
            f"Source commit: {source_commit}\n"
            "Network fetch allowed: no\n"
            "Package mirror completeness: not claimed\n"
            "Package archives included: no\n"
            "Production release gate: approved offline package mirror required\n"
            "\n"
            "Placeholder only; reviewed package archives remain external.\n"
        ).encode()

    def rpm_package_list_fixture(self, *, source_commit: str = "abcdef0") -> bytes:
        return (
            "# HexDNS Airgap RPM Package List Placeholder\n"
            "\n"
            f"Bundle version: {self.VERSION}\n"
            f"Source commit: {source_commit}\n"
            "Network fetch allowed: no\n"
            "Package list completeness: bounded placeholder\n"
            "Package archives included: no\n"
            "Production release gate: approved offline package mirror required\n"
            "\n"
            "ca-certificates\n"
            "tar\n"
            "gzip\n"
            "docker\n"
            "docker-compose-plugin\n"
        ).encode()

    def deb_package_list_fixture(self, *, source_commit: str = "abcdef0") -> bytes:
        return (
            "# HexDNS Airgap DEB Package List Placeholder\n"
            "\n"
            f"Bundle version: {self.VERSION}\n"
            f"Source commit: {source_commit}\n"
            "Network fetch allowed: no\n"
            "Package list completeness: bounded placeholder\n"
            "Package archives included: no\n"
            "Production release gate: approved offline package mirror required\n"
            "\n"
            "ca-certificates\n"
            "tar\n"
            "gzip\n"
            "docker.io\n"
            "docker-compose-plugin\n"
        ).encode()

    def write_bundle(self, root: Path) -> Path:
        bundle = root / "bundle"
        if bundle.exists():
            shutil.rmtree(bundle)
        (bundle / "bin").mkdir(parents=True)
        (bundle / "images").mkdir()
        (bundle / "licenses").mkdir()
        (bundle / "packages").mkdir()
        (bundle / "scripts").mkdir()
        (bundle / "sbom").mkdir()
        (bundle / "security").mkdir()
        manager_image = f"hexdns/manager-api:{self.VERSION}"
        console_image = f"hexdns/console:{self.VERSION}"
        advisory_body = (
            json.dumps(self.advisory_manifest_fixture(), indent=2) + "\n"
        ).encode()
        vulnerability_body = (
            json.dumps(self.vulnerability_report_fixture(), indent=2) + "\n"
        ).encode()
        files = {
            "VERSION": (self.VERSION + "\n").encode(),
            "bin/hexdns-manager": b"manager fixture\n",
            "bin/hexdns-agent": b"agent fixture\n",
            "images/images.txt": (
                manager_image + "\n" + console_image + "\n"
            ).encode(),
            "licenses/LICENSES_SUMMARY.md": self.license_summary_fixture(),
            "licenses/OSS_NOTICES.md": self.oss_notices_fixture(),
            "packages/README.md": self.package_placeholder_fixture(),
            "packages/package-list.rpm.txt": self.rpm_package_list_fixture(),
            "packages/package-list.deb.txt": self.deb_package_list_fixture(),
            "sbom/sbom-placeholder.json": (
                json.dumps(self.sbom_placeholder_fixture(), indent=2) + "\n"
            ).encode(),
            "security/advisories.json": advisory_body,
            "security/vulnerability-report-placeholder.json": vulnerability_body,
            "scripts/verify-packages.sh": b"#!/usr/bin/env sh\nexit 0\n",
        }
        artifacts = []
        for relative, body in files.items():
            path = bundle / relative
            path.write_bytes(body)
            path.chmod(0o755 if relative.startswith("bin/") else 0o644)
            artifacts.append(
                {
                    "path": relative,
                    "component": relative.split("/", 1)[0],
                    "sizeBytes": len(body),
                    "sha256": hashlib.sha256(body).hexdigest(),
                    "mode": "0o755" if relative.startswith("bin/") else "0o644",
                }
            )
        checksum_body = "".join(
            f"{item['sha256']}  {item['path']}\n" for item in artifacts
        ).encode()
        (bundle / "checksums.sha256").write_bytes(checksum_body)
        artifacts.append(
            {
                "path": "checksums.sha256",
                "component": "metadata",
                "sizeBytes": len(checksum_body),
                "sha256": hashlib.sha256(checksum_body).hexdigest(),
                "mode": "0o644",
            }
        )
        manifest = {
            "schemaVersion": "hexdns.airgap.bundle/v1",
            "product": "HexDNS Airgap",
            "productVersion": self.VERSION,
            "bundleVersion": self.VERSION,
            "builtAt": "2026-07-12T00:00:00Z",
            "git": {"commit": "abcdef0", "dirty": True},
            "buildHost": {"os": "Test", "arch": "test", "python": "3.test"},
            "artifacts": artifacts,
            "releaseImages": {
                "manager": manager_image,
                "console": console_image,
            },
            "antiRollback": {
                "enabled": True,
                "policyVersion": 1,
                "minimumAcceptedBundleVersion": self.VERSION,
                "sourceCommit": "abcdef0",
                "rejectOlderBundleVersion": True,
                "rejectUnknownInstalledVersion": True,
            },
            "advisoryIngestion": {
                "enabled": True,
                "policyVersion": 1,
                "advisoryFile": "security/advisories.json",
                "offlineOnly": True,
                "networkFetchAllowed": False,
                "failClosedOnInvalidAdvisory": True,
                "humanTriageRequiredForAffected": True,
            },
            "buildInputs": {
                "goImageReference": "golang:1.22-alpine",
                "goImageId": "sha256:" + "a" * 64,
                "goImagePlatform": "linux/test",
            },
            "supportedInstallModes": ["test"],
            "requiredRuntimeTools": ["docker"],
            "requiredPorts": [53],
            "minimumResources": {"cpuCores": 1, "memoryMiB": 1, "diskGiB": 1},
            "components": ["test artifacts"],
            "signature": {
                "enabled": False,
                "algorithm": "none",
                "keyId": "",
                "signatureFile": "manifest.sig",
                "publicKeyRequired": False,
            },
            "warnings": [],
        }
        (bundle / "manifest.json").write_text(
            json.dumps(manifest) + "\n", encoding="utf-8"
        )
        manifest_hash = hashlib.sha256((bundle / "manifest.json").read_bytes()).hexdigest()
        (bundle / "manifest.sha256").write_text(
            f"{manifest_hash}  manifest.json\n", encoding="ascii"
        )
        (bundle / "manifest.sig").write_text("SIGNING_DISABLED\n", encoding="ascii")
        return bundle

    def test_bundle_metadata_requires_one_canonical_identity_and_real_executables(self) -> None:
        verifier = self.verifier()
        with tempfile.TemporaryDirectory(prefix="hexdns-artifact-version-") as directory:
            bundle = self.write_bundle(Path(directory))
            version, _ = verifier.verify_bundle_metadata(bundle)
            self.assertEqual(version, self.VERSION)

            (bundle / "VERSION").write_text("v9.8.7-test.1\n", encoding="utf-8")
            with self.assertRaises(verifier.ArtifactVerificationError):
                verifier.verify_bundle_metadata(bundle)

            for mutation in ("missing anti rollback", "stale anti rollback version", "stale anti rollback commit"):
                bundle = self.write_bundle(Path(directory))
                manifest_path = bundle / "manifest.json"
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                if mutation == "missing anti rollback":
                    del manifest["antiRollback"]
                elif mutation == "stale anti rollback version":
                    manifest["antiRollback"]["minimumAcceptedBundleVersion"] = "9.8.7-stale"
                else:
                    manifest["antiRollback"]["sourceCommit"] = "1234567"
                self.rewrite_manifest(bundle, manifest)
                with self.subTest(mutation=mutation), self.assertRaises(
                    verifier.ArtifactVerificationError
                ):
                    verifier.verify_bundle_metadata(bundle)

            for mutation in (
                "missing advisory metadata",
                "network advisory fetch",
                "missing advisory artifact",
            ):
                bundle = self.write_bundle(Path(directory))
                manifest_path = bundle / "manifest.json"
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                if mutation == "missing advisory metadata":
                    del manifest["advisoryIngestion"]
                elif mutation == "network advisory fetch":
                    manifest["advisoryIngestion"]["networkFetchAllowed"] = True
                else:
                    manifest["artifacts"] = [
                        item
                        for item in manifest["artifacts"]
                        if item["path"] != "security/advisories.json"
                    ]
                self.rewrite_manifest(bundle, manifest)
                with self.subTest(mutation=mutation), self.assertRaises(
                    verifier.ArtifactVerificationError
                ):
                    verifier.verify_bundle_metadata(bundle)

            for mutation in ("stale advisory source", "affected without triage"):
                bundle = self.write_bundle(Path(directory))
                advisory = self.advisory_manifest_fixture()
                if mutation == "stale advisory source":
                    advisory["sourceCommit"] = "1234567"
                else:
                    advisory["advisories"].append(
                        {
                            "id": "CVE-2026-12345",
                            "source": "nvd",
                            "severity": "critical",
                            "status": "affected",
                            "publishedAt": "2026-07-12T00:00:00Z",
                            "modifiedAt": "2026-07-12T00:00:00Z",
                            "components": ["manager"],
                            "summary": "fixture advisory",
                            "references": ["https://example.com/CVE-2026-12345"],
                            "triage": {
                                "owner": "",
                                "decision": "",
                                "decidedAt": None,
                                "expiresAt": None,
                                "notes": "",
                            },
                        }
                    )
                self.rewrite_bundle_artifact(
                    bundle,
                    "security/advisories.json",
                    (json.dumps(advisory, indent=2) + "\n").encode(),
                )
                with self.subTest(mutation=mutation), self.assertRaises(
                    verifier.ArtifactVerificationError
                ):
                    verifier.verify_bundle_metadata(bundle)

            for mutation in ("stale vulnerability source", "claimed placeholder findings"):
                bundle = self.write_bundle(Path(directory))
                report = self.vulnerability_report_fixture()
                if mutation == "stale vulnerability source":
                    report["sourceCommit"] = "1234567"
                else:
                    report["vulnerabilities"].append({"id": "CVE-2026-12345"})
                self.rewrite_bundle_artifact(
                    bundle,
                    "security/vulnerability-report-placeholder.json",
                    (json.dumps(report, indent=2) + "\n").encode(),
                )
                with self.subTest(mutation=mutation), self.assertRaises(
                    verifier.ArtifactVerificationError
                ):
                    verifier.verify_bundle_metadata(bundle)

            for mutation in ("stale sbom source", "claimed complete sbom"):
                bundle = self.write_bundle(Path(directory))
                sbom = self.sbom_placeholder_fixture()
                if mutation == "stale sbom source":
                    sbom["sourceCommit"] = "1234567"
                else:
                    sbom["placeholder"] = False
                self.rewrite_bundle_artifact(
                    bundle,
                    "sbom/sbom-placeholder.json",
                    (json.dumps(sbom, indent=2) + "\n").encode(),
                )
                with self.subTest(mutation=mutation), self.assertRaises(
                    verifier.ArtifactVerificationError
                ):
                    verifier.verify_bundle_metadata(bundle)

            for mutation in ("stale license source", "claimed complete license"):
                bundle = self.write_bundle(Path(directory))
                if mutation == "stale license source":
                    body = self.license_summary_fixture(source_commit="1234567")
                else:
                    body = self.license_summary_fixture().replace(
                        b"License completeness: not claimed",
                        b"License completeness: claimed",
                    )
                self.rewrite_bundle_artifact(
                    bundle,
                    "licenses/LICENSES_SUMMARY.md",
                    body,
                )
                with self.subTest(mutation=mutation), self.assertRaises(
                    verifier.ArtifactVerificationError
                ):
                    verifier.verify_bundle_metadata(bundle)

            for mutation in ("stale notices source", "claimed complete notices"):
                bundle = self.write_bundle(Path(directory))
                if mutation == "stale notices source":
                    body = self.oss_notices_fixture(source_commit="1234567")
                else:
                    body = self.oss_notices_fixture().replace(
                        b"OSS notice completeness: not claimed",
                        b"OSS notice completeness: claimed",
                    )
                self.rewrite_bundle_artifact(
                    bundle,
                    "licenses/OSS_NOTICES.md",
                    body,
                )
                with self.subTest(mutation=mutation), self.assertRaises(
                    verifier.ArtifactVerificationError
                ):
                    verifier.verify_bundle_metadata(bundle)

            for mutation in ("stale package source", "claimed package mirror"):
                bundle = self.write_bundle(Path(directory))
                if mutation == "stale package source":
                    body = self.package_placeholder_fixture(source_commit="1234567")
                else:
                    body = self.package_placeholder_fixture().replace(
                        b"Package archives included: no",
                        b"Package archives included: yes",
                    )
                self.rewrite_bundle_artifact(bundle, "packages/README.md", body)
                with self.subTest(mutation=mutation), self.assertRaises(
                    verifier.ArtifactVerificationError
                ):
                    verifier.verify_bundle_metadata(bundle)

            for mutation in ("stale rpm package list", "claimed complete rpm package list"):
                bundle = self.write_bundle(Path(directory))
                if mutation == "stale rpm package list":
                    body = self.rpm_package_list_fixture(source_commit="1234567")
                else:
                    body = self.rpm_package_list_fixture().replace(
                        b"Package archives included: no",
                        b"Package archives included: yes",
                    )
                self.rewrite_bundle_artifact(bundle, "packages/package-list.rpm.txt", body)
                with self.subTest(mutation=mutation), self.assertRaises(
                    verifier.ArtifactVerificationError
                ):
                    verifier.verify_bundle_metadata(bundle)

            for mutation in ("missing deb package baseline", "invalid deb package entry"):
                bundle = self.write_bundle(Path(directory))
                if mutation == "missing deb package baseline":
                    body = self.deb_package_list_fixture().replace(b"docker.io\n", b"")
                else:
                    body = self.deb_package_list_fixture() + b"bad package\n"
                self.rewrite_bundle_artifact(bundle, "packages/package-list.deb.txt", body)
                with self.subTest(mutation=mutation), self.assertRaises(
                    verifier.ArtifactVerificationError
                ):
                    verifier.verify_bundle_metadata(bundle)

            bundle = self.write_bundle(Path(directory))
            manifest_path = bundle / "manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            for invalid_reference in ("stale:latest", "golang"):
                manifest["buildInputs"] = {
                    "goImageReference": invalid_reference,
                    "goImageId": "sha256:" + "a" * 64,
                    "goImagePlatform": "linux/test",
                }
                manifest_path.write_text(json.dumps(manifest) + "\n", encoding="utf-8")
                manifest_hash = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
                (bundle / "manifest.sha256").write_text(
                    f"{manifest_hash}  manifest.json\n", encoding="ascii"
                )
                with self.subTest(builder=invalid_reference), self.assertRaises(
                    verifier.ArtifactVerificationError
                ):
                    verifier.verify_bundle_metadata(bundle)

            bundle = self.write_bundle(Path(directory))
            manifest_path = bundle / "manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            del manifest["git"]
            manifest_path.write_text(json.dumps(manifest) + "\n", encoding="utf-8")
            manifest_hash = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
            (bundle / "manifest.sha256").write_text(
                f"{manifest_hash}  manifest.json\n", encoding="ascii"
            )
            with self.assertRaises(verifier.ArtifactVerificationError):
                verifier.verify_bundle_metadata(bundle)

            bundle = self.write_bundle(Path(directory))
            manifest_path = bundle / "manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["productVersion"] = "9.8.7-other"
            manifest_path.write_text(json.dumps(manifest) + "\n", encoding="utf-8")
            with self.assertRaises(verifier.ArtifactVerificationError):
                verifier.verify_bundle_metadata(bundle)

            bundle = self.write_bundle(Path(directory))
            manifest_path = bundle / "manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["artifacts"] = [
                item
                for item in manifest["artifacts"]
                if item["path"] != "bin/hexdns-agent"
            ]
            manifest_path.write_text(json.dumps(manifest) + "\n", encoding="utf-8")
            with self.assertRaises(verifier.ArtifactVerificationError):
                verifier.verify_bundle_metadata(bundle)

            bundle = self.write_bundle(Path(directory))
            outside = Path(directory) / "outside-agent"
            outside.write_text("agent fixture\n", encoding="utf-8")
            (bundle / "bin/hexdns-agent").unlink()
            (bundle / "bin/hexdns-agent").symlink_to(outside)
            with self.assertRaises(verifier.ArtifactVerificationError):
                verifier.verify_bundle_metadata(bundle)

    def test_bundle_metadata_requires_compliance_placeholder_artifacts(self) -> None:
        verifier = self.verifier()
        required = (
            "licenses/LICENSES_SUMMARY.md",
            "licenses/OSS_NOTICES.md",
            "sbom/sbom-placeholder.json",
            "security/vulnerability-report-placeholder.json",
            "packages/README.md",
            "packages/package-list.rpm.txt",
            "packages/package-list.deb.txt",
            "scripts/verify-packages.sh",
        )
        with tempfile.TemporaryDirectory(prefix="hexdns-artifact-version-") as directory:
            for missing in required:
                bundle = self.write_bundle(Path(directory))
                path = bundle / missing
                if path.exists():
                    path.unlink()
                with self.subTest(missing=missing), self.assertRaises(
                    verifier.ArtifactVerificationError
                ):
                    verifier.verify_bundle_metadata(bundle)

    def test_bundle_binary_probes_are_sandboxed_unmasked_and_exact(self) -> None:
        verifier = self.verifier()
        calls = []

        def runner(command, **kwargs):
            calls.append((command, kwargs))
            if command[1:3] == ["image", "inspect"]:
                body = json.dumps(
                    [
                        {
                            "Id": "sha256:runner",
                            "Os": "linux",
                            "Architecture": "test",
                        }
                    ]
                ).encode()
                return subprocess.CompletedProcess(command, 0, body, b"")
            if command[1:3] == ["rm", "-f"]:
                return subprocess.CompletedProcess(command, 0, b"", b"")
            if command[1:3] == ["ps", "-aq"]:
                return subprocess.CompletedProcess(command, 0, b"", b"")
            if "/artifact/hexdns-manager" in command:
                stdout = (self.VERSION + "\n").encode()
            elif "/artifact/hexdns-agent" in command:
                stdout = json.dumps(
                    {
                        "product": "HexDNS Airgap",
                        "component": "agent",
                        "version": self.VERSION,
                    }
                ).encode() + b"\n"
            else:
                raise AssertionError(command)
            return subprocess.CompletedProcess(command, 0, stdout, b"")

        with tempfile.TemporaryDirectory(prefix="hexdns-artifact-version-") as directory:
            bundle = self.write_bundle(Path(directory))
            with patch.dict(
                os.environ, {"HEXDNS_EVIDENCE_RUN_ID": "t0392-test-run"}
            ):
                result = verifier.verify_bundle(
                    bundle,
                    docker="fake-docker",
                    runtime_image="neutral-runtime:test",
                    timeout_seconds=7,
                    runner=runner,
                )
        self.assertEqual(result["version"], self.VERSION)
        run_calls = [command for command, _ in calls if command[1] == "run"]
        self.assertEqual(len(run_calls), 2)
        for command in run_calls:
            self.assertIn("--network", command)
            self.assertIn("none", command)
            self.assertIn("--read-only", command)
            self.assertIn("--cap-drop", command)
            self.assertIn("ALL", command)
            self.assertIn("--security-opt", command)
            self.assertIn("no-new-privileges:true", command)
            self.assertIn("--workdir", command)
            self.assertEqual(
                command[command.index("--workdir") + 1], verifier.PROBE_WORKDIR
            )
            self.assertIn("--tmpfs", command)
            run_label_index = command.index("com.hexdns.evidence.run=t0392-test-run")
            self.assertEqual(command[run_label_index - 1], "--label")
        manager_call = next(command for command in run_calls if "/artifact/hexdns-manager" in command)
        self.assertIn("-u", manager_call)
        self.assertIn("HEXDNS_MANAGER_VERSION", manager_call)
        with patch.dict(os.environ, {"HEXDNS_EVIDENCE_RUN_ID": "invalid;run"}):
            with self.assertRaisesRegex(
                verifier.ArtifactVerificationError, "evidence run identifier"
            ):
                verifier._evidence_run_label_arguments()

    def test_bundle_nested_schema_and_root_binding_are_exact(self) -> None:
        verifier = self.verifier()
        with tempfile.TemporaryDirectory(prefix="hexdns-artifact-version-") as directory:
            base = Path(directory)
            expected_file = base / "ROOT_VERSION"
            expected_file.write_text(self.VERSION + "\n", encoding="ascii")
            manager_ref = f"hexdns/manager-api:{self.VERSION}"
            console_ref = f"hexdns/console:{self.VERSION}"
            bundle = self.write_bundle(base)
            self.assertEqual(
                verifier.verify_bundle_against_root(
                    expected_file,
                    bundle,
                    manager_image=manager_ref,
                    console_image=console_ref,
                ),
                self.VERSION,
            )
            expected_file.write_text("9.8.7-stale\n", encoding="ascii")
            with self.assertRaises(verifier.ArtifactVerificationError):
                verifier.verify_bundle_against_root(
                    expected_file,
                    bundle,
                    manager_image=manager_ref,
                    console_image=console_ref,
                )
            expected_file.write_text(self.VERSION + "\n", encoding="ascii")
            with self.assertRaises(verifier.ArtifactVerificationError):
                verifier.verify_bundle_against_root(
                    expected_file,
                    bundle,
                    manager_image=f"hexdns/other:{self.VERSION}",
                    console_image=console_ref,
                )
            with self.assertRaises(verifier.ArtifactVerificationError):
                verifier.verify_bundle_against_root(
                    expected_file,
                    bundle,
                    manager_image=manager_ref,
                    console_image=f"hexdns/other:{self.VERSION}",
                )

            for mutation in ("missing component", "wrong component", "extra signature"):
                bundle = self.write_bundle(base)
                manifest_path = bundle / "manifest.json"
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                if mutation == "missing component":
                    del manifest["artifacts"][0]["component"]
                elif mutation == "wrong component":
                    manifest["artifacts"][0]["component"] = 7
                else:
                    manifest["signature"]["unexpected"] = True
                manifest_path.write_text(json.dumps(manifest) + "\n", encoding="utf-8")
                manifest_hash = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
                (bundle / "manifest.sha256").write_text(
                    f"{manifest_hash}  manifest.json\n", encoding="ascii"
                )
                with self.subTest(mutation=mutation), self.assertRaises(
                    verifier.ArtifactVerificationError
                ):
                    verifier.verify_bundle_metadata(bundle)

    def test_bundle_probe_mismatch_and_timeout_fail_closed_with_cleanup(self) -> None:
        verifier = self.verifier()
        with tempfile.TemporaryDirectory(prefix="hexdns-artifact-version-") as directory:
            bundle = self.write_bundle(Path(directory))

            def stale_runner(command, **kwargs):
                if command[1:3] == ["image", "inspect"]:
                    body = json.dumps([{"Id": "sha256:runner"}]).encode()
                    return subprocess.CompletedProcess(command, 0, body, b"")
                if command[1:3] == ["rm", "-f"]:
                    return subprocess.CompletedProcess(command, 1, b"", b"")
                if command[1:3] == ["ps", "-aq"]:
                    return subprocess.CompletedProcess(command, 0, b"", b"")
                if "/artifact/hexdns-manager" in command:
                    stdout = b"9.8.7-stale\n"
                else:
                    stdout = b"{}\n"
                return subprocess.CompletedProcess(command, 0, stdout, b"")

            with self.assertRaises(verifier.ArtifactVerificationError):
                verifier.verify_bundle(
                    bundle,
                    docker="fake-docker",
                    runtime_image="neutral-runtime:test",
                    timeout_seconds=7,
                    runner=stale_runner,
                )

            calls = []

            def timeout_runner(command, **kwargs):
                calls.append(command)
                if command[1:3] == ["image", "inspect"]:
                    body = json.dumps([{"Id": "sha256:runner"}]).encode()
                    return subprocess.CompletedProcess(command, 0, body, b"")
                if command[1:3] == ["rm", "-f"]:
                    return subprocess.CompletedProcess(command, 0, b"", b"")
                if command[1:3] == ["ps", "-aq"]:
                    return subprocess.CompletedProcess(command, 0, b"", b"")
                raise subprocess.TimeoutExpired(command, kwargs["timeout"])

            with self.assertRaises(verifier.ArtifactVerificationError):
                verifier.verify_bundle(
                    bundle,
                    docker="fake-docker",
                    runtime_image="neutral-runtime:test",
                    timeout_seconds=1,
                    runner=timeout_runner,
                )
            self.assertTrue(any(command[1:3] == ["rm", "-f"] for command in calls))

            def leftover_runner(command, **kwargs):
                if command[1:3] == ["image", "inspect"]:
                    body = json.dumps([{"Id": "sha256:runner"}]).encode()
                    return subprocess.CompletedProcess(command, 0, body, b"")
                if command[1:3] == ["rm", "-f"]:
                    return subprocess.CompletedProcess(command, 1, b"", b"remove failed")
                if command[1:3] == ["ps", "-aq"]:
                    return subprocess.CompletedProcess(command, 0, b"leftover\n", b"")
                return subprocess.CompletedProcess(
                    command, 0, (self.VERSION + "\n").encode(), b""
                )

            with self.assertRaisesRegex(
                verifier.ArtifactVerificationError, "cleanup could not be confirmed"
            ):
                verifier.verify_bundle(
                    bundle,
                    docker="fake-docker",
                    runtime_image="neutral-runtime:test",
                    timeout_seconds=7,
                    runner=leftover_runner,
                )

    def test_offline_bundle_build_and_verification_are_narrow_and_semantic(self) -> None:
        creator = (ROOT / "scripts/airgap/create-offline-bundle.sh").read_text(
            encoding="utf-8"
        )
        verifier = (ROOT / "scripts/airgap/verify-bundle.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn("BUILDER_IMAGE_ID", creator)
        self.assertIn('--pull never', creator)
        self.assertIn('--read-only --cap-drop ALL', creator)
        self.assertIn('com.hexdns.evidence.probe=bundle-build', creator)
        self.assertIn('com.hexdns.evidence.run=$EVIDENCE_RUN_ID', creator)
        self.assertIn('EVIDENCE_RUN_ARGS=(--label', creator)
        self.assertIn('if [ -n "$EVIDENCE_RUN_ID" ]; then', creator)
        self.assertIn('HEXDNS_BUNDLE_BUILD_TIMEOUT_SECONDS', creator)
        self.assertIn('HEXDNS_BUNDLE_SIGNING_REQUIRED', creator)
        self.assertIn('builder-reference', creator)
        self.assertIn('source-tree --path', creator)
        self.assertIn('cleanup_active_builder', creator)
        self.assertIn('--filter "name=^$active_builder$"', creator)
        self.assertIn('src=$source_dir,dst=/src,readonly', creator)
        self.assertIn('src=$WORK_DIR/bin,dst=/out', creator)
        self.assertNotIn('-v "$PWD":/workspace', creator)
        self.assertIn('"releaseImages": {', creator)
        self.assertIn('"antiRollback": {', creator)
        self.assertIn('"advisoryIngestion": {', creator)
        self.assertIn('bundle / "sbom/sbom-placeholder.json"', creator)
        self.assertIn('bundle / "security/advisories.json"', creator)
        self.assertIn('bundle / "security/vulnerability-report-placeholder.json"', creator)
        self.assertIn('bundle / "packages/package-list.rpm.txt"', creator)
        self.assertIn('bundle / "packages/package-list.deb.txt"', creator)
        self.assertIn('"goImageId": builder_id', creator)
        self.assertIn('"verify-artifact-versions.py"', creator)
        self.assertIn('"scripts/verify-packages.sh"', creator)
        self.assertIn("def write_public_text(dst, body):", creator)
        self.assertIn("os.chmod(dst, 0o644)", creator)
        for generated_path in (
            'bundle / "VERSION"',
            'bundle / "README_OFFLINE_INSTALL.md"',
            'bundle / "checksums.sha256"',
            'bundle / "manifest.json"',
            'bundle / "manifest.sha256"',
            'bundle / "manifest.sig"',
        ):
            self.assertIn(f"write_public_text({generated_path}", creator)
        self.assertIn('shutil.rmtree(bundle / "docs/planning"', creator)
        self.assertIn('shutil.rmtree(bundle / "docs/release/evidence"', creator)
        self.assertIn(
            "Project planning state and release evidence are intentionally external",
            creator,
        )
        metadata_position = verifier.index("bundle-metadata --bundle")
        probe_position = verifier.index("bundle " + "\\", metadata_position)
        self.assertLess(metadata_position, probe_position)
        self.assertIn("HEXDNS_TRUSTED_ARTIFACT_VERSION_VERIFIER", verifier)
        self.assertIn('HEXDNS_BUNDLE_SIGNING_REQUIRED', verifier)
        self.assertNotIn('if b"\\x00" in data:\n            continue', verifier)
        self.assertNotIn('skip_rel = {"scripts/verify-bundle.sh"}', verifier)

        with tempfile.TemporaryDirectory(prefix="hexdns-trusted-verifier-") as directory:
            bundle = self.write_bundle(Path(directory))
            environment = os.environ.copy()
            environment.pop("HEXDNS_TRUSTED_ARTIFACT_VERSION_VERIFIER", None)
            result = subprocess.run(
                ["bash", str(ROOT / "scripts/airgap/verify-bundle.sh"), str(bundle)],
                cwd=ROOT,
                env=environment,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("hexdns_trusted_artifact_version_verifier", result.stderr.lower())

    def test_dev_offline_bundle_includes_compliance_placeholders(self) -> None:
        creator = (ROOT / "scripts/airgap/create-dev-offline-bundle.sh").read_text(
            encoding="utf-8"
        )
        for expected in (
            '"$BUNDLE_DIR/licenses/LICENSES_SUMMARY.md"',
            '"$BUNDLE_DIR/licenses/OSS_NOTICES.md"',
            '"$BUNDLE_DIR/packages/README.md"',
            '"$BUNDLE_DIR/packages/package-list.rpm.txt"',
            '"$BUNDLE_DIR/packages/package-list.deb.txt"',
            '"$BUNDLE_DIR/sbom/sbom-placeholder.json"',
            '"$BUNDLE_DIR/scripts/verify-packages.sh"',
            '"$BUNDLE_DIR/security/advisories.json"',
            '"$BUNDLE_DIR/security/vulnerability-report-placeholder.json"',
        ):
            with self.subTest(expected=expected):
                self.assertIn(expected, creator)

    def test_vulnerability_report_cli_validates_placeholder_semantics(self) -> None:
        verifier = ROOT / "scripts/airgap/verify-artifact-versions.py"
        with tempfile.TemporaryDirectory(prefix="hexdns-vulnerability-report-") as directory:
            report_path = Path(directory) / "vulnerability-report-placeholder.json"
            report_path.write_text(
                json.dumps(self.vulnerability_report_fixture(), indent=2) + "\n",
                encoding="utf-8",
            )
            result = subprocess.run(
                [
                    sys.executable,
                    str(verifier),
                    "--timeout-seconds",
                    "5",
                    "vulnerability-report",
                    "--path",
                    str(report_path),
                    "--bundle-version",
                    self.VERSION,
                    "--source-commit",
                    "abcdef0",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("vulnerability report PASS", result.stdout)

            report = self.vulnerability_report_fixture(source_commit="1234567")
            report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            stale = subprocess.run(
                [
                    sys.executable,
                    str(verifier),
                    "--timeout-seconds",
                    "5",
                    "vulnerability-report",
                    "--path",
                    str(report_path),
                    "--bundle-version",
                    self.VERSION,
                    "--source-commit",
                    "abcdef0",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(stale.returncode, 0)
            self.assertIn("vulnerability report source commit is stale", stale.stderr)

    def test_sbom_placeholder_cli_validates_placeholder_semantics(self) -> None:
        verifier = ROOT / "scripts/airgap/verify-artifact-versions.py"
        with tempfile.TemporaryDirectory(prefix="hexdns-sbom-placeholder-") as directory:
            sbom_path = Path(directory) / "sbom-placeholder.json"
            sbom_path.write_text(
                json.dumps(self.sbom_placeholder_fixture(), indent=2) + "\n",
                encoding="utf-8",
            )
            result = subprocess.run(
                [
                    sys.executable,
                    str(verifier),
                    "--timeout-seconds",
                    "5",
                    "sbom-placeholder",
                    "--path",
                    str(sbom_path),
                    "--bundle-version",
                    self.VERSION,
                    "--source-commit",
                    "abcdef0",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("SBOM placeholder PASS", result.stdout)

            sbom = self.sbom_placeholder_fixture(source_commit="1234567")
            sbom_path.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
            stale = subprocess.run(
                [
                    sys.executable,
                    str(verifier),
                    "--timeout-seconds",
                    "5",
                    "sbom-placeholder",
                    "--path",
                    str(sbom_path),
                    "--bundle-version",
                    self.VERSION,
                    "--source-commit",
                    "abcdef0",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(stale.returncode, 0)
            self.assertIn("SBOM placeholder source commit is stale", stale.stderr)

    def test_license_placeholder_cli_validates_placeholder_semantics(self) -> None:
        verifier = ROOT / "scripts/airgap/verify-artifact-versions.py"
        with tempfile.TemporaryDirectory(prefix="hexdns-license-placeholder-") as directory:
            base = Path(directory)
            summary_path = base / "LICENSES_SUMMARY.md"
            notices_path = base / "OSS_NOTICES.md"
            summary_path.write_bytes(self.license_summary_fixture())
            notices_path.write_bytes(self.oss_notices_fixture())
            result = subprocess.run(
                [
                    sys.executable,
                    str(verifier),
                    "--timeout-seconds",
                    "5",
                    "license-placeholders",
                    "--licenses-summary",
                    str(summary_path),
                    "--oss-notices",
                    str(notices_path),
                    "--bundle-version",
                    self.VERSION,
                    "--source-commit",
                    "abcdef0",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("license placeholders PASS", result.stdout)

            summary_path.write_bytes(self.license_summary_fixture(source_commit="1234567"))
            stale = subprocess.run(
                [
                    sys.executable,
                    str(verifier),
                    "--timeout-seconds",
                    "5",
                    "license-placeholders",
                    "--licenses-summary",
                    str(summary_path),
                    "--oss-notices",
                    str(notices_path),
                    "--bundle-version",
                    self.VERSION,
                    "--source-commit",
                    "abcdef0",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(stale.returncode, 0)
            self.assertIn("license summary placeholder metadata is incomplete", stale.stderr)

    def test_package_placeholder_cli_validates_placeholder_semantics(self) -> None:
        verifier = ROOT / "scripts/airgap/verify-artifact-versions.py"
        with tempfile.TemporaryDirectory(prefix="hexdns-package-placeholder-") as directory:
            package_path = Path(directory) / "README.md"
            package_path.write_bytes(self.package_placeholder_fixture())
            result = subprocess.run(
                [
                    sys.executable,
                    str(verifier),
                    "--timeout-seconds",
                    "5",
                    "package-placeholder",
                    "--path",
                    str(package_path),
                    "--bundle-version",
                    self.VERSION,
                    "--source-commit",
                    "abcdef0",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("package placeholder PASS", result.stdout)

            package_path.write_bytes(
                self.package_placeholder_fixture().replace(
                    b"Package mirror completeness: not claimed",
                    b"Package mirror completeness: claimed",
                )
            )
            claimed = subprocess.run(
                [
                    sys.executable,
                    str(verifier),
                    "--timeout-seconds",
                    "5",
                    "package-placeholder",
                    "--path",
                    str(package_path),
                    "--bundle-version",
                    self.VERSION,
                    "--source-commit",
                    "abcdef0",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(claimed.returncode, 0)
            self.assertIn("package mirror placeholder must not claim completeness", claimed.stderr)

    def test_package_lists_cli_validates_placeholder_semantics(self) -> None:
        verifier = ROOT / "scripts/airgap/verify-artifact-versions.py"
        with tempfile.TemporaryDirectory(prefix="hexdns-package-lists-") as directory:
            base = Path(directory)
            rpm_path = base / "package-list.rpm.txt"
            deb_path = base / "package-list.deb.txt"
            rpm_path.write_bytes(self.rpm_package_list_fixture())
            deb_path.write_bytes(self.deb_package_list_fixture())
            result = subprocess.run(
                [
                    sys.executable,
                    str(verifier),
                    "--timeout-seconds",
                    "5",
                    "package-lists",
                    "--rpm-list",
                    str(rpm_path),
                    "--deb-list",
                    str(deb_path),
                    "--bundle-version",
                    self.VERSION,
                    "--source-commit",
                    "abcdef0",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("package lists PASS", result.stdout)

            deb_path.write_bytes(self.deb_package_list_fixture(source_commit="1234567"))
            stale = subprocess.run(
                [
                    sys.executable,
                    str(verifier),
                    "--timeout-seconds",
                    "5",
                    "package-lists",
                    "--rpm-list",
                    str(rpm_path),
                    "--deb-list",
                    str(deb_path),
                    "--bundle-version",
                    self.VERSION,
                    "--source-commit",
                    "abcdef0",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(stale.returncode, 0)
            self.assertIn("deb package list placeholder metadata is incomplete", stale.stderr)

    def test_airgap_verify_packages_rejects_symlinked_package_list(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-package-custody-") as directory:
            root = Path(directory)
            bundle = root / "bundle"
            packages = bundle / "packages"
            packages.mkdir(parents=True)
            outside_rpm = root / "outside-package-list.rpm.txt"
            outside_rpm.write_bytes(self.rpm_package_list_fixture())
            (packages / "package-list.rpm.txt").symlink_to(outside_rpm)
            (packages / "package-list.deb.txt").write_bytes(
                self.deb_package_list_fixture()
            )

            result = subprocess.run(
                ["bash", "scripts/airgap/verify-packages.sh", str(bundle)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("regular non-symlink file", result.stderr)

    def test_airgap_verify_packages_rejects_symlinked_package_directory(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-package-custody-") as directory:
            root = Path(directory)
            bundle = root / "bundle"
            bundle.mkdir()
            outside_packages = root / "outside-packages"
            outside_packages.mkdir()
            (outside_packages / "package-list.rpm.txt").write_bytes(
                self.rpm_package_list_fixture()
            )
            (outside_packages / "package-list.deb.txt").write_bytes(
                self.deb_package_list_fixture()
            )
            (bundle / "packages").symlink_to(outside_packages, target_is_directory=True)

            result = subprocess.run(
                ["bash", "scripts/airgap/verify-packages.sh", str(bundle)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("package directory is unsafe", result.stderr)

    def test_airgap_bundle_secret_scan_rejects_symlinked_target(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-secret-scan-") as directory:
            root = Path(directory)
            outside = root / "outside-bundle"
            outside.mkdir()
            (outside / "README.md").write_text("no secrets here\n", encoding="utf-8")
            target = root / "bundle-link"
            target.symlink_to(outside, target_is_directory=True)

            result = subprocess.run(
                ["bash", "scripts/airgap/scan-bundle-secrets.sh", str(target)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("non-symlink directory", result.stderr)

    def test_airgap_bundle_secret_scan_rejects_symlinked_artifact(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-secret-scan-") as directory:
            root = Path(directory)
            bundle = root / "bundle"
            bundle.mkdir()
            outside_secret = root / "outside.env"
            outside_secret.write_text("API_" + "KEY=outside-secret\n", encoding="utf-8")
            (bundle / "linked.env").symlink_to(outside_secret)

            result = subprocess.run(
                ["bash", "scripts/airgap/scan-bundle-secrets.sh", str(bundle)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("regular non-symlink file", result.stderr)

    def test_airgap_installer_preflight_rejects_symlinked_bundle_before_docker(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-installer-preflight-") as directory:
            root = Path(directory)
            outside = root / "outside-bundle"
            scripts = outside / "scripts"
            scripts.mkdir(parents=True)
            (outside / "manifest.json").write_text("{}", encoding="utf-8")
            verifier = scripts / "verify-bundle.sh"
            verifier.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            verifier.chmod(0o755)
            bundle = root / "bundle-link"
            bundle.symlink_to(outside, target_is_directory=True)

            fake_marker = root / "docker-ran"
            fake_docker = root / "docker"
            fake_docker.write_text(
                f"#!/bin/sh\nprintf ran > {fake_marker}\nexit 0\n",
                encoding="utf-8",
            )
            fake_docker.chmod(0o755)
            environment = os.environ.copy()
            environment["PATH"] = f"{root}{os.pathsep}{environment['PATH']}"

            result = subprocess.run(
                [
                    "bash",
                    "scripts/airgap/installer/preflight.sh",
                    "--bundle",
                    str(bundle),
                ],
                cwd=ROOT,
                env=environment,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("bundle directory path is unsafe", result.stderr)
            self.assertFalse(fake_marker.exists())

    def test_airgap_installer_preflight_rejects_symlinked_bundle_parent_before_docker(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-installer-preflight-") as directory:
            root = Path(directory)
            outside_parent = root / "outside-parent"
            bundle = outside_parent / "bundle"
            scripts = bundle / "scripts"
            scripts.mkdir(parents=True)
            (bundle / "manifest.json").write_text("{}", encoding="utf-8")
            verifier = scripts / "verify-bundle.sh"
            verifier.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            verifier.chmod(0o755)
            parent_link = root / "bundle-parent-link"
            parent_link.symlink_to(outside_parent, target_is_directory=True)
            fake_marker = root / "docker-ran"
            fake_docker = root / "docker"
            fake_docker.write_text(
                f"#!/bin/sh\nprintf ran > {fake_marker}\nexit 0\n",
                encoding="utf-8",
            )
            fake_docker.chmod(0o755)
            environment = os.environ.copy()
            environment["PATH"] = f"{root}{os.pathsep}{environment['PATH']}"

            result = subprocess.run(
                [
                    "bash",
                    "scripts/airgap/installer/preflight.sh",
                    "--bundle",
                    str(parent_link / "bundle"),
                ],
                cwd=ROOT,
                env=environment,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("bundle directory path is unsafe", result.stderr)
            self.assertFalse(fake_marker.exists())

    def test_airgap_installer_install_rejects_symlinked_bundle_before_verifier(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-installer-install-") as directory:
            root = Path(directory)
            outside = root / "outside-bundle"
            scripts = outside / "scripts"
            scripts.mkdir(parents=True)
            verifier_marker = root / "verifier-ran"
            verifier = scripts / "verify-bundle.sh"
            verifier.write_text(
                f"#!/bin/sh\nprintf ran > {verifier_marker}\nexit 0\n",
                encoding="utf-8",
            )
            verifier.chmod(0o755)
            preflight = scripts / "preflight.sh"
            preflight.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            preflight.chmod(0o755)
            bundle = root / "bundle-link"
            bundle.symlink_to(outside, target_is_directory=True)

            result = subprocess.run(
                [
                    "bash",
                    "scripts/airgap/installer/install.sh",
                    "--bundle",
                    str(bundle),
                    "--install-dir",
                    str(root / "install"),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("bundle directory path is unsafe", result.stderr)
            self.assertFalse(verifier_marker.exists())

    def test_airgap_installer_install_rejects_symlinked_bundle_parent_before_verifier(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-installer-install-") as directory:
            root = Path(directory)
            outside_parent = root / "outside-parent"
            bundle = outside_parent / "bundle"
            for child in ("bin", "deploy", "docs", "scripts"):
                (bundle / child).mkdir(parents=True)
            (bundle / "bin" / "hexdns-manager").write_text(
                "#!/bin/sh\nexit 0\n",
                encoding="utf-8",
            )
            (bundle / "manifest.json").write_text("{}", encoding="utf-8")
            verifier_marker = root / "verifier-ran"
            verifier = bundle / "scripts" / "verify-bundle.sh"
            verifier.write_text(
                f"#!/bin/sh\nprintf ran > {verifier_marker}\nexit 0\n",
                encoding="utf-8",
            )
            verifier.chmod(0o755)
            preflight = bundle / "scripts" / "preflight.sh"
            preflight.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            preflight.chmod(0o755)
            parent_link = root / "bundle-parent-link"
            parent_link.symlink_to(outside_parent, target_is_directory=True)

            result = subprocess.run(
                [
                    "bash",
                    "scripts/airgap/installer/install.sh",
                    "--bundle",
                    str(parent_link / "bundle"),
                    "--install-dir",
                    str(root / "install"),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("bundle directory path is unsafe", result.stderr)
            self.assertFalse(verifier_marker.exists())

    def test_airgap_installer_install_rejects_symlinked_bundle_binary_before_copy(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-installer-install-") as directory:
            root = Path(directory)
            bundle = root / "bundle"
            for child in ("bin", "deploy", "docs", "scripts"):
                (bundle / child).mkdir(parents=True)
            outside_binary = root / "outside-manager"
            outside_binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            outside_binary.chmod(0o755)
            (bundle / "bin" / "hexdns-manager").symlink_to(outside_binary)
            (bundle / "manifest.json").write_text("{}", encoding="utf-8")
            for script in ("verify-bundle.sh", "preflight.sh"):
                path = bundle / "scripts" / script
                path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                path.chmod(0o755)
            install_dir = root / "install"

            result = subprocess.run(
                [
                    "bash",
                    "scripts/airgap/installer/install.sh",
                    "--bundle",
                    str(bundle),
                    "--install-dir",
                    str(install_dir),
                    "--yes",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("bundle bin directory contains unsafe link", result.stderr)
            self.assertFalse((install_dir / "bin" / "hexdns-manager").exists())

    def test_airgap_installer_install_rejects_symlinked_install_parent_before_mkdir(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-installer-install-") as directory:
            root = Path(directory)
            bundle = root / "bundle"
            for child in ("bin", "deploy", "docs", "scripts"):
                (bundle / child).mkdir(parents=True)
            binary = bundle / "bin" / "hexdns-manager"
            binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            binary.chmod(0o755)
            (bundle / "manifest.json").write_text("{}", encoding="utf-8")
            for script in ("verify-bundle.sh", "preflight.sh"):
                path = bundle / "scripts" / script
                path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                path.chmod(0o755)
            outside_parent = root / "outside-install-parent"
            outside_parent.mkdir()
            install_parent = root / "install-parent-link"
            install_parent.symlink_to(outside_parent, target_is_directory=True)
            install_dir = install_parent / "hexdns"

            result = subprocess.run(
                [
                    "bash",
                    "scripts/airgap/installer/install.sh",
                    "--bundle",
                    str(bundle),
                    "--install-dir",
                    str(install_dir),
                    "--yes",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("install directory path is unsafe", result.stderr)
            self.assertFalse((outside_parent / "hexdns").exists())

    def test_airgap_installer_verify_install_rejects_symlinked_manifest(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-verify-install-") as directory:
            root = Path(directory)
            install_dir = root / "install"
            bin_dir = install_dir / "bin"
            bin_dir.mkdir(parents=True)
            for binary in ("hexdns-manager", "hexdns-agent"):
                path = bin_dir / binary
                path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                path.chmod(0o755)
            outside_manifest = root / "outside-manifest.json"
            outside_manifest.write_text("{}", encoding="utf-8")
            (install_dir / "install-manifest.json").symlink_to(outside_manifest)

            result = subprocess.run(
                [
                    "bash",
                    "scripts/airgap/installer/verify-install.sh",
                    "--install-dir",
                    str(install_dir),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("install manifest must be a regular non-symlink file", result.stderr)

    def test_airgap_installer_verify_install_rejects_symlinked_install_parent(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-verify-install-") as directory:
            root = Path(directory)
            outside_parent = root / "outside-install-parent"
            install_dir = outside_parent / "hexdns"
            bin_dir = install_dir / "bin"
            bin_dir.mkdir(parents=True)
            for binary in ("hexdns-manager", "hexdns-agent"):
                path = bin_dir / binary
                path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                path.chmod(0o755)
            (install_dir / "install-manifest.json").write_text("{}", encoding="utf-8")
            install_parent = root / "install-parent-link"
            install_parent.symlink_to(outside_parent, target_is_directory=True)

            result = subprocess.run(
                [
                    "bash",
                    "scripts/airgap/installer/verify-install.sh",
                    "--install-dir",
                    str(install_parent / "hexdns"),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("install directory path is unsafe", result.stderr)
            self.assertNotIn("verify-install: PASS", result.stdout)

    def test_airgap_installer_upgrade_rejects_symlinked_bundle_before_verifier(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-installer-upgrade-") as directory:
            root = Path(directory)
            outside = root / "outside-bundle"
            scripts = outside / "scripts"
            scripts.mkdir(parents=True)
            verifier_marker = root / "verifier-ran"
            verifier = scripts / "verify-bundle.sh"
            verifier.write_text(
                f"#!/bin/sh\nprintf ran > {verifier_marker}\nexit 0\n",
                encoding="utf-8",
            )
            verifier.chmod(0o755)
            bundle = root / "bundle-link"
            bundle.symlink_to(outside, target_is_directory=True)

            result = subprocess.run(
                [
                    "bash",
                    "scripts/airgap/installer/upgrade.sh",
                    "--bundle",
                    str(bundle),
                    "--install-dir",
                    str(root / "install"),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("bundle directory path is unsafe", result.stderr)
            self.assertFalse(verifier_marker.exists())

    def test_airgap_installer_upgrade_rejects_symlinked_bundle_parent_before_verifier(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-installer-upgrade-") as directory:
            root = Path(directory)
            outside_parent = root / "outside-parent"
            bundle = outside_parent / "bundle"
            (bundle / "bin").mkdir(parents=True)
            scripts = bundle / "scripts"
            scripts.mkdir()
            (bundle / "bin" / "hexdns-agent").write_text(
                "#!/bin/sh\nexit 0\n",
                encoding="utf-8",
            )
            (bundle / "manifest.json").write_text("{}", encoding="utf-8")
            verifier_marker = root / "verifier-ran"
            verifier = scripts / "verify-bundle.sh"
            verifier.write_text(
                f"#!/bin/sh\nprintf ran > {verifier_marker}\nexit 0\n",
                encoding="utf-8",
            )
            verifier.chmod(0o755)
            parent_link = root / "bundle-parent-link"
            parent_link.symlink_to(outside_parent, target_is_directory=True)

            result = subprocess.run(
                [
                    "bash",
                    "scripts/airgap/installer/upgrade.sh",
                    "--bundle",
                    str(parent_link / "bundle"),
                    "--install-dir",
                    str(root / "install"),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("bundle directory path is unsafe", result.stderr)
            self.assertFalse(verifier_marker.exists())

    def test_airgap_installer_upgrade_rejects_symlinked_bundle_binary_before_copy(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-installer-upgrade-") as directory:
            root = Path(directory)
            bundle = root / "bundle"
            (bundle / "bin").mkdir(parents=True)
            scripts = bundle / "scripts"
            scripts.mkdir()
            outside_binary = root / "outside-agent"
            outside_binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            outside_binary.chmod(0o755)
            (bundle / "bin" / "hexdns-agent").symlink_to(outside_binary)
            (bundle / "manifest.json").write_text("{}", encoding="utf-8")
            verifier = scripts / "verify-bundle.sh"
            verifier.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            verifier.chmod(0o755)
            install_dir = root / "install"
            (install_dir / "bin").mkdir(parents=True)
            (install_dir / "install-manifest.json").write_text("{}", encoding="utf-8")

            result = subprocess.run(
                [
                    "bash",
                    "scripts/airgap/installer/upgrade.sh",
                    "--bundle",
                    str(bundle),
                    "--install-dir",
                    str(install_dir),
                    "--yes",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("bundle bin directory contains unsafe link", result.stderr)
            self.assertFalse((install_dir / "bin" / "hexdns-agent").exists())

    def test_airgap_installer_upgrade_rejects_symlinked_install_manifest_destination(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-installer-upgrade-") as directory:
            root = Path(directory)
            bundle = root / "bundle"
            (bundle / "bin").mkdir(parents=True)
            scripts = bundle / "scripts"
            scripts.mkdir()
            binary = bundle / "bin" / "hexdns-agent"
            binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            binary.chmod(0o755)
            (bundle / "manifest.json").write_text('{"bundle":"new"}\n', encoding="utf-8")
            verifier = scripts / "verify-bundle.sh"
            verifier.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            verifier.chmod(0o755)
            install_dir = root / "install"
            (install_dir / "bin").mkdir(parents=True)
            outside_manifest = root / "outside-install-manifest.json"
            outside_manifest.write_text('{"bundle":"old"}\n', encoding="utf-8")
            (install_dir / "install-manifest.json").symlink_to(outside_manifest)

            result = subprocess.run(
                [
                    "bash",
                    "scripts/airgap/installer/upgrade.sh",
                    "--bundle",
                    str(bundle),
                    "--install-dir",
                    str(install_dir),
                    "--yes",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("install manifest destination is unsafe", result.stderr)
            self.assertEqual(
                '{"bundle":"old"}\n',
                outside_manifest.read_text(encoding="utf-8"),
            )

    def test_airgap_installer_upgrade_rejects_symlinked_install_parent_before_backup(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-installer-upgrade-") as directory:
            root = Path(directory)
            bundle = root / "bundle"
            (bundle / "bin").mkdir(parents=True)
            scripts = bundle / "scripts"
            scripts.mkdir()
            binary = bundle / "bin" / "hexdns-agent"
            binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            binary.chmod(0o755)
            (bundle / "manifest.json").write_text('{"bundle":"new"}\n', encoding="utf-8")
            verifier = scripts / "verify-bundle.sh"
            verifier.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            verifier.chmod(0o755)
            outside_parent = root / "outside-install-parent"
            outside_install = outside_parent / "hexdns"
            (outside_install / "bin").mkdir(parents=True)
            (outside_install / "install-manifest.json").write_text(
                '{"bundle":"old"}\n',
                encoding="utf-8",
            )
            install_parent = root / "install-parent-link"
            install_parent.symlink_to(outside_parent, target_is_directory=True)

            result = subprocess.run(
                [
                    "bash",
                    "scripts/airgap/installer/upgrade.sh",
                    "--bundle",
                    str(bundle),
                    "--install-dir",
                    str(install_parent / "hexdns"),
                    "--yes",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("install directory path is unsafe", result.stderr)
            self.assertFalse((outside_install / "backups").exists())
            self.assertEqual(
                '{"bundle":"old"}\n',
                (outside_install / "install-manifest.json").read_text(encoding="utf-8"),
            )

    def test_airgap_installer_acceptance_rejects_symlinked_bundle_parent_before_verifier(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-installer-acceptance-") as directory:
            root = Path(directory)
            outside_parent = root / "outside-parent"
            bundle = outside_parent / "bundle"
            scripts = bundle / "scripts"
            scripts.mkdir(parents=True)
            (bundle / "manifest.json").write_text("{}", encoding="utf-8")
            verifier_marker = root / "verifier-ran"
            verifier = scripts / "verify-bundle.sh"
            verifier.write_text(
                f"#!/bin/sh\nprintf ran > {verifier_marker}\nexit 0\n",
                encoding="utf-8",
            )
            verifier.chmod(0o755)
            parent_link = root / "bundle-parent-link"
            parent_link.symlink_to(outside_parent, target_is_directory=True)
            output_dir = root / "acceptance-output"

            result = subprocess.run(
                [
                    "bash",
                    "scripts/airgap/installer/acceptance.sh",
                    "--bundle",
                    str(parent_link / "bundle"),
                    "--output-dir",
                    str(output_dir),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("bundle directory path is unsafe", result.stderr)
            self.assertFalse(verifier_marker.exists())
            self.assertFalse((output_dir / "installer-acceptance.json").exists())

    def test_airgap_installer_rollback_rejects_symlinked_manifest(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-installer-rollback-") as directory:
            root = Path(directory)
            outside_manifest = root / "outside-manifest.json"
            outside_manifest.write_text("{}", encoding="utf-8")
            rollback_manifest = root / "rollback-manifest.json"
            rollback_manifest.symlink_to(outside_manifest)

            result = subprocess.run(
                [
                    "bash",
                    "scripts/airgap/installer/rollback.sh",
                    "--manifest",
                    str(rollback_manifest),
                    "--install-dir",
                    str(root / "install"),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("rollback manifest must be a regular non-symlink file", result.stderr)

    def test_airgap_installer_rollback_rejects_symlinked_manifest_parent(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-installer-rollback-") as directory:
            root = Path(directory)
            outside_parent = root / "outside-manifest-parent"
            outside_parent.mkdir()
            outside_manifest = outside_parent / "rollback-manifest.json"
            outside_manifest.write_text('{"bundle":"rollback"}\n', encoding="utf-8")
            manifest_parent = root / "manifest-parent-link"
            manifest_parent.symlink_to(outside_parent, target_is_directory=True)

            result = subprocess.run(
                [
                    "bash",
                    "scripts/airgap/installer/rollback.sh",
                    "--manifest",
                    str(manifest_parent / "rollback-manifest.json"),
                    "--install-dir",
                    str(root / "install"),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("rollback manifest path is unsafe", result.stderr)
            self.assertNotIn("rollback: DRY-RUN", result.stdout)

    def test_airgap_installer_rollback_rejects_symlinked_install_manifest_destination(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-installer-rollback-") as directory:
            root = Path(directory)
            rollback_manifest = root / "rollback-manifest.json"
            rollback_manifest.write_text('{"bundle":"rollback"}\n', encoding="utf-8")
            install_dir = root / "install"
            install_dir.mkdir()
            outside_manifest = root / "outside-install-manifest.json"
            outside_manifest.write_text('{"bundle":"old"}\n', encoding="utf-8")
            (install_dir / "install-manifest.json").symlink_to(outside_manifest)

            result = subprocess.run(
                [
                    "bash",
                    "scripts/airgap/installer/rollback.sh",
                    "--manifest",
                    str(rollback_manifest),
                    "--install-dir",
                    str(install_dir),
                    "--yes",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("install manifest destination is unsafe", result.stderr)
            self.assertEqual(
                '{"bundle":"old"}\n',
                outside_manifest.read_text(encoding="utf-8"),
            )

    def test_airgap_installer_rollback_rejects_symlinked_install_parent_before_copy(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-installer-rollback-") as directory:
            root = Path(directory)
            rollback_manifest = root / "rollback-manifest.json"
            rollback_manifest.write_text('{"bundle":"rollback"}\n', encoding="utf-8")
            outside_parent = root / "outside-install-parent"
            outside_install = outside_parent / "hexdns"
            outside_install.mkdir(parents=True)
            (outside_install / "install-manifest.json").write_text(
                '{"bundle":"old"}\n',
                encoding="utf-8",
            )
            install_parent = root / "install-parent-link"
            install_parent.symlink_to(outside_parent, target_is_directory=True)

            result = subprocess.run(
                [
                    "bash",
                    "scripts/airgap/installer/rollback.sh",
                    "--manifest",
                    str(rollback_manifest),
                    "--install-dir",
                    str(install_parent / "hexdns"),
                    "--yes",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("install directory path is unsafe", result.stderr)
            self.assertEqual(
                '{"bundle":"old"}\n',
                (outside_install / "install-manifest.json").read_text(encoding="utf-8"),
            )

    def test_airgap_installer_acceptance_rejects_symlinked_output_dir_before_write(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-installer-acceptance-") as directory:
            root = Path(directory)
            bundle = root / "bundle"
            scripts = bundle / "scripts"
            scripts.mkdir(parents=True)
            (bundle / "manifest.json").write_text("{}", encoding="utf-8")
            verifier = scripts / "verify-bundle.sh"
            verifier.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            verifier.chmod(0o755)
            outside = root / "outside-output"
            outside.mkdir()
            output_dir = root / "output-link"
            output_dir.symlink_to(outside, target_is_directory=True)

            result = subprocess.run(
                [
                    "bash",
                    "scripts/airgap/installer/acceptance.sh",
                    "--bundle",
                    str(bundle),
                    "--output-dir",
                    str(output_dir),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("output directory path is unsafe", result.stderr)
            self.assertFalse((outside / "installer-acceptance.json").exists())

    def test_airgap_installer_acceptance_rejects_symlinked_output_parent_before_write(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-installer-acceptance-") as directory:
            root = Path(directory)
            bundle = root / "bundle"
            scripts = bundle / "scripts"
            scripts.mkdir(parents=True)
            (bundle / "manifest.json").write_text("{}", encoding="utf-8")
            verifier = scripts / "verify-bundle.sh"
            verifier.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            verifier.chmod(0o755)
            outside_parent = root / "outside-output-parent"
            outside_nested = outside_parent / "nested"
            outside_nested.mkdir(parents=True)
            output_parent = root / "output-parent-link"
            output_parent.symlink_to(outside_parent, target_is_directory=True)
            output_dir = output_parent / "nested" / "acceptance-output"

            result = subprocess.run(
                [
                    "bash",
                    "scripts/airgap/installer/acceptance.sh",
                    "--bundle",
                    str(bundle),
                    "--output-dir",
                    str(output_dir),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("output directory path is unsafe", result.stderr)
            self.assertFalse((outside_nested / "acceptance-output").exists())

    def test_airgap_ha_validate_topology_rejects_symlinked_topology(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-ha-topology-") as directory:
            root = Path(directory)
            outside_topology = root / "outside-topology.yaml"
            outside_topology.write_text(
                "\n".join(
                    [
                        "production: true",
                        "roles: [auth-primary]",
                        "hidden-primary",
                        "roles: [auth-secondary]",
                        "roles: [resolver]",
                        "roles: [edge]",
                        "tsigPolicy:",
                        "custodyMode: file-key",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            topology = root / "topology-link.yaml"
            topology.symlink_to(outside_topology)

            result = subprocess.run(
                [
                    "bash",
                    "scripts/airgap/installer/validate-topology.sh",
                    "--topology",
                    str(topology),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("topology file must be a regular non-symlink file", result.stderr)

    def test_airgap_ha_validate_inventory_rejects_symlinked_inventory(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-ha-inventory-") as directory:
            root = Path(directory)
            outside_inventory = root / "outside-inventory.yaml"
            outside_inventory.write_text(
                (ROOT / "examples/topology/production-two-site-ha.yaml").read_text(
                    encoding="utf-8"
                ),
                encoding="utf-8",
            )
            inventory = root / "inventory-link.yaml"
            inventory.symlink_to(outside_inventory)

            result = subprocess.run(
                [
                    "bash",
                    "scripts/airgap/installer/validate-ha-inventory.sh",
                    "--inventory",
                    str(inventory),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("inventory must be a regular non-symlink file", result.stderr)

    def test_airgap_ha_runbooks_reject_symlinked_work_root_before_write(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-ha-runbooks-") as directory:
            root = Path(directory)
            outside_work = root / "outside-work"
            outside_work.mkdir()
            work_root = root / "work-link"
            work_root.symlink_to(outside_work, target_is_directory=True)
            environment = os.environ.copy()
            environment["HEXDNS_AIRGAP_WORK_DIR"] = str(work_root)
            commands = [
                ["bash", "scripts/airgap/installer/ha-preflight.sh"],
                ["bash", "scripts/airgap/installer/ha-acceptance.sh"],
                ["bash", "scripts/airgap/installer/ha-failover-drill.sh"],
                ["bash", "scripts/airgap/installer/ha-replication-drill.sh"],
                ["bash", "scripts/airgap/installer/ha-cutover-plan.sh"],
            ]
            for command in commands:
                result = subprocess.run(
                    [
                        *command,
                        "--inventory",
                        "examples/topology/production-two-site-ha.yaml",
                    ],
                    cwd=ROOT,
                    env=environment,
                    capture_output=True,
                    text=True,
                    check=False,
                )

                self.assertNotEqual(result.returncode, 0)
                self.assertIn("work root path is unsafe", result.stderr)
            self.assertFalse((outside_work / "ha-runbooks").exists())

    def test_airgap_ha_runbooks_reject_symlinked_work_parent_before_write(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-ha-runbooks-") as directory:
            root = Path(directory)
            outside_parent = root / "outside-work-parent"
            outside_nested = outside_parent / "nested"
            outside_nested.mkdir(parents=True)
            work_parent = root / "work-parent-link"
            work_parent.symlink_to(outside_parent, target_is_directory=True)
            environment = os.environ.copy()
            environment["HEXDNS_AIRGAP_WORK_DIR"] = str(work_parent / "nested")
            commands = [
                ["bash", "scripts/airgap/installer/ha-preflight.sh"],
                ["bash", "scripts/airgap/installer/ha-acceptance.sh"],
                ["bash", "scripts/airgap/installer/ha-failover-drill.sh"],
                ["bash", "scripts/airgap/installer/ha-replication-drill.sh"],
                ["bash", "scripts/airgap/installer/ha-cutover-plan.sh"],
            ]
            for command in commands:
                result = subprocess.run(
                    [
                        *command,
                        "--inventory",
                        "examples/topology/production-two-site-ha.yaml",
                    ],
                    cwd=ROOT,
                    env=environment,
                    capture_output=True,
                    text=True,
                    check=False,
                )

                self.assertNotEqual(result.returncode, 0)
                self.assertIn("work root path is unsafe", result.stderr)
            self.assertFalse((outside_nested / "ha-runbooks").exists())

    def test_airgap_bundle_copied_ha_scripts_resolve_sibling_helpers(self) -> None:
        script_names = [
            "validate-topology.sh",
            "validate-ha-inventory.sh",
            "plan-ha-install.sh",
            "plan-ha-upgrade.sh",
            "plan-ha-rollback.sh",
            "ha-preflight.sh",
            "ha-acceptance.sh",
            "ha-failover-drill.sh",
            "ha-replication-drill.sh",
            "ha-cutover-plan.sh",
        ]
        with tempfile.TemporaryDirectory(prefix="hexdns-bundle-ha-scripts-") as directory:
            root = Path(directory)
            scripts_dir = root / "scripts"
            scripts_dir.mkdir()
            for name in script_names:
                shutil.copy2(ROOT / "scripts/airgap/installer" / name, scripts_dir / name)
            topology = root / "topology.yaml"
            topology.write_text(
                (ROOT / "examples/topology/production-two-site-ha.yaml").read_text(
                    encoding="utf-8"
                ),
                encoding="utf-8",
            )

            plan_commands = [
                ["bash", "scripts/plan-ha-install.sh", "--topology", str(topology)],
                ["bash", "scripts/plan-ha-upgrade.sh", "--topology", str(topology)],
                ["bash", "scripts/plan-ha-rollback.sh", "--topology", str(topology)],
            ]
            runbook_commands = [
                ["bash", "scripts/ha-preflight.sh", "--inventory", str(topology)],
                ["bash", "scripts/ha-acceptance.sh", "--inventory", str(topology)],
                ["bash", "scripts/ha-failover-drill.sh", "--inventory", str(topology)],
                ["bash", "scripts/ha-replication-drill.sh", "--inventory", str(topology)],
                ["bash", "scripts/ha-cutover-plan.sh", "--inventory", str(topology)],
            ]
            for command in [*plan_commands, *runbook_commands]:
                result = subprocess.run(
                    command,
                    cwd=root,
                    capture_output=True,
                    text=True,
                    check=False,
                )

                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_airgap_bundle_copied_acceptance_resolves_sibling_inventory_validator(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-bundle-acceptance-") as directory:
            root = Path(directory)
            scripts_dir = root / "scripts"
            scripts_dir.mkdir()
            for name in ("acceptance.sh", "validate-ha-inventory.sh"):
                shutil.copy2(ROOT / "scripts/airgap/installer" / name, scripts_dir / name)
            verify = scripts_dir / "verify-bundle.sh"
            verify.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            verify.chmod(0o755)
            bundle = root / "bundle"
            (bundle / "scripts").mkdir(parents=True)
            (bundle / "manifest.json").write_text("{}", encoding="utf-8")
            (bundle / "scripts/verify-bundle.sh").write_text(
                "#!/bin/sh\nexit 0\n", encoding="utf-8"
            )
            (bundle / "scripts/verify-bundle.sh").chmod(0o755)
            inventory = root / "inventory.yaml"
            inventory.write_text(
                (ROOT / "examples/topology/production-two-site-ha.yaml").read_text(
                    encoding="utf-8"
                ),
                encoding="utf-8",
            )

            result = subprocess.run(
                [
                    "bash",
                    "scripts/acceptance.sh",
                    "--bundle",
                    str(bundle),
                    "--ha-inventory",
                    str(inventory),
                    "--output-dir",
                    str(root / "acceptance-output"),
                ],
                cwd=root,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertTrue((root / "acceptance-output/ha-inventory-validation.json").exists())

    def test_bundle_signing_required_fails_closed_for_create_sign_and_verify(self) -> None:
        sign_script = ROOT / "scripts/airgap/sign-bundle.sh"
        with tempfile.TemporaryDirectory(prefix="hexdns-signing-required-") as directory:
            base = Path(directory)
            bundle = base / "bundle"
            bundle.mkdir()
            environment = os.environ.copy()
            environment.update(
                {
                    "HEXDNS_BUNDLE_SIGNING_REQUIRED": "true",
                    "HEXDNS_BUNDLE_SIGNING_ENABLED": "false",
                }
            )
            sign_result = subprocess.run(
                ["bash", str(sign_script), str(bundle)],
                cwd=ROOT,
                env=environment,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(sign_result.returncode, 0)
            self.assertIn("signing is required", sign_result.stderr)
            self.assertFalse((bundle / "manifest.sig").exists())

            trusted_verifier = base / "trusted-verifier.py"
            trusted_verifier.write_text(
                "import sys\nraise SystemExit(0)\n", encoding="utf-8"
            )
            (bundle / "manifest.json").write_text(
                '{"signature":{"enabled":false}}\n', encoding="utf-8"
            )
            (bundle / "manifest.sig").write_text("SIGNING_DISABLED\n", encoding="utf-8")
            (bundle / "manifest.sha256").write_text("hash  manifest.json\n", encoding="utf-8")
            environment["HEXDNS_TRUSTED_ARTIFACT_VERSION_VERIFIER"] = str(
                trusted_verifier
            )
            verify_result = subprocess.run(
                ["bash", "scripts/airgap/verify-bundle.sh", str(bundle)],
                cwd=ROOT,
                env=environment,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(verify_result.returncode, 0)
            self.assertIn("bundle signing is required", verify_result.stderr)

            invalid_sign = environment.copy()
            invalid_sign.update(
                {
                    "HEXDNS_BUNDLE_SIGNING_REQUIRED": "maybe",
                    "HEXDNS_BUNDLE_SIGNING_ENABLED": "false",
                }
            )
            invalid_sign_result = subprocess.run(
                ["bash", str(sign_script), str(bundle)],
                cwd=ROOT,
                env=invalid_sign,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(invalid_sign_result.returncode, 0)
            self.assertIn(
                "HEXDNS_BUNDLE_SIGNING_REQUIRED must be true or false",
                invalid_sign_result.stderr,
            )

            invalid_verify = environment.copy()
            invalid_verify.update(
                {
                    "HEXDNS_BUNDLE_SIGNING_REQUIRED": "yes",
                    "HEXDNS_BUNDLE_SIGNING_ENABLED": "false",
                    "HEXDNS_TRUSTED_ARTIFACT_VERSION_VERIFIER": str(trusted_verifier),
                }
            )
            invalid_verify_result = subprocess.run(
                ["bash", "scripts/airgap/verify-bundle.sh", str(bundle)],
                cwd=ROOT,
                env=invalid_verify,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(invalid_verify_result.returncode, 0)
            self.assertIn(
                "HEXDNS_BUNDLE_SIGNING_REQUIRED must be true or false",
                invalid_verify_result.stderr,
            )

            create_script = ROOT / "scripts/airgap/create-offline-bundle.sh"
            invalid_create = environment.copy()
            invalid_create.update(
                {
                    "DOCKER": "printf",
                    "HEXDNS_BUNDLE_SIGNING_REQUIRED": "yes",
                    "HEXDNS_BUNDLE_SIGNING_ENABLED": "false",
                }
            )
            invalid_create_result = subprocess.run(
                ["bash", str(create_script)],
                cwd=ROOT,
                env=invalid_create,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(invalid_create_result.returncode, 0)
            self.assertIn(
                "HEXDNS_BUNDLE_SIGNING_REQUIRED must be true or false",
                invalid_create_result.stderr,
            )

    def test_bundle_signing_rejects_symlinked_manifest_signature_before_placeholder(
        self,
    ) -> None:
        sign_script = ROOT / "scripts/airgap/sign-bundle.sh"
        with tempfile.TemporaryDirectory(prefix="hexdns-signing-manifest-sig-") as directory:
            base = Path(directory)
            bundle = base / "bundle"
            bundle.mkdir()
            canary = base / "outside-manifest.sig"
            canary.write_text("outside-canary\n", encoding="ascii")
            (bundle / "manifest.sig").symlink_to(canary)

            result = subprocess.run(
                ["bash", str(sign_script), str(bundle)],
                cwd=ROOT,
                env={
                    **os.environ,
                    "HEXDNS_BUNDLE_SIGNING_ENABLED": "false",
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("bundle signature control file is unsafe", result.stderr)
            self.assertEqual(canary.read_text(encoding="ascii"), "outside-canary\n")

    def test_bundle_signing_rejects_symlinked_key_custody_files(self) -> None:
        if shutil.which("openssl") is None:
            self.skipTest("openssl is required for bundle signing custody checks")
        sign_script = ROOT / "scripts/airgap/sign-bundle.sh"
        verify_script = ROOT / "scripts/airgap/verify-bundle.sh"
        with tempfile.TemporaryDirectory(prefix="hexdns-signing-custody-") as directory:
            base = Path(directory)
            bundle = self.write_bundle(base)
            private_key = base / "signing.key"
            public_key = base / "signing.key.pub"
            subprocess.run(
                ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(private_key)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )
            subprocess.run(
                [
                    "openssl",
                    "pkey",
                    "-in",
                    str(private_key),
                    "-pubout",
                    "-out",
                    str(public_key),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )

            private_link = base / "private-link.key"
            private_link.symlink_to(private_key)
            private_link_result = subprocess.run(
                ["bash", str(sign_script), str(bundle)],
                cwd=ROOT,
                env={
                    **os.environ,
                    "HEXDNS_BUNDLE_SIGNING_ENABLED": "true",
                    "HEXDNS_BUNDLE_SIGNING_PRIVATE_KEY_FILE": str(private_link),
                    "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(public_key),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(private_link_result.returncode, 0)
            self.assertIn(
                "signing private key must be a regular non-symlink file",
                private_link_result.stderr,
            )

            signed_root = base / "signed"
            signed_root.mkdir()
            signed_bundle = self.write_bundle(signed_root)
            sign_result = subprocess.run(
                ["bash", str(sign_script), str(signed_bundle)],
                cwd=ROOT,
                env={
                    **os.environ,
                    "HEXDNS_BUNDLE_SIGNING_ENABLED": "true",
                    "HEXDNS_BUNDLE_SIGNING_PRIVATE_KEY_FILE": str(private_key),
                    "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(public_key),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(sign_result.returncode, 0, sign_result.stderr)

            public_link = base / "public-link.key"
            public_link.symlink_to(public_key)
            public_link_root = base / "public-link-bundle"
            public_link_root.mkdir()
            public_link_result = subprocess.run(
                ["bash", str(sign_script), str(self.write_bundle(public_link_root))],
                cwd=ROOT,
                env={
                    **os.environ,
                    "HEXDNS_BUNDLE_SIGNING_ENABLED": "true",
                    "HEXDNS_BUNDLE_SIGNING_PRIVATE_KEY_FILE": str(private_key),
                    "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(public_link),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(public_link_result.returncode, 0)
            self.assertIn(
                "signing public key must be a regular non-symlink file",
                public_link_result.stderr,
            )

            trusted_verifier = base / "trusted-verifier.py"
            trusted_verifier.write_text(
                "import sys\nraise SystemExit(0)\n", encoding="utf-8"
            )
            verify_result = subprocess.run(
                ["bash", str(verify_script), str(signed_bundle)],
                cwd=ROOT,
                env={
                    **os.environ,
                    "HEXDNS_TRUSTED_ARTIFACT_VERSION_VERIFIER": str(trusted_verifier),
                    "HEXDNS_BUNDLE_SIGNING_REQUIRED": "true",
                    "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(public_link),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(verify_result.returncode, 0)
            self.assertIn(
                "signature public key must be a regular non-symlink file",
                verify_result.stderr,
            )

    def test_bundle_signing_rejects_symlinked_key_custody_parents(self) -> None:
        if shutil.which("openssl") is None:
            self.skipTest("openssl is required for bundle signing custody checks")
        sign_script = ROOT / "scripts/airgap/sign-bundle.sh"
        with tempfile.TemporaryDirectory(prefix="hexdns-signing-parent-custody-") as directory:
            base = Path(directory)
            bundle = self.write_bundle(base / "private-case")
            outside_parent = base / "outside-keys"
            outside_parent.mkdir()
            private_key = outside_parent / "signing.key"
            public_key = outside_parent / "signing.key.pub"
            subprocess.run(
                ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(private_key)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )
            private_key.chmod(0o600)
            subprocess.run(
                [
                    "openssl",
                    "pkey",
                    "-in",
                    str(private_key),
                    "-pubout",
                    "-out",
                    str(public_key),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )
            parent_link = base / "key-parent-link"
            parent_link.symlink_to(outside_parent, target_is_directory=True)

            private_result = subprocess.run(
                ["bash", str(sign_script), str(bundle)],
                cwd=ROOT,
                env={
                    **os.environ,
                    "HEXDNS_BUNDLE_SIGNING_ENABLED": "true",
                    "HEXDNS_BUNDLE_SIGNING_PRIVATE_KEY_FILE": str(
                        parent_link / "signing.key"
                    ),
                    "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(public_key),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(private_result.returncode, 0)
            self.assertIn("signing private key path is unsafe", private_result.stderr)

            missing_public = outside_parent / "generated-signing.key.pub"
            public_result = subprocess.run(
                ["bash", str(sign_script), str(self.write_bundle(base / "public-case"))],
                cwd=ROOT,
                env={
                    **os.environ,
                    "HEXDNS_BUNDLE_SIGNING_ENABLED": "true",
                    "HEXDNS_BUNDLE_SIGNING_PRIVATE_KEY_FILE": str(private_key),
                    "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(
                        parent_link / "generated-signing.key.pub"
                    ),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(public_result.returncode, 0)
            self.assertIn("signing public key path is unsafe", public_result.stderr)
            self.assertFalse(missing_public.exists())

    def test_bundle_verification_rejects_symlinked_trust_anchor_parents(self) -> None:
        if shutil.which("openssl") is None:
            self.skipTest("openssl is required for bundle signing custody checks")
        sign_script = ROOT / "scripts/airgap/sign-bundle.sh"
        verify_script = ROOT / "scripts/airgap/verify-bundle.sh"
        with tempfile.TemporaryDirectory(prefix="hexdns-verify-parent-custody-") as directory:
            base = Path(directory)
            bundle = self.write_bundle(base / "bundle")
            private_key = base / "signing.key"
            public_key = base / "signing.key.pub"
            subprocess.run(
                ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(private_key)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )
            private_key.chmod(0o600)
            subprocess.run(
                [
                    "openssl",
                    "pkey",
                    "-in",
                    str(private_key),
                    "-pubout",
                    "-out",
                    str(public_key),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )
            sign_result = subprocess.run(
                ["bash", str(sign_script), str(bundle)],
                cwd=ROOT,
                env={
                    **os.environ,
                    "HEXDNS_BUNDLE_SIGNING_ENABLED": "true",
                    "HEXDNS_BUNDLE_SIGNING_PRIVATE_KEY_FILE": str(private_key),
                    "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(public_key),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(sign_result.returncode, 0, sign_result.stderr)

            outside_verifier_parent = base / "outside-verifier"
            outside_verifier_parent.mkdir()
            marker = base / "trusted-verifier-ran"
            trusted_verifier = outside_verifier_parent / "trusted-verifier.py"
            trusted_verifier.write_text(
                f"from pathlib import Path\nPath({str(marker)!r}).write_text('ran', encoding='utf-8')\nraise SystemExit(0)\n",
                encoding="utf-8",
            )
            verifier_parent_link = base / "verifier-parent-link"
            verifier_parent_link.symlink_to(
                outside_verifier_parent, target_is_directory=True
            )
            verifier_result = subprocess.run(
                ["bash", str(verify_script), str(bundle)],
                cwd=ROOT,
                env={
                    **os.environ,
                    "HEXDNS_TRUSTED_ARTIFACT_VERSION_VERIFIER": str(
                        verifier_parent_link / "trusted-verifier.py"
                    ),
                    "HEXDNS_BUNDLE_SIGNING_REQUIRED": "true",
                    "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(public_key),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(verifier_result.returncode, 0)
            self.assertIn("trusted verifier path is unsafe", verifier_result.stderr)
            self.assertFalse(marker.exists())

            outside_public_parent = base / "outside-public"
            outside_public_parent.mkdir()
            linked_public = outside_public_parent / "signing.key.pub"
            shutil.copy2(public_key, linked_public)
            public_parent_link = base / "public-parent-link"
            public_parent_link.symlink_to(outside_public_parent, target_is_directory=True)
            trusted_verifier.write_text("import sys\nraise SystemExit(0)\n", encoding="utf-8")
            public_result = subprocess.run(
                ["bash", str(verify_script), str(bundle)],
                cwd=ROOT,
                env={
                    **os.environ,
                    "HEXDNS_TRUSTED_ARTIFACT_VERSION_VERIFIER": str(trusted_verifier),
                    "HEXDNS_BUNDLE_SIGNING_REQUIRED": "true",
                    "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(
                        public_parent_link / "signing.key.pub"
                    ),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(public_result.returncode, 0)
            self.assertIn("signature public key path is unsafe", public_result.stderr)

    def test_bundle_signing_rejects_hardlinked_key_custody_files(self) -> None:
        if shutil.which("openssl") is None:
            self.skipTest("openssl is required for bundle signing custody checks")
        sign_script = ROOT / "scripts/airgap/sign-bundle.sh"
        verify_script = ROOT / "scripts/airgap/verify-bundle.sh"
        with tempfile.TemporaryDirectory(prefix="hexdns-signing-hardlink-custody-") as directory:
            base = Path(directory)
            key_dir = base / "keys"
            key_dir.mkdir()
            private_key = key_dir / "signing.key"
            public_key = key_dir / "signing.key.pub"
            subprocess.run(
                ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(private_key)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )
            private_key.chmod(0o600)
            subprocess.run(
                [
                    "openssl",
                    "pkey",
                    "-in",
                    str(private_key),
                    "-pubout",
                    "-out",
                    str(public_key),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )

            private_hardlink = base / "private-hardlink.key"
            os.link(private_key, private_hardlink)
            private_result = subprocess.run(
                ["bash", str(sign_script), str(self.write_bundle(base / "private-case"))],
                cwd=ROOT,
                env={
                    **os.environ,
                    "HEXDNS_BUNDLE_SIGNING_ENABLED": "true",
                    "HEXDNS_BUNDLE_SIGNING_PRIVATE_KEY_FILE": str(private_hardlink),
                    "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(public_key),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(private_result.returncode, 0)
            self.assertIn(
                "signing private key must be a file with one link",
                private_result.stderr,
            )
            private_hardlink.unlink()

            public_hardlink = base / "public-hardlink.key.pub"
            os.link(public_key, public_hardlink)
            public_result = subprocess.run(
                ["bash", str(sign_script), str(self.write_bundle(base / "public-case"))],
                cwd=ROOT,
                env={
                    **os.environ,
                    "HEXDNS_BUNDLE_SIGNING_ENABLED": "true",
                    "HEXDNS_BUNDLE_SIGNING_PRIVATE_KEY_FILE": str(private_key),
                    "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(public_hardlink),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(public_result.returncode, 0)
            self.assertIn(
                "signing public key must be a file with one link",
                public_result.stderr,
            )
            public_hardlink.unlink()

            signed_bundle = self.write_bundle(base / "signed")
            sign_result = subprocess.run(
                ["bash", str(sign_script), str(signed_bundle)],
                cwd=ROOT,
                env={
                    **os.environ,
                    "HEXDNS_BUNDLE_SIGNING_ENABLED": "true",
                    "HEXDNS_BUNDLE_SIGNING_PRIVATE_KEY_FILE": str(private_key),
                    "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(public_key),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(sign_result.returncode, 0, sign_result.stderr)

            trusted_verifier = base / "trusted-verifier.py"
            trusted_verifier.write_text(
                "import sys\nraise SystemExit(0)\n", encoding="utf-8"
            )
            trusted_hardlink = base / "trusted-hardlink.py"
            os.link(trusted_verifier, trusted_hardlink)
            verifier_result = subprocess.run(
                ["bash", str(verify_script), str(signed_bundle)],
                cwd=ROOT,
                env={
                    **os.environ,
                    "HEXDNS_TRUSTED_ARTIFACT_VERSION_VERIFIER": str(trusted_hardlink),
                    "HEXDNS_BUNDLE_SIGNING_REQUIRED": "true",
                    "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(public_key),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(verifier_result.returncode, 0)
            self.assertIn(
                "trusted verifier must be a file with one link",
                verifier_result.stderr,
            )
            trusted_hardlink.unlink()

            verify_public_hardlink = base / "verify-public-hardlink.key.pub"
            os.link(public_key, verify_public_hardlink)
            public_key_result = subprocess.run(
                ["bash", str(verify_script), str(signed_bundle)],
                cwd=ROOT,
                env={
                    **os.environ,
                    "HEXDNS_TRUSTED_ARTIFACT_VERSION_VERIFIER": str(trusted_verifier),
                    "HEXDNS_BUNDLE_SIGNING_REQUIRED": "true",
                    "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(verify_public_hardlink),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(public_key_result.returncode, 0)
            self.assertIn(
                "signature public key must be a file with one link",
                public_key_result.stderr,
            )

    def test_bundle_signing_rejects_key_custody_files_inside_bundle(self) -> None:
        if shutil.which("openssl") is None:
            self.skipTest("openssl is required for bundle signing custody checks")
        sign_script = ROOT / "scripts/airgap/sign-bundle.sh"
        verify_script = ROOT / "scripts/airgap/verify-bundle.sh"
        with tempfile.TemporaryDirectory(prefix="hexdns-signing-bundle-custody-") as directory:
            base = Path(directory)
            bundle = self.write_bundle(base)
            in_bundle_keys = bundle / "keys"
            in_bundle_keys.mkdir()
            private_key = in_bundle_keys / "signing.key"
            public_key = in_bundle_keys / "signing.key.pub"
            subprocess.run(
                ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(private_key)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )
            subprocess.run(
                [
                    "openssl",
                    "pkey",
                    "-in",
                    str(private_key),
                    "-pubout",
                    "-out",
                    str(public_key),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )

            sign_result = subprocess.run(
                ["bash", str(sign_script), str(bundle)],
                cwd=ROOT,
                env={
                    **os.environ,
                    "HEXDNS_BUNDLE_SIGNING_ENABLED": "true",
                    "HEXDNS_BUNDLE_SIGNING_PRIVATE_KEY_FILE": str(private_key),
                    "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(public_key),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(sign_result.returncode, 0)
            self.assertIn(
                "signing private key must be outside the bundle",
                sign_result.stderr,
            )

            outside_private = base / "outside-signing.key"
            outside_public = base / "outside-signing.key.pub"
            subprocess.run(
                ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(outside_private)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )
            subprocess.run(
                [
                    "openssl",
                    "pkey",
                    "-in",
                    str(outside_private),
                    "-pubout",
                    "-out",
                    str(outside_public),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )
            signed_root = base / "signed"
            signed_root.mkdir()
            signed_bundle = self.write_bundle(signed_root)
            sign_outside_result = subprocess.run(
                ["bash", str(sign_script), str(signed_bundle)],
                cwd=ROOT,
                env={
                    **os.environ,
                    "HEXDNS_BUNDLE_SIGNING_ENABLED": "true",
                    "HEXDNS_BUNDLE_SIGNING_PRIVATE_KEY_FILE": str(outside_private),
                    "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(outside_public),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(sign_outside_result.returncode, 0, sign_outside_result.stderr)

            bundled_public = signed_bundle / "keys" / "signing.key.pub"
            bundled_public.parent.mkdir()
            shutil.copy2(outside_public, bundled_public)
            trusted_verifier = base / "trusted-verifier.py"
            trusted_verifier.write_text(
                "import sys\nraise SystemExit(0)\n", encoding="utf-8"
            )
            verify_result = subprocess.run(
                ["bash", str(verify_script), str(signed_bundle)],
                cwd=ROOT,
                env={
                    **os.environ,
                    "HEXDNS_TRUSTED_ARTIFACT_VERSION_VERIFIER": str(trusted_verifier),
                    "HEXDNS_BUNDLE_SIGNING_REQUIRED": "true",
                    "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(bundled_public),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(verify_result.returncode, 0)
            self.assertIn(
                "signature public key must be outside the bundle",
                verify_result.stderr,
            )

    def test_bundle_signing_dev_auto_create_rejects_inside_bundle_path_before_writing_key(self) -> None:
        if shutil.which("openssl") is None:
            self.skipTest("openssl is required for bundle signing custody checks")
        sign_script = ROOT / "scripts/airgap/sign-bundle.sh"
        with tempfile.TemporaryDirectory(prefix="hexdns-signing-auto-create-") as directory:
            base = Path(directory)
            bundle = self.write_bundle(base)
            private_key = bundle / "keys" / "signing.key"
            sign_result = subprocess.run(
                ["bash", str(sign_script), str(bundle)],
                cwd=ROOT,
                env={
                    **os.environ,
                    "HEXDNS_BUNDLE_SIGNING_ENABLED": "true",
                    "HEXDNS_BUNDLE_DEV_AUTO_CREATE_SIGNING_KEY": "true",
                    "HEXDNS_BUNDLE_SIGNING_PRIVATE_KEY_FILE": str(private_key),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(sign_result.returncode, 0)
            self.assertIn("signing private key must be outside the bundle", sign_result.stderr)
            self.assertFalse(private_key.exists())
            self.assertFalse((private_key.parent / "signing.key.pub").exists())

    def test_bundle_signing_dev_auto_create_rejects_writable_directory_before_writing_key(
        self,
    ) -> None:
        if shutil.which("openssl") is None:
            self.skipTest("openssl is required for bundle signing custody checks")
        sign_script = ROOT / "scripts/airgap/sign-bundle.sh"
        with tempfile.TemporaryDirectory(prefix="hexdns-signing-auto-create-dir-") as directory:
            base = Path(directory)
            bundle = self.write_bundle(base)
            key_dir = base / "shared-keys"
            key_dir.mkdir()
            key_dir.chmod(0o777)
            private_key = key_dir / "signing.key"
            try:
                sign_result = subprocess.run(
                    ["bash", str(sign_script), str(bundle)],
                    cwd=ROOT,
                    env={
                        **os.environ,
                        "HEXDNS_BUNDLE_SIGNING_ENABLED": "true",
                        "HEXDNS_BUNDLE_DEV_AUTO_CREATE_SIGNING_KEY": "true",
                        "HEXDNS_BUNDLE_SIGNING_PRIVATE_KEY_FILE": str(private_key),
                    },
                    capture_output=True,
                    text=True,
                    check=False,
                )
            finally:
                key_dir.chmod(0o700)
            self.assertNotEqual(sign_result.returncode, 0)
            self.assertIn(
                "signing private key custody directory must not be group or world writable",
                sign_result.stderr,
            )
            self.assertFalse(private_key.exists())
            self.assertFalse((private_key.parent / "signing.key.pub").exists())

    def test_bundle_signing_rejects_group_or_world_readable_private_key(self) -> None:
        if shutil.which("openssl") is None:
            self.skipTest("openssl is required for bundle signing custody checks")
        sign_script = ROOT / "scripts/airgap/sign-bundle.sh"
        with tempfile.TemporaryDirectory(prefix="hexdns-signing-private-mode-") as directory:
            base = Path(directory)
            bundle = self.write_bundle(base)
            private_key = base / "signing.key"
            public_key = base / "signing.key.pub"
            subprocess.run(
                ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(private_key)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )
            subprocess.run(
                [
                    "openssl",
                    "pkey",
                    "-in",
                    str(private_key),
                    "-pubout",
                    "-out",
                    str(public_key),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )
            private_key.chmod(0o644)
            sign_result = subprocess.run(
                ["bash", str(sign_script), str(bundle)],
                cwd=ROOT,
                env={
                    **os.environ,
                    "HEXDNS_BUNDLE_SIGNING_ENABLED": "true",
                    "HEXDNS_BUNDLE_SIGNING_PRIVATE_KEY_FILE": str(private_key),
                    "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(public_key),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(sign_result.returncode, 0)
            self.assertIn(
                "signing private key must not be group or world accessible",
                sign_result.stderr,
            )

    def test_bundle_signing_rejects_writable_private_key_custody_directory(self) -> None:
        if shutil.which("openssl") is None:
            self.skipTest("openssl is required for bundle signing custody checks")
        sign_script = ROOT / "scripts/airgap/sign-bundle.sh"
        with tempfile.TemporaryDirectory(prefix="hexdns-signing-private-dir-") as directory:
            base = Path(directory)
            bundle = self.write_bundle(base)
            key_dir = base / "shared-keys"
            key_dir.mkdir()
            key_dir.chmod(0o777)
            private_key = key_dir / "signing.key"
            public_key = key_dir / "signing.key.pub"
            try:
                subprocess.run(
                    [
                        "openssl",
                        "genpkey",
                        "-algorithm",
                        "ED25519",
                        "-out",
                        str(private_key),
                    ],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                private_key.chmod(0o600)
                subprocess.run(
                    [
                        "openssl",
                        "pkey",
                        "-in",
                        str(private_key),
                        "-pubout",
                        "-out",
                        str(public_key),
                    ],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                sign_result = subprocess.run(
                    ["bash", str(sign_script), str(bundle)],
                    cwd=ROOT,
                    env={
                        **os.environ,
                        "HEXDNS_BUNDLE_SIGNING_ENABLED": "true",
                        "HEXDNS_BUNDLE_SIGNING_PRIVATE_KEY_FILE": str(private_key),
                        "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(public_key),
                    },
                    capture_output=True,
                    text=True,
                    check=False,
                )
            finally:
                key_dir.chmod(0o700)
            self.assertNotEqual(sign_result.returncode, 0)
            self.assertIn(
                "signing private key custody directory must not be group or world writable",
                sign_result.stderr,
            )

    def test_bundle_signing_rejects_writable_public_key_custody(self) -> None:
        if shutil.which("openssl") is None:
            self.skipTest("openssl is required for bundle signing custody checks")
        sign_script = ROOT / "scripts/airgap/sign-bundle.sh"
        with tempfile.TemporaryDirectory(prefix="hexdns-signing-public-custody-") as directory:
            base = Path(directory)
            key_dir = base / "private-keys"
            key_dir.mkdir()
            private_key = key_dir / "signing.key"
            subprocess.run(
                ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(private_key)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )
            private_key.chmod(0o600)

            public_key = base / "writable-signing.key.pub"
            subprocess.run(
                [
                    "openssl",
                    "pkey",
                    "-in",
                    str(private_key),
                    "-pubout",
                    "-out",
                    str(public_key),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )
            public_key.chmod(0o666)
            public_file_result = subprocess.run(
                ["bash", str(sign_script), str(self.write_bundle(base / "public-file"))],
                cwd=ROOT,
                env={
                    **os.environ,
                    "HEXDNS_BUNDLE_SIGNING_ENABLED": "true",
                    "HEXDNS_BUNDLE_SIGNING_PRIVATE_KEY_FILE": str(private_key),
                    "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(public_key),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(public_file_result.returncode, 0)
            self.assertIn(
                "signing public key must not be group or world writable",
                public_file_result.stderr,
            )

            public_key.chmod(0o644)
            public_dir = base / "public-keys"
            public_dir.mkdir()
            public_in_writable_dir = public_dir / "signing.key.pub"
            shutil.copy2(public_key, public_in_writable_dir)
            public_dir.chmod(0o777)
            try:
                public_dir_result = subprocess.run(
                    ["bash", str(sign_script), str(self.write_bundle(base / "public-dir"))],
                    cwd=ROOT,
                    env={
                        **os.environ,
                        "HEXDNS_BUNDLE_SIGNING_ENABLED": "true",
                        "HEXDNS_BUNDLE_SIGNING_PRIVATE_KEY_FILE": str(private_key),
                        "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(public_in_writable_dir),
                    },
                    capture_output=True,
                    text=True,
                    check=False,
                )
            finally:
                public_dir.chmod(0o700)
            self.assertNotEqual(public_dir_result.returncode, 0)
            self.assertIn(
                "signing public key custody directory must not be group or world writable",
                public_dir_result.stderr,
            )

    def test_bundle_signing_rejects_mismatched_public_key(self) -> None:
        if shutil.which("openssl") is None:
            self.skipTest("openssl is required for bundle signing custody checks")
        sign_script = ROOT / "scripts/airgap/sign-bundle.sh"
        with tempfile.TemporaryDirectory(prefix="hexdns-signing-key-match-") as directory:
            base = Path(directory)
            bundle = self.write_bundle(base)
            private_key = base / "signing.key"
            public_key = base / "signing.key.pub"
            other_private_key = base / "other-signing.key"
            other_public_key = base / "other-signing.key.pub"
            for key_path, public_path in (
                (private_key, public_key),
                (other_private_key, other_public_key),
            ):
                subprocess.run(
                    ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key_path)],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                key_path.chmod(0o600)
                subprocess.run(
                    [
                        "openssl",
                        "pkey",
                        "-in",
                        str(key_path),
                        "-pubout",
                        "-out",
                        str(public_path),
                    ],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                public_path.chmod(0o644)

            result = subprocess.run(
                ["bash", str(sign_script), str(bundle)],
                cwd=ROOT,
                env={
                    **os.environ,
                    "HEXDNS_BUNDLE_SIGNING_ENABLED": "true",
                    "HEXDNS_BUNDLE_SIGNING_PRIVATE_KEY_FILE": str(private_key),
                    "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(other_public_key),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "signing public key does not match private key",
                result.stderr,
            )

    def test_bundle_signing_public_key_auto_create_preflights_custody(self) -> None:
        if shutil.which("openssl") is None:
            self.skipTest("openssl is required for bundle signing custody checks")
        sign_script = ROOT / "scripts/airgap/sign-bundle.sh"
        with tempfile.TemporaryDirectory(prefix="hexdns-signing-public-auto-create-") as directory:
            base = Path(directory)
            private_key = base / "signing.key"
            subprocess.run(
                ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(private_key)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )
            private_key.chmod(0o600)

            bundle = self.write_bundle(base / "inside-public")
            public_key_inside_bundle = bundle / "keys" / "signing.key.pub"
            public_key_inside_bundle.parent.mkdir()
            inside_result = subprocess.run(
                ["bash", str(sign_script), str(bundle)],
                cwd=ROOT,
                env={
                    **os.environ,
                    "HEXDNS_BUNDLE_SIGNING_ENABLED": "true",
                    "HEXDNS_BUNDLE_SIGNING_PRIVATE_KEY_FILE": str(private_key),
                    "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(public_key_inside_bundle),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(inside_result.returncode, 0)
            self.assertIn(
                "signing public key must be outside the bundle",
                inside_result.stderr,
            )
            self.assertFalse(public_key_inside_bundle.exists())

            public_dir = base / "public-writable"
            public_dir.mkdir()
            public_dir.chmod(0o777)
            public_key_in_writable_dir = public_dir / "signing.key.pub"
            try:
                directory_result = subprocess.run(
                    ["bash", str(sign_script), str(self.write_bundle(base / "public-dir"))],
                    cwd=ROOT,
                    env={
                        **os.environ,
                        "HEXDNS_BUNDLE_SIGNING_ENABLED": "true",
                        "HEXDNS_BUNDLE_SIGNING_PRIVATE_KEY_FILE": str(private_key),
                        "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(public_key_in_writable_dir),
                    },
                    capture_output=True,
                    text=True,
                    check=False,
                )
            finally:
                public_dir.chmod(0o700)
            self.assertNotEqual(directory_result.returncode, 0)
            self.assertIn(
                "signing public key custody directory must not be group or world writable",
                directory_result.stderr,
            )
            self.assertFalse(public_key_in_writable_dir.exists())

    def test_bundle_verification_rejects_writable_trust_anchor_directories(self) -> None:
        if shutil.which("openssl") is None:
            self.skipTest("openssl is required for bundle signing custody checks")
        sign_script = ROOT / "scripts/airgap/sign-bundle.sh"
        verify_script = ROOT / "scripts/airgap/verify-bundle.sh"
        with tempfile.TemporaryDirectory(prefix="hexdns-verify-trust-anchor-dir-") as directory:
            base = Path(directory)
            key_dir = base / "keys"
            key_dir.mkdir()
            private_key = key_dir / "signing.key"
            public_key = key_dir / "signing.key.pub"
            subprocess.run(
                ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(private_key)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )
            private_key.chmod(0o600)
            subprocess.run(
                [
                    "openssl",
                    "pkey",
                    "-in",
                    str(private_key),
                    "-pubout",
                    "-out",
                    str(public_key),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )
            signed_bundle = self.write_bundle(base / "signed")
            sign_result = subprocess.run(
                ["bash", str(sign_script), str(signed_bundle)],
                cwd=ROOT,
                env={
                    **os.environ,
                    "HEXDNS_BUNDLE_SIGNING_ENABLED": "true",
                    "HEXDNS_BUNDLE_SIGNING_PRIVATE_KEY_FILE": str(private_key),
                    "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(public_key),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(sign_result.returncode, 0, sign_result.stderr)

            verifier_dir = base / "trusted-verifier"
            verifier_dir.mkdir()
            trusted_verifier = verifier_dir / "trusted-verifier.py"
            trusted_verifier.write_text(
                "import sys\nraise SystemExit(0)\n", encoding="utf-8"
            )
            verifier_dir.chmod(0o777)
            try:
                verifier_result = subprocess.run(
                    ["bash", str(verify_script), str(signed_bundle)],
                    cwd=ROOT,
                    env={
                        **os.environ,
                        "HEXDNS_TRUSTED_ARTIFACT_VERSION_VERIFIER": str(
                            trusted_verifier
                        ),
                        "HEXDNS_BUNDLE_SIGNING_REQUIRED": "true",
                        "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(public_key),
                    },
                    capture_output=True,
                    text=True,
                    check=False,
                )
            finally:
                verifier_dir.chmod(0o700)
            self.assertNotEqual(verifier_result.returncode, 0)
            self.assertIn(
                "trusted verifier custody directory must not be group or world writable",
                verifier_result.stderr,
            )

            public_dir = base / "public-trust"
            public_dir.mkdir()
            writable_public_key = public_dir / "signing.key.pub"
            shutil.copy2(public_key, writable_public_key)
            public_dir.chmod(0o777)
            try:
                public_key_result = subprocess.run(
                    ["bash", str(verify_script), str(signed_bundle)],
                    cwd=ROOT,
                    env={
                        **os.environ,
                        "HEXDNS_TRUSTED_ARTIFACT_VERSION_VERIFIER": str(
                            trusted_verifier
                        ),
                        "HEXDNS_BUNDLE_SIGNING_REQUIRED": "true",
                        "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(
                            writable_public_key
                        ),
                    },
                    capture_output=True,
                    text=True,
                    check=False,
                )
            finally:
                public_dir.chmod(0o700)
            self.assertNotEqual(public_key_result.returncode, 0)
            self.assertIn(
                "signature public key custody directory must not be group or world writable",
                public_key_result.stderr,
            )

    def test_bundle_verification_rejects_writable_trust_anchor_files(self) -> None:
        if shutil.which("openssl") is None:
            self.skipTest("openssl is required for bundle signing custody checks")
        sign_script = ROOT / "scripts/airgap/sign-bundle.sh"
        verify_script = ROOT / "scripts/airgap/verify-bundle.sh"
        with tempfile.TemporaryDirectory(prefix="hexdns-verify-trust-anchor-file-") as directory:
            base = Path(directory)
            key_dir = base / "keys"
            key_dir.mkdir()
            private_key = key_dir / "signing.key"
            public_key = key_dir / "signing.key.pub"
            subprocess.run(
                ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(private_key)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )
            private_key.chmod(0o600)
            subprocess.run(
                [
                    "openssl",
                    "pkey",
                    "-in",
                    str(private_key),
                    "-pubout",
                    "-out",
                    str(public_key),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )
            signed_bundle = self.write_bundle(base / "signed")
            sign_result = subprocess.run(
                ["bash", str(sign_script), str(signed_bundle)],
                cwd=ROOT,
                env={
                    **os.environ,
                    "HEXDNS_BUNDLE_SIGNING_ENABLED": "true",
                    "HEXDNS_BUNDLE_SIGNING_PRIVATE_KEY_FILE": str(private_key),
                    "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(public_key),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(sign_result.returncode, 0, sign_result.stderr)

            trusted_verifier = base / "trusted-verifier.py"
            trusted_verifier.write_text(
                "import sys\nraise SystemExit(0)\n", encoding="utf-8"
            )
            trusted_verifier.chmod(0o666)
            verifier_result = subprocess.run(
                ["bash", str(verify_script), str(signed_bundle)],
                cwd=ROOT,
                env={
                    **os.environ,
                    "HEXDNS_TRUSTED_ARTIFACT_VERSION_VERIFIER": str(
                        trusted_verifier
                    ),
                    "HEXDNS_BUNDLE_SIGNING_REQUIRED": "true",
                    "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(public_key),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(verifier_result.returncode, 0)
            self.assertIn(
                "trusted verifier must not be group or world writable",
                verifier_result.stderr,
            )

            trusted_verifier.chmod(0o600)
            writable_public_key = base / "writable-signing.key.pub"
            shutil.copy2(public_key, writable_public_key)
            writable_public_key.chmod(0o666)
            public_key_result = subprocess.run(
                ["bash", str(verify_script), str(signed_bundle)],
                cwd=ROOT,
                env={
                    **os.environ,
                    "HEXDNS_TRUSTED_ARTIFACT_VERSION_VERIFIER": str(
                        trusted_verifier
                    ),
                    "HEXDNS_BUNDLE_SIGNING_REQUIRED": "true",
                    "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(writable_public_key),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(public_key_result.returncode, 0)
            self.assertIn(
                "signature public key must not be group or world writable",
                public_key_result.stderr,
            )

    def test_bundle_verification_binds_signature_key_id_to_public_key(self) -> None:
        if shutil.which("openssl") is None:
            self.skipTest("openssl is required for bundle signing custody checks")
        sign_script = ROOT / "scripts/airgap/sign-bundle.sh"
        verify_script = ROOT / "scripts/airgap/verify-bundle.sh"
        with tempfile.TemporaryDirectory(prefix="hexdns-verify-signature-key-id-") as directory:
            base = Path(directory)
            bundle = self.write_bundle(base)
            private_key = base / "signing.key"
            public_key = base / "signing.key.pub"
            subprocess.run(
                ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(private_key)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )
            private_key.chmod(0o600)
            subprocess.run(
                [
                    "openssl",
                    "pkey",
                    "-in",
                    str(private_key),
                    "-pubout",
                    "-out",
                    str(public_key),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )
            public_key.chmod(0o644)
            sign_result = subprocess.run(
                ["bash", str(sign_script), str(bundle)],
                cwd=ROOT,
                env={
                    **os.environ,
                    "HEXDNS_BUNDLE_SIGNING_ENABLED": "true",
                    "HEXDNS_BUNDLE_SIGNING_PRIVATE_KEY_FILE": str(private_key),
                    "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(public_key),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(sign_result.returncode, 0, sign_result.stderr)

            manifest_path = bundle / "manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["signature"]["keyId"] = "f" * 16
            manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
            manifest_hash = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
            (bundle / "manifest.sha256").write_text(
                f"{manifest_hash}  manifest.json\n", encoding="ascii"
            )
            subprocess.run(
                [
                    "openssl",
                    "pkeyutl",
                    "-sign",
                    "-rawin",
                    "-inkey",
                    str(private_key),
                    "-in",
                    str(bundle / "manifest.sha256"),
                    "-out",
                    str(bundle / "manifest.sig"),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )

            trusted_verifier = base / "trusted-verifier.py"
            trusted_verifier.write_text(
                "import sys\nraise SystemExit(0)\n", encoding="utf-8"
            )
            verify_result = subprocess.run(
                ["bash", str(verify_script), str(bundle)],
                cwd=ROOT,
                env={
                    **os.environ,
                    "HEXDNS_TRUSTED_ARTIFACT_VERSION_VERIFIER": str(trusted_verifier),
                    "HEXDNS_BUNDLE_SIGNING_REQUIRED": "true",
                    "HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE": str(public_key),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(verify_result.returncode, 0)
            self.assertIn(
                "signature keyId does not match trusted public key",
                verify_result.stderr,
            )

    def test_bundle_manifest_validator_rejects_signature_metadata_drift(self) -> None:
        validator = ROOT / "scripts/airgap/validate-bundle-manifest.sh"
        with tempfile.TemporaryDirectory(prefix="hexdns-manifest-signature-") as directory:
            base = Path(directory)
            bundle = self.write_bundle(base)
            valid_result = subprocess.run(
                ["bash", str(validator), str(bundle / "manifest.json")],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(valid_result.returncode, 0, valid_result.stderr)

            for mutation in (
                "extra disabled field",
                "disabled requires public key",
                "enabled wrong algorithm",
                "enabled malformed key",
            ):
                bundle = self.write_bundle(base)
                manifest_path = bundle / "manifest.json"
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                if mutation == "extra disabled field":
                    manifest["signature"]["unexpected"] = True
                elif mutation == "disabled requires public key":
                    manifest["signature"]["publicKeyRequired"] = True
                elif mutation == "enabled wrong algorithm":
                    manifest["signature"].update(
                        {
                            "enabled": True,
                            "algorithm": "none",
                            "keyId": "a" * 16,
                            "publicKeyRequired": True,
                        }
                    )
                else:
                    manifest["signature"].update(
                        {
                            "enabled": True,
                            "algorithm": "Ed25519",
                            "keyId": "not-a-key",
                            "publicKeyRequired": True,
                        }
                    )
                manifest_path.write_text(json.dumps(manifest) + "\n", encoding="utf-8")
                result = subprocess.run(
                    ["bash", str(validator), str(manifest_path)],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                with self.subTest(mutation=mutation):
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("signature metadata is invalid", result.stderr)

    def test_bundle_manifest_validator_rejects_signature_file_contradictions(self) -> None:
        validator = ROOT / "scripts/airgap/validate-bundle-manifest.sh"
        with tempfile.TemporaryDirectory(prefix="hexdns-manifest-signature-file-") as directory:
            base = Path(directory)
            for mutation in (
                "disabled placeholder drift",
                "enabled empty signature",
                "enabled missing signature",
            ):
                bundle = self.write_bundle(base)
                manifest_path = bundle / "manifest.json"
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                if mutation == "disabled placeholder drift":
                    (bundle / "manifest.sig").write_text("tampered\n", encoding="ascii")
                else:
                    manifest["signature"].update(
                        {
                            "enabled": True,
                            "algorithm": "Ed25519",
                            "keyId": "a" * 16,
                            "publicKeyRequired": True,
                        }
                    )
                    self.rewrite_manifest(bundle, manifest)
                    if mutation == "enabled empty signature":
                        (bundle / "manifest.sig").write_bytes(b"")
                    else:
                        (bundle / "manifest.sig").unlink()
                result = subprocess.run(
                    ["bash", str(validator), str(manifest_path)],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                with self.subTest(mutation=mutation):
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("signature metadata is invalid", result.stderr)

    def test_bundle_manifest_validator_rejects_artifact_metadata_drift(self) -> None:
        validator = ROOT / "scripts/airgap/validate-bundle-manifest.sh"
        with tempfile.TemporaryDirectory(prefix="hexdns-manifest-artifact-") as directory:
            base = Path(directory)
            for mutation in (
                "missing component",
                "duplicate path",
                "path traversal",
                "wrong component",
                "invalid checksum",
                "boolean size",
                "invalid mode",
            ):
                bundle = self.write_bundle(base)
                manifest_path = bundle / "manifest.json"
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                artifact = manifest["artifacts"][0]
                if mutation == "missing component":
                    del artifact["component"]
                elif mutation == "duplicate path":
                    manifest["artifacts"].append(dict(artifact))
                elif mutation == "path traversal":
                    artifact["path"] = "../VERSION"
                elif mutation == "wrong component":
                    artifact["component"] = "metadata"
                elif mutation == "invalid checksum":
                    artifact["sha256"] = "not-a-sha256"
                elif mutation == "boolean size":
                    artifact["sizeBytes"] = True
                else:
                    artifact["mode"] = "0644"
                manifest_path.write_text(json.dumps(manifest) + "\n", encoding="utf-8")
                result = subprocess.run(
                    ["bash", str(validator), str(manifest_path)],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                with self.subTest(mutation=mutation):
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("artifact metadata is invalid", result.stderr)

    def test_bundle_validators_reject_self_consistent_writable_artifact_modes(self) -> None:
        validator = ROOT / "scripts/airgap/validate-bundle-manifest.sh"
        verifier = self.verifier()
        with tempfile.TemporaryDirectory(prefix="hexdns-manifest-writable-artifact-") as directory:
            bundle = self.write_bundle(Path(directory))
            artifact_path = bundle / "licenses" / "LICENSES_SUMMARY.md"
            artifact_path.chmod(0o666)
            manifest_path = bundle / "manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            for artifact in manifest["artifacts"]:
                if artifact["path"] == "licenses/LICENSES_SUMMARY.md":
                    artifact["mode"] = "0o666"
                    break
            self.rewrite_manifest(bundle, manifest)

            result = subprocess.run(
                ["bash", str(validator), str(manifest_path)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("bundle inventory metadata is invalid", result.stderr)

            with self.assertRaises(verifier.ArtifactVerificationError) as raised:
                verifier.verify_bundle_metadata(bundle)
            self.assertIn("bundle artifact is group or world writable", str(raised.exception))

    def test_bundle_validators_reject_writable_manifest_control_files(self) -> None:
        validator = ROOT / "scripts/airgap/validate-bundle-manifest.sh"
        verifier = self.verifier()
        with tempfile.TemporaryDirectory(prefix="hexdns-manifest-writable-control-") as directory:
            base = Path(directory)
            for relative in ("manifest.json", "manifest.sha256", "manifest.sig"):
                bundle = self.write_bundle(base)
                target = bundle / relative
                target.chmod(0o666)

                result = subprocess.run(
                    ["bash", str(validator), str(bundle / "manifest.json")],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                with self.subTest(lightweight=relative):
                    self.assertNotEqual(result.returncode, 0)

                with self.subTest(trusted_verifier=relative):
                    with self.assertRaises(verifier.ArtifactVerificationError) as raised:
                        verifier.verify_bundle_metadata(bundle)
                    self.assertIn(
                        "must not be group or world writable", str(raised.exception)
                    )

    def test_bundle_validators_reject_symlinked_manifest_control_file(self) -> None:
        validator = ROOT / "scripts/airgap/validate-bundle-manifest.sh"
        verifier = self.verifier()
        with tempfile.TemporaryDirectory(prefix="hexdns-manifest-symlink-control-") as directory:
            base = Path(directory)
            target_bundle = self.write_bundle(base / "target")
            link_root = base / "link-root"
            link_root.mkdir()
            linked_manifest = link_root / "manifest.json"
            linked_manifest.symlink_to(target_bundle / "manifest.json")

            result = subprocess.run(
                ["bash", str(validator), str(linked_manifest)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("manifest control metadata is invalid", result.stderr)

            bundle = self.write_bundle(base / "trusted-verifier")
            real_manifest = bundle / "manifest.real.json"
            (bundle / "manifest.json").rename(real_manifest)
            (bundle / "manifest.json").symlink_to(real_manifest.name)
            with self.assertRaises(verifier.ArtifactVerificationError) as raised:
                verifier.verify_bundle_metadata(bundle)
            self.assertIn("bundle contains a symlink or special file", str(raised.exception))

    def test_bundle_validators_reject_unsafe_manifest_control_custody_directory(
        self,
    ) -> None:
        validator = ROOT / "scripts/airgap/validate-bundle-manifest.sh"
        verifier = self.verifier()
        with tempfile.TemporaryDirectory(prefix="hexdns-manifest-control-custody-") as directory:
            base = Path(directory)
            writable_bundle = self.write_bundle(base / "writable-root")
            writable_bundle.chmod(0o777)

            writable_result = subprocess.run(
                ["bash", str(validator), str(writable_bundle / "manifest.json")],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(writable_result.returncode, 0)
            self.assertIn("manifest control metadata is invalid", writable_result.stderr)

            with self.assertRaises(verifier.ArtifactVerificationError) as raised:
                verifier.verify_bundle_metadata(writable_bundle)
            self.assertIn(
                "bundle root must not be group or world writable",
                str(raised.exception),
            )

            target_bundle = self.write_bundle(base / "target")
            link_root = base / "link-root"
            link_root.symlink_to(target_bundle, target_is_directory=True)
            symlink_result = subprocess.run(
                ["bash", str(validator), str(link_root / "manifest.json")],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(symlink_result.returncode, 0)
            self.assertIn("manifest control metadata is invalid", symlink_result.stderr)

            with self.assertRaises(verifier.ArtifactVerificationError) as raised:
                verifier.verify_bundle_metadata(link_root)
            self.assertIn("bundle root must not be a symlink", str(raised.exception))

    def test_bundle_validators_reject_writable_bundle_subdirectories(self) -> None:
        validator = ROOT / "scripts/airgap/validate-bundle-manifest.sh"
        verifier = self.verifier()
        with tempfile.TemporaryDirectory(prefix="hexdns-bundle-writable-directory-") as directory:
            base = Path(directory)
            for relative in ("licenses", "packages"):
                bundle = self.write_bundle(base)
                (bundle / relative).chmod(0o777)

                result = subprocess.run(
                    ["bash", str(validator), str(bundle / "manifest.json")],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                with self.subTest(lightweight=relative):
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("bundle inventory metadata is invalid", result.stderr)

                with self.subTest(trusted_verifier=relative):
                    with self.assertRaises(verifier.ArtifactVerificationError) as raised:
                        verifier.verify_bundle_metadata(bundle)
                    self.assertIn(
                        "bundle directory must not be group or world writable",
                        str(raised.exception),
                    )

    def test_bundle_validators_reject_hardlinked_bundle_files(self) -> None:
        validator = ROOT / "scripts/airgap/validate-bundle-manifest.sh"
        verifier = self.verifier()
        with tempfile.TemporaryDirectory(prefix="hexdns-bundle-hardlink-") as directory:
            base = Path(directory)
            for relative, lightweight_error in (
                ("manifest.json", "manifest control metadata is invalid"),
                ("manifest.sha256", "bundle inventory metadata is invalid"),
                ("manifest.sig", "signature metadata is invalid"),
                ("licenses/LICENSES_SUMMARY.md", "bundle inventory metadata is invalid"),
            ):
                bundle = self.write_bundle(base)
                target = bundle / relative
                outside = base / f"external-{relative.replace('/', '-')}"
                outside.write_bytes(target.read_bytes())
                target.unlink()
                os.link(outside, target)

                result = subprocess.run(
                    ["bash", str(validator), str(bundle / "manifest.json")],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                with self.subTest(lightweight=relative):
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(lightweight_error, result.stderr)

                with self.subTest(trusted_verifier=relative):
                    with self.assertRaises(verifier.ArtifactVerificationError) as raised:
                        verifier.verify_bundle_metadata(bundle)
                    self.assertIn("must be a file with one link", str(raised.exception))

    def test_bundle_manifest_validator_rejects_release_image_metadata_drift(self) -> None:
        validator = ROOT / "scripts/airgap/validate-bundle-manifest.sh"
        with tempfile.TemporaryDirectory(prefix="hexdns-manifest-images-") as directory:
            base = Path(directory)
            for mutation in (
                "floating manager tag",
                "missing console tag",
                "numeric manager ref",
                "padded console ref",
                "wrong version tag",
                "digest manager ref",
            ):
                bundle = self.write_bundle(base)
                manifest_path = bundle / "manifest.json"
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                if mutation == "floating manager tag":
                    manifest["releaseImages"]["manager"] = "hexdns/manager-api:latest"
                elif mutation == "missing console tag":
                    manifest["releaseImages"]["console"] = "hexdns/console"
                elif mutation == "numeric manager ref":
                    manifest["releaseImages"]["manager"] = 123
                elif mutation == "padded console ref":
                    manifest["releaseImages"]["console"] = (
                        f" hexdns/console:{self.VERSION}"
                    )
                elif mutation == "wrong version tag":
                    manifest["releaseImages"]["manager"] = "hexdns/manager-api:9.9.9"
                else:
                    manifest["releaseImages"]["manager"] = (
                        "hexdns/manager-api@sha256:" + "a" * 64
                    )
                manifest_path.write_text(json.dumps(manifest) + "\n", encoding="utf-8")
                result = subprocess.run(
                    ["bash", str(validator), str(manifest_path)],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                with self.subTest(mutation=mutation):
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("releaseImages metadata is invalid", result.stderr)

    def test_bundle_manifest_validator_rejects_build_input_metadata_drift(self) -> None:
        validator = ROOT / "scripts/airgap/validate-bundle-manifest.sh"
        with tempfile.TemporaryDirectory(prefix="hexdns-manifest-build-inputs-") as directory:
            base = Path(directory)
            for mutation in (
                "missing builder key",
                "extra builder key",
                "floating builder reference",
                "untagged builder reference",
                "malformed image id",
                "boolean image id",
                "invalid platform",
            ):
                bundle = self.write_bundle(base)
                manifest_path = bundle / "manifest.json"
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                if mutation == "missing builder key":
                    del manifest["buildInputs"]["goImageId"]
                elif mutation == "extra builder key":
                    manifest["buildInputs"]["unexpected"] = "value"
                elif mutation == "floating builder reference":
                    manifest["buildInputs"]["goImageReference"] = "golang:latest"
                elif mutation == "untagged builder reference":
                    manifest["buildInputs"]["goImageReference"] = "golang"
                elif mutation == "malformed image id":
                    manifest["buildInputs"]["goImageId"] = "sha256:" + "A" * 64
                elif mutation == "boolean image id":
                    manifest["buildInputs"]["goImageId"] = True
                else:
                    manifest["buildInputs"]["goImagePlatform"] = "darwin/test"
                manifest_path.write_text(json.dumps(manifest) + "\n", encoding="utf-8")
                result = subprocess.run(
                    ["bash", str(validator), str(manifest_path)],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                with self.subTest(mutation=mutation):
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("buildInputs metadata is invalid", result.stderr)

    def test_bundle_manifest_validator_rejects_runtime_metadata_drift(self) -> None:
        validator = ROOT / "scripts/airgap/validate-bundle-manifest.sh"
        with tempfile.TemporaryDirectory(prefix="hexdns-manifest-runtime-") as directory:
            base = Path(directory)
            for mutation in (
                "build host extra key",
                "blank build host os",
                "control build host python",
                "empty install modes",
                "duplicate runtime tools",
                "non-string components",
                "duplicate warnings",
                "empty required ports",
                "boolean required port",
                "invalid required port",
                "duplicate required port",
                "missing resource key",
                "boolean resource value",
                "zero resource value",
            ):
                bundle = self.write_bundle(base)
                manifest_path = bundle / "manifest.json"
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                if mutation == "build host extra key":
                    manifest["buildHost"]["unexpected"] = "value"
                elif mutation == "blank build host os":
                    manifest["buildHost"]["os"] = ""
                elif mutation == "control build host python":
                    manifest["buildHost"]["python"] = "3.test\n"
                elif mutation == "empty install modes":
                    manifest["supportedInstallModes"] = []
                elif mutation == "duplicate runtime tools":
                    manifest["requiredRuntimeTools"] = ["docker", "docker"]
                elif mutation == "non-string components":
                    manifest["components"] = ["test artifacts", 123]
                elif mutation == "duplicate warnings":
                    manifest["warnings"] = ["external review required", "external review required"]
                elif mutation == "empty required ports":
                    manifest["requiredPorts"] = []
                elif mutation == "boolean required port":
                    manifest["requiredPorts"] = [True]
                elif mutation == "invalid required port":
                    manifest["requiredPorts"] = [65536]
                elif mutation == "duplicate required port":
                    manifest["requiredPorts"] = [53, 53]
                elif mutation == "missing resource key":
                    del manifest["minimumResources"]["diskGiB"]
                elif mutation == "boolean resource value":
                    manifest["minimumResources"]["cpuCores"] = True
                else:
                    manifest["minimumResources"]["diskGiB"] = 0
                manifest_path.write_text(json.dumps(manifest) + "\n", encoding="utf-8")
                result = subprocess.run(
                    ["bash", str(validator), str(manifest_path)],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                with self.subTest(mutation=mutation):
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("runtime metadata is invalid", result.stderr)

    def test_bundle_manifest_validator_rejects_identity_provenance_drift(self) -> None:
        validator = ROOT / "scripts/airgap/validate-bundle-manifest.sh"
        with tempfile.TemporaryDirectory(prefix="hexdns-manifest-identity-") as directory:
            base = Path(directory)
            for mutation in (
                "extra top-level key",
                "wrong product",
                "malformed product version",
                "bundle version drift",
                "invalid built at",
                "git extra key",
                "uppercase git commit",
                "non-boolean dirty flag",
            ):
                bundle = self.write_bundle(base)
                manifest_path = bundle / "manifest.json"
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                if mutation == "extra top-level key":
                    manifest["unexpected"] = "value"
                elif mutation == "wrong product":
                    manifest["product"] = "AegisDNS Airgap"
                elif mutation == "malformed product version":
                    manifest["productVersion"] = "bad"
                    manifest["bundleVersion"] = "bad"
                    manifest["releaseImages"]["manager"] = "hexdns/manager-api:bad"
                    manifest["releaseImages"]["console"] = "hexdns/console:bad"
                    manifest["antiRollback"]["minimumAcceptedBundleVersion"] = "bad"
                elif mutation == "bundle version drift":
                    manifest["bundleVersion"] = "9.8.7-other"
                    manifest["antiRollback"][
                        "minimumAcceptedBundleVersion"
                    ] = "9.8.7-other"
                elif mutation == "invalid built at":
                    manifest["builtAt"] = "2026-07-12 00:00:00"
                elif mutation == "git extra key":
                    manifest["git"]["unexpected"] = "value"
                elif mutation == "uppercase git commit":
                    manifest["git"]["commit"] = "ABCDEF0"
                    manifest["antiRollback"]["sourceCommit"] = "ABCDEF0"
                else:
                    manifest["git"]["dirty"] = "true"
                manifest_path.write_text(json.dumps(manifest) + "\n", encoding="utf-8")
                result = subprocess.run(
                    ["bash", str(validator), str(manifest_path)],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                with self.subTest(mutation=mutation):
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("identity metadata is invalid", result.stderr)

    def test_bundle_manifest_validator_rejects_duplicate_manifest_json_keys(self) -> None:
        validator = ROOT / "scripts/airgap/validate-bundle-manifest.sh"
        with tempfile.TemporaryDirectory(prefix="hexdns-manifest-duplicate-json-") as directory:
            base = Path(directory)
            for mutation in ("duplicate product key", "duplicate git commit key"):
                bundle = self.write_bundle(base)
                manifest_path = bundle / "manifest.json"
                manifest_body = manifest_path.read_text(encoding="utf-8")
                if mutation == "duplicate product key":
                    manifest_body = manifest_body.replace(
                        '"product": "HexDNS Airgap"',
                        '"product": "AegisDNS Airgap", "product": "HexDNS Airgap"',
                        1,
                    )
                else:
                    manifest_body = manifest_body.replace(
                        '"commit": "abcdef0"',
                        '"commit": "1234567", "commit": "abcdef0"',
                        1,
                    )
                manifest_path.write_text(manifest_body, encoding="utf-8")
                manifest_hash = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
                (bundle / "manifest.sha256").write_text(
                    f"{manifest_hash}  manifest.json\n",
                    encoding="ascii",
                )
                result = subprocess.run(
                    ["bash", str(validator), str(manifest_path)],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                with self.subTest(mutation=mutation):
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("manifest JSON is invalid", result.stderr)

    def test_bundle_manifest_validator_rejects_version_file_drift(self) -> None:
        validator = ROOT / "scripts/airgap/validate-bundle-manifest.sh"
        with tempfile.TemporaryDirectory(prefix="hexdns-manifest-version-file-") as directory:
            base = Path(directory)
            for mutation, body in (
                ("stale version file", b"9.8.7-other\n"),
                ("malformed version file", b"v9.8.7-test.1\n"),
                ("multi-line version file", b"9.8.7-test.1\nextra\n"),
            ):
                bundle = self.write_bundle(base)
                manifest_path = bundle / "manifest.json"
                self.rewrite_bundle_artifact(bundle, "VERSION", body)
                result = subprocess.run(
                    ["bash", str(validator), str(manifest_path)],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                with self.subTest(mutation=mutation):
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("version metadata is invalid", result.stderr)

    def test_bundle_manifest_validator_rejects_inventory_checksum_drift(self) -> None:
        validator = ROOT / "scripts/airgap/validate-bundle-manifest.sh"
        with tempfile.TemporaryDirectory(prefix="hexdns-manifest-inventory-") as directory:
            base = Path(directory)
            for mutation in (
                "missing artifact file",
                "extra artifact file",
                "stale artifact size",
                "stale artifact checksum",
                "stale artifact mode",
                "stale checksums inventory",
                "stale checksums digest",
                "checksums missing terminal newline",
                "missing release binary metadata",
                "self-consistent non-executable binary",
                "stale manifest checksum",
                "extra symlink directory",
            ):
                bundle = self.write_bundle(base)
                manifest_path = bundle / "manifest.json"
                if mutation == "missing artifact file":
                    (bundle / "bin/hexdns-agent").unlink()
                elif mutation == "extra artifact file":
                    (bundle / "extra.txt").write_text("extra\n", encoding="utf-8")
                elif mutation == "stale artifact size":
                    (bundle / "images/images.txt").write_text(
                        f"hexdns/manager-api:{self.VERSION}\n"
                        f"hexdns/console:{self.VERSION}\nextra\n",
                        encoding="utf-8",
                    )
                elif mutation == "stale artifact checksum":
                    (bundle / "bin/hexdns-manager").write_bytes(b"changed manager\n")
                elif mutation == "stale artifact mode":
                    (bundle / "bin/hexdns-agent").chmod(0o644)
                elif mutation == "stale checksums inventory":
                    (bundle / "checksums.sha256").write_text("", encoding="ascii")
                elif mutation == "stale checksums digest":
                    checksums = (bundle / "checksums.sha256").read_text(encoding="ascii")
                    (bundle / "checksums.sha256").write_text(
                        checksums.replace("  VERSION\n", "  VERSION\nbad  extra\n"),
                        encoding="ascii",
                    )
                elif mutation == "checksums missing terminal newline":
                    checksums = (bundle / "checksums.sha256").read_bytes().rstrip(b"\n")
                    (bundle / "checksums.sha256").write_bytes(checksums)
                    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                    for item in manifest["artifacts"]:
                        if item["path"] == "checksums.sha256":
                            item["sizeBytes"] = len(checksums)
                            item["sha256"] = hashlib.sha256(checksums).hexdigest()
                            break
                    self.rewrite_manifest(bundle, manifest)
                elif mutation == "missing release binary metadata":
                    (bundle / "bin/hexdns-agent").unlink()
                    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                    manifest["artifacts"] = [
                        item
                        for item in manifest["artifacts"]
                        if item["path"] != "bin/hexdns-agent"
                    ]
                    checksum_body = "".join(
                        f"{item['sha256']}  {item['path']}\n"
                        for item in manifest["artifacts"]
                        if item["path"] != "checksums.sha256"
                    ).encode()
                    (bundle / "checksums.sha256").write_bytes(checksum_body)
                    for item in manifest["artifacts"]:
                        if item["path"] == "checksums.sha256":
                            item["sizeBytes"] = len(checksum_body)
                            item["sha256"] = hashlib.sha256(checksum_body).hexdigest()
                            break
                    self.rewrite_manifest(bundle, manifest)
                elif mutation == "self-consistent non-executable binary":
                    (bundle / "bin/hexdns-agent").chmod(0o644)
                    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                    for item in manifest["artifacts"]:
                        if item["path"] == "bin/hexdns-agent":
                            item["mode"] = "0o644"
                            break
                    self.rewrite_manifest(bundle, manifest)
                elif mutation == "extra symlink directory":
                    (bundle / "linked-bin").symlink_to(
                        bundle / "bin",
                        target_is_directory=True,
                    )
                else:
                    (bundle / "manifest.sha256").write_text(
                        "0" * 64 + "  manifest.json\n",
                        encoding="ascii",
                    )
                result = subprocess.run(
                    ["bash", str(validator), str(manifest_path)],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                with self.subTest(mutation=mutation):
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("bundle inventory metadata is invalid", result.stderr)

    def test_image_metadata_and_projection_checks_reject_each_drift(self) -> None:
        verifier = self.verifier()
        manager_ref = f"hexdns/manager-api:{self.VERSION}"
        console_ref = f"hexdns/console:{self.VERSION}"
        manager = {
            "Id": "sha256:manager",
            "RepoTags": [manager_ref],
            "Config": {
                "Labels": {"org.opencontainers.image.version": self.VERSION},
                "Env": [f"HEXDNS_MANAGER_VERSION={self.VERSION}"],
            },
        }
        console = {
            "Id": "sha256:console",
            "RepoTags": [console_ref],
            "Config": {
                "Labels": {"org.opencontainers.image.version": self.VERSION},
                "Env": [],
            },
        }
        verifier.verify_image_metadata(manager_ref, self.VERSION, manager, "manager")
        verifier.verify_image_metadata(console_ref, self.VERSION, console, "console")
        verifier.require_exact_version_output(
            (self.VERSION + "\n").encode(), self.VERSION, "image VERSION"
        )
        verifier.require_manager_version_output(
            (self.VERSION + "\n").encode(), self.VERSION
        )
        verifier.require_agent_version_output(
            json.dumps(
                {
                    "product": "HexDNS Airgap",
                    "component": "agent",
                    "version": self.VERSION,
                }
            ).encode()
            + b"\n",
            self.VERSION,
        )
        verifier.require_console_package_version(
            json.dumps({"name": "hexdns-console", "version": self.VERSION}).encode(),
            self.VERSION,
        )
        verifier.require_dist_version_hit(b"/app/dist/client/index.js\n")

        for invalid_reference in (
            f":{self.VERSION}",
            f"bad::{self.VERSION}",
            f"/bad:{self.VERSION}",
            f"sha256:{self.VERSION}",
        ):
            with self.subTest(reference=invalid_reference):
                self.assertFalse(
                    verifier._image_reference_matches(invalid_reference, self.VERSION)
                )

        mutations = (
            (manager_ref.replace(self.VERSION, "9.8.7-stale"), manager, "manager"),
            (
                manager_ref,
                {**manager, "Config": {**manager["Config"], "Labels": {}}},
                "manager",
            ),
            (
                manager_ref,
                {**manager, "Config": {**manager["Config"], "Env": []}},
                "manager",
            ),
            (
                console_ref,
                {**console, "Config": {**console["Config"], "Labels": {}}},
                "console",
            ),
        )
        for reference, inspection, component in mutations:
            with self.subTest(component=component), self.assertRaises(
                verifier.ArtifactVerificationError
            ):
                verifier.verify_image_metadata(
                    reference, self.VERSION, inspection, component
                )

        with self.assertRaises(verifier.ArtifactVerificationError):
            verifier.require_exact_version_output(
                b"9.8.7-stale\n", self.VERSION, "projection"
            )
        with self.assertRaises(verifier.ArtifactVerificationError):
            verifier.require_manager_version_output(b"9.8.7-stale\n", self.VERSION)
        with self.assertRaises(verifier.ArtifactVerificationError):
            verifier.require_console_package_version(
                json.dumps({"version": "9.8.7-stale"}).encode(), self.VERSION
            )
        with self.assertRaises(verifier.ArtifactVerificationError):
            verifier.require_dist_version_hit(b"")

    def test_source_tree_and_builder_reference_preflight_fail_closed(self) -> None:
        verifier = self.verifier()
        self.assertTrue(verifier._valid_builder_reference("golang:1.22-alpine"))
        self.assertTrue(
            verifier._valid_builder_reference("registry.invalid/golang@sha256:" + "a" * 64)
        )
        self.assertFalse(verifier._valid_builder_reference("golang"))
        self.assertFalse(verifier._valid_builder_reference("golang:latest"))
        with tempfile.TemporaryDirectory(prefix="hexdns-source-tree-") as directory:
            root = Path(directory)
            (root / "regular.txt").write_text("safe\n", encoding="utf-8")
            verifier.verify_source_tree(root)
            outside = root.parent / (root.name + "-outside")
            outside.write_text("outside\n", encoding="utf-8")
            self.addCleanup(outside.unlink, missing_ok=True)
            (root / "link").symlink_to(outside)
            with self.assertRaises(verifier.ArtifactVerificationError):
                verifier.verify_source_tree(root)
            (root / "link").unlink()
            fifo = root / "fifo"
            os.mkfifo(fifo)
            with self.assertRaises(verifier.ArtifactVerificationError):
                verifier.verify_source_tree(root)

    def test_static_checker_rejects_leading_v_before_projection_comparison(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "VERSION").write_text("v9.8.7-test.1\n", encoding="utf-8")
            value, error = version_validator.canonical_product_version(root)
        self.assertEqual(value, "")
        self.assertIsNotNone(error)
        self.assertIn("leading v", error or "")

    def test_docker_version_grammar_matches_canonical_negative_matrix(self) -> None:
        docker_pattern = re.compile(version_validator.DOCKER_PRODUCT_VERSION_ERE)
        for value in (
            "",
            "v9.8.7-test.1",
            "9.8",
            "01.8.7",
            "9.8.7-01",
            "9.8.7+local",
            "9.8.7 test",
            "9.8.7/test",
        ):
            with self.subTest(value=value):
                self.assertIsNone(docker_pattern.fullmatch(value))
        self.assertIsNotNone(docker_pattern.fullmatch("9.8.7-test.1"))

    def test_product_version_cli_rejects_conflicting_environment(self) -> None:
        helper = ROOT / "scripts/release/product_version.py"
        environment = os.environ.copy()
        environment["HEXDNS_RC_VERSION"] = "9.8.7-other"
        result = subprocess.run(
            [sys.executable, str(helper)],
            cwd=ROOT,
            env=environment,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("HEXDNS_RC_VERSION conflicts", result.stderr)
        self.assertNotIn("9.8.7-other", result.stderr)

    def test_console_uses_one_validated_product_version(self) -> None:
        expected = (ROOT / "VERSION").read_text(encoding="utf-8").rstrip("\n")
        package = json.loads((ROOT / "hexdns-console/package.json").read_text(encoding="utf-8"))
        self.assertEqual(package.get("version"), expected)

        config = (ROOT / "hexdns-console/src/lib/api/config.ts").read_text(encoding="utf-8")
        sidebar = (ROOT / "hexdns-console/src/components/app/SidebarNav.tsx").read_text(
            encoding="utf-8"
        )
        login = (ROOT / "hexdns-console/src/routes/login.tsx").read_text(encoding="utf-8")
        topbar = (ROOT / "hexdns-console/src/components/app/TopBar.tsx").read_text(
            encoding="utf-8"
        )
        vite = (ROOT / "hexdns-console/vite.config.ts").read_text(encoding="utf-8")
        self.assertIn("appVersion: __HEXDNS_PRODUCT_VERSION__", config)
        self.assertIn("__HEXDNS_PRODUCT_VERSION__: JSON.stringify(productVersion)", vite)
        self.assertIn('"HEXDNS_PRODUCT_VERSION"', vite)
        self.assertIn('"VITE_HEXDNS_APP_VERSION"', vite)
        self.assertIn("Airgap · v{apiConfig.appVersion}", sidebar)
        self.assertIn("v{apiConfig.appVersion} · offline channel", login)
        self.assertGreaterEqual(login.count("v{apiConfig.appVersion}"), 2)
        self.assertGreaterEqual(topbar.count("apiConfig.appVersion"), 2)
        for source in (sidebar, login, topbar):
            self.assertNotIn("v0.22.0", source)

    def test_security_page_bounds_unbacked_actions_and_permissioned_reads(self) -> None:
        route = (ROOT / "hexdns-console/src/routes/_app.security.tsx").read_text(
            encoding="utf-8"
        )
        compliance_route = (
            ROOT / "hexdns-console/src/routes/_app.security-compliance.tsx"
        ).read_text(encoding="utf-8")
        queries = (ROOT / "hexdns-console/src/lib/api/queries.ts").read_text(
            encoding="utf-8"
        )

        self.assertIn("Certificate inventory unavailable", route)
        self.assertIn("Agent certificate renewal is node-initiated", route)
        self.assertIn("retained overlap retirement is exposed", route)
        self.assertIn("No operator certificate-issuance API", route)
        self.assertIn("No CA bundle download API", route)
        self.assertNotIn("Re-issue node cert", route)
        self.assertNotIn("Download CA bundle", route)
        self.assertIn("const canReadSecurity = !apiMode || can(\"security:read\")", route)
        self.assertIn("useAPITokens({ enabled: canReadSecurity })", route)
        self.assertIn("useComplianceSummary({ enabled: canReadSecurity })", route)
        self.assertIn("cannot read API token inventory", route)
        self.assertIn(
            "export function useAPITokens(options: { enabled?: boolean } = {})",
            queries,
        )
        self.assertIn("TOTP MFA", compliance_route)
        self.assertIn("TOTP enforced for admin", compliance_route)
        self.assertNotIn("TOTP/WebAuthn", compliance_route)
        self.assertNotIn("WebAuthn opt-in", compliance_route)

    def test_supported_build_sources_propagate_root_version(self) -> None:
        manager = (ROOT / "services/manager-api/cmd/hexdns-manager/main.go").read_text(
            encoding="utf-8"
        )
        agent = (ROOT / "services/agent/cmd/hexdns-agent/main.go").read_text(
            encoding="utf-8"
        )
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        manager_image = (ROOT / "deploy/onprem/images/manager-api.Dockerfile").read_text(
            encoding="utf-8"
        )
        console_image = (ROOT / "deploy/onprem/images/console.Dockerfile").read_text(
            encoding="utf-8"
        )
        image_builder = (ROOT / "deploy/onprem/scripts/build-dev-images.sh").read_text(
            encoding="utf-8"
        )
        offline = (ROOT / "scripts/airgap/create-offline-bundle.sh").read_text(
            encoding="utf-8"
        )
        dev_offline = (ROOT / "scripts/airgap/create-dev-offline-bundle.sh").read_text(
            encoding="utf-8"
        )
        rc_bundle = (ROOT / "scripts/release/create-rc-bundle.sh").read_text(
            encoding="utf-8"
        )
        reset_onprem = (ROOT / "deploy/onprem/scripts/reset-single-host-dev.sh").read_text(
            encoding="utf-8"
        )

        self.assertIn('var buildVersion = "development"', manager)
        self.assertIn('var buildVersion = "development"', agent)
        self.assertNotIn("$(RC_VERSION)", makefile)
        self.assertGreaterEqual(makefile.count("main.buildVersion=$$version"), 4)
        self.assertIn("-X main.buildVersion=$VERSION", manager_image)
        self.assertIn("ENV HEXDNS_MANAGER_VERSION=$VERSION", manager_image)
        self.assertIn("org.opencontainers.image.version=$VERSION", manager_image)
        self.assertIn("org.opencontainers.image.version=$VERSION", console_image)
        self.assertGreaterEqual(image_builder.count('--build-arg VERSION="$version"'), 2)
        self.assertIn("python3 scripts/release/product_version.py", offline)
        self.assertIn("-X main.buildVersion=$PRODUCT_VERSION", offline)
        self.assertIn("python3 scripts/release/product_version.py", dev_offline)
        self.assertIn("-X main.buildVersion=$PRODUCT_VERSION", dev_offline)
        self.assertIn("python3 scripts/release/product_version.py", rc_bundle)
        reset_preflight = reset_onprem[: reset_onprem.index('"$script_dir/stop-all.sh"')]
        self.assertIn('if [ "$remove_images" = true ]; then', reset_preflight)
        self.assertIn('python3 "$repo_dir/scripts/release/product_version.py"', reset_preflight)

    def test_make_version_and_path_overrides_never_become_shell_source(self) -> None:
        cases = (
            ("build-manager", 'RC_VERSION="; printf MAKE_VERSION_INJECTION_MARKER >&2; #'),
            ("rc-bundle", 'RC_BUNDLE_DIR="; printf MAKE_PATH_INJECTION_MARKER >&2; #'),
        )
        for target, assignment in cases:
            result = subprocess.run(
                ["make", "-n", target, assignment],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            rendered = result.stdout + result.stderr
            with self.subTest(target=target):
                self.assertEqual(result.returncode, 0, rendered)
                self.assertNotIn("INJECTION_MARKER", rendered)

        function_inputs = (
            "HEXDNS_PRODUCT_VERSION",
            "HEXDNS_RC_VERSION",
            "OFFLINE_BUNDLE_DIR",
            "RC_BUNDLE_DIR",
            "BUNDLE_ROOT",
            "WORK_ROOT",
            "HEXDNS_RELEASE_MANAGER_IMAGE",
            "HEXDNS_RELEASE_CONSOLE_IMAGE",
        )
        assignments = [
            f"{name}=$(shell printf MAKE_FUNCTION_INJECTION_MARKER >&2)"
            for name in function_inputs
        ]
        result = subprocess.run(
            ["make", "-s", "help", *assignments],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        rendered = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, rendered)
        self.assertNotIn("MAKE_FUNCTION_INJECTION_MARKER", rendered)

    def test_console_projection_rejects_stale_label_hidden_by_shared_comment(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "Sidebar.tsx"
            path.write_text(
                'import { apiConfig } from "@/lib/api/config";\n'
                "// Airgap · v{apiConfig.appVersion}\n"
                "export const Sidebar = () => <div>Airgap · v0.22.0</div>;\n",
                encoding="utf-8",
            )
            observed = version_validator.console_projection(
                path,
                r"Airgap\s+·\s+v([0-9][0-9A-Za-z.+-]*)",
                r"Airgap\s+·\s+v\{apiConfig\.appVersion\}",
                "0.22.0-rc3",
            )
        self.assertEqual(observed, "0.22.0")

    def test_static_contract_rejects_stale_package_and_each_missing_fanout(self) -> None:
        mutations = {
            "stale package": (
                "hexdns-console/package.json",
                '"version": "0.22.0-rc3"',
                '"version": "0.22.0-rc2"',
                "console_package",
                "first",
            ),
            "Manager API seam": (
                "services/manager-api/cmd/hexdns-manager/main.go",
                "Version:                               cfg.Version,",
                "Version:                               \"stale\",",
                "API server",
                "first",
            ),
            "Agent enrollment": (
                "services/agent/cmd/hexdns-agent/main.go",
                "AgentVersion: buildVersion,",
                "AgentVersion: \"stale\",",
                "Agent enrollment",
                "first",
            ),
            "Agent heartbeat": (
                "services/agent/cmd/hexdns-agent/main.go",
                "AgentVersion:         buildVersion,",
                "AgentVersion:         \"stale\",",
                "Agent heartbeat",
                "first",
            ),
            "Agent comment cannot hide stale enrollment": (
                "services/agent/cmd/hexdns-agent/main.go",
                "AgentVersion: buildVersion,",
                'AgentVersion: "stale", // AgentVersion: buildVersion,',
                "Agent enrollment",
                "first",
            ),
            "Agent enrollment command bypass": (
                "services/agent/cmd/hexdns-agent/main.go",
                "newEnrollmentRequest(cfg, token, csrPEM)",
                "staleEnrollmentRequest(cfg, token, csrPEM)",
                "enrollment command bypasses",
                "first",
            ),
            "Agent heartbeat command bypass": (
                "services/agent/cmd/hexdns-agent/main.go",
                "newHeartbeat(cfg, st, serviceHealth",
                "staleHeartbeat(cfg, st, serviceHealth",
                "heartbeat command bypasses",
                "first",
            ),
            "Make Manager linker": (
                "Makefile",
                "main.buildVersion=$$version",
                "main.buildIdentity=$$version",
                "Make build-manager",
                "first",
            ),
            "Make build-Agent linker": (
                "Makefile",
                "main.buildVersion=$$version",
                "main.buildIdentity=$$version",
                "Make build-agent",
                "second",
            ),
            "Make comment cannot replace linker": (
                "Makefile",
                "main.buildVersion=$$version",
                "main.buildIdentity=$$version # main.buildVersion=$$version",
                "Make build-manager",
                "first",
            ),
            "Make dead token cannot replace linker": (
                "Makefile",
                '-ldflags "-X main.buildVersion=$$version"',
                '-ldflags "-X main.buildIdentity=$$version"; : \'-ldflags "-X main.buildVersion=$$version"\'',
                "Make build-manager",
                "first",
            ),
            "offline Manager linker": (
                "scripts/airgap/create-offline-bundle.sh",
                'go build -trimpath -ldflags "-X main.buildVersion=$PRODUCT_VERSION"',
                'go build -trimpath -ldflags "-X main.buildIdentity=$PRODUCT_VERSION"',
                "offline bundle does not inject binary identity for services/manager-api",
                "first",
            ),
            "offline Agent linker": (
                "scripts/airgap/create-offline-bundle.sh",
                'go build -trimpath -ldflags "-X main.buildVersion=$PRODUCT_VERSION"',
                'go build -trimpath -ldflags "-X main.buildIdentity=$PRODUCT_VERSION"',
                "offline bundle does not inject binary identity for services/agent",
                "last",
            ),
            "development offline Manager linker": (
                "scripts/airgap/create-dev-offline-bundle.sh",
                'go build -trimpath -ldflags "-X main.buildVersion=$PRODUCT_VERSION"',
                'go build -trimpath -ldflags "-X main.buildIdentity=$PRODUCT_VERSION"',
                "development offline bundle does not inject binary identity for services/manager-api",
                "first",
            ),
            "development offline Agent linker": (
                "scripts/airgap/create-dev-offline-bundle.sh",
                'go build -trimpath -ldflags "-X main.buildVersion=$PRODUCT_VERSION"',
                'go build -trimpath -ldflags "-X main.buildIdentity=$PRODUCT_VERSION"',
                "development offline bundle does not inject binary identity for services/agent",
                "last",
            ),
            "Manager image build arg": (
                "deploy/onprem/scripts/build-dev-images.sh",
                '--build-arg VERSION="$version"',
                '--build-arg BUILD_VERSION="$version"',
                "VERSION to the Manager image",
                "first",
            ),
            "base lab Manager linker": (
                "deploy/lab/docker-compose.yml",
                "main.buildVersion=$$version",
                "main.buildIdentity=$$version",
                "base lab Manager Compose",
                "first",
            ),
            "private lab Manager exact bytes": (
                "deploy/lab/docker-compose.private.yml",
                'cmp -s - "$$version_file"',
                'test -s "$$version_file"',
                "private lab Manager Compose",
                "first",
            ),
            "lab Agent smoke linker": (
                "scripts/dev/lab-agent-smoke.sh",
                "main.buildVersion=$PRODUCT_VERSION",
                "main.buildIdentity=$PRODUCT_VERSION",
                "lab Agent smoke",
                "first",
            ),
            "secure lab Agent version reader": (
                "scripts/dev/lab-agent-secure-smoke.sh",
                "scripts/release/product_version.py",
                "VERSION",
                "secure lab Agent smoke",
                "first",
            ),
            "service-health lab Agent linker": (
                "scripts/dev/lab-service-health-smoke.sh",
                "main.buildVersion=$PRODUCT_VERSION",
                "main.buildIdentity=$PRODUCT_VERSION",
                "service-health lab Agent smoke",
                "first",
            ),
            "log-redaction Agent second linker": (
                "scripts/dev/log-redaction-smoke.sh",
                "main.buildVersion=$PRODUCT_VERSION",
                "main.buildIdentity=$PRODUCT_VERSION",
                "log-redaction Agent smoke",
                "last",
            ),
            "console image build arg": (
                "deploy/onprem/scripts/build-dev-images.sh",
                '--build-arg VERSION="$version"',
                '--build-arg BUILD_VERSION="$version"',
                "VERSION to the console image",
                "last",
            ),
            "console Vite image build arg": (
                "deploy/onprem/scripts/build-dev-images.sh",
                '--build-arg VITE_HEXDNS_APP_VERSION="$version"',
                '--build-arg IGNORED_VITE_APP_VERSION="$version"',
                "canonical VITE version",
                "first",
            ),
            "Docker exact bytes": (
                "deploy/onprem/images/manager-api.Dockerfile",
                "cmp -s /tmp/expected-version /src/VERSION",
                "test -s /src/VERSION",
                "exact canonical VERSION bytes",
                "first",
            ),
            "Docker dead linker token": (
                "deploy/onprem/images/manager-api.Dockerfile",
                '-ldflags "-X main.buildVersion=$VERSION"',
                '-ldflags "-X main.buildIdentity=$VERSION" && printf \'%s\' \'-X main.buildVersion=$VERSION\'',
                "build command does not inject image VERSION",
                "first",
            ),
            "Vite conflict guard": (
                "hexdns-console/vite.config.ts",
                '"VITE_HEXDNS_APP_VERSION"',
                '"IGNORED_APP_VERSION"',
                "fail-closed version wiring",
                "first",
            ),
            "Vite dead define token": (
                "hexdns-console/vite.config.ts",
                "__HEXDNS_PRODUCT_VERSION__: JSON.stringify(productVersion),",
                '__BROKEN_PRODUCT_VERSION__: JSON.stringify(productVersion),\n      deadVersionText: "__HEXDNS_PRODUCT_VERSION__: JSON.stringify(productVersion)",',
                "Vite define block",
                "first",
            ),
        }
        for name, (relative, old, new, expected_error, occurrence) in mutations.items():
            temporary, root = self.contract_fixture()
            with temporary, self.subTest(name=name):
                path = root / relative
                body = path.read_text(encoding="utf-8")
                self.assertIn(old, body)
                if occurrence == "last":
                    prefix, separator, suffix = body.rpartition(old)
                    self.assertEqual(separator, old)
                    mutated = prefix + new + suffix
                elif occurrence == "second":
                    first = body.find(old)
                    second = body.find(old, first + len(old))
                    self.assertGreaterEqual(second, 0)
                    mutated = body[:second] + new + body[second + len(old) :]
                else:
                    mutated = body.replace(old, new, 1)
                path.write_text(mutated, encoding="utf-8")
                errors = version_validator.source_contract_errors(root)
                self.assertTrue(
                    any(expected_error in error for error in errors),
                    f"missing {expected_error!r} after {name}: {errors}",
                )

    def test_lab_manager_launcher_fails_closed_and_passes_version_as_one_argument(self) -> None:
        base_script = version_validator.lab_manager_run_script(
            (ROOT / "deploy/lab/docker-compose.yml").read_text(encoding="utf-8")
        )
        private_script = version_validator.lab_manager_run_script(
            (ROOT / "deploy/lab/docker-compose.private.yml").read_text(encoding="utf-8")
        )
        self.assertTrue(base_script)
        self.assertEqual(private_script, base_script)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            version_path = root / "VERSION"
            capture = root / "go-arguments"
            injection_marker = root / "INJECTION_MARKER"
            fake_bin = root / "bin"
            fake_bin.mkdir()
            fake_go = fake_bin / "go"
            fake_go.write_text(
                "#!/bin/sh\n"
                ': > "$CAPTURE"\n'
                'for argument do printf \'%s\\n\' "$argument" >> "$CAPTURE"; done\n',
                encoding="utf-8",
            )
            fake_go.chmod(0o755)
            script = base_script.replace("/workspace/VERSION", str(version_path)).replace(
                "$$", "$"
            )
            environment = os.environ.copy()
            environment["PATH"] = f"{fake_bin}:{environment.get('PATH', '')}"
            environment["CAPTURE"] = str(capture)

            version_path.write_text("9.8.7-test.1\n", encoding="utf-8")
            for mode, trailing in (("serve", []), ("migrate", ["migrate"])):
                capture.unlink(missing_ok=True)
                result = subprocess.run(
                    ["/bin/sh", "-euc", script, "hexdns-manager-versioned", mode],
                    cwd=ROOT,
                    env=environment,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                with self.subTest(valid_mode=mode):
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(
                        capture.read_text(encoding="utf-8").splitlines(),
                        [
                            "run",
                            "-trimpath",
                            "-ldflags",
                            "-X main.buildVersion=9.8.7-test.1",
                            "./cmd/hexdns-manager",
                            *trailing,
                        ],
                    )

            malformed = {
                "missing": None,
                "missing newline": b"9.8.7",
                "extra line": b"9.8.7\nsecond\n",
                "invalid grammar": b"v9.8.7\n",
                "shell metacharacters": f"9.8.7; touch {injection_marker}\n".encode(),
            }
            for name, content in malformed.items():
                version_path.unlink(missing_ok=True)
                capture.unlink(missing_ok=True)
                injection_marker.unlink(missing_ok=True)
                if content is not None:
                    version_path.write_bytes(content)
                result = subprocess.run(
                    ["/bin/sh", "-euc", script, "hexdns-manager-versioned", "serve"],
                    cwd=ROOT,
                    env=environment,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                with self.subTest(malformed=name):
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(capture.exists())
                    self.assertFalse(injection_marker.exists())

            version_path.unlink(missing_ok=True)
            target = root / "VERSION.target"
            target.write_text("9.8.7\n", encoding="utf-8")
            version_path.symlink_to(target)
            result = subprocess.run(
                ["/bin/sh", "-euc", script, "hexdns-manager-versioned", "serve"],
                cwd=ROOT,
                env=environment,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(capture.exists())

    def test_bundle_scripts_reject_unsafe_paths_before_docker_or_deletion(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-output-tests-", dir="/tmp") as directory:
            base = Path(directory)
            approved = base / "hexdns-approved-output"
            victim = base / "victim"
            victim.mkdir()
            sentinel = victim / "keep.txt"
            sentinel.write_text("keep\n", encoding="utf-8")
            fake_marker = base / "docker-ran"
            fake_docker = base / "fake-docker"
            fake_docker.write_text(
                f"#!/bin/sh\nprintf ran > {fake_marker}\nexit 99\n", encoding="utf-8"
            )
            fake_docker.chmod(0o755)
            environment = os.environ.copy()
            environment.update(
                {
                    "DOCKER": str(fake_docker),
                    "BUNDLE_ROOT": str(approved),
                    "BUNDLE_DIR": str(victim),
                }
            )
            commands = (
                ["bash", "scripts/airgap/create-offline-bundle.sh"],
                ["bash", "scripts/airgap/create-dev-offline-bundle.sh", str(victim)],
            )
            for command in commands:
                result = subprocess.run(
                    command,
                    cwd=ROOT,
                    env=environment,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                with self.subTest(script=command[1]):
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("strict descendant", result.stderr)
                    self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep\n")
                    self.assertFalse(fake_marker.exists())

    def test_bundle_scripts_reject_symlinked_output_before_docker(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-output-tests-", dir="/tmp") as directory:
            base = Path(directory)
            approved = base / "hexdns-approved-output"
            approved.mkdir()
            target = approved / "preexisting"
            target.mkdir()
            sentinel = target / "keep.txt"
            sentinel.write_text("keep\n", encoding="utf-8")
            bundle_link = approved / "candidate"
            bundle_link.symlink_to(target, target_is_directory=True)
            fake_marker = base / "docker-ran"
            fake_docker = base / "fake-docker"
            fake_docker.write_text(
                f"#!/bin/sh\nprintf ran > {fake_marker}\nexit 99\n", encoding="utf-8"
            )
            fake_docker.chmod(0o755)
            environment = os.environ.copy()
            environment.update(
                {
                    "DOCKER": str(fake_docker),
                    "BUNDLE_ROOT": str(approved),
                    "BUNDLE_DIR": str(bundle_link),
                }
            )
            commands = (
                ["bash", "scripts/airgap/create-offline-bundle.sh"],
                ["bash", "scripts/airgap/create-dev-offline-bundle.sh", str(bundle_link)],
            )
            for command in commands:
                fake_marker.unlink(missing_ok=True)
                result = subprocess.run(
                    command,
                    cwd=ROOT,
                    env=environment,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                with self.subTest(script=command[1]):
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("symbolic links", result.stderr)
                    self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep\n")
                    self.assertFalse(fake_marker.exists())

    def test_artifact_manifest_creator_rejects_symlinked_output_before_write(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-artifact-manifest-") as directory:
            root = Path(directory)
            bundle = root / "bundle"
            bundle.mkdir()
            (bundle / "VERSION").write_text(self.VERSION + "\n", encoding="utf-8")
            canary = root / "outside-manifest.json"
            canary.write_text("keep\n", encoding="utf-8")
            manifest_link = bundle / "artifact-manifest.json"
            manifest_link.symlink_to(canary)

            result = subprocess.run(
                [
                    "bash",
                    "scripts/airgap/create-artifact-manifest.sh",
                    str(bundle),
                    str(manifest_link),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("manifest output path is unsafe", result.stderr)
            self.assertEqual(canary.read_text(encoding="utf-8"), "keep\n")

    def test_artifact_manifest_verifier_rejects_symlinked_artifact(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-artifact-verify-") as directory:
            root = Path(directory)
            bundle = root / "bundle"
            (bundle / "bin").mkdir(parents=True)
            real_artifact = bundle / "bin/real-manager"
            real_artifact.write_bytes(b"real manager\n")
            artifact = bundle / "bin/hexdns-manager"
            artifact.symlink_to(real_artifact.name)
            manifest = {
                "manifestVersion": "hexdns.offline/v1",
                "bundleName": "bundle",
                "createdAt": "2026-07-29T00:00:00Z",
                "artifacts": [
                    {
                        "name": "bin/hexdns-manager",
                        "path": "bin/hexdns-manager",
                        "kind": "binary",
                        "sizeBytes": real_artifact.stat().st_size,
                        "checksumSha256": hashlib.sha256(
                            real_artifact.read_bytes()
                        ).hexdigest(),
                    }
                ],
                "signature": "",
                "metadata": {},
            }
            manifest_path = bundle / "artifact-manifest.json"
            manifest_path.write_text(json.dumps(manifest) + "\n", encoding="utf-8")

            result = subprocess.run(
                [
                    "bash",
                    "scripts/airgap/verify-artifact-manifest.sh",
                    str(manifest_path),
                    str(bundle),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("regular non-symlink file", result.stderr)

    def test_airgap_load_images_rejects_symlinked_archive_before_docker(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-image-load-") as directory:
            root = Path(directory)
            bundle = root / "bundle"
            archive_dir = bundle / "images/image-archives"
            archive_dir.mkdir(parents=True)
            outside_archive = root / "outside.tar"
            outside_archive.write_bytes(b"outside image archive\n")
            archive_link = archive_dir / "manager.tar"
            archive_link.symlink_to(outside_archive)

            fake_marker = root / "docker-ran"
            fake_docker = root / "docker"
            fake_docker.write_text(
                f"#!/bin/sh\nprintf ran > {fake_marker}\nexit 99\n",
                encoding="utf-8",
            )
            fake_docker.chmod(0o755)
            environment = os.environ.copy()
            environment["PATH"] = f"{root}{os.pathsep}{environment['PATH']}"

            result = subprocess.run(
                ["bash", "scripts/airgap/load-images.sh", "--bundle", str(bundle)],
                cwd=ROOT,
                env=environment,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("regular non-symlink file", result.stderr)
            self.assertFalse(fake_marker.exists())

    def test_airgap_save_images_rejects_symlinked_archive_output_before_docker(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-image-save-") as directory:
            root = Path(directory)
            bundle = root / "bundle"
            images_dir = bundle / "images"
            archive_dir = images_dir / "image-archives"
            archive_dir.mkdir(parents=True)
            image = "hexdns/manager-api:9.8.7-test.1"
            (images_dir / "images.txt").write_text(image + "\n", encoding="utf-8")
            canary = root / "outside.tar"
            canary.write_text("keep\n", encoding="utf-8")
            archive_link = archive_dir / "hexdns_manager-api_9.8.7-test.1.tar"
            archive_link.symlink_to(canary)

            fake_marker = root / "docker-ran"
            fake_docker = root / "docker"
            fake_docker.write_text(
                "#!/bin/sh\n"
                f"printf ran > {fake_marker}\n"
                "if [ \"$1\" = image ] && [ \"$2\" = inspect ]; then exit 0; fi\n"
                "if [ \"$1\" = save ]; then printf saved > \"$4\"; exit 0; fi\n"
                "exit 99\n",
                encoding="utf-8",
            )
            fake_docker.chmod(0o755)
            environment = os.environ.copy()
            environment["PATH"] = f"{root}{os.pathsep}{environment['PATH']}"

            result = subprocess.run(
                ["bash", "scripts/airgap/save-images.sh", "--bundle", str(bundle)],
                cwd=ROOT,
                env=environment,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("archive output path is unsafe", result.stderr)
            self.assertEqual(canary.read_text(encoding="utf-8"), "keep\n")
            self.assertFalse(fake_marker.exists())

    def test_airgap_verify_images_rejects_symlinked_archive_directory(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hexdns-image-verify-") as directory:
            root = Path(directory)
            bundle = root / "bundle"
            images_dir = bundle / "images"
            images_dir.mkdir(parents=True)
            (images_dir / "images.txt").write_text(
                "hexdns/manager-api:9.8.7-test.1\n", encoding="utf-8"
            )
            outside_archives = root / "outside-archives"
            outside_archives.mkdir()
            archive_link = images_dir / "image-archives"
            archive_link.symlink_to(outside_archives, target_is_directory=True)

            result = subprocess.run(
                ["bash", "scripts/airgap/verify-images.sh", str(bundle)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("image archive directory is unsafe", result.stderr)

    def test_offline_bundle_rejects_malformed_release_image_before_docker(self) -> None:
        version = (ROOT / "VERSION").read_text(encoding="utf-8").rstrip("\n")
        with tempfile.TemporaryDirectory(prefix="hexdns-output-tests-", dir="/tmp") as directory:
            base = Path(directory)
            approved = base / "hexdns-approved-output"
            fake_marker = base / "docker-ran"
            fake_docker = base / "fake-docker"
            fake_docker.write_text(
                f"#!/bin/sh\nprintf ran > {fake_marker}\nexit 99\n", encoding="utf-8"
            )
            fake_docker.chmod(0o755)
            for invalid in (f":{version}", f"bad::{version}", f"/bad:{version}"):
                environment = os.environ.copy()
                environment.update(
                    {
                        "DOCKER": str(fake_docker),
                        "BUNDLE_ROOT": str(approved),
                        "BUNDLE_DIR": str(approved / "candidate"),
                        "HEXDNS_RELEASE_MANAGER_IMAGE": invalid,
                    }
                )
                result = subprocess.run(
                    ["bash", "scripts/airgap/create-offline-bundle.sh"],
                    cwd=ROOT,
                    env=environment,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                with self.subTest(reference=invalid):
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("release image reference", result.stderr)
                    self.assertFalse(fake_marker.exists())

            environment = os.environ.copy()
            environment.update(
                {
                    "DOCKER": str(fake_docker),
                    "BUNDLE_ROOT": str(approved),
                    "BUNDLE_DIR": str(approved / "candidate"),
                    "GO_IMAGE": "golang",
                }
            )
            result = subprocess.run(
                ["bash", "scripts/airgap/create-offline-bundle.sh"],
                cwd=ROOT,
                env=environment,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("builder image reference", result.stderr)
            self.assertFalse(fake_marker.exists())

    def test_output_path_resolver_rejects_root_repo_and_symlink_escape(self) -> None:
        resolver = load_module(
            "hexdns_output_path_resolver", "scripts/airgap/resolve-output-path.py"
        )
        with tempfile.TemporaryDirectory(prefix="hexdns-output-resolver-") as directory:
            approved = Path(directory) / "hexdns-approved-output"
            approved.mkdir()
            with self.assertRaises(ValueError):
                resolver.resolve_output_root(ROOT, ROOT, "repo-or-temp")
            for tracked in (ROOT / "hexdns-console", ROOT / "hexdns-console/src"):
                with self.subTest(tracked=tracked), self.assertRaises(ValueError):
                    resolver.resolve_output_root(ROOT, tracked, "repo-or-temp", "bundle")
                with self.subTest(work=tracked), self.assertRaises(ValueError):
                    resolver.resolve_output_root(ROOT, tracked, "repo", "work")
            with self.assertRaises(ValueError):
                resolver.resolve_output_path(approved.resolve(), approved)
            with self.assertRaises(ValueError):
                resolver.resolve_output_path(
                    (ROOT / ".hexdns-airgap-bundles").resolve(strict=False),
                    ROOT / "hexdns-console/package.json",
                )

            outside = Path(directory) / "outside"
            outside.mkdir()
            link = approved / "escape"
            link.symlink_to(outside, target_is_directory=True)
            with self.assertRaises(ValueError):
                resolver.resolve_output_path(approved.resolve(), link / "candidate")

            fake_repo = Path(directory) / "repo"
            tracked = fake_repo / "hexdns-console"
            tracked.mkdir(parents=True)
            (fake_repo / ".git").mkdir()
            root_link = fake_repo / ".hexdns-airgap-bundles"
            root_link.symlink_to(tracked, target_is_directory=True)
            with self.assertRaises(ValueError):
                resolver.resolve_output_root(
                    fake_repo, root_link, "repo-or-temp", "bundle"
                )

    def test_static_version_contract_has_zero_source_errors(self) -> None:
        self.assertEqual(version_validator.source_contract_errors(ROOT), [])

    def test_former_seven_version_deviations_remain_detectable(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def write(relative: str, body: str) -> None:
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(body, encoding="utf-8")

            write("VERSION", "0.22.0-rc3\n")
            write(
                "services/manager-api/cmd/hexdns-manager/main.go",
                'package main\nvar buildVersion = "0.22.0-rc1"\n',
            )
            write(
                "services/agent/cmd/hexdns-agent/main.go",
                'package main\nvar buildVersion = "0.22.0-rc1"\n',
            )
            write(
                "hexdns-console/src/lib/api/config.ts",
                'export const apiConfig = { appVersion: env("V") ?? "0.22.0" };\n',
            )
            write(
                "hexdns-console/src/components/app/SidebarNav.tsx",
                "export const Sidebar = () => <div>Airgap · v0.22.0</div>;\n",
            )
            write(
                "hexdns-console/src/routes/login.tsx",
                'export const Login = () => <><div>v0.22.0 · offline channel</div><span className="font-mono">v0.22.0</span></>;\n',
            )
            write("hexdns-console/.env.example", "VITE_HEXDNS_APP_VERSION=0.22.0-rc3\n")
            write(
                "deploy/onprem/images/console.Dockerfile",
                "FROM scratch\nARG VITE_HEXDNS_APP_VERSION=0.22.0-rc3\n",
            )
            write("deploy/onprem/images/manager-api.Dockerfile", "FROM scratch\n")
            write(
                "hexdns-console/package.json",
                '{"name":"hexdns-console","version":"0.22.0-rc3"}\n',
            )
            write(
                "services/manager-api/openapi/openapi.yaml",
                "info:\n  version: 0.22.0-rc3\nx-hexdns-contract:\n  version: 0.22.0-rc3\n",
            )
            write(
                "Makefile",
                "RC_VERSION ?= $(shell cat VERSION 2>/dev/null || echo 0.22.0-rc3)\n",
            )

            observed = version_validator.observed_versions(root)
            mismatches = {
                source
                for source, value in observed.items()
                if value
                != (
                    "development"
                    if source in version_validator.DEVELOPMENT_SOURCES
                    else "0.22.0-rc3"
                )
            }
            self.assertEqual(
                mismatches,
                {
                    "manager_default",
                    "agent_binary",
                    "console_fallback",
                    "console_sidebar_label",
                    "console_login_offline_label",
                    "console_login_footer_label",
                },
            )
            self.assertFalse(
                version_validator.manager_image_has_version_source(
                    root / "deploy/onprem/images/manager-api.Dockerfile"
                )
            )


class WorktreeAndReleaseGuardTests(unittest.TestCase):
    def run_git(self, root: Path, *arguments: str) -> None:
        subprocess.run(
            ["git", *arguments],
            cwd=root,
            check=True,
            capture_output=True,
        )

    def write_review_manifest(
        self,
        root: Path,
        paths: list[str],
        removed_paths: list[str] | None = None,
    ) -> None:
        head = subprocess.run(
            ["git", "rev-parse", "--verify", "HEAD"],
            cwd=root,
            check=False,
            capture_output=True,
            text=True,
        )
        if head.returncode:
            subprocess.run(
                [
                    "git",
                    "-c",
                    "user.name=HexDNS Tests",
                    "-c",
                    "user.email=tests@hexdns.invalid",
                    "commit",
                    "-q",
                    "-m",
                    "fixture baseline",
                ],
                cwd=root,
                check=True,
                capture_output=True,
            )
            head = subprocess.run(
                ["git", "rev-parse", "--verify", "HEAD"],
                cwd=root,
                check=True,
                capture_output=True,
                text=True,
            )
        state = root / "docs/planning/CODEX_EXECUTION_STATE.yaml"
        state.parent.mkdir(parents=True, exist_ok=True)
        lines = [f'current_sha: "{head.stdout.strip()}"\n', "reviewed_worktree_files:\n"]
        for relative in sorted(paths):
            digest = hashlib.sha256((root / relative).read_bytes()).hexdigest()
            lines.extend(
                (
                    f'  - path: "{relative}"\n',
                    f'    sha256: "{digest}"\n',
                )
            )
        if removed_paths:
            lines.append("reviewed_removed_worktree_files:\n")
            for relative in sorted(removed_paths):
                lines.append(f'  - "{relative}"\n')
        state.write_text("".join(lines), encoding="utf-8")

    def test_review_baseline_accepts_explicit_material_deletion(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.run_git(root, "init", "-q")
            material = root / "services/agent/Dockerfile 2"
            material.parent.mkdir(parents=True)
            material.write_text("duplicate\n", encoding="utf-8")
            self.run_git(root, "add", ".")
            self.write_review_manifest(root, [])
            material.unlink()
            self.write_review_manifest(root, [], ["services/agent/Dockerfile 2"])
            errors = docs_validator.validate_review_baseline(
                root,
                docs_validator.execution_baseline(root),
                docs_validator.git_head(root),
            )
            self.assertEqual(errors, [])

    def test_review_baseline_rejects_stale_or_ambiguous_material_deletion(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.run_git(root, "init", "-q")
            material = root / "services/agent/Dockerfile"
            material.parent.mkdir(parents=True)
            material.write_text("agent\n", encoding="utf-8")
            self.run_git(root, "add", ".")
            self.write_review_manifest(
                root,
                ["services/agent/Dockerfile"],
                ["services/agent/Dockerfile"],
            )
            errors = docs_validator.validate_review_baseline(
                root,
                docs_validator.execution_baseline(root),
                docs_validator.git_head(root),
            )
            self.assertTrue(
                any("reviewed_removed_worktree_files contains unchanged/obsolete paths" in error for error in errors)
            )
            self.assertTrue(
                any("material paths cannot be both reviewed and reviewed-removed" in error for error in errors)
            )

    def test_workflow_schedule_ops_make_target_delegates_directly(self) -> None:
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        self.assertEqual(
            version_validator.make_recipe(makefile, "lab-workflow-schedule-ops"),
            "\tscripts/dev/lab-workflow-schedule-ops.sh\n",
        )

    def test_workflow_schedule_regression_promotes_qa_without_ci_compose_ambient(self) -> None:
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        match = re.search(
            r"(?ms)^test-regression:[^\n]*\n((?:\t[^\n]*(?:\n|$))+)", makefile
        )
        self.assertIsNotNone(match)
        if match is None:
            return
        self.assertEqual(
            match.group(1),
            "\t@set -eu; \\\n"
            "\t\tunset COMPOSE_FILE COMPOSE_PROJECT_NAME HEXDNS_LAB_NETWORK; \\\n"
            "\t\texec scripts/dev/lab-workflow-schedule-qa.sh\n",
        )

    def test_workflow_schedule_ops_records_required_docker_evidence(self) -> None:
        harness = (
            ROOT / "scripts/dev/lab-workflow-schedule-ops.sh"
        ).read_text(encoding="utf-8")
        required_evidence_fields = (
            "command",
            "exitCode",
            "result",
            "startedAt",
            "completedAt",
            "durationSeconds",
            "branch",
            "dirtyState",
            "worktreeStatusSha256",
            "compose",
            "featureFlags",
            "serviceReadiness",
            "testTotals",
            "failureDefectIds",
            "diagnosticPaths",
        )
        for field in required_evidence_fields:
            self.assertIn(
                f'"{field}":',
                harness,
                f"T0373 evidence is missing required field {field}",
            )

    def test_workflow_schedule_clients_do_not_overclaim_docker_health(self) -> None:
        harness_keys = {
            "scripts/dev/lab-workflow-schedule-ops.sh": (
                "opsClientDisabledPhase",
                "opsClientEnabledRestartPhase",
            ),
            "scripts/dev/lab-workflow-schedule-qa.sh": (
                "qaClientDisabledPhase",
                "qaClientEnabledRestartPhase",
                "qaClientDurableWorkerRestartPhase",
            ),
        }
        for relative, keys in harness_keys.items():
            harness = (ROOT / relative).read_text(encoding="utf-8")
            for key in keys:
                self.assertIn(
                    f'"{key}": "running_and_exec_verified"',
                    harness,
                    f"{relative} must distinguish a running client from a healthy service",
                )
                self.assertNotIn(f'"{key}": "healthy"', harness)

    def test_fingerprint_covers_content_index_and_untracked_but_not_ignored_output(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.run_git(root, "init", "-q")
            (root / ".gitignore").write_text("ignored-output/\n", encoding="utf-8")
            tracked = root / "tracked.txt"
            tracked.write_text("one\n", encoding="utf-8")
            self.run_git(root, "add", ".gitignore", "tracked.txt")

            baseline = worktree_validator.worktree_fingerprint(root)
            tracked.write_text("two\n", encoding="utf-8")
            content_changed = worktree_validator.worktree_fingerprint(root)
            self.assertNotEqual(baseline, content_changed)

            self.run_git(root, "add", "tracked.txt")
            index_changed = worktree_validator.worktree_fingerprint(root)
            self.assertNotEqual(content_changed, index_changed)

            untracked = root / "new.txt"
            untracked.write_text("new\n", encoding="utf-8")
            untracked_changed = worktree_validator.worktree_fingerprint(root)
            self.assertNotEqual(index_changed, untracked_changed)
            stable_before_status = incremental_worktree_validator.worktree_fingerprint(root)
            self.run_git(root, "status", "--porcelain=v1")
            self.assertEqual(
                stable_before_status,
                incremental_worktree_validator.worktree_fingerprint(root),
            )

            untracked.unlink()
            before_ignored = worktree_validator.worktree_fingerprint(root)
            ignored = root / "ignored-output" / "result.txt"
            ignored.parent.mkdir()
            ignored.write_text("generated\n", encoding="utf-8")
            self.assertEqual(
                before_ignored, worktree_validator.worktree_fingerprint(root)
            )

    def test_incremental_fingerprint_covers_quality_inputs_but_not_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.run_git(root, "init", "-q")
            (root / ".gitignore").write_text("ignored-output/\n", encoding="utf-8")
            tracked = root / "hexdns-console" / "tracked.txt"
            tracked.parent.mkdir()
            tracked.write_text("one\n", encoding="utf-8")
            evidence = root / "docs/release/evidence/result.md"
            evidence.parent.mkdir(parents=True)
            evidence.write_text("before\n", encoding="utf-8")
            self.run_git(root, "add", ".gitignore", "hexdns-console", "docs")

            baseline = incremental_worktree_validator.worktree_fingerprint(root)
            with patch.object(Path, "read_bytes", side_effect=AssertionError("clean file read")):
                self.assertEqual(
                    baseline,
                    incremental_worktree_validator.worktree_fingerprint(root),
                )

            tracked.write_text("two\n", encoding="utf-8")
            changed = incremental_worktree_validator.worktree_fingerprint(root)
            self.assertNotEqual(baseline, changed)
            self.run_git(root, "add", "hexdns-console/tracked.txt")
            staged = incremental_worktree_validator.worktree_fingerprint(root)
            self.assertNotEqual(changed, staged)
            untracked = root / "hexdns-console" / "new.txt"
            untracked.write_text("new\n", encoding="utf-8")
            self.assertNotEqual(
                staged, incremental_worktree_validator.worktree_fingerprint(root)
            )
            untracked.unlink()

            qa_harness = root / "scripts/dev/lab-workflow-decision-qa.sh"
            qa_harness.parent.mkdir(parents=True)
            qa_harness.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            harness_present = incremental_worktree_validator.worktree_fingerprint(root)
            self.assertNotEqual(
                staged, harness_present
            )
            qa_harness.write_text("#!/usr/bin/env bash\nexit 1\n", encoding="utf-8")
            self.assertNotEqual(
                harness_present,
                incremental_worktree_validator.worktree_fingerprint(root),
            )
            qa_harness.unlink()

            schedule_ops_harness = (
                root / "scripts/dev/lab-workflow-schedule-ops.sh"
            )
            schedule_ops_harness.write_text(
                "#!/usr/bin/env bash\nexit 0\n", encoding="utf-8"
            )
            schedule_harness_present = (
                incremental_worktree_validator.worktree_fingerprint(root)
            )
            self.assertNotEqual(staged, schedule_harness_present)
            schedule_ops_harness.write_text(
                "#!/usr/bin/env bash\nexit 1\n", encoding="utf-8"
            )
            self.assertNotEqual(
                schedule_harness_present,
                incremental_worktree_validator.worktree_fingerprint(root),
            )
            schedule_ops_harness.unlink()

            schedule_qa_harness = root / "scripts/dev/lab-workflow-schedule-qa.sh"
            schedule_qa_harness.write_text(
                "#!/usr/bin/env bash\nexit 0\n", encoding="utf-8"
            )
            schedule_qa_present = (
                incremental_worktree_validator.worktree_fingerprint(root)
            )
            self.assertNotEqual(staged, schedule_qa_present)
            schedule_qa_harness.write_text(
                "#!/usr/bin/env bash\nexit 1\n", encoding="utf-8"
            )
            self.assertNotEqual(
                schedule_qa_present,
                incremental_worktree_validator.worktree_fingerprint(root),
            )
            schedule_qa_harness.unlink()

            evidence.write_text("after\n", encoding="utf-8")
            self.assertEqual(
                staged, incremental_worktree_validator.worktree_fingerprint(root)
            )
            ignored = root / "hexdns-console" / "ignored-output" / "result.txt"
            ignored.parent.mkdir()
            ignored.write_text("generated\n", encoding="utf-8")
            self.assertEqual(
                staged, incremental_worktree_validator.worktree_fingerprint(root)
            )

    def test_incremental_fingerprint_normalizes_stat_only_candidates(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.run_git(root, "init", "-q")
            tracked = root / "hexdns-console" / "tracked.txt"
            tracked.parent.mkdir()
            tracked.write_text("one\n", encoding="utf-8")
            self.run_git(root, "add", "hexdns-console/tracked.txt")

            expected = incremental_worktree_validator.worktree_fingerprint(root)
            metadata = tracked.stat()
            os.utime(
                tracked,
                ns=(metadata.st_atime_ns, metadata.st_mtime_ns + 5_000_000_000),
            )
            self.assertEqual(
                incremental_worktree_validator.candidate_paths(root)[0],
                {b"hexdns-console/tracked.txt"},
            )
            self.assertEqual(
                expected,
                incremental_worktree_validator.worktree_fingerprint(root),
            )
            self.run_git(root, "status", "--porcelain=v1")
            self.assertEqual(
                expected,
                incremental_worktree_validator.worktree_fingerprint(root),
            )
            original = incremental_worktree_validator.candidate_paths
            with patch.object(
                incremental_worktree_validator,
                "candidate_paths",
                return_value=({b"hexdns-console/tracked.txt"}, set()),
            ):
                self.assertEqual(
                    expected,
                    incremental_worktree_validator.worktree_fingerprint(root),
                )
            self.assertEqual(original(root), (set(), set()))

    def test_incremental_fingerprint_tracks_mode_symlink_and_deletion(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.run_git(root, "init", "-q")
            tracked = root / "scripts/quality/frontend-docker.sh"
            tracked.parent.mkdir(parents=True)
            tracked.write_text("#!/bin/sh\n", encoding="utf-8")
            self.run_git(root, "add", "scripts/quality/frontend-docker.sh")
            baseline = incremental_worktree_validator.worktree_fingerprint(root)

            tracked.chmod(0o755)
            executable = incremental_worktree_validator.worktree_fingerprint(root)
            self.assertNotEqual(baseline, executable)
            tracked.chmod(0o644)
            self.assertEqual(
                baseline, incremental_worktree_validator.worktree_fingerprint(root)
            )

            tracked.unlink()
            tracked.symlink_to("frontend-quality-entrypoint.sh")
            symlinked = incremental_worktree_validator.worktree_fingerprint(root)
            self.assertNotEqual(baseline, symlinked)
            tracked.unlink()
            deleted = incremental_worktree_validator.worktree_fingerprint(root)
            self.assertNotEqual(baseline, deleted)

    def test_incremental_fingerprint_rejects_hidden_and_unmerged_index_state(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.run_git(root, "init", "-q")
            tracked = root / "hexdns-console" / "tracked.txt"
            tracked.parent.mkdir()
            tracked.write_text("one\n", encoding="utf-8")
            self.run_git(root, "add", "hexdns-console/tracked.txt")

            self.run_git(
                root,
                "update-index",
                "--assume-unchanged",
                "hexdns-console/tracked.txt",
            )
            with self.assertRaisesRegex(RuntimeError, "hidden index flag"):
                incremental_worktree_validator.worktree_fingerprint(root)
            self.run_git(
                root,
                "update-index",
                "--no-assume-unchanged",
                "hexdns-console/tracked.txt",
            )
            self.run_git(
                root,
                "update-index",
                "--skip-worktree",
                "hexdns-console/tracked.txt",
            )
            with self.assertRaisesRegex(RuntimeError, "hidden index flag"):
                incremental_worktree_validator.worktree_fingerprint(root)

            raw = (
                b"100644 " + b"1" * 40 + b" 1\thexdns-console/tracked.txt\0"
                b"100644 " + b"2" * 40 + b" 2\thexdns-console/tracked.txt\0"
            )
            with patch.object(
                incremental_worktree_validator,
                "selected_index",
                return_value=raw,
            ):
                with self.assertRaisesRegex(RuntimeError, "unmerged index stages"):
                    incremental_worktree_validator.worktree_fingerprint(root)

    def test_incremental_fingerprint_uses_scoped_plumbing_not_porcelain_status(self) -> None:
        source = (
            ROOT / "scripts/quality/incremental_worktree_fingerprint.py"
        ).read_text()
        self.assertIn('"diff-files"', source)
        self.assertIn('"--others"', source)
        self.assertIn('"--exclude-standard"', source)
        self.assertNotIn('"status"', source)
        self.assertNotIn('"--porcelain', source)
        for path in (
            "deploy/onprem/docker-compose.vm1-management.yml",
            "deploy/onprem/images/console-server.mjs",
            "deploy/onprem/images/console.Dockerfile",
        ):
            self.assertIn(f'"{path}"', source)

    def test_bff_session_role_provisioning_is_least_privilege_and_secret_free(self) -> None:
        source = (
            ROOT / "deploy/onprem/postgres/provision-bff-session-role.sql"
        ).read_text()
        self.assertIn("CREATE ROLE hexdns_bff_session_runtime", source)
        self.assertIn("ALTER ROLE hexdns_bff_session_runtime", source)
        self.assertIn("NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE", source)
        self.assertIn("NOREPLICATION NOBYPASSRLS", source)
        self.assertIn("FROM pg_auth_members", source)
        self.assertIn("RAISE EXCEPTION", source)
        self.assertIn(
            "REVOKE ALL ON ALL TABLES IN SCHEMA public FROM hexdns_bff_session_runtime",
            source,
        )
        self.assertIn(
            "REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM hexdns_bff_session_runtime",
            source,
        )
        self.assertIn(
            "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE bff_session_state",
            source,
        )
        self.assertIn(
            "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE bff_rate_limit_state",
            source,
        )
        self.assertNotRegex(source, r"(?i)PASSWORD\s+(?:'|\$\$)")

    def test_frontend_quality_toolchain_lock_is_exact_and_digest_pinned(self) -> None:
        package = json.loads((ROOT / "hexdns-console/package.json").read_text())
        lock = (ROOT / "hexdns-console/bun.lock").read_text()
        dockerfile = (ROOT / "hexdns-console/Dockerfile.quality").read_text()
        wrapper = (ROOT / "scripts/quality/frontend-docker.sh").read_text()
        credentials = (ROOT / "hexdns-console/e2e/utils/credentials.ts").read_text()

        self.assertEqual(package["packageManager"], "bun@1.3.5")
        self.assertEqual(package["devDependencies"]["@playwright/test"], "1.60.0")
        self.assertIn('"@playwright/test": "1.60.0"', lock)
        for name in ("@playwright/test", "playwright", "playwright-core"):
            self.assertRegex(
                lock,
                rf'"{re.escape(name)}": \["{re.escape(name)}@1\.60\.0"',
            )
        digests = re.findall(r"sha256:[0-9a-f]{64}", dockerfile)
        self.assertEqual(len(digests), 2)
        for digest in digests:
            self.assertIn(digest, wrapper)
        self.assertIn(
            "oven/bun@sha256:e90cdbaf9ccdb3d4bd693aa335c3310a6004286a880f62f79b18f9b1312a8ec3",
            dockerfile,
        )
        self.assertNotIn("1.3.5-alpine", dockerfile)
        self.assertIn("bun install --frozen-lockfile --ignore-scripts", dockerfile)
        self.assertIn('test "$(./node_modules/.bin/playwright --version)" = "Version 1.60.0"', dockerfile)
        self.assertIn("USER 10001:10001", dockerfile)
        self.assertNotIn("lab-admin", credentials)
        self.assertNotIn('["hexdns", "lab", "admin"', credentials)
        self.assertIn("is required and must contain one valid credential value", credentials)
        self.assertIn(
            '--file "$BUILD_CONTEXT_ROOT/hexdns-console/Dockerfile.quality"',
            wrapper,
        )
        self.assertIn(
            '--file "$BUILD_CONTEXT_ROOT/deploy/onprem/images/manager-api.Dockerfile"',
            wrapper,
        )
        self.assertNotIn('--file "$DOCKERFILE"', wrapper)
        self.assertNotIn(
            '--file "$REPO_ROOT/deploy/onprem/images/manager-api.Dockerfile"',
            wrapper,
        )
        self.assertEqual(wrapper.count("require_build_base_images"), 2)
        build_branch = wrapper.index('if [ "$operation" = build-image ]; then')
        base_check = wrapper.index("  require_build_base_images", build_branch)
        image_build = wrapper.index("docker build --provenance=false", base_check)
        self.assertLess(build_branch, base_check)
        self.assertLess(base_check, image_build)
        self.assertNotIn("\nrequire_build_base_images\n", wrapper)

    def test_frontend_quality_runner_is_exact_bounded_and_fail_closed(self) -> None:
        wrapper = (ROOT / "scripts/quality/frontend-docker.sh").read_text()
        entrypoint = (ROOT / "scripts/quality/frontend-quality-entrypoint.sh").read_text()
        copyout = (
            ROOT / "scripts/quality/copy_frontend_quality_artifacts.py"
        ).read_text()
        quality_dockerfile = (
            ROOT / "hexdns-console/Dockerfile.quality"
        ).read_text()
        playwright = (ROOT / "hexdns-console/playwright.config.ts").read_text()
        dockerignore = (
            ROOT / "hexdns-console/Dockerfile.quality.dockerignore"
        ).read_text()

        for marker in (
            "--pull never",
            "--network none",
            "--read-only --user",
            "--cap-drop ALL",
            "no-new-privileges:true",
            "--pids-limit 256",
            "--memory 3g",
            "--cpus 2",
            "--log-driver none",
            "contract network must be internal",
            "validate_artifact_bounds",
            "validate_container_artifact_bounds",
            "exceeded artifact bounds",
            'HEXDNS_FRONTEND_WATCH_ROOT="$ARTIFACT_ROOT" run_phase copy-artifacts-out 120',
            "copy_frontend_quality_artifacts.py",
            "run_container all-prepare 1920 preflight build lint playwright-prepare",
            "run_container all-contract 1200 contract",
            "scan_contract_handoff",
            "E2E_DISCOVERED_COUNT_FILE=/prepared-artifacts/playwright-discovered-count.txt",
            "scan_frontend_quality_artifacts.py",
            "container_is_owned",
            "incremental_worktree_fingerprint.py",
            "prepare-manager-context 300",
            "prepare-frontend-context 300",
            "source-fingerprint-cleanup 120",
            "scan_artifacts_once || cleanup_status=1",
            'size=1g,mode=0700,uid=$HOST_UID,gid=$HOST_GID',
            'node_modules/.vite-temp:rw,nosuid,nodev,noexec,size=256m,mode=0700,uid=$HOST_UID,gid=$HOST_GID',
            "frontend quality approval record",
        ):
            self.assertIn(marker, wrapper)
        self.assertIn(
            ".tanstack .output .vinxi .nitro node_modules/.vite-temp",
            quality_dockerfile,
        )
        self.assertNotIn("docker system prune", wrapper)
        self.assertNotIn("docker cp", wrapper)
        self.assertNotIn("/var/run/docker.sock", wrapper)
        self.assertNotIn("--network host", wrapper)
        self.assertIn(
            '[ "$operation" = contract ] || [ "$operation" = all-contract ]',
            wrapper,
        )
        self.assertNotIn("copy-artifacts-in", wrapper)
        self.assertNotIn(
            "run_container preflight 120; run_container build 600",
            wrapper,
        )
        self.assertLess(
            wrapper.index('validate_container_artifact_bounds "$CONTAINER_ID"'),
            wrapper.index('run_phase copy-artifacts-out 120'),
        )
        self.assertIn("!hexdns-console/**", dockerignore)
        self.assertIn("hexdns-console/.env.*", dockerignore)
        self.assertIn(
            "COPY --chown=hexdns:hexdns deploy/onprem/docker-compose.vm1-management.yml",
            quality_dockerfile,
        )
        self.assertIn("!deploy/onprem/docker-compose.vm1-management.yml", dockerignore)
        self.assertIn("bun run e2e:full-contract -- --list", entrypoint)
        self.assertIn("bun run e2e:full-contract", entrypoint)
        self.assertIn("chromium.launch", entrypoint)
        self.assertIn("stats.skipped !== 0", entrypoint)
        self.assertIn("executed !== discovered", entrypoint)
        self.assertIn('[ "${CI:-}" = true ]', entrypoint)
        self.assertIn("workers: qualityContainer ? 1", playwright)
        self.assertIn("frontend source directory is not traversable", entrypoint)
        self.assertIn("src/router.tsx src/routeTree.gen.ts", entrypoint)
        self.assertIn(
            'csp_test_dist="$CONSOLE_DIR/node_modules/.vite-temp/hexdns-csp-test-dist"',
            entrypoint,
        )
        self.assertNotIn('csp_test_dist="$CONSOLE_DIR/.hexdns-csp-test-dist"', entrypoint)
        for marker in (
            'mode="r|"',
            '"/usr/bin/tar"',
            "os.O_EXCL | os.O_NOFOLLOW",
            "MAX_ENTRIES = 20_000",
            "MAX_FILE_BYTES = 256 * 1024 * 1024",
            "MAX_TOTAL_BYTES = 1024 * 1024 * 1024",
        ):
            self.assertIn(marker, copyout)

    def test_frontend_quality_route_loops_isolate_pages_and_wait_for_hydration(self) -> None:
        api = (ROOT / "hexdns-console/e2e/utils/api.ts").read_text()
        environment = (ROOT / "hexdns-console/e2e/utils/env.ts").read_text()
        ui = (ROOT / "hexdns-console/e2e/utils/ui.ts").read_text()
        no_secrets = (
            ROOT / "hexdns-console/e2e/specs/12-no-secret-exposure.spec.ts"
        ).read_text()
        crawler = (
            ROOT / "hexdns-console/e2e/specs/route-crawler.spec.ts"
        ).read_text()
        mock_contract = (
            ROOT / "hexdns-console/e2e/specs/mock-mode-contract.spec.ts"
        ).read_text()
        role_matrix = (
            ROOT / "hexdns-console/e2e/specs/role-api-ui-matrix.spec.ts"
        ).read_text()

        self.assertIn("page.context().addInitScript", api)
        self.assertIn("No browser credential is seeded", api)
        self.assertIn("await loginViaUi(page, request)", api)
        self.assertIn('page.getByTestId("login-form")', api)
        self.assertNotIn("allowedOrigin", api)
        self.assertNotIn("consoleApiOrigin", environment)
        for marker in (
            "const isolatedPage = await controlPage.context().newPage()",
            "finally {",
            "await isolatedPage.close()",
            "const PAGE_RENDER_TIMEOUT_MS = 45_000",
            'toBeVisible({ timeout: PAGE_RENDER_TIMEOUT_MS })',
            "waitForAppHydration(page, PAGE_RENDER_TIMEOUT_MS)",
        ):
            self.assertIn(marker, ui)
        for source in (no_secrets, crawler, mock_contract, role_matrix):
            self.assertIn("withIsolatedPage", source)
        for source in (no_secrets, mock_contract, role_matrix):
            self.assertIn("waitForAppHydration", source)
        self.assertIn("assertPageHealthy", crawler)
        self.assertIn('page.context().on("request"', mock_contract)
        self.assertIn('routePage.on("console"', crawler)
        self.assertIn('route === "/backup-dr"', role_matrix)
        self.assertIn('getByTestId("forbidden-panel")', role_matrix)

    def test_frontend_quality_copyout_is_bounded_safe_and_no_clobber(self) -> None:
        helper = ROOT / "scripts/quality/copy_frontend_quality_artifacts.py"
        container_id = "a" * 64
        with tempfile.TemporaryDirectory(prefix="hexdns-frontend-copyout-") as directory:
            root = Path(directory)
            fake_docker = root / "docker"
            fake_docker.write_text(
                r'''#!/usr/bin/env python3
import io
import os
import sys
import tarfile

expected = [
    "exec",
    "a" * 64,
    "/usr/bin/tar",
    "-C",
    "/artifacts",
    "-cf",
    "-",
    ".",
]
if sys.argv[1:] != expected:
    raise SystemExit(91)

scenario = os.environ["FAKE_COPY_SCENARIO"]
if scenario == "malformed":
    sys.stdout.buffer.write(b"not-a-complete-tar")
    raise SystemExit(0)

with tarfile.open(
    fileobj=sys.stdout.buffer,
    mode="w|",
    format=tarfile.PAX_FORMAT,
) as archive:
    def add_directory(name):
        entry = tarfile.TarInfo(name)
        entry.type = tarfile.DIRTYPE
        archive.addfile(entry)

    def add_file(name, body):
        entry = tarfile.TarInfo(name)
        entry.size = len(body)
        archive.addfile(entry, io.BytesIO(body))

    if scenario != "missing-root":
        add_directory(".")

    if scenario in {"success", "no-clobber"}:
        add_directory("./nested")
        add_file("./nested/evidence.json", b'{"status":"pass"}\n')
        add_file("./nested/empty.bin", b"")
        add_file("./nested/binary.bin", b"\x00\xff\n")
    elif scenario == "root-only":
        pass
    elif scenario == "prepare":
        add_directory("./prepared")
        add_file("./prepared/discovered.txt", b"17\n")
    elif scenario == "contract":
        add_directory("./e2e-artifacts")
        add_file("./e2e-artifacts/result.json", b'{"status":"pass"}\n')
        add_file("./playwright-summary.json", b'{"expected":17}\n')
    elif scenario == "total-overflow":
        add_file("./new-evidence.bin", b"x" * 16)
    elif scenario == "traversal":
        add_file("../escape", b"escape\n")
    elif scenario == "absolute":
        add_file("/escape", b"escape\n")
    elif scenario == "symlink":
        link = tarfile.TarInfo("./link")
        link.type = tarfile.SYMTYPE
        link.linkname = "../escape"
        archive.addfile(link)
    elif scenario == "hardlink":
        link = tarfile.TarInfo("./hardlink")
        link.type = tarfile.LNKTYPE
        link.linkname = "./target"
        archive.addfile(link)
    elif scenario == "fifo":
        fifo = tarfile.TarInfo("./fifo")
        fifo.type = tarfile.FIFOTYPE
        archive.addfile(fifo)
    elif scenario == "sparse-pax":
        sparse = tarfile.TarInfo("./sparse")
        sparse.size = 0
        sparse.pax_headers = {"GNU.sparse.size": "0"}
        archive.addfile(sparse, io.BytesIO(b""))
    elif scenario == "duplicate":
        add_file("./duplicate", b"first\n")
        add_file("duplicate", b"second\n")
    elif scenario == "case-collision":
        add_file("./Evidence.json", b"first\n")
        add_file("./evidence.json", b"second\n")
    elif scenario == "missing-parent":
        add_file("./missing/evidence.json", b"evidence\n")
    elif scenario == "missing-root":
        add_file("./evidence.json", b"evidence\n")
    elif scenario == "duplicate-root":
        add_directory("./late")
        add_file("./late/evidence.json", b"evidence\n")
        add_directory("./")
    elif scenario == "late-invalid":
        add_directory("./late")
        add_file("./late/evidence.json", b"evidence\n")
        fifo = tarfile.TarInfo("./late/fifo")
        fifo.type = tarfile.FIFOTYPE
        archive.addfile(fifo)
    elif scenario == "nonzero":
        add_directory("./late")
        add_file("./late/evidence.json", b"evidence\n")
    elif scenario == "oversized":
        oversized = tarfile.TarInfo("./oversized")
        oversized.size = 256 * 1024 * 1024 + 1
        archive.addfile(oversized)
    else:
        raise SystemExit(92)
if scenario == "nonzero":
    raise SystemExit(7)
''',
                encoding="utf-8",
            )
            fake_docker.chmod(0o755)
            environment = os.environ.copy()
            environment["PATH"] = str(root) + os.pathsep + environment.get("PATH", "")
            environment["PYTHONDONTWRITEBYTECODE"] = "1"

            def run_copy(
                scenario: str,
                output: Path,
                selected_id: str = container_id,
            ) -> subprocess.CompletedProcess[str]:
                selected = environment.copy()
                selected["FAKE_COPY_SCENARIO"] = scenario
                return subprocess.run(
                    [
                        sys.executable,
                        str(helper),
                        "--container-id",
                        selected_id,
                        "--artifact-root",
                        str(output),
                    ],
                    env=selected,
                    check=False,
                    capture_output=True,
                    text=True,
                )

            def invoke(scenario: str, output: Path) -> subprocess.CompletedProcess[str]:
                if not output.exists():
                    output.mkdir(mode=0o700)
                output.chmod(0o700)
                return run_copy(scenario, output)

            success_root = root / "success"
            success = invoke("success", success_root)
            self.assertEqual(success.returncode, 0, success.stdout + success.stderr)
            copied = success_root / "nested/evidence.json"
            self.assertEqual(copied.read_text(), '{"status":"pass"}\n')
            self.assertEqual(stat.S_IMODE(copied.stat().st_mode), 0o600)
            self.assertEqual(
                stat.S_IMODE((success_root / "nested").stat().st_mode), 0o700
            )
            self.assertEqual((success_root / "nested/empty.bin").read_bytes(), b"")
            self.assertEqual(
                (success_root / "nested/binary.bin").read_bytes(), b"\x00\xff\n"
            )

            root_only = root / "root-only"
            accepted_root_only = invoke("root-only", root_only)
            self.assertEqual(
                accepted_root_only.returncode,
                0,
                accepted_root_only.stdout + accepted_root_only.stderr,
            )
            self.assertEqual(list(root_only.iterdir()), [])

            sequential_root = root / "sequential"
            sequential_root.mkdir(mode=0o700)
            run_manifest = sequential_root / "frontend-quality-run.json"
            run_manifest.write_text('{"status":"running"}\n', encoding="utf-8")
            run_manifest.chmod(0o600)
            for scenario in ("prepare", "contract"):
                merged = invoke(scenario, sequential_root)
                self.assertEqual(merged.returncode, 0, merged.stdout + merged.stderr)
            self.assertEqual(run_manifest.read_text(), '{"status":"running"}\n')
            self.assertEqual(
                (sequential_root / "prepared/discovered.txt").read_text(), "17\n"
            )
            self.assertEqual(
                (sequential_root / "e2e-artifacts/result.json").read_text(),
                '{"status":"pass"}\n',
            )

            for scenario in (
                "traversal",
                "absolute",
                "symlink",
                "hardlink",
                "fifo",
                "sparse-pax",
                "duplicate",
                "case-collision",
                "missing-parent",
                "missing-root",
                "duplicate-root",
                "late-invalid",
                "nonzero",
                "malformed",
                "oversized",
            ):
                output = root / f"rejected-{scenario}"
                rejected = invoke(scenario, output)
                self.assertNotEqual(
                    rejected.returncode,
                    0,
                    rejected.stdout + rejected.stderr,
                )
                self.assertFalse((root / "escape").exists())
                self.assertNotIn("../escape", rejected.stdout + rejected.stderr)
                self.assertEqual(list(output.rglob("*")), [])

            no_clobber_root = root / "no-clobber"
            no_clobber_root.mkdir(mode=0o700)
            nested = no_clobber_root / "nested"
            nested.mkdir(mode=0o700)
            canary = nested / "evidence.json"
            canary.write_text("preserve-me\n", encoding="utf-8")
            canary.chmod(0o600)
            rejected = run_copy("no-clobber", no_clobber_root)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertEqual(canary.read_text(), "preserve-me\n")

            for existing_kind in ("wrong-mode-file", "symlink", "fifo"):
                output = root / f"existing-{existing_kind}"
                output.mkdir(mode=0o700)
                existing_path = output / "unsafe"
                if existing_kind == "wrong-mode-file":
                    existing_path.write_text("unsafe\n", encoding="utf-8")
                    existing_path.chmod(0o644)
                elif existing_kind == "symlink":
                    existing_path.symlink_to("missing")
                else:
                    os.mkfifo(existing_path, mode=0o600)
                rejected_existing = run_copy("root-only", output)
                self.assertNotEqual(rejected_existing.returncode, 0)

            wrong_mode_root = root / "wrong-mode-root"
            wrong_mode_root.mkdir(mode=0o755)
            wrong_mode_root.chmod(0o755)
            self.assertNotEqual(run_copy("root-only", wrong_mode_root).returncode, 0)
            root_target = root / "root-target"
            root_target.mkdir(mode=0o700)
            symlink_root = root / "symlink-root"
            symlink_root.symlink_to(root_target, target_is_directory=True)
            self.assertNotEqual(run_copy("root-only", symlink_root).returncode, 0)
            invalid_identity_root = root / "invalid-identity"
            invalid_identity_root.mkdir(mode=0o700)
            self.assertNotEqual(
                run_copy("root-only", invalid_identity_root, "a" * 63).returncode,
                0,
            )

            copyout = load_module(
                "hexdns_frontend_copyout_bounds_test",
                "scripts/quality/copy_frontend_quality_artifacts.py",
            )
            bounded_environment = environment.copy()
            bounded_environment["FAKE_COPY_SCENARIO"] = "success"
            entry_root = root / "cumulative-entry"
            entry_root.mkdir(mode=0o700)
            entry_canary = entry_root / "frontend-quality-run.json"
            entry_canary.write_text("canary\n", encoding="utf-8")
            entry_canary.chmod(0o600)
            with patch.dict(os.environ, bounded_environment, clear=True), patch.object(
                copyout, "MAX_ENTRIES", 2
            ):
                with self.assertRaises(copyout.CopyError):
                    copyout.copy_artifacts(container_id, entry_root)
            self.assertEqual(entry_canary.read_text(), "canary\n")
            self.assertEqual(
                sorted(path.name for path in entry_root.iterdir()),
                ["frontend-quality-run.json"],
            )

            bounded_environment["FAKE_COPY_SCENARIO"] = "total-overflow"
            total_root = root / "cumulative-total"
            total_root.mkdir(mode=0o700)
            total_canary = total_root / "frontend-quality-run.json"
            total_canary.write_bytes(b"0123456789")
            total_canary.chmod(0o600)
            with patch.dict(os.environ, bounded_environment, clear=True), patch.object(
                copyout, "MAX_TOTAL_BYTES", 20
            ):
                with self.assertRaises(copyout.CopyError):
                    copyout.copy_artifacts(container_id, total_root)
            self.assertEqual(total_canary.read_bytes(), b"0123456789")
            self.assertFalse((total_root / "new-evidence.bin").exists())

    def test_frontend_quality_empty_array_expansion_is_bash_32_safe(self) -> None:
        wrapper = (ROOT / "scripts/quality/frontend-docker.sh").read_text()
        for marker in (
            'if [ "${#CONTRACT_SECRET_FILES[@]}" -gt 0 ]; then',
            'local container_args=(--network none)',
            '"${container_args[@]}"',
        ):
            self.assertIn(marker, wrapper)
        self.assertNotIn('local extra_args=()', wrapper)
        self.assertNotIn('local network_args=', wrapper)
        definitions, separator, _main = wrapper.partition(
            "\nfor tool in date docker git id python3 rg sha256sum stat; do\n"
        )
        self.assertTrue(separator)

        bash = Path("/bin/bash")
        self.assertTrue(bash.is_file())
        version = subprocess.run(
            [str(bash), "--version"],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(version.returncode, 0, version.stderr)
        if sys.platform == "darwin":
            self.assertIn("version 3.2.", version.stdout)

        with tempfile.TemporaryDirectory(prefix="hexdns-frontend-bash-array-") as directory:
            root = Path(directory)
            artifact_root = root / "artifacts"
            artifact_root.mkdir()
            docker_log = root / "docker.jsonl"
            phase_log = root / "phases.jsonl"
            fake_docker = root / "docker"
            fake_docker.write_text(
                """#!/usr/bin/env python3
import json
import os
import sys
import tarfile

with open(os.environ["DOCKER_LOG"], "a", encoding="utf-8") as handle:
    handle.write(json.dumps(sys.argv[1:]))
    handle.write("\\n")
if len(sys.argv) > 1 and sys.argv[1] == "create":
    print("a" * 64)
if len(sys.argv) > 4 and sys.argv[1] == "exec" and sys.argv[3] == "/usr/bin/tar":
    with tarfile.open(fileobj=sys.stdout.buffer, mode="w|") as archive:
        entry = tarfile.TarInfo(".")
        entry.type = tarfile.DIRTYPE
        archive.addfile(entry)
if len(sys.argv) > 1 and sys.argv[1] == "rm" and "-f" not in sys.argv[2:]:
    raise SystemExit(91)
""",
                encoding="utf-8",
            )
            artifact_root.chmod(0o700)
            fake_docker.chmod(0o755)
            harness = root / "array-harness.sh"
            harness.write_text(
                definitions
                + r'''
REPO_ROOT=$1
ARTIFACT_ROOT=$2
PHASE_LOG=$3
PYTHON_BIN=$4
cd "$REPO_ROOT"
PRODUCT_VERSION=0.22.0-rc3
SOURCE_FINGERPRINT=$(printf 'b%.0s' {1..64})
QUALITY_IMAGE_ID=sha256:$(printf 'c%.0s' {1..64})
HOST_UID=501
HOST_GID=20
RUN_ID=bash-array-default

container_is_owned() { return 0; }
validate_artifact_bounds() { return 0; }
validate_contract_network() { return 0; }
validate_secret_file() { printf '%s\n' "$1"; }
scan_contract_handoff() { return 0; }
execute_phase() { shift 2; "$@"; }
capture_phase() {
  local phase=$1
  shift 2
  "$PYTHON_BIN" - "$PHASE_LOG" "$phase" "$@" <<'PY'
import json
import sys

with open(sys.argv[1], "a", encoding="utf-8") as handle:
    handle.write(json.dumps(sys.argv[2:]))
    handle.write("\n")
PY
}

run_phase() { execute_phase "$@"; }
run_container build 120

SCAN_ATTEMPTED=false
SCAN_STATUS=0
CONTRACT_SECRET_FILES=()
run_phase() { capture_phase "$@"; }
scan_artifacts_once

RUN_ID=bash-array-all
HEXDNS_FRONTEND_NETWORK=hexdns_frontend_test_frontend_quality
HEXDNS_FRONTEND_USERNAME_FILE="$2/../admin username"
HEXDNS_FRONTEND_PASSWORD_FILE="$2/../admin password"
run_phase() { execute_phase "$@"; }
run_container all-prepare 1920 preflight build lint playwright-prepare
scan_contract_handoff
run_container all-contract 1200 contract

SCAN_ATTEMPTED=false
SCAN_STATUS=0
run_phase() { capture_phase "$@"; }
scan_artifacts_once
''',
                encoding="utf-8",
            )
            environment = os.environ.copy()
            environment["PATH"] = str(root) + os.pathsep + environment.get("PATH", "")
            environment["DOCKER_LOG"] = str(docker_log)
            result = subprocess.run(
                [
                    str(bash),
                    str(harness),
                    str(ROOT),
                    str(artifact_root),
                    str(phase_log),
                    sys.executable,
                ],
                cwd=ROOT,
                env=environment,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

            docker_calls = [
                json.loads(line) for line in docker_log.read_text().splitlines()
            ]
            creates = [args for args in docker_calls if args and args[0] == "create"]
            self.assertEqual(len(creates), 3)
            default_create, prepare_create, contract_create = creates
            default_network = default_create.index("--network")
            self.assertEqual(default_create[default_network + 1], "none")
            self.assertNotIn("--mount", default_create)
            prepare_network = prepare_create.index("--network")
            self.assertEqual(prepare_create[prepare_network + 1], "none")
            self.assertNotIn("--mount", prepare_create)
            contract_network = contract_create.index("--network")
            self.assertEqual(
                contract_create[contract_network + 1],
                "hexdns_frontend_test_frontend_quality",
            )
            mounts = [
                contract_create[index + 1]
                for index, value in enumerate(contract_create)
                if value == "--mount"
            ]
            self.assertEqual(len(mounts), 3)
            self.assertTrue(all(value.endswith(",readonly") for value in mounts))
            self.assertTrue(
                any("dst=/prepared-artifacts" in value for value in mounts)
            )
            for expected in (
                "E2E_API_BASE_URL=http://manager-api:8080",
                "E2E_HOST=127.0.0.1",
                "E2E_API_PORT=6173",
                "E2E_MOCK_PORT=6174",
                "E2E_REUSE_SERVER=false",
                "E2E_IGNORE_HTTPS_ERRORS=false",
            ):
                self.assertNotIn(expected, prepare_create)
                self.assertIn(expected, contract_create)

            execution_calls = [
                args
                for args in docker_calls
                if len(args) >= 4
                and args[0] == "exec"
                and args[-2] == "/usr/local/bin/frontend-quality"
            ]
            executions = [args[-1] for args in execution_calls]
            self.assertEqual(
                executions,
                [
                    "build",
                    "preflight",
                    "build",
                    "lint",
                    "playwright-prepare",
                    "contract",
                ],
            )
            removals = [args for args in docker_calls if args and args[0] == "rm"]
            self.assertEqual(len(removals), 3)
            self.assertTrue(all(args[1] == "-f" for args in removals))
            prepare_create_index = next(
                index
                for index, args in enumerate(docker_calls)
                if args
                and args[0] == "create"
                and "hexdns-frontend-quality-bash-array-all-all-prepare" in args
            )
            contract_create_index = next(
                index
                for index, args in enumerate(docker_calls)
                if args
                and args[0] == "create"
                and "hexdns-frontend-quality-bash-array-all-all-contract" in args
            )
            self.assertTrue(
                any(
                    prepare_create_index < index < contract_create_index
                    and args
                    and args[0] == "rm"
                    and args[1] == "-f"
                    for index, args in enumerate(docker_calls)
                )
            )

            phases = [json.loads(line) for line in phase_log.read_text().splitlines()]
            structure_scans = [args for args in phases if args[0] == "artifact-structure-scan"]
            self.assertEqual(len(structure_scans), 2)
            self.assertNotIn("--secret-file", structure_scans[0])
            self.assertEqual(structure_scans[1].count("--secret-file"), 2)
            self.assertEqual(
                [
                    structure_scans[1][index + 1]
                    for index, value in enumerate(structure_scans[1])
                    if value == "--secret-file"
                ],
                [
                    str(artifact_root / "../admin username"),
                    str(artifact_root / "../admin password"),
                ],
            )
            self.assertEqual(
                [args[0] for args in phases],
                [
                    "artifact-structure-scan",
                    "artifact-pattern-scan",
                    "artifact-structure-scan",
                    "artifact-pattern-scan",
                ],
            )

    def test_frontend_quality_make_paths_do_not_fall_back_to_host_node_tools(self) -> None:
        for target, expected in (
            ("frontend-build", "scripts/quality/frontend-docker.sh build"),
            ("frontend-lint", "scripts/quality/frontend-docker.sh lint"),
            ("e2e-install", "scripts/quality/frontend-docker.sh playwright-prepare"),
            (
                "e2e-full-contract",
                "scripts/dev/lab-version-parity-e2e.sh frontend-quality",
            ),
        ):
            result = subprocess.run(
                ["make", "-n", target],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn(expected, output)
            self.assertNotRegex(output, r"\b(?:npm|npx|node|bun)\b")

        makefile = (ROOT / "Makefile").read_text()
        for target in (
            "frontend-quality-preflight",
            "frontend-quality-build",
            "frontend-quality-lint",
            "frontend-quality-prepare",
            "frontend-quality-contract",
        ):
            recipe = version_validator.make_recipe(makefile, target)
            self.assertNotIn("build-image", recipe)
            self.assertNotIn("frontend-quality-image", recipe)
        self.assertIn("BLOCKED: broad Dockerized browser UAT remains unfinished", makefile)
        parallel_environment = os.environ.copy()
        parallel_environment["MAKEFLAGS"] = "-j8"
        aggregate = subprocess.run(
            ["make", "-n", "frontend-quality-all"],
            cwd=ROOT,
            env=parallel_environment,
            check=False,
            capture_output=True,
            text=True,
        )
        aggregate_output = aggregate.stdout + aggregate.stderr
        self.assertEqual(aggregate.returncode, 0, aggregate_output)
        self.assertIn("lab-version-parity-e2e.sh frontend-quality", aggregate_output)
        self.assertIn('"$run_id" all', aggregate_output)
        self.assertNotIn("frontend-docker.sh build", aggregate_output)
        self.assertNotIn("frontend-docker.sh lint", aggregate_output)
        self.assertNotIn("frontend-docker.sh playwright-prepare", aggregate_output)

    def test_frontend_quality_harness_uses_internal_manager_only_network_and_files(self) -> None:
        harness = (ROOT / "scripts/dev/lab-version-parity-e2e.sh").read_text()
        for marker in (
            "frontend-quality mode requires a run identifier and operation",
            "frontend-quality evidence run identifier does not match its argument",
            'PROJECT_NAME="hexdns_frontend_',
            'FRONTEND_NETWORK="${PROJECT_NAME}_frontend_quality"',
            'ACTIVE_COMPOSE_FILE="$FRONTEND_COMPOSE_FILE"',
            "up --pull never -d --wait",
            "frontend quality run root must be absent",
            "FRONTEND_RUN_OWNED=true",
            "scripts/quality/frontend-docker.sh manager-image-id",
            'HEXDNS_FRONTEND_EVIDENCE_RUN_ID="$EXTERNAL_RUN_ID"',
            'HEXDNS_FRONTEND_USERNAME_FILE="$CREDENTIAL_ROOT/admin-username"',
            'HEXDNS_FRONTEND_PASSWORD_FILE="$CREDENTIAL_ROOT/admin-password"',
            'chmod 0600 "$CREDENTIAL_ROOT/admin-username"',
            'scripts/quality/frontend-docker.sh "$FRONTEND_OPERATION"',
            "retain_frontend_quality_evidence.py stage",
            "retain_frontend_quality_evidence.py",
            "retained evidence",
        ):
            self.assertIn(marker, harness)
        self.assertLess(
            harness.index('scan_browser_artifacts_once || cleanup_status=1'),
            harness.index('remove_browser_artifacts || cleanup_status=1'),
        )

    def test_frontend_quality_retained_evidence_is_sanitized_and_no_clobber(self) -> None:
        helper = ROOT / "scripts/quality/retain_frontend_quality_evidence.py"
        scanner = ROOT / "scripts/quality/scan_frontend_quality_artifacts.py"
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory) / "repo"
            repo.mkdir(mode=0o700)
            work = repo / ".hexdns-airgap-work"
            work.mkdir(mode=0o700)
            artifacts = work / "frontend-quality-fixture" / "artifacts"
            artifacts.mkdir(parents=True, mode=0o700)
            artifacts.chmod(0o700)
            image = "sha256:" + "a" * 64
            digest = "b" * 64
            source_sha = "c" * 40
            run = {
                "productVersion": "0.22.0-rc3",
                "sourceSha": source_sha,
                "sourceFingerprint": digest,
                "bunLockSha256": digest,
                "contextSha256": digest,
                "qualityImageId": image,
                "bunImageId": image,
                "playwrightImageId": image,
                "platform": "linux/arm64",
                "dockerServerVersion": "29.5.3",
                "runId": "t0395-runner-1",
                "operation": "all",
                "startedEpoch": 100,
                "outputRoot": str(artifacts.resolve()),
                "status": "pass",
                "completedEpoch": 120,
                "durationSeconds": 20,
            }
            build = {
                "status": "pass",
                "productVersion": "0.22.0-rc3",
                "serverEntry": True,
                "clientJavaScript": True,
                "compiledProductVersion": True,
                "clientJavaScriptFiles": 7,
            }
            lint = {"files": 12, "errors": 0, "warnings": 1}
            browser = {
                "productVersion": "0.22.0-rc3",
                "bun": "1.3.5",
                "playwright": "1.60.0",
                "platform": "linux/arm64",
                "chromiumRevision": "1234567",
                "chromiumVersion": "123.0.0.0",
            }
            contract = {
                "status": "pass",
                "discovered": 9,
                "expected": 9,
                "executed": 9,
                "skipped": 0,
                "unexpected": 0,
                "flaky": 0,
            }
            for name, value in (
                ("frontend-quality-run.json", run),
                ("build-summary.json", build),
                ("eslint-summary.json", lint),
                ("browser-self-check.json", browser),
                ("playwright-summary.json", contract),
            ):
                (artifacts / name).write_text(
                    json.dumps(value) + "\n", encoding="utf-8"
                )
            (artifacts / "playwright-discovered-count.txt").write_text(
                "9\n", encoding="ascii"
            )

            def invoke(*arguments: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [sys.executable, str(helper), *arguments],
                    cwd=repo,
                    check=False,
                    capture_output=True,
                    text=True,
                )

            run_id = "t0395-fixture-1"
            common = ("--repo-root", str(repo), "--run-id", run_id)
            preflight = invoke("preflight", *common)
            self.assertEqual(preflight.returncode, 0, preflight.stdout + preflight.stderr)
            staged = invoke(
                "stage",
                *common,
                "--artifact-root",
                str(artifacts),
                "--project",
                "hexdns_frontend_fixture",
                "--manager-image",
                image,
                "--postgres-image",
                image,
            )
            self.assertEqual(staged.returncode, 0, staged.stdout + staged.stderr)
            staged_digest = staged.stdout.strip()
            self.assertRegex(staged_digest, r"^[0-9a-f]{64}$")
            staging_root = work / "frontend-quality-evidence" / f".staging-{run_id}"
            staged_file = staging_root / "evidence.json"
            self.assertEqual(stat.S_IMODE(staged_file.stat().st_mode), 0o600)
            staged_text = staged_file.read_text()
            self.assertNotIn(str(artifacts), staged_text)
            self.assertNotIn("outputRoot", staged_text)
            username = work / "username"
            password = work / "password"
            username.write_text("fixture-admin\n", encoding="utf-8")
            password.write_text("fixture-password\n", encoding="utf-8")
            scan = subprocess.run(
                [
                    sys.executable,
                    str(scanner),
                    "--artifact-root",
                    str(staging_root),
                    "--secret-file",
                    str(username),
                    "--secret-file",
                    str(password),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(scan.returncode, 0, scan.stdout + scan.stderr)
            published = invoke("publish", *common, "--sha256", staged_digest)
            self.assertEqual(published.returncode, 0, published.stdout + published.stderr)
            final = work / "frontend-quality-evidence" / f"{run_id}.json"
            self.assertTrue(final.is_file())
            self.assertEqual(stat.S_IMODE(final.stat().st_mode), 0o600)
            self.assertFalse(staging_root.exists())
            retained = json.loads(final.read_text())
            self.assertEqual(retained["contract"]["executed"], 9)
            self.assertEqual(retained["cleanup"]["projectContainers"], 0)

            for suffix, replace_inode in (("mutated", False), ("replaced", True)):
                tampered_id = f"t0395-{suffix}-after-scan"
                tampered_common = (
                    "--repo-root",
                    str(repo),
                    "--run-id",
                    tampered_id,
                )
                self.assertEqual(invoke("preflight", *tampered_common).returncode, 0)
                tampered_stage = invoke(
                    "stage",
                    *tampered_common,
                    "--artifact-root",
                    str(artifacts),
                    "--project",
                    "hexdns_frontend_fixture",
                    "--manager-image",
                    image,
                    "--postgres-image",
                    image,
                )
                self.assertEqual(
                    tampered_stage.returncode,
                    0,
                    tampered_stage.stdout + tampered_stage.stderr,
                )
                tampered_digest = tampered_stage.stdout.strip()
                tampered_root = (
                    work
                    / "frontend-quality-evidence"
                    / f".staging-{tampered_id}"
                )
                tampered_file = tampered_root / "evidence.json"
                clean_scan = subprocess.run(
                    [
                        sys.executable,
                        str(scanner),
                        "--artifact-root",
                        str(tampered_root),
                        "--secret-file",
                        str(username),
                        "--secret-file",
                        str(password),
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(
                    clean_scan.returncode,
                    0,
                    clean_scan.stdout + clean_scan.stderr,
                )
                if replace_inode:
                    tampered_file.unlink()
                    tampered_file.write_text(staged_text, encoding="utf-8")
                with tampered_file.open("a", encoding="utf-8") as handle:
                    handle.write("fixture-password\n")
                tampered_file.chmod(0o600)
                rejected_publish = invoke(
                    "publish",
                    *tampered_common,
                    "--sha256",
                    tampered_digest,
                )
                self.assertNotEqual(rejected_publish.returncode, 0)
                self.assertFalse(
                    (
                        work
                        / "frontend-quality-evidence"
                        / f"{tampered_id}.json"
                    ).exists()
                )
                self.assertEqual(invoke("discard", *tampered_common).returncode, 0)

            canary_id = "t0395-existing-canary"
            canary = work / "frontend-quality-evidence" / f"{canary_id}.json"
            canary.write_text("preserve-me\n", encoding="utf-8")
            canary.chmod(0o600)
            rejected = invoke(
                "preflight",
                "--repo-root",
                str(repo),
                "--run-id",
                canary_id,
            )
            self.assertNotEqual(rejected.returncode, 0)
            self.assertEqual(canary.read_text(), "preserve-me\n")

            for suffix, changes in (
                ("expected-mismatch", {"expected": 8}),
                ("skipped", {"skipped": 1}),
            ):
                invalid_contract = {**contract, **changes}
                (artifacts / "playwright-summary.json").write_text(
                    json.dumps(invalid_contract) + "\n", encoding="utf-8"
                )
                bad_id = f"t0395-invalid-{suffix}"
                bad_common = ("--repo-root", str(repo), "--run-id", bad_id)
                self.assertEqual(invoke("preflight", *bad_common).returncode, 0)
                malformed = invoke(
                    "stage",
                    *bad_common,
                    "--artifact-root",
                    str(artifacts),
                    "--project",
                    "hexdns_frontend_fixture",
                    "--manager-image",
                    image,
                    "--postgres-image",
                    image,
                )
                self.assertNotEqual(malformed.returncode, 0)
                self.assertFalse(
                    (work / "frontend-quality-evidence" / f"{bad_id}.json").exists()
                )
                self.assertFalse(
                    (
                        work
                        / "frontend-quality-evidence"
                        / f".staging-{bad_id}"
                    ).exists()
                )

    def test_frontend_quality_wrapper_rejects_ambient_secret_before_docker(self) -> None:
        wrapper = ROOT / "scripts/quality/frontend-docker.sh"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            marker = root / "docker-called"
            fake_docker = root / "docker"
            fake_docker.write_text(
                '#!/bin/sh\nprintf "%s\\n" called >"$FAKE_DOCKER_MARKER"\nexit 97\n',
                encoding="utf-8",
            )
            fake_docker.chmod(0o755)
            environment = os.environ.copy()
            environment["PATH"] = str(root) + os.pathsep + environment.get("PATH", "")
            environment["FAKE_DOCKER_MARKER"] = str(marker)
            environment["E2E_ADMIN_PASSWORD"] = "frontend-secret-canary-value"
            result = subprocess.run(
                ["bash", str(wrapper), "preflight"],
                cwd=ROOT,
                env=environment,
                check=False,
                capture_output=True,
                text=True,
            )
            output = result.stdout + result.stderr
            self.assertNotEqual(result.returncode, 0, output)
            self.assertIn("ambient E2E_ADMIN_PASSWORD is forbidden", output)
            self.assertNotIn("frontend-secret-canary-value", output)
            self.assertFalse(marker.exists())

    def test_frontend_quality_context_contains_only_reviewed_candidate_inputs(self) -> None:
        preparer = ROOT / "scripts/quality/prepare_frontend_quality_context.py"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self.run_git(root, "init", "-q")
            required = {
                "VERSION": "0.22.0-rc3\n",
                "deploy/onprem/docker-compose.vm1-management.yml": "services: {}\n",
                "hexdns-console/package.json": "{}\n",
                "hexdns-console/bun.lock": "{}\n",
                "hexdns-console/Dockerfile.quality": "FROM scratch\n",
                "scripts/quality/frontend-quality-entrypoint.sh": "#!/bin/sh\n",
            }
            for relative, content in required.items():
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            (root / "scripts/quality/frontend-quality-entrypoint.sh").chmod(0o755)
            (root / ".gitignore").write_text(
                "hexdns-console/.env.local\nhexdns-console/*.pem\nhexdns-console/*.key\n",
                encoding="utf-8",
            )
            self.run_git(root, "add", ".")
            ignored = root / "hexdns-console/.env.local"
            ignored.write_text("IGNORED_SECRET=frontend-context-canary\n", encoding="utf-8")
            (root / "hexdns-console/local.pem").write_text(
                "ignored-private-key\n", encoding="utf-8"
            )
            (root / "hexdns-console/local.key").write_text(
                "ignored-private-key\n", encoding="utf-8"
            )
            candidate = root / "hexdns-console/src/nested/new-source.ts"
            candidate.parent.mkdir(parents=True)
            candidate.write_text("export const reviewed = true;\n", encoding="utf-8")
            self.write_review_manifest(
                root, [*required, "hexdns-console/src/nested/new-source.ts"]
            )
            output = Path(directory) / "context"
            result = subprocess.run(
                [
                    sys.executable,
                    str(preparer),
                    "--repo-root",
                    str(root),
                    "--output",
                    str(output),
                ],
                check=False,
                capture_output=True,
                text=True,
                preexec_fn=lambda: os.umask(0o077),
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertRegex(result.stdout.strip(), r"^[0-9a-f]{64}$")
            snapshot_source = output / "hexdns-console/src/nested/new-source.ts"
            self.assertTrue(snapshot_source.is_file())
            self.assertTrue(
                (output / "deploy/onprem/docker-compose.vm1-management.yml").is_file()
            )
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o700)
            for nested in (
                output / "hexdns-console",
                output / "hexdns-console/src",
                output / "hexdns-console/src/nested",
                output / "scripts",
                output / "scripts/quality",
            ):
                self.assertEqual(stat.S_IMODE(nested.stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(snapshot_source.stat().st_mode), 0o444)
            self.assertEqual(
                stat.S_IMODE(
                    (
                        output
                        / "scripts/quality/frontend-quality-entrypoint.sh"
                    ).stat().st_mode
                ),
                0o555,
            )
            self.assertEqual(
                stat.S_IMODE((output / "CONTEXT-MANIFEST.sha256").stat().st_mode),
                0o400,
            )
            self.assertFalse((output / "hexdns-console/.env.local").exists())
            self.assertFalse((output / "hexdns-console/local.pem").exists())
            self.assertFalse((output / "hexdns-console/local.key").exists())
            self.assertNotIn(
                "frontend-context-canary",
                (output / "CONTEXT-MANIFEST.sha256").read_text(),
            )
            second_output = Path(directory) / "context-second"
            second = subprocess.run(
                [
                    sys.executable,
                    str(preparer),
                    "--repo-root",
                    str(root),
                    "--output",
                    str(second_output),
                ],
                check=False,
                capture_output=True,
                text=True,
                preexec_fn=lambda: os.umask(0o022),
            )
            self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
            self.assertEqual(result.stdout.strip(), second.stdout.strip())
            self.assertEqual(
                (output / "CONTEXT-MANIFEST.sha256").read_bytes(),
                (second_output / "CONTEXT-MANIFEST.sha256").read_bytes(),
            )
            self.assertEqual(stat.S_IMODE(second_output.stat().st_mode), 0o700)
            self.assertEqual(
                stat.S_IMODE(
                    (second_output / "hexdns-console/src/nested").stat().st_mode
                ),
                0o755,
            )
            snapshot_dockerfile = output / "hexdns-console/Dockerfile.quality"
            self.assertEqual(snapshot_dockerfile.read_text(), "FROM scratch\n")
            (root / "hexdns-console/Dockerfile.quality").write_text(
                "FROM scratch\n# changed after review\n", encoding="utf-8"
            )
            self.assertEqual(snapshot_dockerfile.read_text(), "FROM scratch\n")
            rejected_output = Path(directory) / "context-after-mutation"
            rejected = subprocess.run(
                [
                    sys.executable,
                    str(preparer),
                    "--repo-root",
                    str(root),
                    "--output",
                    str(rejected_output),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn(
                "candidate input changed after review",
                rejected.stdout + rejected.stderr,
            )
            self.assertFalse(rejected_output.exists())

    def test_frontend_quality_manager_context_uses_the_real_migration_baseline(self) -> None:
        preparer = ROOT / "scripts/quality/prepare_frontend_quality_context.py"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self.run_git(root, "init", "-q")
            required = {
                "VERSION": "0.22.0-rc3\n",
                "services/manager-api/go.mod": "module example.invalid/manager\n",
                "services/manager-api/go.sum": "",
                "services/manager-api/cmd/hexdns-manager/main.go": "package main\n",
                "services/manager-api/migrations/001_control_plane_foundation.sql": (
                    "CREATE TABLE control_plane_fixture (id integer);\n"
                ),
                "deploy/onprem/images/manager-api.Dockerfile": "FROM scratch\n",
            }
            for relative, content in required.items():
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            (root / ".gitignore").write_text(
                "services/manager-api/.env.local\n", encoding="utf-8"
            )
            self.run_git(root, "add", ".")
            ignored = root / "services/manager-api/.env.local"
            ignored.write_text("IGNORED_SECRET=manager-context-canary\n", encoding="utf-8")
            candidate = root / "services/manager-api/internal/new-source.go"
            candidate.parent.mkdir(parents=True, exist_ok=True)
            candidate.write_text("package internal\n", encoding="utf-8")
            self.write_review_manifest(
                root, [*required, "services/manager-api/internal/new-source.go"]
            )
            output = Path(directory) / "manager-context"
            result = subprocess.run(
                [
                    sys.executable,
                    str(preparer),
                    "--kind",
                    "manager",
                    "--repo-root",
                    str(root),
                    "--output",
                    str(output),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertRegex(result.stdout.strip(), r"^[0-9a-f]{64}$")
            self.assertTrue(
                (
                    output
                    / "services/manager-api/migrations/001_control_plane_foundation.sql"
                ).is_file()
            )
            self.assertTrue(
                (output / "deploy/onprem/images/manager-api.Dockerfile").is_file()
            )
            self.assertTrue(
                (output / "services/manager-api/internal/new-source.go").is_file()
            )
            self.assertFalse((output / "services/manager-api/.env.local").exists())
            self.assertNotIn(
                "manager-context-canary",
                (output / "CONTEXT-MANIFEST.sha256").read_text(),
            )

    def test_frontend_quality_manager_context_rejects_the_stale_migration_name(self) -> None:
        preparer = ROOT / "scripts/quality/prepare_frontend_quality_context.py"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self.run_git(root, "init", "-q")
            files = {
                ".gitignore": "\n",
                "VERSION": "0.22.0-rc3\n",
                "services/manager-api/go.mod": "module example.invalid/manager\n",
                "services/manager-api/go.sum": "",
                "services/manager-api/cmd/hexdns-manager/main.go": "package main\n",
                "services/manager-api/migrations/0001_init.sql": "SELECT 1;\n",
                "deploy/onprem/images/manager-api.Dockerfile": "FROM scratch\n",
            }
            for relative, content in files.items():
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            self.run_git(root, "add", ".")
            self.write_review_manifest(root, list(files))
            output = Path(directory) / "manager-context"
            result = subprocess.run(
                [
                    sys.executable,
                    str(preparer),
                    "--kind",
                    "manager",
                    "--repo-root",
                    str(root),
                    "--output",
                    str(output),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            combined = result.stdout + result.stderr
            self.assertNotEqual(result.returncode, 0, combined)
            self.assertIn("required reviewed source inputs are missing", combined)
            self.assertFalse(output.exists())

    def test_frontend_quality_context_rejects_unreviewed_untracked_input(self) -> None:
        preparer = ROOT / "scripts/quality/prepare_frontend_quality_context.py"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self.run_git(root, "init", "-q")
            required = {
                ".gitignore": "\n",
                "VERSION": "0.22.0-rc3\n",
                "hexdns-console/package.json": "{}\n",
                "hexdns-console/bun.lock": "{}\n",
                "hexdns-console/Dockerfile.quality": "FROM scratch\n",
                "scripts/quality/frontend-quality-entrypoint.sh": "#!/bin/sh\n",
            }
            for relative, content in required.items():
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            self.run_git(root, "add", ".")
            self.write_review_manifest(root, list(required))
            unreviewed = root / "hexdns-console/credentials.json"
            unreviewed.write_text("unreviewed-credential-canary\n", encoding="utf-8")
            output = Path(directory) / "context"
            result = subprocess.run(
                [
                    sys.executable,
                    str(preparer),
                    "--repo-root",
                    str(root),
                    "--output",
                    str(output),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            combined = result.stdout + result.stderr
            self.assertNotEqual(result.returncode, 0, combined)
            self.assertIn("candidate input is not pinned by reviewed manifest", combined)
            self.assertNotIn("unreviewed-credential-canary", combined)
            self.assertFalse(output.exists())

    def test_frontend_quality_context_rejects_unreviewed_ignore_and_hidden_index(self) -> None:
        preparer = ROOT / "scripts/quality/prepare_frontend_quality_context.py"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self.run_git(root, "init", "-q")
            required = {
                ".gitignore": "hexdns-console/.env.local\n",
                "VERSION": "0.22.0-rc3\n",
                "hexdns-console/package.json": "{}\n",
                "hexdns-console/bun.lock": "{}\n",
                "hexdns-console/Dockerfile.quality": "FROM scratch\n",
                "scripts/quality/frontend-quality-entrypoint.sh": "#!/bin/sh\n",
            }
            for relative, content in required.items():
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            self.run_git(root, "add", ".")
            self.write_review_manifest(root, list(required))

            (root / ".gitignore").write_text(
                "hexdns-console/.env.local\nhexdns-console/credentials.json\n",
                encoding="utf-8",
            )
            ignore_output = Path(directory) / "ignore-context"
            ignored = subprocess.run(
                [
                    sys.executable,
                    str(preparer),
                    "--repo-root",
                    str(root),
                    "--output",
                    str(ignore_output),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(ignored.returncode, 0)
            self.assertIn(
                "candidate input changed after review",
                ignored.stdout + ignored.stderr,
            )
            self.assertFalse(ignore_output.exists())

            (root / ".gitignore").write_text(required[".gitignore"], encoding="utf-8")
            self.run_git(
                root,
                "update-index",
                "--assume-unchanged",
                "hexdns-console/package.json",
            )
            hidden_output = Path(directory) / "hidden-context"
            hidden = subprocess.run(
                [
                    sys.executable,
                    str(preparer),
                    "--repo-root",
                    str(root),
                    "--output",
                    str(hidden_output),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(hidden.returncode, 0)
            self.assertIn("hidden index flag", hidden.stdout + hidden.stderr)
            self.assertFalse(hidden_output.exists())

    def test_frontend_quality_artifact_scanner_checks_both_secrets_and_bounds(self) -> None:
        scanner = ROOT / "scripts/quality/scan_frontend_quality_artifacts.py"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifacts = root / "artifacts"
            artifacts.mkdir()
            username = root / "username"
            password = root / "password"
            username.write_text("custom-admin-name\n", encoding="utf-8")
            password.write_text("custom-password-value\n", encoding="utf-8")
            clean = artifacts / "result.json"
            clean.write_text('{"status":"pass"}\n', encoding="utf-8")

            def run() -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [
                        sys.executable,
                        str(scanner),
                        "--artifact-root",
                        str(artifacts),
                        "--secret-file",
                        str(username),
                        "--secret-file",
                        str(password),
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                )

            self.assertEqual(run().returncode, 0)
            clean.write_text("custom-admin-name\n", encoding="utf-8")
            leaked = run()
            self.assertNotEqual(leaked.returncode, 0)
            self.assertNotIn("custom-admin-name", leaked.stdout + leaked.stderr)
            clean.write_text("clean\n", encoding="utf-8")
            archive = artifacts / "report.zip"
            with zipfile.ZipFile(archive, "w") as handle:
                handle.writestr("data/result.txt", "custom-password-value\n")
            archived = run()
            self.assertNotEqual(archived.returncode, 0)
            self.assertNotIn("custom-password-value", archived.stdout + archived.stderr)
            archive.unlink()
            large = artifacts / "large.bin"
            with large.open("wb") as handle:
                handle.truncate(256 * 1024 * 1024 + 1)
            self.assertNotEqual(run().returncode, 0)

    def test_frontend_quality_preexisting_run_root_is_preserved_before_docker(self) -> None:
        harness = ROOT / "scripts/dev/lab-version-parity-e2e.sh"
        run_id = f"validator-{os.getpid()}-{time.time_ns()}"
        run_root = ROOT / ".hexdns-airgap-work" / f"frontend-quality-{run_id}"
        run_root.mkdir(parents=True)
        canary = run_root / "do-not-delete"
        canary.write_text("preserve-me\n", encoding="utf-8")
        try:
            with tempfile.TemporaryDirectory() as directory:
                fake_root = Path(directory)
                marker = fake_root / "docker-called"
                fake_docker = fake_root / "docker"
                fake_docker.write_text(
                    '#!/bin/sh\nprintf called >"$FAKE_DOCKER_MARKER"\nexit 97\n',
                    encoding="utf-8",
                )
                fake_docker.chmod(0o755)
                environment = os.environ.copy()
                environment["PATH"] = str(fake_root) + os.pathsep + environment.get("PATH", "")
                environment["FAKE_DOCKER_MARKER"] = str(marker)
                environment["HEXDNS_EVIDENCE_RUN_ID"] = run_id
                result = subprocess.run(
                    ["bash", str(harness), "frontend-quality", run_id, "contract"],
                    cwd=ROOT,
                    env=environment,
                    check=False,
                    capture_output=True,
                    text=True,
                )
                output = result.stdout + result.stderr
                self.assertNotEqual(result.returncode, 0, output)
                self.assertIn("frontend quality run root must be absent", output)
                self.assertTrue(canary.is_file())
                self.assertFalse(marker.exists())
        finally:
            shutil.rmtree(run_root, ignore_errors=False)

    def test_frontend_quality_watchdog_kills_its_process_group(self) -> None:
        wrapper = (ROOT / "scripts/quality/frontend-docker.sh").read_text()
        match = re.search(
            r'python3 - "\$timeout_seconds" "\$phase" "\$@" <<\'PY\'\n(.*?)\nPY\n',
            wrapper,
            re.DOTALL,
        )
        self.assertIsNotNone(match)
        if match is None:
            return
        with tempfile.TemporaryDirectory(prefix="hexdns-frontend-watchdog-") as directory:
            root = Path(directory)
            watchdog = root / "watchdog.py"
            watchdog.write_text(match.group(1), encoding="utf-8")
            child_pid = root / "child.pid"
            environment = os.environ.copy()
            environment["PID_FILE"] = str(child_pid)
            result = subprocess.run(
                [
                    sys.executable,
                    str(watchdog),
                    "0.2",
                    "frontend-negative-timeout",
                    "sh",
                    "-c",
                    'sleep 30 & echo "$!" > "$PID_FILE"; wait',
                ],
                env=environment,
                capture_output=True,
                text=True,
                check=False,
                timeout=12,
            )
            self.assertEqual(result.returncode, 124, result.stdout + result.stderr)
            self.assertIn("phase frontend-negative-timeout timed out", result.stderr)
            pid = int(child_pid.read_text(encoding="utf-8").strip())
            alive = True
            for _ in range(30):
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    alive = False
                    break
                time.sleep(0.05)
            if alive:
                os.kill(pid, signal.SIGKILL)
            self.assertFalse(alive, "frontend watchdog left its child running")

    def test_secure_agent_smoke_handles_empty_optional_container_identity(self) -> None:
        source = (ROOT / "scripts/dev/lab-agent-secure-smoke.sh").read_text(
            encoding="utf-8"
        )
        match = re.search(r"(?ms)^agent_run\(\) \{\n.*?^\}\n", source)
        self.assertIsNotNone(match)
        if match is None:
            return
        with tempfile.TemporaryDirectory(prefix="hexdns-agent-array-") as directory:
            root = Path(directory)
            fake_docker = root / "docker"
            docker_log = root / "docker.log"
            fake_docker.write_text(
                '#!/bin/sh\nprintf \'%s\\n\' "$*" >"$FAKE_DOCKER_LOG"\n',
                encoding="utf-8",
            )
            fake_docker.chmod(0o755)
            runner = root / "runner.sh"
            runner.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                + match.group(0)
                + 'AGENT_CONTAINER_NAME=""\n'
                + 'AGENT_EVIDENCE_PROJECT=""\n'
                + 'AGENT_RUN_TIMEOUT_SECONDS="5"\n'
                + 'HEXDNS_LAB_NETWORK="isolated_lab"\n'
                + 'AGENT_IMAGE="fixture-agent"\n'
                + 'PRODUCT_VERSION="0.22.0-rc3"\n'
                + 'agent_run "$1" --fixture-argument\n',
                encoding="utf-8",
            )
            runner.chmod(0o755)
            state_root = root / "state"
            state_root.mkdir()
            environment = os.environ.copy()
            environment["PATH"] = str(root) + os.pathsep + environment.get("PATH", "")
            environment["FAKE_DOCKER_LOG"] = str(docker_log)
            result = subprocess.run(
                ["bash", str(runner), str(state_root)],
                cwd=ROOT,
                env=environment,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            arguments = docker_log.read_text(encoding="utf-8")
            self.assertIn("run --rm --pull never --network isolated_lab", arguments)
            self.assertNotIn("--name", arguments)
            self.assertNotIn("--label", arguments)

    def test_service_health_smoke_pins_desired_state_signing_key(self) -> None:
        source = (ROOT / "scripts/dev/lab-service-health-smoke.sh").read_text(
            encoding="utf-8"
        )
        copy_key = (
            'compose cp manager-api:/tmp/hexdns-service-health/desired-state.pub '
            '"$tmpdir/desired-state.pub"'
        )
        config_key = (
            '"desiredStateSigningPublicKeyFile": '
            '"/agent-state/desired-state.pub"'
        )
        self.assertIn(copy_key, source)
        self.assertIn('chmod 0600 "$tmpdir/desired-state.pub"', source)
        self.assertIn(config_key, source)
        self.assertLess(source.index(copy_key), source.index(config_key))

    def test_service_health_smoke_asserts_agent_delivery_inbox(self) -> None:
        source = (ROOT / "scripts/dev/lab-service-health-smoke.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn('entries=state.get("deliveryInbox") or []', source)
        self.assertIn("payload_hash.startswith(", source)
        self.assertIn("sha256:", source)
        self.assertIn('"1:1:completed:1:1:1"', source)
        self.assertLess(
            source.index('poll_json="$(agent_run'),
            source.index('inbox_summary="$(python3'),
        )
        self.assertNotIn('cat "$tmpdir/state/state.json"', source)

    def test_service_health_smoke_preserves_live_claim_across_manager_restart(
        self,
    ) -> None:
        source = (ROOT / "scripts/dev/lab-service-health-smoke.sh").read_text(
            encoding="utf-8"
        )
        claim = 'next_claim_json="$(curl_json_bearer'
        restart = 'compose restart manager-api >/dev/null'
        renew = 'renew_json="$(curl_json_bearer_body'
        self.assertIn(
            'info "restarting Manager API with an active desired-state claim"', source
        )
        self.assertIn(restart, source)
        self.assertIn('restart_claim_status="$(curl_status_json_bearer', source)
        self.assertIn('"$restart_claim_status" != "204"', source)
        self.assertIn('claim_before_restart="$(db_sql', source)
        self.assertIn('claim_after_restart="$(db_sql', source)
        self.assertIn('"$claim_after_restart" != "$claim_before_restart"', source)
        self.assertIn("curl_json_bearer_body() {", source)
        self.assertLess(source.index(claim), source.index(restart))
        self.assertLess(source.index(restart), source.index(renew))

    def test_lab_browser_smokes_use_protected_credential_files(self) -> None:
        for relative in (
            "scripts/dev/lab-e2e-smoke.sh",
            "scripts/dev/lab-e2e-all.sh",
            "scripts/dev/lab-e2e-full-contract.sh",
        ):
            source = (ROOT / relative).read_text(encoding="utf-8")
            with self.subTest(path=relative):
                self.assertIn('CREDENTIAL_ROOT=""', source)
                self.assertIn('CREDENTIAL_ROOT="$(mktemp -d)"', source)
                self.assertIn(
                    'chmod 0600 "$CREDENTIAL_ROOT/admin-username" '
                    '"$CREDENTIAL_ROOT/admin-password"',
                    source,
                )
                self.assertIn(
                    'E2E_ADMIN_USERNAME_FILE="$CREDENTIAL_ROOT/admin-username"',
                    source,
                )
                self.assertIn(
                    'E2E_ADMIN_PASSWORD_FILE="$CREDENTIAL_ROOT/admin-password"',
                    source,
                )
                self.assertNotIn(
                    'E2E_ADMIN_PASSWORD="$LAB_ADMIN_PASSWORD"',
                    source,
                )

    def test_workflow_scheduler_uat_is_two_phase_bearer_free_and_retained(self) -> None:
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        source = (
            ROOT / "scripts/dev/lab-workflow-scheduler-uat.sh"
        ).read_text(encoding="utf-8")
        compose = (ROOT / "deploy/lab/docker-compose.yml").read_text(
            encoding="utf-8"
        )
        spec = (
            ROOT / "hexdns-console/e2e/specs/workflow-scheduler-uat.spec.ts"
        ).read_text(encoding="utf-8")

        self.assertEqual(
            version_validator.make_recipe(makefile, "lab-workflow-scheduler-uat"),
            "\tscripts/dev/lab-workflow-scheduler-uat.sh\n",
        )
        self.assertIn('CREDENTIAL_ROOT="$(mktemp -d)"', source)
        self.assertIn(
            'chmod 0600 "$CREDENTIAL_ROOT/admin-username" '
            '"$CREDENTIAL_ROOT/admin-password"',
            source,
        )
        self.assertIn(
            'E2E_ADMIN_PASSWORD_FILE="$CREDENTIAL_ROOT/admin-password"', source
        )
        self.assertNotIn('E2E_ADMIN_PASSWORD="$LAB_ADMIN_PASSWORD"', source)
        self.assertLess(
            source.index("run_browser_phase manual"),
            source.index("run_browser_phase automatic"),
        )
        self.assertIn("HEXDNS_ENABLE_WORKFLOW_SCHEDULER_WORKER=false", source)
        self.assertIn("HEXDNS_ENABLE_WORKFLOW_SCHEDULER_WORKER=true", source)
        self.assertIn("--volumes --remove-orphans", source)
        self.assertIn('scripts/ci/verify-project-cleanup.sh "$PROJECT"', source)
        self.assertIn(
            'EVIDENCE_ROOT=".hexdns-airgap-work/workflow-scheduler-uat-evidence"',
            source,
        )
        self.assertIn('"schema": "hexdns.workflow-scheduler-uat.v1"', source)
        self.assertIn("os.chmod(path, 0o600)", source)
        self.assertIn('"dnsClientAnswerClaim": False', source)
        self.assertIn(
            "HEXDNS_AUTO_APPROVE_LOW_RISK: "
            "${HEXDNS_AUTO_APPROVE_LOW_RISK:-false}",
            compose,
        )
        self.assertIn("loginViaUi(page, request)", spec)
        self.assertIn(
            'authorization: browserRequest.headers().authorization ?? ""', spec
        )
        self.assertIn("Object.entries(localStorage)", spec)
        self.assertIn("/api/v1/change-requests/run-due", spec)
        self.assertIn('provider: "powerdns"', spec)
        self.assertIn('itemResults: [{ status: "applied", applied: true }]', spec)
        self.assertIn("published to authoritative servers", spec)

    def test_workflow_actions_uat_is_role_separated_bearer_free_and_retained(self) -> None:
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        source = (
            ROOT / "scripts/dev/lab-workflow-actions-uat.sh"
        ).read_text(encoding="utf-8")
        spec = (
            ROOT / "hexdns-console/e2e/specs/workflow-actions-uat.spec.ts"
        ).read_text(encoding="utf-8")

        self.assertEqual(
            version_validator.make_recipe(makefile, "lab-workflow-actions-uat"),
            "\tscripts/dev/lab-workflow-actions-uat.sh\n",
        )
        self.assertIn('CREDENTIAL_ROOT="$(mktemp -d)"', source)
        self.assertIn(
            'E2E_WORKFLOW_REQUESTER_TOKEN_FILE="$CREDENTIAL_ROOT/requester-token"',
            source,
        )
        self.assertNotIn("E2E_WORKFLOW_REQUESTER_TOKEN=", source)
        self.assertIn("HEXDNS_AUTO_APPROVE_LOW_RISK=false", source)
        self.assertIn("requester/decision separation", source)
        self.assertIn("managerLogSecretScan", source)
        self.assertIn("--volumes --remove-orphans", source)
        self.assertIn('scripts/ci/verify-project-cleanup.sh "$PROJECT"', source)
        self.assertIn(
            'EVIDENCE_ROOT=".hexdns-airgap-work/workflow-actions-uat-evidence"',
            source,
        )
        self.assertIn('"schema": "hexdns.workflow-actions-uat.v3"', source)
        self.assertIn(
            "result #>> '{itemResults,0,readback,status}' = 'verified'", source
        )
        self.assertIn(
            "result #>> '{itemResults,0,readback,expectedHash}' =", source
        )
        self.assertIn(
            "result #>> '{itemResults,0,readback,observedHash}'", source
        )
        self.assertIn(
            "(result #>> '{itemResults,0,readback,observedSerial}')::bigint > 0",
            source,
        )
        self.assertIn('"providerReadback"', source)
        self.assertIn("os.chmod(path, 0o600)", source)
        self.assertIn("assert_persisted_outcome\nassert_authoritative_dns_answer", source)
        self.assertIn(
            'dig +time=2 +tries=1 +short @127.0.0.1 -p 5300 "$query_name" A',
            source,
        )
        self.assertIn(
            'dig +tcp +time=2 +tries=1 +short @127.0.0.1 -p 5300 "$query_name" A',
            source,
        )
        self.assertIn('"dnsClientAnswerClaim": True', source)
        self.assertIn(
            '"boundary": "direct PowerDNS authoritative UDP/TCP query"', source
        )
        self.assertIn('"udpAnswer": dns_answer', source)
        self.assertIn('"tcpAnswer": dns_answer', source)
        self.assertIn("loginViaUi(page, request)", spec)
        self.assertIn("workflowRequesterToken()", spec)
        self.assertIn(
            'authorization: browserRequest.headers().authorization ?? ""', spec
        )
        self.assertIn("Object.entries(localStorage)", spec)
        self.assertIn('candidate.name === "hexdns_dev_session"', spec)
        self.assertIn("Approval does not schedule or execute the request", spec)
        self.assertIn("It does not execute this request inline", spec)
        self.assertIn("Manager success does not prove publication", spec)
        self.assertIn("Closes this request without applying", spec)
        self.assertIn('provider: "powerdns"', spec)
        self.assertIn("published to authoritative servers", spec)

    def test_ci_and_rc_use_content_fingerprints_and_check_only_release_gates(self) -> None:
        ci = (ROOT / "scripts/ci/ci.sh").read_text(encoding="utf-8")
        cleanup = (ROOT / "scripts/ci/verify-project-cleanup.sh").read_text(
            encoding="utf-8"
        )
        rc = (ROOT / "scripts/release/rc-validate.sh").read_text(encoding="utf-8")
        self.assertIn("worktree_fingerprint.py", ci)
        self.assertNotIn("before_static_status=", ci)
        self.assertIn("COMPOSE_PROJECT_NAME=", ci)
        self.assertIn("export COMPOSE_PROJECT_NAME", ci)
        self.assertIn("HEXDNS_LAB_NETWORK=", ci)
        self.assertIn("unset COMPOSE_FILE COMPOSE_PROJECT_NAME HEXDNS_LAB_NETWORK", ci)
        self.assertLess(
            ci.index("unset COMPOSE_FILE COMPOSE_PROJECT_NAME HEXDNS_LAB_NETWORK"),
            ci.index('COMPOSE_PROJECT_NAME="hexdns_ci_'),
        )
        for exported in (
            "export COMPOSE_FILE",
            "export COMPOSE_PROJECT_NAME",
            "export HEXDNS_LAB_NETWORK",
        ):
            self.assertGreater(ci.index(exported), ci.index("make contract-check"))
        self.assertIn("--wait --wait-timeout 120", ci)
        self.assertIn("manager-db pdns-db pdns-auth unbound dnsdist", ci)
        self.assertIn(
            "env -u COMPOSE_PROJECT_NAME -u HEXDNS_LAB_NETWORK make -j1 security-hardening-smoke",
            ci,
        )
        self.assertIn("make -j1 test-integration", ci)
        self.assertIn("make -j1 test-regression", ci)
        self.assertIn(
            "make -j1 log-redaction-smoke audit-integrity-smoke compliance-smoke identity-smoke secret-scan",
            ci,
        )
        self.assertIn("--volumes --remove-orphans", ci)
        self.assertIn(
            'scripts/ci/verify-project-cleanup.sh "$COMPOSE_PROJECT_NAME"', ci
        )
        for inventory_command in (
            'docker ps -aq --filter "$project_label"',
            'docker volume ls -q --filter "$project_label"',
            'docker network ls -q --filter "$project_label"',
        ):
            self.assertIn(inventory_command, cleanup)
        self.assertNotIn("2>/dev/null", cleanup)
        self.assertLess(ci.index("--wait --wait-timeout 120"), ci.index("make -j1 test-integration"))
        for relative in (
            "scripts/dev/lab-agent-smoke.sh",
            "scripts/dev/lab-agent-secure-smoke.sh",
            "scripts/dev/lab-service-health-smoke.sh",
        ):
            smoke = (ROOT / relative).read_text(encoding="utf-8")
            self.assertIn("HEXDNS_LAB_NETWORK=", smoke)
            self.assertIn('--network "$HEXDNS_LAB_NETWORK"', smoke)
            self.assertNotIn("--network lab_lab", smoke)
        self.assertIn("worktree_fingerprint.py", rc)
        self.assertNotIn("--write", rc)
        self.assertNotIn("run make fmt\n", rc)
        for gate in (
            "run make docs-check",
            "run make tracker-check",
            "run make contract-check-strict",
            "run make runtime-hardening-check",
            "run make frontend-contract-fixtures-check",
            "run make fmt-check",
        ):
            self.assertIn(gate, rc)

    def test_version_parity_e2e_is_isolated_exact_and_secret_bounded(self) -> None:
        harness = (ROOT / "scripts/dev/lab-version-parity-e2e.sh").read_text(
            encoding="utf-8"
        )
        artifact_scanner = (
            ROOT / "scripts/ci/scan-browser-artifacts.sh"
        ).read_text(encoding="utf-8")
        secure_agent = (ROOT / "scripts/dev/lab-agent-secure-smoke.sh").read_text(
            encoding="utf-8"
        )
        spec = (ROOT / "hexdns-console/e2e/specs/version-parity.spec.ts").read_text(
            encoding="utf-8"
        )
        package = json.loads((ROOT / "hexdns-console/package.json").read_text(encoding="utf-8"))
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")

        for marker in (
            "ambient COMPOSE_PROJECT_NAME is forbidden",
            'PROJECT_NAME="hexdns_version_',
            'docker compose -p "$PROJECT_NAME"',
            "--volumes --remove-orphans",
            'scripts/ci/verify-project-cleanup.sh "$PROJECT_NAME"',
            'label=com.hexdns.evidence.project=$PROJECT_NAME',
            "docker image inspect --format '{{.Id}}' golang:1.22-alpine",
            'E2E_REUSE_SERVER=false',
            'E2E_EXPECTED_AGENT_HOSTNAME="$AGENT_HOSTNAME"',
            'E2E_ADMIN_USERNAME_FILE="$CREDENTIAL_ROOT/admin-username"',
            'E2E_ADMIN_PASSWORD_FILE="$CREDENTIAL_ROOT/admin-password"',
            'chmod 0600 "$CREDENTIAL_ROOT/admin-username" "$CREDENTIAL_ROOT/admin-password"',
            'HEXDNS_PRODUCT_VERSION="$PRODUCT_VERSION"',
            'VITE_HEXDNS_APP_VERSION="$PRODUCT_VERSION"',
            "fingerprint_script=scripts/quality/worktree_fingerprint.py",
            'python3 "$fingerprint_script" --root .',
            'if [ "$WORKTREE_AFTER" != "$WORKTREE_BEFORE" ]',
            "not mTLS proof",
            "scripts/ci/scan-browser-artifacts.sh",
        ):
            self.assertIn(marker, harness)
        self.assertNotIn("make lab-down", harness)
        self.assertNotIn("E2E_IGNORE_HTTPS_ERRORS=true", harness)
        self.assertNotIn('E2E_ADMIN_PASSWORD="$LAB_ADMIN_PASSWORD"', harness)
        self.assertIn(
            "E2E_ADMIN_USERNAME E2E_ADMIN_PASSWORD "
            "E2E_ADMIN_USERNAME_FILE E2E_ADMIN_PASSWORD_FILE",
            harness,
        )
        self.assertIn('rm -rf -- "$CREDENTIAL_ROOT"', harness)
        self.assertIn('MANAGER_URL="http://127.0.0.1:18080"', harness)

        for marker in (
            "umask 077",
            "--pull never",
            "--read-only --cap-drop ALL --security-opt no-new-privileges:true",
            "--tmpfs /tmp:rw,exec,nosuid,nodev,size=1g,mode=1777",
            "AGENT_RUN_TIMEOUT_SECONDS",
            "subprocess.run(sys.argv[2:], timeout=timeout, check=False)",
            '--mount "type=bind,src=$PWD,dst=/workspace,readonly"',
            'com.hexdns.evidence.project=$AGENT_EVIDENCE_PROJECT',
            'KEEP_MANAGER_RUNNING="${KEEP_MANAGER_RUNNING:-false}"',
            'docker rm -f "$AGENT_CONTAINER_NAME"',
        ):
            self.assertIn(marker, secure_agent)

        for marker in (
            'readFileSync(new URL("../../../VERSION", import.meta.url)',
            'request.get(`${managerURL}/api/v1/version`)',
            "process.env.E2E_EXPECTED_AGENT_HOSTNAME",
            "node.hostname === expectedAgentHostname",
            'getByRole("row").filter({ hasText: expectedAgentHostname })',
            'getByTestId("topbar-popover-product-version")',
        ):
            self.assertIn(marker, spec)
        self.assertEqual(
            package["scripts"]["e2e:version-parity"],
            "playwright test e2e/specs/version-parity.spec.ts",
        )
        self.assertIn("lab-version-parity-e2e:", makefile)
        self.assertIn("scripts/dev/lab-version-parity-e2e.sh", makefile)
        self.assertIn("rg -a -l -e", artifact_scanner)
        self.assertIn('-- "$directory"', artifact_scanner)
        self.assertIn('if [ "$scan_status" -ne 1 ]', artifact_scanner)

    def test_version_parity_regression_is_fresh_bounded_and_fail_closed(self) -> None:
        wrapper = (
            ROOT / "scripts/release/version-parity-regression.sh"
        ).read_text(encoding="utf-8")
        harness = (ROOT / "scripts/dev/lab-version-parity-e2e.sh").read_text(
            encoding="utf-8"
        )
        package = json.loads((ROOT / "hexdns-console/package.json").read_text())
        playwright_config = (ROOT / "hexdns-console/playwright.config.ts").read_text(
            encoding="utf-8"
        )
        route_crawler = (
            ROOT / "hexdns-console/e2e/specs/route-crawler.spec.ts"
        ).read_text(encoding="utf-8")
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")

        for marker in (
            "version-parity-regression.lock",
            'MANAGER_IMAGE="hexdns/version-parity-manager-${RUN_ID}:$PRODUCT_VERSION"',
            'CONSOLE_IMAGE="hexdns/version-parity-console-${RUN_ID}:$PRODUCT_VERSION"',
            'path_is_absent "$BUNDLE_DIR"',
            'path_is_absent "$WORK_DIR"',
            'generated image reference already exists',
            'HEXDNS_ENV_FILE="$ENV_FILE"',
            "build-dev-images.sh --force",
            'HEXDNS_BUNDLE_SIGNING_ENABLED=false',
            'HEXDNS_EVIDENCE_RUN_ID="$RUN_ID"',
            'HEXDNS_TRUSTED_ARTIFACT_VERSION_VERIFIER="$TRUSTED_VERIFIER"',
            'all \\\n  --expected-file "$REPO_ROOT/VERSION"',
            'label=com.hexdns.evidence.run=$RUN_ID',
            'label=com.hexdns.evidence.project=$HARNESS_PROJECT',
            'name=^${AGENT_CONTAINER_NAME}$',
            "quality-negative-matrix",
            "python3 scripts/quality/tests/test_validators.py",
            '--name "$test_name" --label "com.hexdns.evidence.run=$RUN_ID"',
            '"$BUILDER_IMAGE_ID" go test ./...',
            'HEXDNS_ARTIFACT_RUNTIME_IMAGE="$BUILDER_IMAGE_ID"',
            '--runtime-image "$BUILDER_IMAGE_ID"',
            "tcp_ports = (5300, 5301, 5302, 6173, 6174, 8081, 8083, 15432, 15433, 18080)",
            "udp_ports = (5300, 5301, 5302)",
            'image rm "$ref"',
            "start_new_session=True",
            "os.killpg(process_group, signal.SIGTERM)",
            "os.killpg(process_group, signal.SIGKILL)",
            "def group_exists() -> bool:",
            'scripts/dev/lab-version-parity-e2e.sh regression "$RUN_ID"',
            "run_phase record-artifact-hashes",
            '"$worktree_after" != "$WORKTREE_BEFORE"',
        ):
            self.assertIn(marker, wrapper)
        self.assertNotIn("docker system prune", wrapper)
        self.assertNotIn("make lab-down", wrapper)
        self.assertNotIn('image rm "$id"', wrapper)
        self.assertLess(
            wrapper.index("run_phase force-build-images"),
            wrapper.index("run_phase verify-fresh-images"),
        )
        self.assertLess(
            wrapper.index("run_phase verify-fresh-images"),
            wrapper.index("run_phase build-fresh-bundle"),
        )
        self.assertLess(
            wrapper.index("run_phase build-fresh-bundle"),
            wrapper.index("run_phase verify-external-bundle"),
        )

        self.assertLess(
            wrapper.index("run_phase verify-external-bundle"),
            wrapper.index("run_phase verify-composite-parity"),
        )
        self.assertLess(
            wrapper.index("run_phase verify-composite-parity"),
            wrapper.index("run_phase impacted-browser-regression"),
        )
        for marker in (
            'SUITE_MODE="${1:-focused}"',
            'BROWSER_SCRIPT="e2e:version-regression"',
            'PROJECT_NAME="hexdns_version_${baseline}_${EXTERNAL_RUN_ID}"',
            'regression evidence run identifier does not match its argument',
            "HEXDNS_VERSION_REGRESSION_ARTIFACT_ROOT",
            'export E2E_ARTIFACT_ROOT="$BROWSER_ARTIFACT_ROOT"',
            "expected Playwright report directory is missing",
            "scan_browser_artifacts_once || cleanup_status=1",
        ):
            self.assertIn(marker, harness)
        self.assertLess(
            harness.index("scan_browser_artifacts_once || cleanup_status=1"),
            harness.index("remove_browser_artifacts || cleanup_status=1"),
        )
        regression_command = package["scripts"]["e2e:version-regression"]
        self.assertIn("process.env.E2E_ARTIFACT_ROOT", playwright_config)
        self.assertIn("process.env.E2E_ROUTE_ARTIFACT_DIR", route_crawler)
        for spec in (
            "version-parity.spec.ts",
            "00-login-api.spec.ts",
            "02-dns-operations.spec.ts",
            "03-workflow-lifecycle.spec.ts",
            "07-security-audit.spec.ts",
            "mutation-api-contract.spec.ts",
            "role-api-ui-matrix.spec.ts",
            "12-no-secret-exposure.spec.ts",
        ):
            self.assertIn(spec, regression_command)
        self.assertIn("version-parity-regression:", makefile)
        self.assertIn("scripts/release/version-parity-regression.sh", makefile)
        self.assertIn(
            "env -u HEXDNS_ENABLE_RESTORE -u HEXDNS_BACKUP_RETENTION_DAYS",
            makefile,
        )

        lock = ROOT / ".hexdns-airgap-work/version-parity-regression.lock"
        lock_existed = lock.exists()
        environment = os.environ.copy()
        environment.pop("HEXDNS_ENABLE_RESTORE", None)
        environment.pop("HEXDNS_BACKUP_RETENTION_DAYS", None)
        environment["CI"] = "sensitive-ci-canary"
        rejected = subprocess.run(
            ["bash", str(ROOT / "scripts/release/version-parity-regression.sh")],
            cwd=ROOT,
            env=environment,
            capture_output=True,
            text=True,
            check=False,
        )
        rejected_output = rejected.stdout + rejected.stderr
        self.assertNotEqual(rejected.returncode, 0, rejected_output)
        self.assertIn("ambient CI is forbidden", rejected_output)
        self.assertNotIn("sensitive-ci-canary", rejected_output)
        self.assertEqual(lock.exists(), lock_existed)

        environment.pop("CI", None)
        environment["HEXDNS_DESIRED_STATE_SIGNING_PRIVATE_KEY_FILE"] = (
            "/sensitive/path/key-canary.pem"
        )
        secret_override = subprocess.run(
            ["bash", str(ROOT / "scripts/release/version-parity-regression.sh")],
            cwd=ROOT,
            env=environment,
            capture_output=True,
            text=True,
            check=False,
        )
        secret_output = secret_override.stdout + secret_override.stderr
        self.assertNotEqual(secret_override.returncode, 0, secret_output)
        self.assertIn(
            "ambient HEXDNS_DESIRED_STATE_SIGNING_PRIVATE_KEY_FILE is forbidden",
            secret_output,
        )
        self.assertNotIn("key-canary.pem", secret_output)
        self.assertEqual(lock.exists(), lock_existed)

    def test_version_regression_artifact_root_rejects_canonical_escape_before_cleanup(
        self,
    ) -> None:
        harness = ROOT / "scripts/dev/lab-version-parity-e2e.sh"
        with tempfile.TemporaryDirectory(
            dir=ROOT, prefix=".hexdns-artifact-escape-canary-"
        ) as canary_directory, tempfile.TemporaryDirectory(
            prefix="hexdns-artifact-root-tools-"
        ) as tools_directory:
            canary_root = Path(canary_directory)
            report = canary_root / "playwright-report"
            report.mkdir()
            canary = report / "preserve.txt"
            canary.write_text("must survive rejected cleanup root\n", encoding="utf-8")

            fake_docker = Path(tools_directory) / "docker"
            fake_docker.write_text(
                """#!/bin/sh
if [ "$1 $2" = "image inspect" ]; then
  printf 'sha256:%064d\\n' 0
  exit 0
fi
case "$1" in
  ps|volume|network) exit 0 ;;
  compose) exit 1 ;;
esac
exit 1
""",
                encoding="utf-8",
            )
            fake_docker.chmod(0o755)
            run_id = "t0392-path-negative"
            environment = os.environ.copy()
            environment["PATH"] = f"{tools_directory}:{environment.get('PATH', '')}"
            environment["HEXDNS_EVIDENCE_RUN_ID"] = run_id
            environment["HEXDNS_VERSION_REGRESSION_ARTIFACT_ROOT"] = str(
                ROOT / ".hexdns-airgap-work" / ".." / canary_root.name
            )
            result = subprocess.run(
                ["bash", str(harness), "regression", run_id],
                cwd=ROOT,
                env=environment,
                capture_output=True,
                text=True,
                check=False,
                timeout=20,
            )
            output = result.stdout + result.stderr
            self.assertNotEqual(result.returncode, 0, output)
            self.assertIn("outside the owned work root", output)
            self.assertTrue(canary.is_file(), "rejected artifact root deleted the canary")

    def test_version_parity_phase_watchdog_kills_its_process_group(self) -> None:
        wrapper = (
            ROOT / "scripts/release/version-parity-regression.sh"
        ).read_text(encoding="utf-8")
        match = re.search(
            r'python3 - "\$PHASE_TIMEOUT_SECONDS" "\$TERM_GRACE_SECONDS" '
            r'"\$phase" "\$@" <<\'PY\'\n(.*?)\nPY\n',
            wrapper,
            re.DOTALL,
        )
        self.assertIsNotNone(match)
        if match is None:
            return
        with tempfile.TemporaryDirectory(prefix="hexdns-phase-watchdog-") as directory:
            root = Path(directory)
            watchdog = root / "watchdog.py"
            watchdog.write_text(match.group(1), encoding="utf-8")
            child_pid = root / "child.pid"
            environment = os.environ.copy()
            environment["PID_FILE"] = str(child_pid)
            result = subprocess.run(
                [
                    sys.executable,
                    str(watchdog),
                    "0.2",
                    "5",
                    "negative-timeout",
                    "sh",
                    "-c",
                    'sleep 30 & echo "$!" > "$PID_FILE"; wait',
                ],
                env=environment,
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertEqual(result.returncode, 124, result.stdout + result.stderr)
            self.assertIn("phase negative-timeout timed out", result.stderr)
            self.assertTrue(child_pid.is_file())
            pid = int(child_pid.read_text(encoding="utf-8").strip())
            alive = True
            for _ in range(30):
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    alive = False
                    break
                time.sleep(0.05)
            if alive:
                os.kill(pid, signal.SIGKILL)
            self.assertFalse(alive, "watchdog left its spawned child running")

            resistant_pid = root / "resistant-child.pid"
            environment["PID_FILE"] = str(resistant_pid)
            resistant = subprocess.run(
                [
                    sys.executable,
                    str(watchdog),
                    "0.2",
                    "0.3",
                    "term-resistant-grandchild",
                    "sh",
                    "-c",
                    "trap 'exit 0' TERM; "
                    "python3 -c 'import os, signal, time; "
                    "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                    "open(os.environ[\"PID_FILE\"], \"w\").write(str(os.getpid())); "
                    "time.sleep(30)' & "
                    "while :; do sleep 1; done",
                ],
                env=environment,
                capture_output=True,
                text=True,
                check=False,
                timeout=5,
            )
            self.assertEqual(
                resistant.returncode, 124, resistant.stdout + resistant.stderr
            )
            self.assertTrue(resistant_pid.is_file())
            pid = int(resistant_pid.read_text(encoding="utf-8").strip())
            alive = True
            for _ in range(30):
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    alive = False
                    break
                time.sleep(0.05)
            if alive:
                os.kill(pid, signal.SIGKILL)
            self.assertFalse(
                alive, "watchdog left a TERM-resistant grandchild running"
            )

    def test_browser_artifact_scan_rejects_secrets_and_scanner_errors(self) -> None:
        scanner = ROOT / "scripts/ci/scan-browser-artifacts.sh"
        with tempfile.TemporaryDirectory(prefix="hexdns-browser-artifacts-") as directory:
            artifact_root = Path(directory) / "artifacts"
            artifact_root.mkdir()
            artifact = artifact_root / "result.txt"
            secrets = {
                "private-key": "-----BEGIN TEST PRIVATE KEY-----\nprivate-material-canary\n",
                "lab-password": "hexdns-lab-admin-change-me\n",
                "bearer": "Bearer abcdefghijklmnopqrstuvwxyz012345\n",
                "browser-session": '"hexdns.sessionToken":"sessiontoken0123456789abcdef"\n',
                "node-token": '"nodeToken":"nodetoken0123456789abcdef"\n',
                "enrollment-token": '"enrollmentToken":"enrollment0123456789abcdef"\n',
                "node-credential": '"nodeCredential":"credential0123456789abcdef"\n',
                "node-key": '"nodeKey":"nodekey0123456789abcdef"\n',
                "raw-credential": "hexdns_sess_" + "a" * 64 + "\n",
            }
            for name, secret in secrets.items():
                artifact.write_text(secret, encoding="utf-8")
                result = subprocess.run(
                    ["sh", str(scanner), str(artifact_root)],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                output = result.stdout + result.stderr
                with self.subTest(pattern=name):
                    self.assertNotEqual(result.returncode, 0, output)
                    self.assertIn("sensitive-value pattern", output)
                    self.assertNotIn(secret.strip(), output)

            artifact.write_text("clean browser result\n", encoding="utf-8")
            clean = subprocess.run(
                ["sh", str(scanner), str(artifact_root)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(clean.returncode, 0, clean.stdout + clean.stderr)

            fake_bin = Path(directory) / "bin"
            fake_bin.mkdir()
            fake_rg = fake_bin / "rg"
            fake_rg.write_text("#!/bin/sh\nexit 2\n", encoding="utf-8")
            fake_rg.chmod(0o755)
            environment = os.environ.copy()
            environment["PATH"] = f"{fake_bin}:{environment.get('PATH', '')}"
            failed_scan = subprocess.run(
                ["sh", str(scanner), str(artifact_root)],
                cwd=ROOT,
                env=environment,
                capture_output=True,
                text=True,
                check=False,
            )
            failed_output = failed_scan.stdout + failed_scan.stderr
            self.assertNotEqual(failed_scan.returncode, 0, failed_output)
            self.assertIn("scan could not be completed", failed_output)
            self.assertNotIn("clean browser result", failed_output)

    def test_ci_cleanup_verifier_fails_closed(self) -> None:
        verifier = ROOT / "scripts/ci/verify-project-cleanup.sh"
        project = "hexdns_ci_test_123"
        with tempfile.TemporaryDirectory() as directory:
            fake_docker = Path(directory) / "docker"
            fake_docker.write_text(
                """#!/bin/sh
mode=${FAKE_DOCKER_MODE:-clean}
case "$mode:$1:$2" in
  container-query-fail:ps:-aq) exit 17 ;;
  container-leftover:ps:-aq) printf '%s\\n' container-id ;;
  volume-query-fail:volume:ls) exit 18 ;;
  volume-leftover:volume:ls) printf '%s\\n' volume-id ;;
  network-query-fail:network:ls) exit 19 ;;
  network-leftover:network:ls) printf '%s\\n' network-id ;;
esac
exit 0
""",
                encoding="utf-8",
            )
            fake_docker.chmod(0o755)
            base_environment = os.environ.copy()
            base_environment["PATH"] = (
                str(fake_docker.parent)
                + os.pathsep
                + base_environment.get("PATH", "")
            )

            def run(mode: str) -> subprocess.CompletedProcess[str]:
                environment = base_environment.copy()
                environment["FAKE_DOCKER_MODE"] = mode
                return subprocess.run(
                    ["sh", str(verifier), project],
                    cwd=ROOT,
                    env=environment,
                    check=False,
                    capture_output=True,
                    text=True,
                )

            clean = run("clean")
            self.assertEqual(clean.returncode, 0, clean.stdout + clean.stderr)
            self.assertIn("PASS", clean.stdout)

            for mode, resource in (
                ("container-query-fail", "container"),
                ("container-leftover", "container"),
                ("volume-query-fail", "volume"),
                ("volume-leftover", "volume"),
                ("network-query-fail", "network"),
                ("network-leftover", "network"),
            ):
                result = run(mode)
                output = result.stdout + result.stderr
                self.assertNotEqual(result.returncode, 0, f"{mode}: {output}")
                self.assertIn(resource, output.lower())
                self.assertIn(project, output)
                self.assertNotIn(f"{resource}-id", output)

    def test_ci_lifecycle_fails_closed_and_uses_only_its_project(self) -> None:
        ci = ROOT / "scripts/ci/ci.sh"
        with tempfile.TemporaryDirectory() as directory:
            fake_root = Path(directory)
            log = fake_root / "commands.log"
            fake_docker = fake_root / "docker"
            fake_docker.write_text(
                """#!/bin/sh
printf '%s\\n' "docker:$*" >> "$FAKE_CI_LOG"
mode=${FAKE_CI_MODE:-clean}
operation=
for argument in "$@"; do
  case "$argument" in
    up|down) operation=$argument ;;
  esac
done
if [ "$mode:$1:$operation" = "port-collision:compose:up" ]; then
  printf '%s\\n' 'simulated fixed-port collision' >&2
  exit 17
fi
exit 0
""",
                encoding="utf-8",
            )
            fake_docker.chmod(0o755)
            fake_make = fake_root / "make"
            fake_make.write_text(
                """#!/bin/sh
project_state=unset
[ "${COMPOSE_PROJECT_NAME+x}" = x ] && project_state=set
compose_state=unset
[ "${COMPOSE_FILE+x}" = x ] && compose_state=$COMPOSE_FILE
network_state=unset
[ "${HEXDNS_LAB_NETWORK+x}" = x ] && network_state=$HEXDNS_LAB_NETWORK
printf '%s\\n' "make:$*:project=$project_state:compose=$compose_state:network=$network_state" >> "$FAKE_CI_LOG"
mode=${FAKE_CI_MODE:-clean}
case "$mode:$*" in
  integration-fail:*test-integration*) exit 19 ;;
  security-fail:*identity-smoke*) exit 23 ;;
esac
exit 0
""",
                encoding="utf-8",
            )
            fake_make.chmod(0o755)

            base_environment = os.environ.copy()
            base_environment["FAKE_CI_LOG"] = str(log)
            base_environment["PATH"] = (
                str(fake_root)
                + os.pathsep
                + base_environment.get("PATH", "")
            )

            def run(mode: str) -> tuple[subprocess.CompletedProcess[str], str, str]:
                log.write_text("", encoding="utf-8")
                environment = base_environment.copy()
                environment["FAKE_CI_MODE"] = mode
                environment["COMPOSE_FILE"] = "custom/compose.qa.yml"
                environment["COMPOSE_PROJECT_NAME"] = "hostile-project"
                environment["HEXDNS_LAB_NETWORK"] = "hostile-network"
                result = subprocess.run(
                    ["sh", str(ci)],
                    cwd=ROOT,
                    env=environment,
                    check=False,
                    capture_output=True,
                    text=True,
                )
                output = result.stdout + result.stderr
                prefix = "INFO starting isolated Compose project "
                project_lines = [
                    line for line in output.splitlines() if line.startswith(prefix)
                ]
                self.assertEqual(len(project_lines), 1, output)
                return result, log.read_text(encoding="utf-8"), project_lines[0][len(prefix) :]

            clean_one = run("clean")
            clean_two = run("clean")
            port_collision = run("port-collision")
            integration_failure = run("integration-fail")
            security_failure = run("security-fail")

            self.assertEqual(clean_one[0].returncode, 0, clean_one[0].stderr)
            self.assertEqual(clean_two[0].returncode, 0, clean_two[0].stderr)
            self.assertNotEqual(clean_one[2], clean_two[2])
            for gate in ("docs-check", "tracker-check", "contract-check"):
                self.assertIn(
                    f"make:{gate}:project=unset:compose=unset:network=unset",
                    clean_one[1],
                )
            self.assertIn(
                f"make:test-unit:project=set:compose=custom/compose.qa.yml:network={clean_one[2]}_lab",
                clean_one[1],
            )
            self.assertIn(
                "make:-j1 security-hardening-smoke:project=unset:compose=unset:network=unset",
                clean_one[1],
            )
            for result, command_log, project in (
                port_collision,
                integration_failure,
                security_failure,
            ):
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"docker:compose -p {project} ", command_log)
                self.assertIn(" -f custom/compose.qa.yml ", f" {command_log} ")
                self.assertIn(" up -d --wait --wait-timeout 120 ", command_log)
                self.assertIn(" down --volumes --remove-orphans ", command_log)
                self.assertIn("docker:ps -aq --filter ", command_log)
                self.assertIn("docker:volume ls -q --filter ", command_log)
                self.assertIn("docker:network ls -q --filter ", command_log)
                self.assertNotIn("prune", command_log)
                self.assertNotIn("hostile-project", command_log)
                self.assertNotIn("hostile-network", command_log)
                for line in command_log.splitlines():
                    if line.startswith("docker:compose "):
                        self.assertIn(f" -p {project} ", f" {line} ")
                        self.assertIn(" -f custom/compose.qa.yml ", f" {line} ")

            self.assertNotIn("test-integration", port_collision[1])
            self.assertIn("make:-j1 test-integration", integration_failure[1])
            self.assertNotIn("test-regression", integration_failure[1])
            self.assertIn("make:-j1 test-regression", security_failure[1])
            self.assertIn(
                "make:-j1 log-redaction-smoke audit-integrity-smoke compliance-smoke identity-smoke secret-scan",
                security_failure[1],
            )

    def test_make_docker_run_passes_secret_variables_by_name_only(self) -> None:
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        self.assertIn("-e HEXDNS_DATABASE_URL", makefile)
        self.assertIn("-e HEXDNS_POWERDNS_API_KEY", makefile)
        self.assertIn('@set -eu; files="$$( $(GO_DOCKER)', makefile)
        self.assertNotRegex(makefile, r'-e HEXDNS_DATABASE_URL=["\']')
        self.assertNotRegex(makefile, r'-e HEXDNS_POWERDNS_API_KEY[=]["\']')
        self.assertIn("SKIP support secret scan", makefile)
        self.assertIn("HEXDNS_REQUIRE_SUPPORT_BUNDLE_SCAN", makefile)
        self.assertNotIn("PASS support secret scan skipped", makefile)

    def test_agent_lab_smokes_keep_auth_secrets_off_curl_argv(self) -> None:
        for relative in (
            "scripts/dev/lab-agent-smoke.sh",
            "scripts/dev/lab-agent-secure-smoke.sh",
        ):
            source = (ROOT / relative).read_text(encoding="utf-8")
            with self.subTest(path=relative):
                self.assertIn("write_auth_payloads()", source)
                self.assertIn(
                    "printf 'Authorization: Bearer %s\\n' \"$bearer\"",
                    source,
                )
                self.assertIn("--header @-", source)
                self.assertIn('--data-binary @"$bootstrap_body_file"', source)
                self.assertIn('--data-binary @"$login_body_file"', source)
                self.assertIn(
                    'chmod 0600 "$bootstrap_body_file" "$login_body_file"',
                    source,
                )
                self.assertNotIn('-H "Authorization: Bearer $bearer"', source)
                self.assertNotIn(
                    '--data "{\\"username\\":\\"$LAB_ADMIN_USERNAME\\",'
                    '\\"password\\":\\"$LAB_ADMIN_PASSWORD\\"}"',
                    source,
                )
                self.assertNotIn('bootstrap_body="{\\"username\\"', source)

        agent = (ROOT / "scripts/dev/lab-agent-smoke.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn("write_enrollment_reuse_payload()", agent)
        self.assertIn('--data-binary @"$reuse_body_file"', agent)
        self.assertNotIn('--data "{\\"token\\":\\"$enrollment_token\\"', agent)

        secure_agent = (
            ROOT / "scripts/dev/lab-agent-secure-smoke.sh"
        ).read_text(encoding="utf-8")
        self.assertIn("write_claim_renew_payload()", secure_agent)
        self.assertIn('--data-binary @"$claim_renew_body_file"', secure_agent)
        self.assertNotIn(
            '--data "{\\"taskId\\":\\"$claim_task_id\\",'
            '\\"claimToken\\":\\"$claim_token\\"}"',
            secure_agent,
        )

    def test_shared_lab_security_smokes_stream_auth_material(self) -> None:
        helper = (ROOT / "scripts/dev/lib/lab-auth.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn("curl_json_bearer()", helper)
        self.assertIn("lab_auth_json()", helper)
        self.assertIn("printf 'Authorization: Bearer %s\\n' \"$bearer\"", helper)
        self.assertIn("--header @-", helper)
        self.assertIn('printf \'%s\\0\' "$LAB_ADMIN_PASSWORD"', helper)
        self.assertNotIn('"Authorization: Bearer $bearer"', helper)

        for relative in (
            "scripts/dev/audit-anchor-smoke.sh",
            "scripts/dev/audit-integrity-smoke.sh",
            "scripts/dev/compliance-smoke.sh",
            "scripts/dev/encrypted-backup-smoke.sh",
            "scripts/dev/fullstack-smoke.sh",
            "scripts/dev/identity-smoke.sh",
            "scripts/dev/lab-backup-smoke.sh",
            "scripts/dev/lab-deployment-plan-smoke.sh",
            "scripts/dev/lab-dns-smoke.sh",
            "scripts/dev/lab-dnssec-smoke.sh",
            "scripts/dev/lab-ha-smoke.sh",
            "scripts/dev/lab-observability-smoke.sh",
            "scripts/dev/lab-rollback-smoke.sh",
            "scripts/dev/lab-restore-plan-smoke.sh",
            "scripts/dev/lab-secure-dns-smoke.sh",
            "scripts/dev/lab-service-health-smoke.sh",
            "scripts/dev/lab-support-bundle-smoke.sh",
            "scripts/dev/lab-workflow-smoke.sh",
            "scripts/dev/security-hardening-smoke.sh",
        ):
            source = (ROOT / relative).read_text(encoding="utf-8")
            with self.subTest(path=relative):
                self.assertIn(". scripts/dev/lib/lab-auth.sh", source)
                self.assertIn('lab_auth_json bootstrap "Lab Admin" | curl', source)
                self.assertIn("lab_auth_json login | curl_json", source)
                self.assertIn("--data-binary @-", source)
                self.assertNotIn('-H "Authorization: Bearer $bearer"', source)
                self.assertNotIn(
                    '--data "{\\"username\\":\\"$LAB_ADMIN_USERNAME\\",'
                    '\\"password\\":\\"$LAB_ADMIN_PASSWORD\\"',
                    source,
                )
                self.assertNotIn(
                    '-H "Authorization: Bearer $SESSION_BEARER"',
                    source,
                )
                self.assertNotIn(
                    '-H "Authorization: Bearer $MANAGER_BEARER"',
                    source,
                )
                self.assertNotIn(
                    '-H "Authorization: Bearer $APPROVER_BEARER"',
                    source,
                )
                self.assertNotIn(
                    '-H "Authorization: Bearer $node_credential"',
                    source,
                )
                self.assertNotIn('-H "Authorization: Bearer $token"', source)
                self.assertNotIn('-H "Authorization: Bearer $TOKEN"', source)

        service_health = (
            ROOT / "scripts/dev/lab-service-health-smoke.sh"
        ).read_text(encoding="utf-8")
        self.assertIn("curl_status_json_bearer()", service_health)
        self.assertIn(
            'curl_status_json_bearer "$node_credential"',
            service_health,
        )
        self.assertIn(
            '--data-binary @"$tmpdir/apply-result-conflict-body.json"',
            service_health,
        )
        self.assertNotIn('--data "$renew_body"', service_health)
        self.assertNotIn('--data "$replay_body"', service_health)
        self.assertNotIn('--data "$conflict_body"', service_health)
        self.assertNotIn('"claimToken":sys.argv[2]', service_health)
        self.assertNotIn('"deliveryClaimToken":sys.argv[2]', service_health)

    def test_prometheus_dns_engine_job_is_not_placeholder_named(self) -> None:
        prometheus = (
            ROOT / "deploy/observability/prometheus/prometheus.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("job_name: hexdns-dns-engines", prometheus)
        self.assertNotIn("hexdns-dns-engines-placeholders", prometheus)

    def test_lab_observability_smoke_can_scrape_host_mapped_metrics(self) -> None:
        compose = (ROOT / "deploy/lab/docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn('HEXDNS_METRICS_BIND_LOCAL_ONLY: "false"', compose)
        self.assertIn('"127.0.0.1:18080:8080"', compose)

    def test_frontend_api_smoke_requires_authentication_and_keeps_bearer_off_argv(self) -> None:
        script = ROOT / "scripts/dev/frontend-api-smoke.sh"
        source = script.read_text(encoding="utf-8")
        self.assertIn("HEXDNS_FRONTEND_API_SMOKE_AUTH_REQUIRED", source)
        self.assertIn("SKIP authenticated endpoint checks", source)
        self.assertIn("printf 'Authorization: Bearer %s\\n' \"$token\" | curl", source)
        self.assertNotIn('-H "Authorization: Bearer $token"', source)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tools = root / "bin"
            tools.mkdir()
            frontend = root / "frontend"
            frontend.mkdir()
            npm_log = root / "npm.log"
            token = "frontend-smoke-bearer-canary"

            curl = tools / "curl"
            curl.write_text(
                """#!/usr/bin/env bash
set -eu
if [ -n "${EXPECTED_TOKEN:-}" ]; then
  case " $* " in
    *"$EXPECTED_TOKEN"*) printf '%s\\n' 'token leaked into curl argv' >&2; exit 44 ;;
  esac
fi
needs_stdin=false
for arg in "$@"; do
  if [ "$arg" = "@-" ]; then
    needs_stdin=true
  fi
done
if [ "$needs_stdin" = true ]; then
  header="$(cat)"
  expected="Authorization: Bearer ${EXPECTED_TOKEN:-}"
  if [ "$header" != "$expected" ]; then
    printf 'unexpected Authorization header input\\n' >&2
    exit 45
  fi
fi
exit 0
""",
                encoding="utf-8",
            )
            curl.chmod(0o755)
            npm = tools / "npm"
            npm.write_text(
                """#!/usr/bin/env bash
set -eu
printf 'npm:%s\\n' "$*" >>"${NPM_LOG:?}"
exit 0
""",
                encoding="utf-8",
            )
            npm.chmod(0o755)

            environment = os.environ.copy()
            environment.update(
                {
                    "PATH": str(tools) + os.pathsep + environment.get("PATH", ""),
                    "MANAGER_URL": "http://manager.invalid",
                    "FRONTEND_DIR": str(frontend),
                    "EXPECTED_TOKEN": token,
                    "NPM_LOG": str(npm_log),
                }
            )
            environment.pop("HEXDNS_SMOKE_TOKEN", None)
            environment.pop("HEXDNS_FRONTEND_API_SMOKE_AUTH_REQUIRED", None)
            missing = subprocess.run(
                ["bash", str(script)],
                cwd=ROOT,
                env=environment,
                check=False,
                capture_output=True,
                text=True,
            )
            missing_output = missing.stdout + missing.stderr
            self.assertNotEqual(missing.returncode, 0, missing_output)
            self.assertIn("HEXDNS_SMOKE_TOKEN is required", missing_output)
            self.assertNotIn("PASS", missing_output)
            self.assertFalse(npm_log.exists())

            skip_environment = environment.copy()
            skip_environment["HEXDNS_FRONTEND_API_SMOKE_AUTH_REQUIRED"] = "false"
            skipped = subprocess.run(
                ["bash", str(script)],
                cwd=ROOT,
                env=skip_environment,
                check=False,
                capture_output=True,
                text=True,
            )
            skipped_output = skipped.stdout + skipped.stderr
            self.assertEqual(skipped.returncode, 0, skipped_output)
            self.assertIn("SKIP authenticated endpoint checks", skipped_output)
            self.assertIn("SKIP authenticated frontend API smoke", skipped_output)
            self.assertNotIn("PASS authenticated", skipped_output)
            self.assertIn("npm:run build", npm_log.read_text(encoding="utf-8"))

            npm_log.unlink()
            authenticated_environment = environment.copy()
            authenticated_environment["HEXDNS_SMOKE_TOKEN"] = token
            authenticated = subprocess.run(
                ["bash", str(script)],
                cwd=ROOT,
                env=authenticated_environment,
                check=False,
                capture_output=True,
                text=True,
            )
            authenticated_output = authenticated.stdout + authenticated.stderr
            self.assertEqual(authenticated.returncode, 0, authenticated_output)
            self.assertIn("PASS authenticated frontend API smoke completed", authenticated_output)
            self.assertNotIn(token, authenticated_output)
            self.assertIn("npm:run build", npm_log.read_text(encoding="utf-8"))

    def test_secret_scan_distinguishes_regex_reference_from_assignment(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            scanner = root / "scripts/dev/secret-scan.sh"
            scanner.parent.mkdir(parents=True)
            scanner.write_text(
                (ROOT / "scripts/dev/secret-scan.sh").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            fixture = root / "security-regression.txt"
            fixture.write_text(
                r'''self.assertNotRegex(text, r'-e HEXDNS_POWERDNS_API_KEY[=]["\']')'''
                + "\n",
                encoding="utf-8",
            )

            safe = subprocess.run(
                ["bash", str(scanner)],
                cwd=root,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(safe.returncode, 0, safe.stdout + safe.stderr)

            fixture.write_text(
                "HEXDNS_POWERDNS_API_KEY" + "=unit-test-canary\n",
                encoding="utf-8",
            )
            unsafe = subprocess.run(
                ["bash", str(scanner)],
                cwd=root,
                check=False,
                capture_output=True,
                text=True,
            )
            output = unsafe.stdout + unsafe.stderr
            self.assertNotEqual(unsafe.returncode, 0, output)
            self.assertIn("security-regression.txt", output)
            self.assertIn("api-key", output)
            self.assertNotIn("unit-test-canary", output)


class FrontendQualityImageBundleTests(unittest.TestCase):
    SCRIPT = ROOT / "scripts/quality/frontend_quality_image_bundle.py"
    PLATFORM = "linux/arm64"

    @staticmethod
    def canonical_json(value: object) -> bytes:
        return (
            json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
            + "\n"
        ).encode("utf-8")

    @staticmethod
    def file_sha256(path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def setUp(self) -> None:
        work = ROOT / ".hexdns-airgap-work"
        work.mkdir(mode=0o700, exist_ok=True)
        work.chmod(0o700)
        self.temporary = tempfile.TemporaryDirectory(
            prefix="frontend-quality-bundle-test-", dir=work
        )
        self.addCleanup(self.temporary.cleanup)
        self.bundle = Path(self.temporary.name) / "bundle"
        (self.bundle / "images").mkdir(parents=True, mode=0o700)
        self.bundle.chmod(0o700)
        (self.bundle / "images").chmod(0o700)

    def current_source(self) -> dict[str, object]:
        source_sha = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        dirty = bool(
            subprocess.run(
                ["git", "status", "--porcelain=v1", "--untracked-files=normal"],
                cwd=ROOT,
                check=True,
                capture_output=True,
            ).stdout
        )
        parent = Path(self.temporary.name) / "context-parent"
        parent.mkdir(mode=0o700)
        context = parent / "context"
        context_sha256 = subprocess.run(
            [
                sys.executable,
                "scripts/quality/prepare_frontend_quality_context.py",
                "--repo-root",
                str(ROOT),
                "--output",
                str(context),
            ],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        shutil.rmtree(parent)
        return {
            "sha": source_sha,
            "fingerprint": incremental_worktree_validator.worktree_fingerprint(ROOT),
            "dirty": dirty,
            "bunLockSha256": hashlib.sha256(
                (ROOT / "hexdns-console/bun.lock").read_bytes()
            ).hexdigest(),
            "frontendContextSha256": context_sha256,
        }

    def write_image_archive(
        self, role: str, reference: str, labels: dict[str, str]
    ) -> dict[str, object]:
        layer_stream = io.BytesIO()
        with tarfile.open(fileobj=layer_stream, mode="w", format=tarfile.PAX_FORMAT) as layer:
            body = f"frontend-quality-{role}-layer\n".encode()
            layer_file = tarfile.TarInfo("identity.txt")
            layer_file.mode = 0o444
            layer_file.size = len(body)
            layer.addfile(layer_file, io.BytesIO(body))
        layer_body = layer_stream.getvalue()
        layer_digest = hashlib.sha256(layer_body).hexdigest()
        config = {
            "architecture": "arm64",
            "config": {"Labels": labels},
            "os": "linux",
            "rootfs": {
                "diff_ids": [f"sha256:{layer_digest}"],
                "type": "layers",
            },
        }
        config_body = self.canonical_json(config)
        config_digest = hashlib.sha256(config_body).hexdigest()
        image_manifest = {
            "config": {
                "digest": f"sha256:{config_digest}",
                "mediaType": "application/vnd.docker.container.image.v1+json",
                "size": len(config_body),
            },
            "layers": [
                {
                    "digest": f"sha256:{layer_digest}",
                    "mediaType": "application/vnd.oci.image.layer.v1.tar",
                    "size": len(layer_body),
                }
            ],
            "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
            "schemaVersion": 2,
        }
        image_manifest_body = self.canonical_json(image_manifest)
        image_digest = hashlib.sha256(image_manifest_body).hexdigest()
        tag = reference.rsplit(":", 1)[1]
        index = {
            "manifests": [
                {
                    "annotations": {
                        "config.digest": f"sha256:{config_digest}",
                    },
                    "digest": f"sha256:{image_digest}",
                    "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
                    "size": len(image_manifest_body),
                }
            ],
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "schemaVersion": 2,
        }
        docker_manifest = [
            {
                "Config": f"blobs/sha256/{config_digest}",
                "Layers": [f"blobs/sha256/{layer_digest}"],
                "RepoTags": None,
            }
        ]
        members = {
            f"blobs/sha256/{config_digest}": config_body,
            f"blobs/sha256/{image_digest}": image_manifest_body,
            f"blobs/sha256/{layer_digest}": layer_body,
            "index.json": self.canonical_json(index),
            "manifest.json": self.canonical_json(docker_manifest),
            "oci-layout": self.canonical_json({"imageLayoutVersion": "1.0.0"}),
        }
        archive = self.bundle / "images" / f"{role}.tar"
        with tarfile.open(archive, "w", format=tarfile.PAX_FORMAT) as output:
            for directory in ("blobs", "blobs/sha256"):
                entry = tarfile.TarInfo(directory)
                entry.type = tarfile.DIRTYPE
                entry.mode = 0o755
                output.addfile(entry)
            for name, body in sorted(members.items()):
                entry = tarfile.TarInfo(name)
                entry.mode = 0o644
                entry.size = len(body)
                output.addfile(entry, io.BytesIO(body))
        archive.chmod(0o600)
        return {
            "archive": f"images/{role}.tar",
            "configDigest": f"sha256:{config_digest}",
            "labels": labels,
            "platform": self.PLATFORM,
            "platformManifestDigest": f"sha256:{image_digest}",
            "reference": reference,
            "role": role,
            "sha256": self.file_sha256(archive),
            "size": archive.stat().st_size,
            "sourceImageId": "sha256:"
            + hashlib.sha256(f"source-{role}".encode()).hexdigest(),
        }

    def write_candidate(self) -> tuple[dict[str, object], str]:
        version = (ROOT / "VERSION").read_text(encoding="ascii").strip()
        source = self.current_source()
        fingerprint = str(source["fingerprint"])
        lock_sha256 = str(source["bunLockSha256"])
        context_sha256 = str(source["frontendContextSha256"])
        quality_labels = {
            "com.hexdns.frontend-quality.bun": "1.3.5",
            "com.hexdns.frontend-quality.bun-lock-sha256": lock_sha256,
            "com.hexdns.frontend-quality.context-sha256": context_sha256,
            "com.hexdns.frontend-quality.platform": self.PLATFORM,
            "com.hexdns.frontend-quality.playwright": "1.60.0",
            "com.hexdns.frontend-quality.source-fingerprint": fingerprint,
            "org.opencontainers.image.version": version,
        }
        images = [
            self.write_image_archive(
                "quality",
                f"hexdns/frontend-quality:{version}-{fingerprint[:12]}-{lock_sha256[:12]}",
                quality_labels,
            ),
            self.write_image_archive(
                "manager",
                f"hexdns/frontend-quality-manager:{version}-{fingerprint[:12]}",
                {"org.opencontainers.image.version": version},
            ),
            self.write_image_archive(
                "postgres",
                "postgres:16-alpine",
                {"org.opencontainers.image.version": "16"},
            ),
            self.write_image_archive(
                "bun",
                "oven/bun@sha256:e90cdbaf9ccdb3d4bd693aa335c3310a6004286a880f62f79b18f9b1312a8ec3",
                {"org.opencontainers.image.version": "1.3.5"},
            ),
            self.write_image_archive(
                "playwright",
                "mcr.microsoft.com/playwright@sha256:9bd26ad900bb5e0f4dee75839e957a89ae89c2b7ab1e76050e559790e946b948",
                {"org.opencontainers.image.version": "1.60.0"},
            ),
        ]
        manifest: dict[str, object] = {
            "acquisition": {
                "mode": "approved-local-artifact-export",
                "signedProvenance": False,
            },
            "createdEpoch": 1,
            "images": images,
            "platform": self.PLATFORM,
            "product": "HexDNS",
            "productVersion": version,
            "schemaVersion": "hexdns.frontend-quality.images/v1",
            "source": source,
        }
        digest = self.write_manifest(manifest)
        return manifest, digest

    def write_manifest(self, manifest: dict[str, object]) -> str:
        path = self.bundle / "manifest.json"
        path.write_bytes(self.canonical_json(manifest))
        path.chmod(0o600)
        return self.file_sha256(path)

    def refresh_archive_metadata(
        self, manifest: dict[str, object], role: str
    ) -> str:
        entry = next(
            item for item in manifest["images"] if item["role"] == role  # type: ignore[index,union-attr]
        )
        archive = self.bundle / str(entry["archive"])
        entry["size"] = archive.stat().st_size
        entry["sha256"] = self.file_sha256(archive)
        return self.write_manifest(manifest)

    def add_attestation_descriptor(
        self,
        manifest: dict[str, object],
        role: str,
        *,
        wrong_subject: bool = False,
        containerd_relationship: bool = False,
        rich_runnable_annotations: bool = False,
    ) -> str:
        entry = next(
            item for item in manifest["images"] if item["role"] == role  # type: ignore[index,union-attr]
        )
        archive_path = self.bundle / str(entry["archive"])
        with tarfile.open(archive_path, "r:") as archive:
            files = {
                member.name: archive.extractfile(member).read()
                for member in archive
                if member.isreg()
            }
        attestation_config = self.canonical_json({})
        config_digest = hashlib.sha256(attestation_config).hexdigest()
        predicate = self.canonical_json(
            {
                "_type": "https://in-toto.io/Statement/v0.1",
                "predicateType": "https://example.invalid/unit-test",
            }
        )
        predicate_digest = hashlib.sha256(predicate).hexdigest()
        attestation_manifest = {
            "config": {
                "digest": f"sha256:{config_digest}",
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "size": len(attestation_config),
            },
            "layers": [
                {
                    "annotations": {
                        "in-toto.io/predicate-type": "https://example.invalid/unit-test"
                    },
                    "digest": f"sha256:{predicate_digest}",
                    "mediaType": "application/vnd.in-toto+json",
                    "size": len(predicate),
                }
            ],
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "schemaVersion": 2,
        }
        attestation_body = self.canonical_json(attestation_manifest)
        attestation_digest = hashlib.sha256(attestation_body).hexdigest()
        index = json.loads(files["index.json"])
        if rich_runnable_annotations:
            index["manifests"][0]["annotations"].update(
                {
                    "com.docker.official-images.bashbrew.arch": "arm64v8",
                    "containerd.io/distribution.source.docker.io": "library/unit-test",
                    "org.opencontainers.image.source": "https://example.invalid/source",
                }
            )
        subject = (
            "sha256:" + "f" * 64
            if wrong_subject
            else str(entry["platformManifestDigest"])
        )
        attestation_descriptor = {
            "annotations": (
                {"io.containerd.manifest.subject": subject}
                if containerd_relationship
                else {
                    "vnd.docker.reference.digest": subject,
                    "vnd.docker.reference.type": "attestation-manifest",
                }
            ),
            "digest": f"sha256:{attestation_digest}",
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "size": len(attestation_body),
        }
        if not containerd_relationship:
            attestation_descriptor["platform"] = {
                "architecture": "unknown",
                "os": "unknown",
            }
        index["manifests"].append(attestation_descriptor)
        files["index.json"] = self.canonical_json(index)
        files[f"blobs/sha256/{config_digest}"] = attestation_config
        files[f"blobs/sha256/{predicate_digest}"] = predicate
        files[f"blobs/sha256/{attestation_digest}"] = attestation_body
        with tarfile.open(archive_path, "w", format=tarfile.PAX_FORMAT) as output:
            for directory in ("blobs", "blobs/sha256"):
                directory_entry = tarfile.TarInfo(directory)
                directory_entry.type = tarfile.DIRTYPE
                directory_entry.mode = 0o755
                output.addfile(directory_entry)
            for name, body in sorted(files.items()):
                member = tarfile.TarInfo(name)
                member.mode = 0o644
                member.size = len(body)
                output.addfile(member, io.BytesIO(body))
        archive_path.chmod(0o600)
        return self.refresh_archive_metadata(manifest, role)

    def run_verify(
        self, expected: str, environment: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                str(self.SCRIPT),
                "verify",
                "--repo-root",
                str(ROOT),
                "--bundle",
                str(self.bundle),
                "--expected-manifest-sha256",
                expected,
            ],
            cwd=ROOT,
            env=environment,
            check=False,
            capture_output=True,
            text=True,
        )

    def assert_rejected(self, result: subprocess.CompletedProcess[str], message: str) -> None:
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(message, result.stderr)

    def fake_verified_bundle(
        self, manifest: dict[str, object], digest: str
    ) -> object:
        images = tuple(
            frontend_quality_bundle.VerifiedImage(
                role=str(entry["role"]),
                reference=str(entry["reference"]),
                source_image_id=str(entry["sourceImageId"]),
                platform_manifest_digest=str(entry["platformManifestDigest"]),
                config_digest=str(entry["configDigest"]),
                archive=str(entry["archive"]),
                archive_sha256=str(entry["sha256"]),
                archive_size=int(entry["size"]),
                labels=dict(entry["labels"]),
                rootfs_diff_ids=(
                    "sha256:" + hashlib.sha256(str(entry["role"]).encode()).hexdigest(),
                ),
                runtime_config={},
            )
            for entry in manifest["images"]  # type: ignore[union-attr]
        )
        return frontend_quality_bundle.VerifiedBundle(
            self.bundle, digest, manifest, images
        )

    def fake_target_docker(
        self,
        verified: object,
        events: list[tuple[str, object]],
        *,
        initial_image: bool = False,
        drift_after_load: bool = False,
        context_drift_after_load: bool = False,
        wrong_inspect_role: str | None = None,
        wrong_runtime_role: str | None = None,
    ) -> tuple[object, object, dict[str, object]]:
        images_by_role = {image.role: image for image in verified.images}
        target_ids = {
            role: "sha256:" + hashlib.sha256(f"target-{role}".encode()).hexdigest()
            for role in frontend_quality_bundle.ROLES
        }
        state: dict[str, object] = {
            "loaded": set(
                {"sha256:" + "f" * 64} if initial_image else set()
            ),
            "references": {},
            "load_count": 0,
        }

        def fake(
            arguments: list[str],
            _root: Path,
            docker_context: str,
            operation: str,
            _timeout: int = frontend_quality_bundle.DOCKER_TIMEOUT_SECONDS,
        ) -> bytes:
            events.append(("docker", list(arguments)))
            self.assertEqual(docker_context, "clean-test")
            self.assertTrue(operation)
            if arguments == [
                "context",
                "inspect",
                "clean-test",
                "--format",
                "{{json .Endpoints.docker}}",
            ]:
                host = "unix:///unit-test-docker.sock"
                if context_drift_after_load and int(state["load_count"]) > 0:
                    host = "unix:///different-unit-test-docker.sock"
                return self.canonical_json(
                    {"Host": host, "SkipTLSVerify": False}
                )
            if arguments == ["info", "--format", "{{.ID}}"]:
                if drift_after_load and int(state["load_count"]) > 0:
                    return b"different-daemon\n"
                return b"test-daemon\n"
            if arguments == ["image", "ls", "--all", "--quiet", "--no-trunc"]:
                loaded = state["loaded"]
                return ("\n".join(sorted(loaded)) + ("\n" if loaded else "")).encode()
            if arguments == ["ps", "--all", "--quiet", "--no-trunc"]:
                return b""
            if arguments == ["volume", "ls", "--quiet"]:
                return b""
            if arguments == ["network", "ls", "--format", "{{.Name}}"]:
                return b"bridge\nhost\nnone\n"
            if arguments[:3] == ["image", "inspect", "--format"]:
                identity = arguments[4]
                references = state["references"]
                target = references.get(identity, identity)
                role = next(
                    role for role, image_id in target_ids.items() if image_id == target
                )
                image = images_by_role[role]
                labels = dict(image.labels)
                if role == wrong_inspect_role:
                    labels["unexpected"] = "substitution"
                config: dict[str, object] = {"Labels": labels}
                if role == wrong_runtime_role:
                    config["Cmd"] = ["/substituted-command"]
                return self.canonical_json(
                    {
                        "Architecture": "arm64",
                        "Config": config,
                        "Id": target,
                        "Os": "linux",
                        "RootFS": {
                            "Layers": list(image.rootfs_diff_ids),
                            "Type": "layers",
                        },
                    }
                )
            if arguments[:2] == ["image", "tag"]:
                state["references"][arguments[3]] = arguments[2]
                return b""
            self.fail(f"unexpected fake Docker command: {arguments!r}")
            return b""

        def fake_load(
            _root: Path,
            docker_context: str,
            image: object,
            archive: object,
        ) -> None:
            self.assertEqual(docker_context, "clean-test")
            self.assertFalse(archive.closed)
            role = image.role
            events.append(("docker", ["image", "load", "--stdin", role]))
            state["loaded"].add(target_ids[role])
            state["load_count"] = int(state["load_count"]) + 1

        return fake, fake_load, state

    def test_frontend_quality_image_bundle_verifies_exact_current_candidate(self) -> None:
        _, digest = self.write_candidate()
        result = self.run_verify(digest)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("frontend-quality-image-bundle: PASS verify", result.stdout)
        self.assertIn(digest, result.stdout)

    def test_frontend_quality_image_bundle_make_entry_points_are_explicit(self) -> None:
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        for target, operation in (
            ("frontend-quality-image-bundle-export", "export"),
            ("frontend-quality-image-bundle-verify", "verify"),
            ("frontend-quality-image-bundle-import", "import"),
            ("frontend-quality-offline-qualify", "qualify"),
        ):
            recipe = version_validator.make_recipe(makefile, target)
            self.assertIn("frontend_quality_image_bundle.py", recipe)
            self.assertIn(f" {operation} ", recipe)
            self.assertNotRegex(recipe, r"\b(?:npm|npx|node|bun)\b")
            self.assertNotIn("docker pull", recipe)
            self.assertNotIn("docker build", recipe)
        import_recipe = version_validator.make_recipe(
            makefile, "frontend-quality-image-bundle-import"
        )
        for name in (
            "HEXDNS_FRONTEND_QUALITY_MANIFEST_SHA256",
            "HEXDNS_FRONTEND_QUALITY_DOCKER_CONTEXT",
            "HEXDNS_FRONTEND_QUALITY_DAEMON_ID",
        ):
            self.assertIn(name, import_recipe)

    def write_egress_attestation(
        self,
        path: Path,
        *,
        daemon_id: str = "test-daemon",
        context_descriptor_sha256: str,
        manifest_sha256: str,
        run_id: str,
        valid_from_epoch: int | None = None,
        valid_until_epoch: int | None = None,
    ) -> str:
        now = int(time.time())
        path.write_bytes(
            self.canonical_json(
                {
                    "schemaVersion": "hexdns.external-egress-denial/v1",
                    "status": "pass",
                    "scope": "target-host-public-egress-denied",
                    "daemonIdentitySha256": hashlib.sha256(
                        daemon_id.encode("ascii")
                    ).hexdigest(),
                    "dockerContextDescriptorSha256": context_descriptor_sha256,
                    "manifestSha256": manifest_sha256,
                    "runId": run_id,
                    "validFromEpoch": valid_from_epoch
                    if valid_from_epoch is not None
                    else now - 1,
                    "validUntilEpoch": valid_until_epoch
                    if valid_until_epoch is not None
                    else now
                    + frontend_quality_bundle.EGRESS_ATTESTATION_MIN_REMAINING_SECONDS
                    + 60,
                    "issuer": "unit-test-environment-authority",
                    "method": "isolated disposable target policy inspection",
                }
            )
        )
        path.chmod(0o600)
        return self.file_sha256(path)

    def valid_inner_evidence(
        self,
        manifest: dict[str, object],
        target_ids: dict[str, str],
        run_id: str,
        *,
        started_epoch: int = 100,
        completed_epoch: int = 101,
    ) -> dict[str, object]:
        source = manifest["source"]
        return {
            "schemaVersion": 1,
            "kind": "hexdns.frontend-quality",
            "status": "pass",
            "runnerRunId": f"t0395-{source['sha'][:8]}-123-456",
            "operation": "all",
            "evidenceRunId": run_id,
            "project": f"hexdns_frontend_{source['sha'][:8]}_{run_id}",
            "productVersion": manifest["productVersion"],
            "source": {
                "sha": source["sha"],
                "fingerprint": source["fingerprint"],
                "bunLockSha256": source["bunLockSha256"],
                "contextSha256": source["frontendContextSha256"],
            },
            "images": {
                "quality": target_ids["quality"],
                "manager": target_ids["manager"],
                "postgres": target_ids["postgres"],
                "bun": frontend_quality_bundle.BUN_REFERENCE.split("@", 1)[1],
                "playwright": frontend_quality_bundle.PLAYWRIGHT_REFERENCE.split(
                    "@", 1
                )[1],
                "platform": self.PLATFORM,
            },
            "runtime": {"dockerServerVersion": "29.5.3"},
            "build": {
                "status": "pass",
                "serverEntry": True,
                "clientJavaScript": True,
                "compiledProductVersion": True,
                "clientJavaScriptFiles": 1,
            },
            "lint": {
                "status": "pass",
                "files": 1,
                "errors": 0,
                "warnings": 0,
            },
            "browser": {
                "status": "pass",
                "productVersion": manifest["productVersion"],
                "bun": "1.3.5",
                "playwright": "1.60.0",
                "platform": self.PLATFORM,
                "chromiumRevision": "1",
                "chromiumVersion": "1.0",
            },
            "contract": {
                "status": "pass",
                "discovered": 1,
                "expected": 1,
                "executed": 1,
                "skipped": 0,
                "unexpected": 0,
                "flaky": 0,
            },
            "cleanup": {
                "projectContainers": 0,
                "projectVolumes": 0,
                "projectNetworks": 0,
                "runnerContainers": 0,
                "sourceUnchanged": True,
                "transientRunRootRemoved": True,
            },
            "timing": {
                "startedEpoch": started_epoch,
                "completedEpoch": completed_epoch,
                "durationSeconds": completed_epoch - started_epoch,
            },
        }

    def test_frontend_quality_offline_qualification_binds_external_and_inner_evidence(
        self,
    ) -> None:
        manifest, digest = self.write_candidate()
        verified = self.fake_verified_bundle(manifest, digest)
        target_ids = {
            role: "sha256:" + hashlib.sha256(f"qualified-{role}".encode()).hexdigest()
            for role in frontend_quality_bundle.ROLES
        }
        fake_repo = Path(self.temporary.name) / "qualification-repo"
        evidence_root = fake_repo / ".hexdns-airgap-work/frontend-quality-evidence"
        evidence_root.mkdir(parents=True, mode=0o700)
        evidence_root.parent.chmod(0o700)
        evidence_root.chmod(0o700)
        approvals = Path(self.temporary.name) / "qualification-approvals"
        approvals.mkdir(mode=0o700)
        daemon_sha = hashlib.sha256(b"test-daemon").hexdigest()
        approval_payloads = frontend_quality_bundle.legacy_approval_payloads(
            verified, target_ids
        )
        for name, body in approval_payloads.items():
            path = approvals / name
            path.write_bytes(body)
            path.chmod(0o600)
        source = manifest["source"]
        context_descriptor_sha256 = hashlib.sha256(
            self.canonical_json(
                {"Host": "unix:///unit-test-docker.sock", "SkipTLSVerify": False}
            )
        ).hexdigest()
        receipt = {
            "schemaVersion": "hexdns.frontend-quality.image-import/v1",
            "manifestSha256": digest,
            "daemonIdentitySha256": daemon_sha,
            "dockerContextDescriptorSha256": context_descriptor_sha256,
            "platform": self.PLATFORM,
            "source": {
                "sha": source["sha"],
                "fingerprint": source["fingerprint"],
                "bunLockSha256": source["bunLockSha256"],
                "frontendContextSha256": source["frontendContextSha256"],
            },
            "images": [
                {
                    "role": image.role,
                    "reference": image.reference,
                    "sourceImageId": image.source_image_id,
                    "platformManifestDigest": image.platform_manifest_digest,
                    "configDigest": image.config_digest,
                    "targetImageId": target_ids[image.role],
                }
                for image in verified.images
            ],
            "approvals": [
                {
                    "file": name,
                    "sha256": hashlib.sha256(body).hexdigest(),
                }
                for name, body in sorted(approval_payloads.items())
            ],
        }
        receipt_path = approvals / f"import-{digest}.json"
        receipt_path.write_bytes(self.canonical_json(receipt))
        receipt_path.chmod(0o600)
        imported = frontend_quality_bundle.ImportedBundle(
            digest,
            daemon_sha,
            context_descriptor_sha256,
            approvals,
            target_ids,
        )
        run_id = "t0398-unit-evidence"
        attestation = Path(self.temporary.name) / "egress-attestation.json"
        attestation_sha = self.write_egress_attestation(
            attestation,
            context_descriptor_sha256=context_descriptor_sha256,
            manifest_sha256=digest,
            run_id=run_id,
        )

        def fake_harness(_repo: Path, _context: str, actual_run_id: str) -> None:
            self.assertEqual(actual_run_id, run_id)
            completed_epoch = int(time.time())
            inner = self.valid_inner_evidence(
                manifest,
                target_ids,
                run_id,
                started_epoch=completed_epoch - 1,
                completed_epoch=completed_epoch,
            )
            path = evidence_root / f"{run_id}.json"
            path.write_bytes(self.canonical_json(inner))
            path.chmod(0o600)

        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(frontend_quality_bundle, "import_bundle", return_value=imported),
            patch.object(frontend_quality_bundle, "run_frontend_quality_harness", side_effect=fake_harness),
            patch.object(frontend_quality_bundle, "verify_bundle", return_value=verified),
            patch.object(
                frontend_quality_bundle,
                "context_descriptor_sha256",
                return_value=context_descriptor_sha256,
            ),
            patch.object(frontend_quality_bundle, "assert_target_binding"),
            patch.object(frontend_quality_bundle, "assert_qualification_target_state"),
        ):
            outer = frontend_quality_bundle.qualify_bundle(
                fake_repo,
                self.bundle,
                digest,
                "clean-test",
                "test-daemon",
                run_id,
                attestation,
                attestation_sha,
            )

        self.assertEqual(outer, evidence_root / f"{run_id}-t0398.json")
        self.assertEqual(stat.S_IMODE(outer.stat().st_mode), 0o600)
        payload = json.loads(outer.read_text(encoding="utf-8"))
        self.assertEqual(payload["status"], "pass")
        self.assertEqual(payload["externalEgressAttestation"]["sha256"], attestation_sha)
        self.assertFalse(payload["externalEgressAttestation"]["signed"])
        self.assertEqual(
            payload["target"]["dockerContextDescriptorSha256"],
            context_descriptor_sha256,
        )
        self.assertTrue(payload["claimBoundary"]["prebuiltArtifactImportAndExecution"])
        self.assertFalse(payload["claimBoundary"]["offlineDependencyRebuild"])
        self.assertFalse(payload["claimBoundary"]["productionReady"])
        self.assertNotIn("test-daemon", outer.read_text(encoding="utf-8"))
        self.assertNotIn("clean-test", outer.read_text(encoding="utf-8"))

    def test_frontend_quality_offline_qualification_rejects_egress_attestation_before_import(
        self,
    ) -> None:
        manifest, manifest_digest = self.write_candidate()
        verified = self.fake_verified_bundle(manifest, manifest_digest)
        fake_repo = Path(self.temporary.name) / "qualification-repo"
        fake_repo.mkdir(mode=0o700)
        work = fake_repo / ".hexdns-airgap-work"
        work.mkdir(mode=0o700)
        context_descriptor_sha256 = hashlib.sha256(
            self.canonical_json(
                {"Host": "unix:///unit-test-docker.sock", "SkipTLSVerify": False}
            )
        ).hexdigest()
        run_id = "t0398-unit-reject"
        attestation = Path(self.temporary.name) / "egress-attestation.json"
        digest = self.write_egress_attestation(
            attestation,
            context_descriptor_sha256=context_descriptor_sha256,
            manifest_sha256=manifest_digest,
            run_id=run_id,
        )
        wrong = ("0" if digest[0] != "0" else "1") + digest[1:]
        calls: list[str] = []
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(frontend_quality_bundle, "verify_bundle", return_value=verified),
            patch.object(
                frontend_quality_bundle,
                "context_descriptor_sha256",
                return_value=context_descriptor_sha256,
            ),
            patch.object(frontend_quality_bundle, "assert_target_binding"),
            patch.object(frontend_quality_bundle, "import_bundle", side_effect=lambda *_a, **_k: calls.append("import")),
            patch.object(frontend_quality_bundle, "run_frontend_quality_harness", side_effect=lambda *_a, **_k: calls.append("harness")),
            self.assertRaisesRegex(frontend_quality_bundle.BundleError, "egress attestation digest does not match"),
        ):
            frontend_quality_bundle.qualify_bundle(
                fake_repo,
                self.bundle,
                manifest_digest,
                "clean-test",
                "test-daemon",
                run_id,
                attestation,
                wrong,
            )
        self.assertEqual(calls, [])

    def test_frontend_quality_offline_qualification_rejects_stale_egress_window(
        self,
    ) -> None:
        _, manifest_digest = self.write_candidate()
        context_digest = "a" * 64
        run_id = "t0398-stale-egress"
        attestation = Path(self.temporary.name) / "stale-egress-attestation.json"
        digest = self.write_egress_attestation(
            attestation,
            context_descriptor_sha256=context_digest,
            manifest_sha256=manifest_digest,
            run_id=run_id,
            valid_from_epoch=100,
            valid_until_epoch=200,
        )
        with self.assertRaisesRegex(
            frontend_quality_bundle.BundleError, "validity window is invalid"
        ):
            frontend_quality_bundle.verify_egress_attestation(
                attestation,
                digest,
                "test-daemon",
                context_digest,
                manifest_digest,
                run_id,
                minimum_remaining_seconds=0,
                now_epoch=300,
            )

    def test_frontend_quality_offline_qualification_preflights_all_output_paths(
        self,
    ) -> None:
        manifest, manifest_digest = self.write_candidate()
        verified = self.fake_verified_bundle(manifest, manifest_digest)
        fake_repo = Path(self.temporary.name) / "qualification-conflict-repo"
        evidence_root = (
            fake_repo / ".hexdns-airgap-work/frontend-quality-evidence"
        )
        evidence_root.mkdir(parents=True, mode=0o700)
        evidence_root.parent.chmod(0o700)
        evidence_root.chmod(0o700)
        run_id = "t0398-output-conflict"
        outer = evidence_root / f"{run_id}-t0398.json"
        outer.write_text("preserve\n", encoding="utf-8")
        outer.chmod(0o600)
        calls: list[str] = []
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(frontend_quality_bundle, "verify_bundle", return_value=verified),
            patch.object(
                frontend_quality_bundle,
                "context_descriptor_sha256",
                side_effect=lambda *_a, **_k: calls.append("context"),
            ),
            patch.object(
                frontend_quality_bundle,
                "import_bundle",
                side_effect=lambda *_a, **_k: calls.append("import"),
            ),
            self.assertRaisesRegex(
                frontend_quality_bundle.BundleError,
                "T0398 evidence destination already exists",
            ),
        ):
            frontend_quality_bundle.qualify_bundle(
                fake_repo,
                self.bundle,
                manifest_digest,
                "clean-test",
                "test-daemon",
                run_id,
                Path(self.temporary.name) / "unused-attestation.json",
                "f" * 64,
            )
        self.assertEqual(calls, [])
        self.assertEqual(outer.read_text(encoding="utf-8"), "preserve\n")

    def test_frontend_quality_inner_evidence_rejects_partial_or_tampered_result(
        self,
    ) -> None:
        manifest, manifest_digest = self.write_candidate()
        verified = self.fake_verified_bundle(manifest, manifest_digest)
        target_ids = {
            role: "sha256:"
            + hashlib.sha256(f"inner-target-{role}".encode()).hexdigest()
            for role in frontend_quality_bundle.ROLES
        }
        imported = frontend_quality_bundle.ImportedBundle(
            manifest_digest,
            hashlib.sha256(b"test-daemon").hexdigest(),
            "a" * 64,
            Path(self.temporary.name),
            target_ids,
        )
        run_id = "t0398-inner-tamper"
        inner = Path(self.temporary.name) / "inner-evidence.json"
        payload = self.valid_inner_evidence(manifest, target_ids, run_id)
        payload["contract"]["skipped"] = 1
        inner.write_bytes(self.canonical_json(payload))
        inner.chmod(0o600)
        with self.assertRaisesRegex(
            frontend_quality_bundle.BundleError,
            "contract evidence is invalid",
        ):
            frontend_quality_bundle.validate_inner_evidence(
                inner,
                run_id,
                verified,
                imported,
                frontend_quality_bundle.VerifiedEgressAttestation(
                    "b" * 64, 99, 102
                ),
            )

    def test_frontend_quality_harness_kills_and_rejects_surviving_descendant(
        self,
    ) -> None:
        fake_repo = Path(self.temporary.name) / "descendant-harness-repo"
        script = fake_repo / "scripts/dev/lab-version-parity-e2e.sh"
        script.parent.mkdir(parents=True, mode=0o700)
        pid_file = fake_repo / "descendant.pid"
        script.write_text(
            "#!/usr/bin/env python3\n"
            "import pathlib, signal, subprocess, sys, time\n"
            "child = subprocess.Popen([sys.executable, '-c', "
            "'import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)'])\n"
            f"pathlib.Path({str(pid_file)!r}).write_text(str(child.pid), encoding='ascii')\n"
            "time.sleep(0.2)\n",
            encoding="utf-8",
        )
        script.chmod(0o700)
        with (
            patch.object(
                frontend_quality_bundle,
                "PROCESS_GROUP_TERMINATION_GRACE_SECONDS",
                0.2,
            ),
            self.assertRaisesRegex(
                frontend_quality_bundle.BundleError,
                "left descendant processes",
            ),
        ):
            frontend_quality_bundle.run_frontend_quality_harness(
                fake_repo, "clean-test", "t0398-descendant"
            )
        descendant_pid = int(pid_file.read_text(encoding="ascii"))
        with self.assertRaises(ProcessLookupError):
            os.kill(descendant_pid, 0)

    def test_frontend_quality_image_bundle_verify_never_invokes_docker(self) -> None:
        _, digest = self.write_candidate()
        binary_root = Path(self.temporary.name) / "bin"
        binary_root.mkdir(mode=0o700)
        marker = Path(self.temporary.name) / "docker-invoked"
        docker = binary_root / "docker"
        docker.write_text(
            f"#!/bin/sh\ntouch {marker!s}\nexit 97\n",
            encoding="utf-8",
        )
        docker.chmod(0o700)
        environment = os.environ.copy()
        environment["PATH"] = str(binary_root) + os.pathsep + environment.get("PATH", "")
        result = self.run_verify(digest, environment)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(marker.exists())

    def test_frontend_quality_image_bundle_export_is_atomic_platform_selected_and_self_verified(
        self,
    ) -> None:
        manifest, _ = self.write_candidate()
        source = dict(manifest["source"])
        source["productVersion"] = manifest["productVersion"]
        source_entries = {
            entry["role"]: entry for entry in manifest["images"]  # type: ignore[union-attr]
        }
        candidates = tuple(
            frontend_quality_bundle.SourceImage(
                role,
                source_entries[role]["reference"],
                source_entries[role]["sourceImageId"],
            )
            for role in frontend_quality_bundle.ROLES
        )
        calls: list[list[str]] = []

        def fake_docker(
            arguments: list[str],
            _root: Path,
            _context: str,
            _timeout: int = frontend_quality_bundle.DOCKER_TIMEOUT_SECONDS,
        ) -> bytes:
            calls.append(arguments)
            self.assertEqual(arguments[:4], ["image", "save", "--platform", "linux/arm64"])
            output = Path(arguments[arguments.index("--output") + 1])
            role = output.stem
            shutil.copyfile(self.bundle / f"images/{role}.tar", output)
            return b""

        destination = Path(self.temporary.name) / "exported"
        with (
            patch.object(frontend_quality_bundle, "current_source", return_value=source),
            patch.object(frontend_quality_bundle, "source_images", return_value=candidates),
            patch.object(frontend_quality_bundle, "run_docker", side_effect=fake_docker),
        ):
            result = frontend_quality_bundle.export_bundle(ROOT, destination)
        self.assertEqual(result.root, destination)
        self.assertEqual(len(result.images), 5)
        self.assertEqual(len(calls), 5)
        self.assertTrue((destination / "manifest.json").is_file())
        self.assertEqual(stat.S_IMODE((destination / "manifest.json").stat().st_mode), 0o600)
        self.assertFalse(any(path.name.startswith(".exported.staging-") for path in destination.parent.iterdir()))
        self.assertTrue(all("pull" not in call and "build" not in call for call in calls))

    def test_frontend_quality_image_bundle_export_does_not_replace_raced_destination(
        self,
    ) -> None:
        manifest, _ = self.write_candidate()
        source = dict(manifest["source"])
        source["productVersion"] = manifest["productVersion"]
        entries = {
            entry["role"]: entry for entry in manifest["images"]  # type: ignore[union-attr]
        }
        candidates = tuple(
            frontend_quality_bundle.SourceImage(
                role, entries[role]["reference"], entries[role]["sourceImageId"]
            )
            for role in frontend_quality_bundle.ROLES
        )
        destination = Path(self.temporary.name) / "raced-export"
        real_verify = frontend_quality_bundle.verify_bundle

        def fake_docker(
            arguments: list[str],
            _root: Path,
            _context: str,
            _timeout: int = frontend_quality_bundle.DOCKER_TIMEOUT_SECONDS,
        ) -> bytes:
            output = Path(arguments[arguments.index("--output") + 1])
            shutil.copyfile(self.bundle / f"images/{output.stem}.tar", output)
            return b""

        def raced_verify(*args: object, **kwargs: object) -> object:
            result = real_verify(*args, **kwargs)
            destination.mkdir(mode=0o700)
            return result

        with (
            patch.object(frontend_quality_bundle, "current_source", return_value=source),
            patch.object(frontend_quality_bundle, "source_images", return_value=candidates),
            patch.object(frontend_quality_bundle, "run_docker", side_effect=fake_docker),
            patch.object(frontend_quality_bundle, "verify_bundle", side_effect=raced_verify),
            self.assertRaisesRegex(
                frontend_quality_bundle.BundleError,
                "bundle destination already exists",
            ),
        ):
            frontend_quality_bundle.export_bundle(ROOT, destination)
        self.assertTrue(destination.is_dir())
        self.assertEqual(list(destination.iterdir()), [])
        self.assertFalse(
            any(
                path.name.startswith(".raced-export.staging-")
                for path in destination.parent.iterdir()
            )
        )

    def test_frontend_quality_image_bundle_import_verifies_before_docker_and_writes_local_approvals(
        self,
    ) -> None:
        manifest, digest = self.write_candidate()
        verified = self.fake_verified_bundle(manifest, digest)
        events: list[tuple[str, object]] = []
        fake_docker, fake_load, state = self.fake_target_docker(verified, events)
        approvals = Path(self.temporary.name) / "target-approvals"

        def fake_verify(*_args: object, **_kwargs: object) -> object:
            events.append(("verify", digest))
            return verified

        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(frontend_quality_bundle, "verify_bundle", side_effect=fake_verify),
            patch.object(frontend_quality_bundle, "approval_directory", return_value=approvals),
            patch.object(frontend_quality_bundle, "run_context_docker", side_effect=fake_docker),
            patch.object(frontend_quality_bundle, "load_target_image", side_effect=fake_load),
        ):
            imported = frontend_quality_bundle.import_bundle(
                ROOT,
                self.bundle,
                digest,
                "clean-test",
                "test-daemon",
            )

        self.assertEqual(imported.approval_root, approvals)
        expected_target_ids = {
            role: image_id
            for role, image_id in {
                role: "sha256:" + hashlib.sha256(f"target-{role}".encode()).hexdigest()
                for role in frontend_quality_bundle.ROLES
            }.items()
        }
        self.assertEqual(imported.target_image_ids, expected_target_ids)
        load_indexes = [
            index
            for index, event in enumerate(events)
            if event[0] == "docker" and event[1][:2] == ["image", "load"]
        ]
        self.assertEqual(len(load_indexes), 5)
        self.assertLess(events.index(("verify", digest)), load_indexes[0])
        docker_calls = [event[1] for event in events if event[0] == "docker"]
        self.assertFalse(
            any(
                token in {"build", "pull", "prune", "rm", "rmi", "--privileged", "--network"}
                for call in docker_calls
                for token in call
            )
        )
        tags = [call for call in docker_calls if call[:2] == ["image", "tag"]]
        self.assertEqual(len(tags), 3)
        self.assertEqual({call[3] for call in tags}, {
            next(image.reference for image in verified.images if image.role == "quality"),
            next(image.reference for image in verified.images if image.role == "manager"),
            "postgres:16-alpine",
        })
        self.assertTrue(approvals.is_dir())
        self.assertEqual(stat.S_IMODE(approvals.stat().st_mode), 0o700)
        files = sorted(approvals.iterdir())
        self.assertEqual(len(files), 4)
        self.assertTrue(all(stat.S_IMODE(path.stat().st_mode) == 0o600 for path in files))
        receipt = next(path for path in files if path.name.startswith("import-"))
        payload = json.loads(receipt.read_text(encoding="utf-8"))
        self.assertEqual(payload["manifestSha256"], digest)
        self.assertEqual([image["role"] for image in payload["images"]], list(frontend_quality_bundle.ROLES))
        self.assertNotIn("test-daemon", receipt.read_text(encoding="utf-8"))

    def test_frontend_quality_image_bundle_import_rejects_untrusted_input_before_docker(
        self,
    ) -> None:
        _, digest = self.write_candidate()
        wrong = ("0" if digest[0] != "0" else "1") + digest[1:]
        calls: list[list[str]] = []
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(
                frontend_quality_bundle,
                "run_context_docker",
                side_effect=lambda arguments, *_args, **_kwargs: calls.append(arguments),
            ),
            self.assertRaisesRegex(frontend_quality_bundle.BundleError, "manifest digest does not match"),
        ):
            frontend_quality_bundle.import_bundle(
                ROOT, self.bundle, wrong, "clean-test", "test-daemon"
            )
        self.assertEqual(calls, [])

    def test_frontend_quality_image_bundle_import_rejects_ambient_context_and_nonclean_daemon(
        self,
    ) -> None:
        manifest, digest = self.write_candidate()
        verified = self.fake_verified_bundle(manifest, digest)
        approvals = Path(self.temporary.name) / "target-approvals"
        calls: list[tuple[str, object]] = []
        fake_docker, _fake_load, _ = self.fake_target_docker(
            verified, calls, initial_image=True
        )
        with (
            patch.dict(
                os.environ,
                {"DOCKER_HOST": "tcp://untrusted.invalid"},
                clear=True,
            ),
            patch.object(frontend_quality_bundle, "verify_bundle", return_value=verified),
            patch.object(frontend_quality_bundle, "approval_directory", return_value=approvals),
            patch.object(frontend_quality_bundle, "run_context_docker", side_effect=fake_docker),
        ):
            with self.assertRaisesRegex(frontend_quality_bundle.BundleError, "ambient Docker selection"):
                frontend_quality_bundle.import_bundle(
                    ROOT, self.bundle, digest, "clean-test", "test-daemon"
                )
        self.assertEqual(calls, [])

        with (
            patch.dict(
                os.environ,
                {"DOCKER_CONTEXT": "ambient-untrusted"},
                clear=True,
            ),
            patch.object(frontend_quality_bundle, "verify_bundle", return_value=verified),
            patch.object(frontend_quality_bundle, "approval_directory", return_value=approvals),
            patch.object(frontend_quality_bundle, "run_context_docker", side_effect=fake_docker),
        ):
            with self.assertRaisesRegex(
                frontend_quality_bundle.BundleError, "ambient Docker selection"
            ):
                frontend_quality_bundle.import_bundle(
                    ROOT, self.bundle, digest, "clean-test", "test-daemon"
                )
        self.assertEqual(calls, [])

        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(frontend_quality_bundle, "verify_bundle", return_value=verified),
            patch.object(frontend_quality_bundle, "approval_directory", return_value=approvals),
            patch.object(frontend_quality_bundle, "run_context_docker", side_effect=fake_docker),
        ):
            with self.assertRaisesRegex(frontend_quality_bundle.BundleError, "target Docker daemon is not clean"):
                frontend_quality_bundle.import_bundle(
                    ROOT, self.bundle, digest, "clean-test", "test-daemon"
                )
        self.assertFalse(approvals.exists())
        self.assertFalse(
            any(event[0] == "docker" and event[1][:2] == ["image", "load"] for event in calls)
        )

    def test_frontend_quality_image_bundle_import_daemon_drift_leaves_no_approval(
        self,
    ) -> None:
        manifest, digest = self.write_candidate()
        verified = self.fake_verified_bundle(manifest, digest)
        approvals = Path(self.temporary.name) / "target-approvals"
        calls: list[tuple[str, object]] = []
        fake_docker, fake_load, _ = self.fake_target_docker(
            verified, calls, drift_after_load=True
        )
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(frontend_quality_bundle, "verify_bundle", return_value=verified),
            patch.object(frontend_quality_bundle, "approval_directory", return_value=approvals),
            patch.object(frontend_quality_bundle, "run_context_docker", side_effect=fake_docker),
            patch.object(frontend_quality_bundle, "load_target_image", side_effect=fake_load),
            self.assertRaisesRegex(frontend_quality_bundle.BundleError, "daemon identity changed"),
        ):
            frontend_quality_bundle.import_bundle(
                ROOT, self.bundle, digest, "clean-test", "test-daemon"
            )
        self.assertFalse(approvals.exists())
        self.assertEqual(
            sum(event[0] == "docker" and event[1][:2] == ["image", "load"] for event in calls),
            1,
        )

    def test_frontend_quality_image_bundle_import_context_drift_leaves_no_approval(
        self,
    ) -> None:
        manifest, digest = self.write_candidate()
        verified = self.fake_verified_bundle(manifest, digest)
        approvals = Path(self.temporary.name) / "target-context-drift-approvals"
        calls: list[tuple[str, object]] = []
        fake_docker, fake_load, _ = self.fake_target_docker(
            verified, calls, context_drift_after_load=True
        )
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(frontend_quality_bundle, "verify_bundle", return_value=verified),
            patch.object(frontend_quality_bundle, "approval_directory", return_value=approvals),
            patch.object(frontend_quality_bundle, "run_context_docker", side_effect=fake_docker),
            patch.object(frontend_quality_bundle, "load_target_image", side_effect=fake_load),
            self.assertRaisesRegex(
                frontend_quality_bundle.BundleError,
                "Docker context changed during import",
            ),
        ):
            frontend_quality_bundle.import_bundle(
                ROOT, self.bundle, digest, "clean-test", "test-daemon"
            )
        self.assertFalse(approvals.exists())
        self.assertEqual(
            sum(
                event[0] == "docker" and event[1][:2] == ["image", "load"]
                for event in calls
            ),
            1,
        )

    def test_frontend_quality_image_bundle_import_substitution_leaves_no_approval(
        self,
    ) -> None:
        manifest, digest = self.write_candidate()
        verified = self.fake_verified_bundle(manifest, digest)
        approvals = Path(self.temporary.name) / "target-approvals"
        calls: list[tuple[str, object]] = []
        fake_docker, fake_load, _ = self.fake_target_docker(
            verified, calls, wrong_inspect_role="manager"
        )
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(frontend_quality_bundle, "verify_bundle", return_value=verified),
            patch.object(frontend_quality_bundle, "approval_directory", return_value=approvals),
            patch.object(frontend_quality_bundle, "run_context_docker", side_effect=fake_docker),
            patch.object(frontend_quality_bundle, "load_target_image", side_effect=fake_load),
            self.assertRaisesRegex(frontend_quality_bundle.BundleError, "manager image labels do not match"),
        ):
            frontend_quality_bundle.import_bundle(
                ROOT, self.bundle, digest, "clean-test", "test-daemon"
            )
        self.assertFalse(approvals.exists())
        self.assertEqual(
            sum(event[0] == "docker" and event[1][:2] == ["image", "load"] for event in calls),
            2,
        )
        self.assertFalse(
            any(event[0] == "docker" and event[1][:2] == ["image", "tag"] for event in calls)
        )

    def test_frontend_quality_image_bundle_import_runtime_substitution_leaves_no_approval(
        self,
    ) -> None:
        manifest, digest = self.write_candidate()
        verified = self.fake_verified_bundle(manifest, digest)
        approvals = Path(self.temporary.name) / "target-runtime-approvals"
        calls: list[tuple[str, object]] = []
        fake_docker, fake_load, _ = self.fake_target_docker(
            verified, calls, wrong_runtime_role="manager"
        )
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(frontend_quality_bundle, "verify_bundle", return_value=verified),
            patch.object(frontend_quality_bundle, "approval_directory", return_value=approvals),
            patch.object(frontend_quality_bundle, "run_context_docker", side_effect=fake_docker),
            patch.object(frontend_quality_bundle, "load_target_image", side_effect=fake_load),
            self.assertRaisesRegex(
                frontend_quality_bundle.BundleError,
                "manager image runtime configuration does not match",
            ),
        ):
            frontend_quality_bundle.import_bundle(
                ROOT, self.bundle, digest, "clean-test", "test-daemon"
            )
        self.assertFalse(approvals.exists())
        self.assertFalse(
            any(
                event[0] == "docker" and event[1][:2] == ["image", "tag"]
                for event in calls
            )
        )

    def test_frontend_quality_image_bundle_import_is_no_clobber_before_docker(self) -> None:
        manifest, digest = self.write_candidate()
        verified = self.fake_verified_bundle(manifest, digest)
        approvals = Path(self.temporary.name) / "target-approvals"
        approvals.mkdir(mode=0o700)
        canary = approvals / "canary"
        canary.write_text("preserve\n", encoding="utf-8")
        canary.chmod(0o600)
        calls: list[list[str]] = []
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(frontend_quality_bundle, "verify_bundle", return_value=verified),
            patch.object(frontend_quality_bundle, "approval_directory", return_value=approvals),
            patch.object(
                frontend_quality_bundle,
                "run_context_docker",
                side_effect=lambda arguments, *_args, **_kwargs: calls.append(arguments),
            ),
            self.assertRaisesRegex(frontend_quality_bundle.BundleError, "approval destination already exists"),
        ):
            frontend_quality_bundle.import_bundle(
                ROOT, self.bundle, digest, "clean-test", "test-daemon"
            )
        self.assertEqual(calls, [])
        self.assertEqual(canary.read_text(encoding="utf-8"), "preserve\n")

    def test_frontend_quality_image_bundle_import_rejects_host_root_before_docker(
        self,
    ) -> None:
        manifest, digest = self.write_candidate()
        verified = self.fake_verified_bundle(manifest, digest)
        calls: list[list[str]] = []
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(frontend_quality_bundle, "verify_bundle", return_value=verified),
            patch.object(frontend_quality_bundle.os, "geteuid", return_value=0),
            patch.object(
                frontend_quality_bundle,
                "run_context_docker",
                side_effect=lambda arguments, *_args, **_kwargs: calls.append(arguments),
            ),
            self.assertRaisesRegex(frontend_quality_bundle.BundleError, "must not run as host root"),
        ):
            frontend_quality_bundle.import_bundle(
                ROOT, self.bundle, digest, "clean-test", "test-daemon"
            )
        self.assertEqual(calls, [])

    def test_frontend_quality_image_bundle_requires_out_of_band_manifest_digest(self) -> None:
        _, digest = self.write_candidate()
        wrong = ("0" if digest[0] != "0" else "1") + digest[1:]
        self.assert_rejected(self.run_verify(wrong), "manifest digest does not match")

    def test_frontend_quality_image_bundle_rejects_duplicate_and_unknown_manifest_keys(self) -> None:
        manifest, _ = self.write_candidate()
        manifest["unexpected"] = True
        digest = self.write_manifest(manifest)
        self.assert_rejected(self.run_verify(digest), "top-level schema is invalid")

        manifest.pop("unexpected")
        path = self.bundle / "manifest.json"
        body = self.canonical_json(manifest).decode("utf-8")
        body = body.replace(
            '{"acquisition":',
            '{"schemaVersion":"duplicate","acquisition":',
            1,
        )
        path.write_text(body, encoding="utf-8")
        path.chmod(0o600)
        digest = self.file_sha256(path)
        self.assert_rejected(self.run_verify(digest), "manifest is not valid canonical JSON")

    def test_frontend_quality_image_bundle_rejects_missing_or_extra_roles_and_files(self) -> None:
        manifest, _ = self.write_candidate()
        manifest["images"] = manifest["images"][:-1]  # type: ignore[index]
        digest = self.write_manifest(manifest)
        self.assert_rejected(self.run_verify(digest), "image roles are invalid")

        manifest, _ = self.write_candidate()
        extra = self.bundle / "untrusted.txt"
        extra.write_text("not in the manifest\n", encoding="utf-8")
        extra.chmod(0o600)
        digest = self.write_manifest(manifest)
        self.assert_rejected(self.run_verify(digest), "unexpected files")

        extra.unlink()
        unexpected_directory = self.bundle / "empty-untrusted-directory"
        unexpected_directory.mkdir(mode=0o700)
        digest = self.write_manifest(manifest)
        self.assert_rejected(self.run_verify(digest), "unexpected files")

    def test_frontend_quality_image_bundle_rejects_archive_tamper_and_links(self) -> None:
        manifest, digest = self.write_candidate()
        archive = self.bundle / "images/manager.tar"
        with archive.open("ab") as handle:
            handle.write(b"tamper")
        self.assert_rejected(self.run_verify(digest), "archive size does not match")

        manifest, _ = self.write_candidate()
        archive = self.bundle / "images/manager.tar"
        external = Path(self.temporary.name) / "manager-external.tar"
        shutil.copyfile(archive, external)
        archive.unlink()
        archive.symlink_to(external)
        digest = self.write_manifest(manifest)
        self.assert_rejected(self.run_verify(digest), "regular non-symlink file")

        manifest, _ = self.write_candidate()
        archive = self.bundle / "images/manager.tar"
        external = Path(self.temporary.name) / "manager-hardlink.tar"
        archive.replace(external)
        os.link(external, archive)
        digest = self.write_manifest(manifest)
        self.assert_rejected(self.run_verify(digest), "file with one link")

    def test_frontend_quality_image_bundle_rejects_unsafe_or_unreferenced_tar_members(self) -> None:
        manifest, _ = self.write_candidate()
        archive = self.bundle / "images/quality.tar"
        with tarfile.open(archive, "a") as output:
            traversal = tarfile.TarInfo("../escape")
            traversal.size = 1
            output.addfile(traversal, io.BytesIO(b"x"))
        archive.chmod(0o600)
        digest = self.refresh_archive_metadata(manifest, "quality")
        self.assert_rejected(self.run_verify(digest), "archive member path is invalid")

        manifest, _ = self.write_candidate()
        archive = self.bundle / "images/quality.tar"
        with tarfile.open(archive, "a") as output:
            unreferenced = tarfile.TarInfo(
                "blobs/sha256/" + hashlib.sha256(b"x").hexdigest()
            )
            unreferenced.size = 1
            output.addfile(unreferenced, io.BytesIO(b"x"))
        archive.chmod(0o600)
        digest = self.refresh_archive_metadata(manifest, "quality")
        self.assert_rejected(self.run_verify(digest), "unreferenced blob")

        manifest, _ = self.write_candidate()
        archive = self.bundle / "images/quality.tar"
        with archive.open("ab") as output:
            output.write(b"nonzero-trailer")
        archive.chmod(0o600)
        digest = self.refresh_archive_metadata(manifest, "quality")
        self.assert_rejected(self.run_verify(digest), "nonzero trailing data")

    def test_frontend_quality_image_bundle_validates_attestation_descriptor_relationship(
        self,
    ) -> None:
        manifest, _ = self.write_candidate()
        digest = self.add_attestation_descriptor(manifest, "manager")
        accepted = self.run_verify(digest)
        self.assertEqual(accepted.returncode, 0, accepted.stdout + accepted.stderr)

        manifest, _ = self.write_candidate()
        digest = self.add_attestation_descriptor(
            manifest, "manager", wrong_subject=True
        )
        self.assert_rejected(
            self.run_verify(digest), "unexpected OCI index descriptor"
        )

        manifest, _ = self.write_candidate()
        digest = self.add_attestation_descriptor(
            manifest,
            "postgres",
            containerd_relationship=True,
            rich_runnable_annotations=True,
        )
        accepted = self.run_verify(digest)
        self.assertEqual(accepted.returncode, 0, accepted.stdout + accepted.stderr)

    def test_frontend_quality_image_bundle_rejects_stale_source_and_label_contract(self) -> None:
        manifest, _ = self.write_candidate()
        source = manifest["source"]
        source["fingerprint"] = "f" * 64  # type: ignore[index]
        digest = self.write_manifest(manifest)
        self.assert_rejected(self.run_verify(digest), "source fingerprint does not match")

        manifest, _ = self.write_candidate()
        quality = next(
            image
            for image in manifest["images"]  # type: ignore[union-attr]
            if image["role"] == "quality"
        )
        quality["labels"]["com.hexdns.frontend-quality.bun"] = "latest"
        digest = self.write_manifest(manifest)
        self.assert_rejected(self.run_verify(digest), "quality image labels are invalid")


class LiveOidcHarnessTests(unittest.TestCase):
    KEYCLOAK_DIGEST = (
        "sha256:2eb3cd316835c990e69e26ade292ffa78f6fb0db7d5fc6377463c162e1979ac0"
    )

    def read(self, relative: str) -> str:
        return (ROOT / relative).read_text(encoding="utf-8")

    def test_live_oidc_make_entrypoint_is_explicit_and_offline(self) -> None:
        makefile = self.read("Makefile")
        self.assertRegex(
            makefile,
            r"(?m)^live-oidc-smoke:\n\tscripts/dev/live-oidc-smoke\.sh$",
        )
        harness = self.read("scripts/dev/live-oidc-smoke.sh")
        self.assertIn("set -euo pipefail", harness)
        self.assertIn("umask 077", harness)
        self.assertIn(self.KEYCLOAK_DIGEST, harness)
        self.assertNotRegex(harness, r"docker\s+(?:image\s+)?pull")
        self.assertIn("docker network create --internal", harness)
        self.assertIn("--network-alias keycloak", harness)
        self.assertIn("--network-alias manager-db", harness)
        self.assertIn("--network-alias manager", harness)
        self.assertIn('KEYCLOAK_TLS_VOLUME=', harness)
        self.assertIn('BFF_TLS_VOLUME=', harness)
        self.assertIn('MANAGER_DATABASE_VOLUME=', harness)
        self.assertIn("manager-image-id", harness)
        self.assertIn("postgres-image-id", harness)
        self.assertIn('MANAGER_MIGRATE_NAME=', harness)
        self.assertIn('MANAGER_SETUP_NAME=', harness)
        self.assertIn("HEXDNS_LIVE_OIDC_TLS_ROLE=keycloak", harness)
        self.assertIn("HEXDNS_LIVE_OIDC_TLS_ROLE=bff", harness)
        self.assertNotIn("--user 0:0", harness)
        self.assertNotRegex(harness, r"(?m)^\s+(?:-p|--publish)(?:\s|=)")
        self.assertIn("incremental_worktree_fingerprint.py", harness)
        self.assertIn("verify_cleanup", harness)
        fingerprint = self.read(
            "scripts/quality/incremental_worktree_fingerprint.py"
        )
        self.assertIn('"scripts/dev/live-oidc-smoke.sh"', fingerprint)
        self.assertTrue(
            os.access(
                ROOT / "hexdns-console/e2e/live-oidc/init-tls.sh",
                os.X_OK,
            )
        )

    def test_live_oidc_fixture_uses_placeholders_and_pkce(self) -> None:
        realm = json.loads(
            self.read("hexdns-console/e2e/live-oidc/hexdns-live-realm.json")
        )
        self.assertEqual(realm["realm"], "hexdns-live")
        self.assertEqual(realm["sslRequired"], "all")
        client = next(
            value
            for value in realm["clients"]
            if value["clientId"] == "hexdns-console"
        )
        self.assertFalse(client["publicClient"])
        self.assertEqual(client["clientAuthenticatorType"], "client-secret")
        self.assertEqual(
            client["secret"], "${HEXDNS_LIVE_OIDC_CLIENT_SECRET}"
        )
        self.assertTrue(client["standardFlowEnabled"])
        self.assertFalse(client["directAccessGrantsEnabled"])
        self.assertEqual(
            client["attributes"]["pkce.code.challenge.method"], "S256"
        )
        self.assertEqual(
            client["redirectUris"],
            ["https://bff:3443/api/v1/auth/oidc/callback"],
        )
        user = realm["users"][0]
        self.assertEqual(user["firstName"], "QA")
        self.assertEqual(user["lastName"], "Operator")
        self.assertEqual(user["email"], "qa-operator@invalid.example")
        self.assertEqual(user["requiredActions"], [])
        credentials = user["credentials"]
        self.assertEqual(
            credentials,
            [
                {
                    "type": "password",
                    "value": "${HEXDNS_LIVE_OIDC_USER_PASSWORD}",
                    "temporary": False,
                }
            ],
        )

    def test_live_oidc_keycloak_runtime_is_built_from_the_pinned_base(self) -> None:
        dockerfile = self.read(
            "hexdns-console/e2e/live-oidc/Keycloak.Dockerfile"
        )
        pinned = (
            "quay.io/keycloak/keycloak@"
            f"{self.KEYCLOAK_DIGEST}"
        )
        self.assertEqual(dockerfile.count(f"FROM {pinned}"), 2)
        self.assertIn("ENV KC_DB=dev-file", dockerfile)
        self.assertIn("/opt/keycloak/bin/kc.sh build", dockerfile)
        self.assertNotIn(":latest", dockerfile)
        harness = self.read("scripts/dev/live-oidc-smoke.sh")
        self.assertIn("docker build --network=none --pull=false", harness)
        self.assertIn("KEYCLOAK_RUNTIME_IMAGE_ID", harness)
        self.assertIn("image_is_owned", harness)

    def test_live_oidc_server_keeps_provider_tokens_internal(self) -> None:
        server = self.read("hexdns-console/e2e/live-oidc/server.mjs")
        self.assertIn("secureCookies: true", server)
        self.assertIn("createOidcClient", server)
        self.assertIn("createPostgresBffSessionStore", server)
        self.assertIn("createManagerTransport", server)
        self.assertIn("new Pool", server)
        self.assertIn("await sessionStore.assertReady()", server)
        self.assertIn("postgresEvidence", server)
        self.assertNotIn("createMemoryBffSessionStore", server)
        self.assertNotIn("async function managerTransport(", server)
        self.assertIn("refreshTokenRejected", server)
        self.assertNotIn("accessToken,", server)
        self.assertNotIn("refreshToken,", server)
        self.assertNotRegex(server, r"console\.(?:log|warn|error)\([^\n]*(?:Token|token)")

    def test_live_oidc_confidential_client_secret_stays_server_side(self) -> None:
        harness = self.read("scripts/dev/live-oidc-smoke.sh")
        server = self.read("hexdns-console/e2e/live-oidc/server.mjs")
        contract = self.read("hexdns-console/e2e/live-oidc/lifecycle.mjs")

        self.assertIn("HEXDNS_LIVE_OIDC_CLIENT_SECRET \\", harness)
        self.assertIn("HEXDNS_LIVE_OIDC_CLIENT_SECRET=$(python3", harness)
        self.assertIn("--env HEXDNS_LIVE_OIDC_CLIENT_SECRET \\", harness)
        self.assertIn(
            "--env HEXDNS_LIVE_OIDC_CLIENT_SECRET_FILE=/tls/oidc-client-secret \\",
            harness,
        )
        self.assertIn("/artifacts/oidc-client-secret", harness)
        self.assertIn('os.environ["HEXDNS_LIVE_OIDC_CLIENT_SECRET"]', harness)
        self.assertIn(
            'requiredSecretFile("HEXDNS_LIVE_OIDC_CLIENT_SECRET_FILE")', server
        )
        self.assertIn("clientSecret,", server)
        self.assertNotIn(
            'requiredEnvironment("HEXDNS_LIVE_OIDC_CLIENT_SECRET")', server
        )
        self.assertIn("confidentialClient", contract)
        self.assertNotIn("HEXDNS_LIVE_OIDC_CLIENT_SECRET", contract)

    def test_production_bff_requires_oidc_authentication_assurance(self) -> None:
        production = self.read("deploy/onprem/images/console-server.mjs")
        compose = self.read("deploy/onprem/docker-compose.vm1-management.yml")
        environment = self.read("deploy/onprem/.env.example")
        live_server = self.read("hexdns-console/e2e/live-oidc/server.mjs")
        live_contract = self.read("hexdns-console/e2e/live-oidc/lifecycle.mjs")

        for marker in (
            "HEXDNS_BFF_OIDC_REQUIRED_ACR_VALUES",
            "HEXDNS_BFF_OIDC_REQUIRED_AMR_VALUES",
            "HEXDNS_BFF_OIDC_MAX_AUTH_AGE_SECONDS",
            "HEXDNS_BFF_OIDC_STEP_UP_MAX_AGE_SECONDS",
        ):
            self.assertIn(marker, production)
            self.assertIn(marker, compose)
            self.assertIn(marker, environment)
        self.assertIn("requireAuthenticationAssurance: usingTLS", production)
        self.assertIn('requiredAcrValues: ["1"]', live_server)
        self.assertIn("requireAuthenticationAssurance: true", live_server)
        self.assertIn("authenticationAssuranceEnforced", live_contract)
        self.assertIn("actionStepUp", live_contract)

    def test_production_bff_wires_bounded_local_action_reauthentication(self) -> None:
        production = self.read("deploy/onprem/images/console-server.mjs")
        compose = self.read("deploy/onprem/docker-compose.vm1-management.yml")
        environment = self.read("deploy/onprem/.env.example")
        console_environment = self.read("hexdns-console/.env.example")
        handler = self.read("hexdns-console/server/bff-session.mjs")

        marker = "HEXDNS_BFF_LOCAL_STEP_UP_MAX_AGE_SECONDS"
        for source in (production, compose, environment, console_environment):
            self.assertIn(marker, source)
        self.assertIn("localStepUpMaxAgeMs", production)
        self.assertIn("authMode === \"local\"", production)
        self.assertIn("configuredLocalStepUpMaxAgeMs > absoluteTtlMs", handler)
        self.assertIn("MAX_LOCAL_STEP_UP_AGE_MS", handler)

    def test_production_manager_requires_oidc_authentication_assurance(self) -> None:
        manager_config = self.read("services/manager-api/internal/config/config.go")
        manager_verifier = self.read("services/manager-api/internal/identity/oidc.go")
        manager_main = self.read("services/manager-api/cmd/hexdns-manager/main.go")
        compose = self.read("deploy/onprem/docker-compose.vm1-management.yml")
        environment = self.read("deploy/onprem/.env.example")
        harness = self.read("scripts/dev/live-oidc-smoke.sh")
        live_server = self.read("hexdns-console/e2e/live-oidc/server.mjs")
        live_contract = self.read("hexdns-console/e2e/live-oidc/lifecycle.mjs")

        for marker in (
            "HEXDNS_OIDC_REQUIRED_ACR_VALUES",
            "HEXDNS_OIDC_REQUIRED_AMR_VALUES",
            "HEXDNS_OIDC_MAX_AUTH_AGE_SECONDS",
        ):
            self.assertIn(marker, manager_config)
            self.assertIn(marker, compose)
            self.assertIn(marker, environment)
        for marker in (
            "RequiredACRValues",
            "RequiredAMRValues",
            "MaxAuthenticationAge",
        ):
            self.assertIn(marker, manager_verifier)
            self.assertIn(marker, manager_main)
        self.assertIn("--env HEXDNS_OIDC_REQUIRED_ACR_VALUES=1", harness)
        self.assertIn("--env HEXDNS_OIDC_MAX_AUTH_AGE_SECONDS=120", harness)
        self.assertIn("managerAuthenticationAssuranceEnforced", live_server)
        self.assertIn("managerAuthenticationAssuranceEnforced", live_contract)

    def test_production_manager_wires_direct_action_reauthentication(self) -> None:
        manager_config = self.read("services/manager-api/internal/config/config.go")
        manager_server = self.read("services/manager-api/internal/api/server.go")
        manager_store = self.read("services/manager-api/internal/store/postgres.go")
        manager_oidc = self.read("services/manager-api/internal/identity/oidc.go")
        manager_main = self.read("services/manager-api/cmd/hexdns-manager/main.go")
        compose = self.read("deploy/onprem/docker-compose.vm1-management.yml")
        environment = self.read("deploy/onprem/.env.example")
        makefile = self.read("Makefile")
        harness = self.read("scripts/dev/lab-manager-action-reauth-qa.sh")
        client = self.read("scripts/dev/manager-action-reauth-client.mjs")

        marker = "HEXDNS_ACTION_AUTH_MAX_AGE_SECONDS"
        for source in (manager_config, compose, environment, harness):
            self.assertIn(marker, source)
        self.assertIn("ActionAuthenticationMaxAge", manager_main)
        self.assertIn("actionAuthenticationFresh", manager_server)
        self.assertIn("ACTION_REAUTHENTICATION_REQUIRED", manager_server)
        self.assertIn("AuthenticationMethodAPIToken", manager_server)
        self.assertNotIn("X-HexDNS-Authenticated-At", manager_server)
        self.assertIn("created_at", manager_store)
        self.assertIn("AuthenticatedAt", manager_oidc)
        self.assertIn("lab-manager-action-reauth-qa:", makefile)
        self.assertIn("--pull never manager-api qa-client", harness)
        self.assertIn("verify-project-cleanup.sh", harness)
        self.assertIn("stale mutation must not persist", client)
        self.assertIn("old session remains stale", client)
        self.assertIn("sensitiveOutputExposure: false", client)
        self.assertNotRegex(client, r"console\.(?:log|warn|error)\(")

    def test_live_oidc_manager_link_requires_mutual_tls(self) -> None:
        harness = self.read("scripts/dev/live-oidc-smoke.sh")
        tls = self.read("hexdns-console/e2e/live-oidc/init-tls.sh")
        setup = self.read("hexdns-console/e2e/live-oidc/setup.mjs")
        server = self.read("hexdns-console/e2e/live-oidc/server.mjs")
        contract = self.read("hexdns-console/e2e/live-oidc/lifecycle.mjs")
        transport = self.read("hexdns-console/server/bff-session.mjs")
        production = self.read("deploy/onprem/images/console-server.mjs")
        compose = self.read("deploy/onprem/docker-compose.vm1-management.yml")

        for marker in (
            'MANAGER_TLS_VOLUME=',
            'BFF_MANAGER_TLS_VOLUME=',
            "HEXDNS_LIVE_OIDC_TLS_ROLE=manager",
            "HEXDNS_LIVE_OIDC_MANAGER_CLIENT_TLS_DIRECTORY=/client-artifacts",
            '--env HEXDNS_TLS_ENABLED=true',
            '--env HEXDNS_TLS_REQUIRE_CLIENT_CERT_FOR_AGENT=true',
            '--env HEXDNS_LIVE_OIDC_MANAGER_TLS_DIRECTORY=/manager-tls',
        ):
            self.assertIn(marker, harness)
        for marker in (
            "manager-ca.crt",
            "manager.crt",
            "manager.key",
            "bff-manager-client.crt",
            "bff-manager-client.key",
            "extendedKeyUsage=clientAuth",
        ):
            self.assertIn(marker, tls)
        self.assertIn("managerRequestWithoutClientCertificate", setup)
        self.assertIn("managerMutualTlsRequired", setup)
        self.assertIn('managerBaseUrl: "https://manager:8443"', server)
        self.assertIn("clientCertificateFile", server)
        self.assertIn("clientKeyFile", server)
        self.assertIn("managerMutualTlsRequired", contract)
        self.assertIn("clientCertificateFile", transport)
        self.assertIn("clientKeyFile", transport)
        self.assertIn("cert,", transport)
        self.assertIn("key,", transport)
        self.assertIn("HEXDNS_BFF_MANAGER_CLIENT_CERT_FILE", production)
        self.assertIn("HEXDNS_BFF_MANAGER_CLIENT_KEY_FILE", production)
        self.assertIn("HEXDNS_BFF_MANAGER_CLIENT_CERT_FILE", compose)
        self.assertIn("HEXDNS_BFF_MANAGER_CLIENT_KEY_FILE", compose)
        manager_runtime = harness[
            harness.index('--name "$MANAGER_NAME"') : harness.index(
                '--name "$MANAGER_SETUP_NAME"'
            )
        ]
        bff_runtime = harness[
            harness.index('--name "$BFF_NAME"') : harness.index('--name "$RUNNER_NAME"')
        ]
        self.assertIn('src=$MANAGER_TLS_VOLUME,dst=/manager-tls,readonly', manager_runtime)
        self.assertNotIn("BFF_MANAGER_TLS_VOLUME", manager_runtime)
        self.assertIn(
            'src=$BFF_MANAGER_TLS_VOLUME,dst=/manager-tls,readonly', bff_runtime
        )
        self.assertNotIn('src=$MANAGER_TLS_VOLUME,dst=/manager-tls', bff_runtime)
        self.assertIn(
            'src=$BFF_MANAGER_TLS_VOLUME,dst=/artifacts"', harness
        )
        self.assertIn("test -d /artifacts && test -w /artifacts", harness)
        manager_compose = compose[
            compose.index("  manager-api:") : compose.index("  admin-console:")
        ]
        console_compose = compose[compose.index("  admin-console:") :]
        self.assertIn(
            "${HEXDNS_MANAGER_TLS_DIR:-/etc/hexdns/manager-tls}:/tls:ro",
            manager_compose,
        )
        self.assertNotIn("HEXDNS_CONSOLE_TLS_DIR", manager_compose)
        self.assertIn(
            "${HEXDNS_CONSOLE_TLS_DIR:-/etc/hexdns/console-tls}:/tls:ro",
            console_compose,
        )
        self.assertNotIn("HEXDNS_MANAGER_TLS_DIR", console_compose)

    def test_live_oidc_setup_provisions_least_privilege_and_durable_binding(self) -> None:
        setup = self.read("hexdns-console/e2e/live-oidc/setup.mjs")
        for marker in (
            "hexdns_bff_session_runtime",
            "CREATE ROLE hexdns_bff_live LOGIN INHERIT",
            "GRANT hexdns_bff_session_runtime TO hexdns_bff_live",
            "createPostgresBffSessionStore",
            "await sessionStore.assertReady()",
            'SELECT id FROM users LIMIT 1',
            '"/api/v1/auth/bootstrap"',
            '"/api/v1/auth/login"',
            '"/api/v1/security/identity/oidc-bindings"',
            '"hexdns-live-oidc-qa-user"',
        ):
            self.assertIn(marker, setup)
        self.assertIn("permission denied", setup)
        self.assertNotRegex(setup, r"console\.(?:log|warn|error)\([^\n]*(?:password|token)")

    def test_live_oidc_browser_contract_covers_cookie_refresh_and_revocation(self) -> None:
        contract = self.read("hexdns-console/e2e/live-oidc/lifecycle.mjs")
        for assertion in (
            "httpOnly",
            "secure",
            'sameSite, "Strict"',
            "localStorage.length",
            "sessionStorage.length",
            "authorizationHeaders",
            "refreshCalls",
            "accessTokenChanged",
            "refreshTokenRejected",
            "managerOidcAuthorized",
            "managerAuthenticationAssuranceEnforced",
            "postgresStoreReady",
            "managerRelationAccessDenied",
            "encryptedSessionRows",
            "sessionRowsAfterLogout",
        ):
            self.assertIn(assertion, contract)
        self.assertIn("live-oidc-result.json", contract)
        self.assertNotRegex(contract, r"console\.(?:log|warn|error)\([^\n]*(?:Token|token)")


class OnPremDataPlaneHardeningTests(unittest.TestCase):
    def test_onprem_zone_writer_profile_is_agent_owned_and_file_backed(self) -> None:
        compose = (ROOT / "deploy/onprem/docker-compose.vm3-dns-data-plane.yml").read_text(
            encoding="utf-8"
        )
        environment = (ROOT / "deploy/onprem/.env.example").read_text(encoding="utf-8")
        readme = (ROOT / "deploy/onprem/README.md").read_text(encoding="utf-8")
        build_script = (ROOT / "deploy/onprem/scripts/build-dev-images.sh").read_text(
            encoding="utf-8"
        )
        writer_dockerfile = (ROOT / "services/agent/Dockerfile.writer").read_text(
            encoding="utf-8"
        )
        writer_main = (ROOT / "services/agent/cmd/hexdns-zone-writer/main.go").read_text(
            encoding="utf-8"
        )
        agent_block = compose.split("\n  agent:\n", 1)[1].split("\n\n  zone-writer:\n", 1)[0]
        writer_block = compose.split("\n  zone-writer:\n", 1)[1].split("\n\n  pdns-auth:\n", 1)[0]

        self.assertIn('profiles: ["agent", "zone-writer"]', writer_block)
        self.assertIn(
            'HEXDNS_AGENT_LISTEN_ADDR: "127.0.0.1:18080"',
            agent_block,
        )
        self.assertIn(
            "HEXDNS_AGENT_ZONE_WRITER_ENABLED: ${HEXDNS_AGENT_ZONE_WRITER_ENABLED:-true}",
            agent_block,
        )
        self.assertIn(
            "HEXDNS_AGENT_ZONE_WRITER_SOCKET_PATH: ${HEXDNS_AGENT_ZONE_WRITER_SOCKET_PATH:-/run/hexdns-zone-writer/writer.sock}",
            agent_block,
        )
        self.assertIn(
            "HEXDNS_AGENT_ALLOW_APPLY: ${HEXDNS_AGENT_ALLOW_APPLY:-true}",
            agent_block,
        )
        self.assertNotIn('HEXDNS_AGENT_ALLOW_APPLY: "false"', agent_block)
        self.assertIn(
            "HEXDNS_POWERDNS_API_KEY_FILE: ${HEXDNS_POWERDNS_API_KEY_FILE:-/run/secrets/hexdns-powerdns-api-key}",
            writer_block,
        )
        self.assertIn(
            "HEXDNS_ZONE_WRITER_FENCE_STATE_PATH: ${HEXDNS_ZONE_WRITER_FENCE_STATE_PATH:-/var/lib/hexdns-zone-writer/fence-state.json}",
            writer_block,
        )
        self.assertIn(
            "HEXDNS_ZONE_WRITER_POWERDNS_AUTHORITY_MARKER: ${HEXDNS_ZONE_WRITER_POWERDNS_AUTHORITY_MARKER:-true}",
            writer_block,
        )
        self.assertIn(
            "HEXDNS_ZONE_WRITER_REQUIRE_POWERDNS_AUTHORITY_METADATA: ${HEXDNS_ZONE_WRITER_REQUIRE_POWERDNS_AUTHORITY_METADATA:-false}",
            writer_block,
        )
        self.assertIn(
            "${HEXDNS_POWERDNS_API_KEY_HOST_FILE:-/etc/hexdns/powerdns-secrets/api-key}:/run/secrets/hexdns-powerdns-api-key:ro",
            writer_block,
        )
        self.assertNotIn("HEXDNS_POWERDNS_API_KEY:", agent_block)
        self.assertNotIn("HEXDNS_POWERDNS_API_KEY:", writer_block)
        self.assertIn("- zone-writer-socket:/run/hexdns-zone-writer:ro", agent_block)
        self.assertIn("- zone-writer-socket:/run/hexdns-zone-writer", writer_block)
        self.assertIn("- zone-writer-state:/var/lib/hexdns-zone-writer", writer_block)
        self.assertIn("zone-writer-state:", compose)
        self.assertIn('test: ["CMD", "hexdns-zone-writer", "healthcheck"]', writer_block)
        self.assertNotIn('test -S "$${HEXDNS_ZONE_WRITER_SOCKET_PATH}"', writer_block)
        self.assertIn(
            'HEALTHCHECK --interval=10s --timeout=5s --retries=5 CMD ["hexdns-zone-writer", "healthcheck"]',
            writer_dockerfile,
        )
        self.assertIn("HEXDNS_AGENT_ALLOW_APPLY=true", environment)
        self.assertIn("HEXDNS_AGENT_ZONE_WRITER_ENABLED=true", environment)
        self.assertIn("HEXDNS_AGENT_ZONE_WRITER_SOCKET_PATH=/run/hexdns-zone-writer/writer.sock", environment)
        self.assertIn("# HEXDNS_ZONE_WRITER_FENCE_STATE_PATH=/var/lib/hexdns-zone-writer/fence-state.json", environment)
        self.assertIn("# HEXDNS_ZONE_WRITER_POWERDNS_AUTHORITY_MARKER=true", environment)
        self.assertIn("# HEXDNS_ZONE_WRITER_REQUIRE_POWERDNS_AUTHORITY_METADATA=false", environment)
        self.assertIn("owner-only regular file", environment)
        self.assertIn("lab-only override variable is true: HEXDNS_ZONE_WRITER_ALLOW_INLINE_API_KEY", environment)
        self.assertIn("HEXDNS_ZONE_WRITER_ALLOW_INLINE_API_KEY", writer_main)
        self.assertIn("PowerDNS inline credential requires explicit lab override", writer_main)
        self.assertIn("zone_writer_image=${HEXDNS_ZONE_WRITER_IMAGE:-hexdns/zone-writer:$version}", build_script)
        self.assertIn('build_if_missing "$zone_writer_image" "$repo_dir/services/agent/Dockerfile.writer"', build_script)
        self.assertIn("writer-only state volume", readme)
        self.assertIn("Starting `--profile agent` also starts the writer", readme)
        self.assertIn("Strict native", readme)
        self.assertIn("metadata enforcement is explicit opt-in", readme)
        self.assertIn("422 Unsupported metadata kind", readme)
        self.assertIn("Production real apply requires", readme)

    def test_onprem_agent_certificate_renewal_and_key_rotation_are_required(self) -> None:
        compose = (ROOT / "deploy/onprem/docker-compose.vm3-dns-data-plane.yml").read_text(
            encoding="utf-8"
        )
        environment = (ROOT / "deploy/onprem/.env.example").read_text(encoding="utf-8")

        self.assertIn(
            "HEXDNS_AGENT_CERTIFICATE_RENEWAL_ENABLED: ${HEXDNS_AGENT_CERTIFICATE_RENEWAL_ENABLED:-true}",
            compose,
        )
        self.assertIn(
            "HEXDNS_AGENT_CERTIFICATE_KEY_ROTATION_ENABLED: ${HEXDNS_AGENT_CERTIFICATE_KEY_ROTATION_ENABLED:-true}",
            compose,
        )
        self.assertIn("Node-identity certificate and key renewal are mandatory in the", compose)
        self.assertRegex(
            environment,
            r"(?m)^HEXDNS_AGENT_CERTIFICATE_RENEWAL_ENABLED=true$",
        )
        self.assertRegex(
            environment,
            r"(?m)^HEXDNS_AGENT_CERTIFICATE_KEY_ROTATION_ENABLED=true$",
        )
        self.assertRegex(
            environment,
            r"must keep HTTPS authMode=mtls with\s*#\s*requireMTLS=true\.",
        )
        self.assertIn("Agent node-identity certificate and key renewal are required", environment)

    def test_powerdns_api_default_is_management_vm_and_writer_only(self) -> None:
        compose = (ROOT / "deploy/onprem/docker-compose.vm3-dns-data-plane.yml").read_text(
            encoding="utf-8"
        )
        environment = (ROOT / "deploy/onprem/.env.example").read_text(encoding="utf-8")
        readme = (ROOT / "deploy/onprem/README.md").read_text(encoding="utf-8")

        self.assertIn(
            "${HEXDNS_PDNS_WEBSERVER_ALLOW_FROM:-${HEXDNS_MANAGEMENT_IP:-10.20.10.10}/32,172.29.53.41/32}",
            compose,
        )
        self.assertNotIn("HEXDNS_PDNS_WEBSERVER_ALLOW_FROM:-0.0.0.0/0", compose)
        self.assertIn("HEXDNS_PDNS_WEBSERVER_ALLOW_FROM=10.20.10.10/32,172.29.53.41/32", environment)
        self.assertIn("node-local writer container", readme)
        self.assertRegex(readme, r"Do not\s+use `0\.0\.0\.0/0`")

    def test_onprem_registration_does_not_pass_credentials_to_child_argv(self) -> None:
        script = (ROOT / "deploy/onprem/scripts/register-domain.sh").read_text(
            encoding="utf-8"
        )

        # Passwords, request bodies, and bearer credentials must not be handed
        # to curl or node as process arguments where they can be exposed via
        # process inspection. The script should pass only temporary file paths.
        self.assertNotIn('--data "$body"', script)
        self.assertNotIn('"Authorization: Bearer $bearer"', script)
        self.assertNotIn(
            "node -e 'console.log(JSON.stringify({username:process.argv[1],password:process.argv[2]}))' \"$admin_username\" \"$admin_password\"",
            script,
        )
        self.assertIn('--data-binary "@$body_file"', script)
        self.assertIn('-H "@$auth_header_file"', script)

    def test_onprem_health_check_does_not_pass_powerdns_key_to_curl_argv(self) -> None:
        script = (ROOT / "deploy/onprem/scripts/health-check.sh").read_text(
            encoding="utf-8"
        )

        self.assertNotIn(
            'set -- curl -fsS --max-time 5 -H "X-API-Key: $HEXDNS_POWERDNS_API_KEY"',
            script,
        )
        self.assertIn(
            "printf 'X-API-Key: %s\\n' \"$HEXDNS_POWERDNS_API_KEY\" | \"$@\" --header @- \"$url\"",
            script,
        )

    def test_lab_ha_transfer_does_not_pass_powerdns_key_to_curl_argv(self) -> None:
        script = (ROOT / "scripts/dev/lib/lab-ha-transfer.sh").read_text(
            encoding="utf-8"
        )

        self.assertNotIn(
            'curl -fsS -X "$method" -H "X-API-Key: $LAB_HA_POWERDNS_API_KEY"',
            script,
        )
        self.assertNotIn(
            'curl -fsS -H "X-API-Key: $LAB_HA_POWERDNS_API_KEY"',
            script,
        )
        self.assertIn(
            'printf \'X-API-Key: %s\\n\' "$LAB_HA_POWERDNS_API_KEY" >"$header_file"',
            script,
        )
        self.assertIn('--header "@$header_file"', script)

    def test_lab_zone_writer_live_smoke_records_stale_observation(self) -> None:
        script = (ROOT / "scripts/dev/lab-zone-writer-live-smoke.sh").read_text(
            encoding="utf-8"
        )
        test_source = (
            ROOT / "services/agent/cmd/hexdns-zone-writer/main_test.go"
        ).read_text(encoding="utf-8")

        self.assertIn("HEXDNS_ZONE_WRITER_LIVE_STALE_OBSERVATION_PATH", script)
        self.assertIn("hexdns-live-writer-stale-observation-v1", script)
        self.assertIn("REJECTED_BEFORE_SERVING_STATE_CHANGE", script)
        self.assertIn("stale-writer DNS observation", script)
        self.assertIn("hexdns-live-writer-stale-observation-v1", test_source)
        self.assertIn("rejectLiveDNSA", test_source)
        self.assertIn("writeLiveStaleObservationEvidence", test_source)

    def test_lab_observed_state_smoke_records_independent_dns_sources(self) -> None:
        script = (ROOT / "scripts/dev/lab-observed-state-smoke.sh").read_text(
            encoding="utf-8"
        )
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")

        self.assertIn("lab-observed-state-smoke:", makefile)
        self.assertIn("hexdns-observed-state-v1", script)
        self.assertIn("hexdns-observed-rrset-v1", script)
        self.assertIn("hexdns-observed-source-zone-v1", script)
        self.assertIn("hidden-primary", script)
        self.assertIn("secondary-1", script)
        self.assertIn("site-a-authoritative-vip-udp", script)
        self.assertIn("site-b-authoritative-vip-tcp", script)
        self.assertIn("site-a-resolver", script)
        self.assertIn("site-b-resolver", script)
        self.assertIn('"completeObservedRRset"', script)
        self.assertIn('"observedTTL"', script)
        self.assertIn('"rrsetDigest"', script)
        self.assertIn('"zoneDigest"', script)
        self.assertIn('"soaSerialState"', script)
        self.assertIn('"RRSET_CONVERGED_SERIAL_DIVERGED"', script)
        self.assertIn('"SOA_SERIAL_DIVERGED"', script)
        self.assertIn('lab_ha_api PATCH "$LAB_HA_PRIMARY_API/api/v1/servers/localhost/zones/${LAB_HA_ZONE}" "$payload"', script)
        self.assertNotIn('X-API-Key: $LAB_HA_POWERDNS_API_KEY', script)
        self.assertNotIn('-H "X-API-Key:', script)

    def test_lab_hexshield_observed_state_artifact_backs_digest_with_observation(self) -> None:
        script = (ROOT / "scripts/dev/lab-acme-dns01-agent-writer-smoke.sh").read_text(
            encoding="utf-8"
        )

        self.assertIn("ha_record_hexshield_observed_state()", script)
        self.assertIn(
            'rrset_digest = canonical_rrset_digest(zone, fqdn, "A", expected_ttl, answers) if answers',
            script,
        )
        self.assertIn(
            '"observedTTL": {item["observationSource"]: item["observedTTL"] for item in observations}',
            script,
        )
        self.assertNotIn('"observedTTL": {"min": min(item["observedTTL"]', script)

    def test_lab_observed_state_worker_smoke_reads_manager_persisted_dns_observation(self) -> None:
        script = (ROOT / "scripts/dev/lab-observed-state-worker-smoke.sh").read_text(
            encoding="utf-8"
        )
        compose = (ROOT / "deploy/lab/docker-compose.yml").read_text(encoding="utf-8")
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")

        self.assertIn("lab-observed-state-worker-smoke:", makefile)
        self.assertIn("HEXDNS_ENABLE_OBSERVED_STATE_WORKER", compose)
        self.assertIn("HEXDNS_OBSERVED_STATE_PROBE_TARGETS", compose)
        self.assertIn("HEXDNS_OBSERVED_STATE_WATCHES", compose)
        self.assertIn("HEXDNS_OBSERVED_STATE_WATCHES=\"$watches\"", script)
        self.assertIn("hexdns-observed-state-v1", script)
        self.assertIn("/api/v1/zones/$zone_id/observed-state", script)
        self.assertIn("/api/v1/zones/$zone_id/observed-state/history", script)
        self.assertIn("pdns-auth-ha-primary", script)
        self.assertIn("pdns-auth-ha-secondary", script)
        self.assertIn("ha-dnsdist-site-a", script)
        self.assertIn("ha-dnsdist-site-b", script)
        self.assertIn("ha-unbound-site-a", script)
        self.assertIn("ha-unbound-site-b", script)
        self.assertIn('"RRSET_CONVERGED"', script)
        self.assertIn('"NO_DRIFT"', script)
        self.assertIn('"SOA_SERIAL_DIVERGED"', script)
        self.assertIn("proof is Manager-worker persisted DNS observation", script)
        self.assertNotIn('X-API-Key: $LAB_HA_POWERDNS_API_KEY', script)
        self.assertNotIn('-H "X-API-Key:', script)

    def test_lab_observed_state_worker_failure_smoke_records_failed_target(self) -> None:
        script = (ROOT / "scripts/dev/lab-observed-state-worker-smoke.sh").read_text(
            encoding="utf-8"
        )
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")

        self.assertIn("lab-observed-state-worker-failure-smoke:", makefile)
        self.assertIn("LAB_OBSERVED_STATE_WORKER_EXPECT_FAILURE=true", makefile)
        self.assertIn("site-a-authoritative-vip-failed,authoritative_vip,127.0.0.1,9,tcp", script)
        self.assertIn('"RRSET_OBSERVATION_INCOMPLETE"', script)
        self.assertIn('"VIP_OBSERVATION_FAILED"', script)
        self.assertIn("failedObservations", script)
        self.assertIn(".hexdns-lab/observed-state-worker-failure", script)
        self.assertIn("proof is Manager-worker persisted failed-target observation", script)
        self.assertNotIn('X-API-Key: $LAB_HA_POWERDNS_API_KEY', script)
        self.assertNotIn('-H "X-API-Key:', script)


if __name__ == "__main__":
    unittest.main(verbosity=2)
