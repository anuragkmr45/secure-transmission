#!/usr/bin/env python3
"""Generate or validate frontend-facing golden API response fixtures."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

FIXTURE_DIR = Path("docs/release/api-fixtures")
ROOT = Path(__file__).resolve().parents[2]
CONTRACT_VERSION = (ROOT / "VERSION").read_text().strip()
TIMESTAMP = "2026-06-10T00:00:00Z"

FORBIDDEN = re.compile(
    r"(BEGIN (RSA |EC |OPENSSH |)PRIVATE KEY|hexdns_tok_|hexdns_node_|hexdns_enroll_|"
    r"hexdns-lab-admin-change-me|lab-api-key|pdns-lab-only|hexdns-lab-only|"
    r"tsig-secret|node_credential|enrollment_token)",
    re.IGNORECASE,
)


def envelope(name: str, data):
    return {
        "data": data,
        "meta": {
            "requestId": f"fixture-{name}",
            "timestamp": TIMESTAMP,
        },
        "errors": [],
    }


def fixtures():
    return {
        "auth-login.json": envelope(
            "auth-login",
            {
                "token": "<redacted-session-token>",
                "expiresAt": "2026-06-10T08:00:00Z",
                "actor": {
                    "id": "usr_platform_admin",
                    "actorType": "user",
                    "displayName": "Platform Admin",
                    "roles": ["platform_admin"],
                    "permissions": ["*"],
                },
            },
        ),
        "auth-me.json": envelope(
            "auth-me",
            {
                "id": "usr_platform_admin",
                "actorType": "user",
                "displayName": "Platform Admin",
                "roles": ["platform_admin"],
                "permissions": ["*"],
            },
        ),
        "ops-status.json": envelope(
            "ops-status",
            {
                "manager": {"status": "ready", "version": CONTRACT_VERSION},
                "database": {"ready": True},
                "dnsProvider": {"provider": "powerdns", "status": "healthy"},
                "features": {
                    "directDnsApplyEnabled": False,
                    "workflowDnsExecutionEnabled": False,
                    "workflowRollbackEnabled": False,
                    "restoreEnabled": False,
                    "topologyApplyEnabled": False,
                    "dnssecEnabled": False,
                    "secureDnsEnabled": False,
                },
                "counts": {
                    "changeRequests": {"pendingApproval": 1, "failed": 0},
                    "nodes": {"healthy": 3, "warning": 0, "critical": 0},
                    "backups": {"succeeded": 1, "failed": 0},
                },
                "warnings": [],
            },
        ),
        "zones-list.json": envelope(
            "zones-list",
            [
                {
                    "id": "zone_corp_internal",
                    "name": "corp.internal.",
                    "kind": "native",
                    "status": "active",
                    "description": "Internal air-gapped service zone",
                    "createdAt": TIMESTAMP,
                    "updatedAt": TIMESTAMP,
                }
            ],
        ),
        "records-list.json": envelope(
            "records-list",
            [
                {
                    "id": "rec_repo_a",
                    "zoneId": "zone_corp_internal",
                    "name": "repo.corp.internal.",
                    "type": "A",
                    "ttl": 300,
                    "values": ["10.20.4.11"],
                    "status": "active",
                    "owner": "platform",
                }
            ],
        ),
        "workflows-list.json": envelope(
            "workflows-list",
            [
                {
                    "id": "cr_1001",
                    "requestNumber": "CR-20260610-0001",
                    "title": "Add repo mirror record",
                    "status": "pending_approval",
                    "risk": "low",
                    "zoneName": "corp.internal.",
                    "approvalSummary": {
                        "requiredApprovals": 1,
                        "receivedApprovals": 0,
                        "distinctApprovers": [],
                        "quorumSatisfied": False,
                    },
                    "rollbackEligible": False,
                    "createdAt": TIMESTAMP,
                }
            ],
        ),
        "nodes-list.json": envelope(
            "nodes-list",
            [
                {
                    "id": "node_auth_primary_1",
                    "hostname": "auth-primary-1.lab",
                    "site": "lab-a",
                    "roles": ["auth-primary"],
                    "status": "healthy",
                    "agentVersion": CONTRACT_VERSION,
                    "configVersion": "cfg-20260610-0001",
                    "lastHeartbeatAt": TIMESTAMP,
                    "credentialExpiresAt": "2026-09-08T00:00:00Z",
                }
            ],
        ),
        "topology-summary.json": envelope(
            "topology-summary",
            {
                "version": "topology-20260610-0001",
                "sites": [{"id": "site_lab_a", "name": "lab-a", "status": "healthy"}],
                "authoritativeClusters": [
                    {
                        "id": "auth_cluster_internal",
                        "hiddenPrimaryNodeId": "node_auth_primary_1",
                        "secondaryNodeIds": ["node_auth_secondary_1"],
                        "status": "healthy",
                    }
                ],
                "resolverPools": [{"id": "resolver_pool_lab_a", "status": "healthy"}],
                "edgePools": [{"id": "edge_pool_lab_a", "status": "healthy"}],
            },
        ),
        "replication-status.json": envelope(
            "replication-status",
            [
                {
                    "zoneName": "corp.internal.",
                    "sourceNodeId": "node_auth_primary_1",
                    "targetNodeId": "node_auth_secondary_1",
                    "sourceSerial": 2026061001,
                    "targetSerial": 2026061001,
                    "serialMatch": True,
                    "lagSeconds": 0,
                    "status": "healthy",
                    "transferMode": "axfr",
                    "tsigRequired": True,
                    "tsigValidated": True,
                    "lastCheckedAt": TIMESTAMP,
                }
            ],
        ),
        "tsig-custody-status.json": envelope(
            "tsig-custody-status",
            {
                "mode": "file-key",
                "encryptionAvailable": True,
                "unencryptedKeys": 0,
                "rotationDue": 0,
                "warnings": [],
                "keys": [
                    {
                        "id": "tsig_internal_xfr_v1",
                        "name": "corp-internal-transfer.",
                        "algorithm": "hmac-sha256",
                        "status": "active",
                        "encryptionStatus": "encrypted",
                        "secret": "<redacted>",
                    }
                ],
            },
        ),
        "backups-list.json": envelope(
            "backups-list",
            [
                {
                    "id": "backup_1001",
                    "backupNumber": "BKP-20260610-0001",
                    "kind": "full",
                    "status": "verified",
                    "sizeBytes": 1048576,
                    "checksumSha256": "6f1ed002ab5595859014ebf0951522d9a2b2e977f9852c671bd2f1b18a09c101",
                    "encryptionStatus": "encrypted",
                    "createdAt": TIMESTAMP,
                }
            ],
        ),
        "support-bundles-list.json": envelope(
            "support-bundles-list",
            [
                {
                    "id": "support_1001",
                    "bundleNumber": "SUP-20260610-0001",
                    "status": "succeeded",
                    "sanitized": True,
                    "sizeBytes": 262144,
                    "checksumSha256": "e7f6c011776e8db7cd330b54174fd76f7d0216b6f6a07fb85f6a1525694b71d7",
                    "createdAt": TIMESTAMP,
                }
            ],
        ),
        "audit-integrity-status.json": envelope(
            "audit-integrity-status",
            {
                "status": "verified",
                "verifiedEvents": 128,
                "legacyUnverifiableEvents": 0,
                "lastEventHash": "sha256:0f4f7ef6f9472ec52a3c4147d2f2d2bbad9f6d45f7fb1d5d8b4e6b6c7d8e9f10",
                "checkedAt": TIMESTAMP,
            },
        ),
        "security-compliance-summary.json": envelope(
            "security-compliance-summary",
            {
                "status": "warning",
                "passwordPolicy": {"mode": "enforce", "minimumLength": 14},
                "sessions": {"active": 3, "revocable": True},
                "apiTokens": {"expiringSoon": 0, "inactive": 0},
                "breakGlass": {"enabled": False, "active": False},
                "backupEncryption": {"mode": "file-key", "status": "enabled"},
                "identity": {"provider": "local", "ldapEnabled": False, "oidcEnabled": False},
                "mfa": {"enabled": False, "requiredForAdmins": False},
                "warnings": ["MFA integration is policy-only in this backend RC."],
            },
        ),
        "observability-metrics-summary.json": envelope(
            "observability-metrics-summary",
            {
                "httpRequestsTotal": 342,
                "auditEventsTotal": 181,
                "workflowExecutions": {"succeeded": 7, "failed": 0},
                "nodeConfigApplies": {"succeeded": 3, "failed": 0},
                "backupLastSuccessTimestamp": 1781049600,
                "activeAlerts": [],
            },
        ),
        "dnssec-status.json": envelope(
            "dnssec-status",
            {
                "zoneId": "zone_corp_internal",
                "zoneName": "corp.internal.",
                "enabled": False,
                "status": "disabled",
                "supported": False,
                "unsupportedReason": "DNSSEC remains disabled by default until explicitly enabled and validated per zone.",
                "trustAnchor": None,
                "rolloverPlan": None,
            },
        ),
        "secure-dns-status.json": envelope(
            "secure-dns-status",
            {
                "enabled": False,
                "supportedProtocols": ["dot", "doh"],
                "unsupportedProtocols": ["doq"],
                "listeners": [],
                "certificates": [],
                "lastProbeResults": [],
                "warnings": ["Secure DNS transports are disabled by default."],
            },
        ),
    }


def manifest_payload(names: list[str]) -> dict:
    return {
        "contractVersion": CONTRACT_VERSION,
        "generatedAt": TIMESTAMP,
        "responseEnvelope": {"requiredKeys": ["data", "meta", "errors"]},
        "fixtures": [
            {"file": name, "purpose": name.removesuffix(".json").replace("-", " ")}
            for name in sorted(names)
        ],
    }


def validate_payload(name: str, text: str) -> None:
    if FORBIDDEN.search(text):
        raise SystemExit(f"fixture {name} contains forbidden secret marker")
    parsed = json.loads(text)
    if name != "manifest.json":
        missing = {"data", "meta", "errors"} - set(parsed)
        if missing:
            raise SystemExit(f"fixture {name} missing envelope keys: {sorted(missing)}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="write fixtures")
    parser.add_argument("--check", action="store_true", help="verify fixtures are present and current")
    parser.add_argument("--output", default=str(FIXTURE_DIR))
    args = parser.parse_args()
    if args.write == args.check:
        parser.error("use exactly one of --write or --check")

    target = Path(args.output)
    payloads = fixtures()
    expected = {name: json.dumps(value, indent=2) + "\n" for name, value in payloads.items()}
    expected["manifest.json"] = json.dumps(manifest_payload(list(expected)), indent=2) + "\n"

    if args.write:
        target.mkdir(parents=True, exist_ok=True)
        for name, text in expected.items():
            validate_payload(name, text)
            (target / name).write_text(text)
        print(f"frontend-contract-fixtures: wrote {len(expected)} files to {target}")
        return 0

    missing = []
    stale = []
    for name, text in expected.items():
        path = target / name
        if not path.exists():
            missing.append(name)
            continue
        actual = path.read_text()
        validate_payload(name, actual)
        if actual != text:
            stale.append(name)
    extras = sorted(p.name for p in target.glob("*.json") if p.name not in expected)
    if missing or stale or extras:
        if missing:
            print(f"missing fixtures: {', '.join(missing)}", file=sys.stderr)
        if stale:
            print(f"stale fixtures: {', '.join(stale)}", file=sys.stderr)
        if extras:
            print(f"unexpected fixtures: {', '.join(extras)}", file=sys.stderr)
        print("run: make frontend-contract-fixtures", file=sys.stderr)
        return 1
    print(f"frontend-contract-fixtures: verified {len(expected)} files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
