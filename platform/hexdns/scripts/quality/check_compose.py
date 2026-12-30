#!/usr/bin/env python3
"""Render the maintained Compose topologies without starting containers."""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Mapping


VALIDATION_IMAGES = {
    "HEXDNS_MANAGER_IMAGE": "registry.invalid/hexdns/manager-api:validation",
    "HEXDNS_CONSOLE_IMAGE": "registry.invalid/hexdns/console:validation",
    "HEXDNS_AGENT_IMAGE": "registry.invalid/hexdns/agent:validation",
    "HEXDNS_PDNS_AUTH_IMAGE": "registry.invalid/powerdns/pdns-auth-49:validation",
    "HEXDNS_UNBOUND_IMAGE": "registry.invalid/mvance/unbound:validation",
    "HEXDNS_DNSDIST_IMAGE": "registry.invalid/powerdns/dnsdist-20:2.0.7",
    "HEXDNS_POSTGRES_IMAGE": "registry.invalid/library/postgres:validation",
    "STEP_CA_IMAGE": "registry.invalid/smallstep/step-ca:validation",
    "SECURECOMMKIT_IMAGE": "registry.invalid/securecommkit/securecommkit:validation",
    "HEXDNS_FRONTEND_MANAGER_IMAGE_ID": "sha256:" + "1" * 64,
    "HEXDNS_FRONTEND_POSTGRES_IMAGE_ID": "sha256:" + "2" * 64,
    "HEXDNS_FRONTEND_QUALITY_IMAGE_ID": "sha256:" + "3" * 64,
    "HEXDNS_FRONTEND_NETWORK": "hexdns-validation-frontend-quality",
    "HEXDNS_EVIDENCE_RUN_ID": "validation-run",
    "HEXDNS_BFF_SESSION_ABSOLUTE_TTL_MS": "28800000",
    "HEXDNS_BFF_SESSION_IDLE_TTL_MS": "1800000",
    "HEXDNS_BFF_MAX_SESSIONS": "1000",
    "HEXDNS_BFF_LOGIN_RATE_LIMIT_WINDOW_MS": "300000",
    "HEXDNS_BFF_LOGIN_RATE_LIMIT_MAX_ATTEMPTS": "5",
    "HEXDNS_BFF_LOGIN_ACCOUNT_RATE_LIMIT_WINDOW_MS": "900000",
    "HEXDNS_BFF_LOGIN_ACCOUNT_RATE_LIMIT_MAX_ATTEMPTS": "10",
    "HEXDNS_BFF_API_RATE_LIMIT_WINDOW_MS": "60000",
    "HEXDNS_BFF_API_RATE_LIMIT_MAX_REQUESTS": "600",
    "HEXDNS_BFF_RATE_LIMIT_MAX_KEYS_PER_LIMITER": "10000",
}
SENSITIVE_ENV_RE = re.compile(
    r"(?:^|_)(?:PASSWORD|API_KEY|TOKEN|SECRET|PRIVATE_KEY|DATABASE_URL|DSN|CONNECTION_STRING)$",
    re.IGNORECASE,
)
SENSITIVE_HOST_PREFIXES = ("/etc", "/home", "/proc", "/root", "/run", "/sys", "/var")


def compose_sets(root: Path) -> list[tuple[str, list[Path]]]:
    lab = root / "deploy/lab/docker-compose.yml"
    sets: list[tuple[str, list[Path]]] = [("lab-base", [lab])]
    for overlay in sorted((root / "deploy/lab").glob("docker-compose.*.yml")):
        name = overlay.stem.removeprefix("docker-compose.")
        files = [overlay] if name == "frontend-quality" else [lab, overlay]
        sets.append((f"lab-{name}", files))
    for path in sorted((root / "deploy/onprem").glob("docker-compose.*.yml")):
        sets.append((f"onprem-{path.stem.removeprefix('docker-compose.')}", [path]))
    return sets


def service_blocks(text: str) -> list[tuple[str, str]]:
    lines = text.splitlines()
    blocks: list[tuple[str, str]] = []
    in_services = False
    current_name: str | None = None
    current: list[str] = []
    for line in lines:
        if line == "services:":
            in_services = True
            continue
        if not in_services:
            continue
        if line and not line.startswith(" "):
            break
        match = re.match(r"^  ([A-Za-z0-9_.-]+):\s*$", line)
        if match:
            if current_name is not None:
                blocks.append((current_name, "\n".join(current)))
            current_name = match.group(1)
            current = []
        elif current_name is not None:
            current.append(line)
    if current_name is not None:
        blocks.append((current_name, "\n".join(current)))
    return blocks


def controlled_environment(host: Mapping[str, str] | None = None) -> dict[str, str]:
    """Build the minimal deterministic environment used for Compose interpolation."""

    host = os.environ if host is None else host
    env = {
        key: host[key]
        for key in ("HOME", "PATH", "TMPDIR", "LANG", "LC_ALL")
        if key in host
    }
    env.update(VALIDATION_IMAGES)
    return env


def compose_command(docker: str, topology: str, files: list[Path]) -> list[str]:
    safe_name = re.sub(r"[^a-z0-9-]+", "-", topology.lower()).strip("-")
    command = [
        docker,
        "compose",
        "--env-file",
        os.devnull,
        "--project-name",
        f"hexdns-validation-{safe_name}",
    ]
    for path in files:
        command.extend(["-f", str(path)])
    command.append("config")
    return command


def section(block: str, name: str) -> str:
    lines = block.splitlines()
    selected: list[str] = []
    collecting = False
    for line in lines:
        if re.match(rf"^\s{{4}}{re.escape(name)}:\s*$", line):
            collecting = True
            continue
        if collecting and line.strip() and len(line) - len(line.lstrip()) <= 4:
            break
        if collecting:
            selected.append(line)
    return "\n".join(selected)


def rendered_image_findings(identity: str, block: str) -> list[str]:
    match = re.search(r"(?m)^\s{4}image:\s*['\"]?([^'\"\s]+)['\"]?\s*$", block)
    if match is None:
        return [f"{identity}: rendered service has no explicit image identity"]
    image = match.group(1)
    findings: list[str] = []
    if "${" in image or "REPLACE_ME" in image or "CHANGE_ME" in image:
        findings.append(f"{identity}: rendered image identity is unresolved or placeholder-backed")
    without_digest = image.split("@", 1)[0]
    final_component = without_digest.rsplit("/", 1)[-1]
    if ":" not in final_component or final_component.endswith(":latest"):
        findings.append(f"{identity}: rendered image identity is unpinned or uses latest")
    return findings


def rendered_exposure_findings(identity: str, block: str) -> list[str]:
    findings: list[str] = []
    if re.search(r"(?m)^\s{4}privileged:\s*true\s*$", block):
        findings.append(f"{identity}: privileged container")
    if re.search(r"(?m)^\s{4}network_mode:\s*['\"]?host['\"]?\s*$", block):
        findings.append(f"{identity}: host network namespace")
    if re.search(r"(?m)^\s{4}(?:pid|ipc):\s*['\"]?host['\"]?\s*$", block):
        findings.append(f"{identity}: shared host process/IPC namespace")
    if re.search(r"(?m)^\s{4}cap_add:\s*$", block):
        findings.append(f"{identity}: adds Linux capabilities")
    if re.search(r"(?m)^\s{4}devices:\s*$", block):
        findings.append(f"{identity}: host device access")

    environment = section(block, "environment")
    for key, raw_value in re.findall(
        r"(?m)^\s+([A-Za-z_][A-Za-z0-9_]*):\s*(.*?)\s*$", environment
    ):
        normalized = raw_value.strip().strip("'\"")
        if SENSITIVE_ENV_RE.search(key) and normalized not in {"", "null", "~"}:
            # Never print the value: rendered Compose output can contain real secrets.
            findings.append(f"{identity}: inline sensitive environment value for {key}")

    volumes = section(block, "volumes")
    for source in re.findall(r"(?m)^\s+source:\s*['\"]?([^'\"\s]+)", volumes):
        lowered = source.lower()
        if (
            any(
                source == prefix or source.startswith(prefix + "/")
                for prefix in SENSITIVE_HOST_PREFIXES
            )
            or any(marker in lowered for marker in ("securecommkit", "/tls", "secret", "credential"))
        ):
            findings.append(f"{identity}: sensitive host bind mount from {source}")

    ports = section(block, "ports")
    entries = re.split(r"(?m)^\s*-\s+", ports)
    for entry in entries:
        target = re.search(r"(?m)^\s*target:\s*['\"]?([0-9]+)", entry)
        if target is None:
            continue
        host_ip = re.search(r"(?m)^\s*host_ip:\s*['\"]?([^'\"\s]+)", entry)
        if host_ip is None or host_ip.group(1) in {"0.0.0.0", "::"}:
            findings.append(
                f"{identity}: wildcard host exposure for container port {target.group(1)}"
            )
    return findings


def static_findings(
    root: Path,
    rendered_sets: list[tuple[str, str]],
    source_files: list[Path],
) -> list[str]:
    findings: list[str] = []
    for path in source_files:
        text = path.read_text(encoding="utf-8")
        if re.search(
            r"(?im)^\s*image:\s*['\"]?[^#\n'\"]+:latest['\"]?(?:\s+#.*)?$",
            text,
        ):
            findings.append(f"{path}: floating latest image tag")
        if re.search(r"(?i)(?:REPLACE_ME|CHANGE_ME)", text):
            findings.append(f"{path}: unresolved release/configuration placeholder")
    for topology, text in rendered_sets:
        if re.search(r"/(?:var/run|run|[^\s:]*/\.docker/run)/docker\.sock", text):
            findings.append(f"{topology}: Docker socket mount")
        for service, block in service_blocks(text):
            identity = f"{topology}:{service}"
            findings.extend(rendered_image_findings(identity, block))
            findings.extend(rendered_exposure_findings(identity, block))
            requirements = {
                "explicit non-root user": bool(re.search(r"(?m)^\s{4}user:\s*\S+", block)),
                "read-only root": bool(re.search(r"(?m)^\s{4}read_only:\s*true\s*$", block)),
                "cap_drop ALL": "cap_drop:" in block and re.search(r"(?m)^\s*-\s*ALL\s*$", block) is not None,
                "no-new-privileges": "no-new-privileges" in block,
                "log limits": "logging:" in block and "max-size" in block,
                "resource limit": any(marker in block for marker in ("mem_limit:", "cpus:", "resources:")),
            }
            if "migrate" not in service and "init" not in service:
                requirements["healthcheck"] = bool(
                    re.search(r"(?m)^\s{4}healthcheck:\s*$", block)
                )
            for requirement, present in requirements.items():
                if not present:
                    findings.append(f"{identity}: missing {requirement}")
    for dockerfile in [
        root / "deploy/onprem/images/manager-api.Dockerfile",
        root / "deploy/onprem/images/console.Dockerfile",
    ]:
        if dockerfile.is_file() and not re.search(
            r"(?m)^USER\s+[^\s]+\s*$", dockerfile.read_text(encoding="utf-8")
        ):
            findings.append(f"{dockerfile}: final runtime has no explicit USER")
    if not any((root / "services/agent").glob("Dockerfile*")):
        findings.append(f"{root / 'services/agent'}: Agent Dockerfile not found")
    return findings


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument(
        "--strict-runtime-hardening",
        action="store_true",
        help="fail for unsafe exposure, floating/placeholders, missing Agent image, or missing non-root/read-only/capability/health/resource/log controls",
    )
    args = parser.parse_args()
    root = args.root.resolve()
    docker = shutil.which("docker")
    if docker is None:
        print("ERROR docker CLI not found; Compose rendering cannot run")
        return 1

    env = controlled_environment()

    failures: list[str] = []
    rendered = 0
    rendered_sets: list[tuple[str, str]] = []
    sets = compose_sets(root)
    for name, files in sets:
        command = compose_command(docker, name, files)
        result = subprocess.run(command, cwd=root, env=env, capture_output=True, text=True)
        if result.returncode:
            detail = (result.stderr or result.stdout).strip().replace("\n", " | ")
            failures.append(f"{name}: {detail}")
        else:
            rendered += 1
            rendered_sets.append((name, result.stdout))
            print(f"PASS compose render {name}")

    hardening = static_findings(
        root,
        rendered_sets,
        sorted({path for _, files in sets for path in files}),
    )
    if not args.strict_runtime_hardening and hardening:
        print(
            f"WARN runtime hardening baseline has {len(hardening)} finding(s); "
            "run with --strict-runtime-hardening for details"
        )
    if args.strict_runtime_hardening:
        failures.extend(hardening)
    for failure in failures:
        print(f"ERROR {failure}")
    print(
        f"Compose validation: rendered={rendered}/{len(sets)} "
        f"hardening_findings={len(hardening)} errors={len(failures)}"
    )
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
