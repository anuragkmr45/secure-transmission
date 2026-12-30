#!/usr/bin/env python3
"""Check release-version sources against the repository VERSION file."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path


CORE = r"(?:0|[1-9][0-9]*)"
PRERELEASE_IDENTIFIER = (
    r"(?:0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)"
)
PRODUCT_VERSION_PATTERN = re.compile(
    rf"^{CORE}\.{CORE}\.{CORE}(?:-{PRERELEASE_IDENTIFIER}(?:\.{PRERELEASE_IDENTIFIER})*)?$"
)
DOCKER_PRODUCT_VERSION_ERE = (
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(-((0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(\.(0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*))*))?$"
)
DEVELOPMENT_SOURCES = {"manager_default", "agent_binary"}


def first_match(path: Path, pattern: str, flags: int = 0) -> str | None:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None
    match = re.search(pattern, text, flags)
    return match.group(1) if match else None


def canonical_product_version(root: Path) -> tuple[str, str | None]:
    path = root / "VERSION"
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return "", "canonical VERSION is missing or unreadable"
    if not text.endswith("\n") or text.count("\n") != 1:
        return "", "canonical VERSION must contain exactly one line with one terminal newline"
    value = text[:-1]
    if not PRODUCT_VERSION_PATTERN.fullmatch(value):
        return "", (
            "canonical VERSION must be raw MAJOR.MINOR.PATCH with an optional prerelease; "
            "leading v, build metadata, whitespace, and malformed identifiers are forbidden"
        )
    return value, None


def without_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    cleaned: list[str] = []
    for line in text.splitlines():
        quote = ""
        escaped = False
        index = 0
        while index < len(line):
            character = line[index]
            if escaped:
                escaped = False
            elif quote:
                if character == "\\" and quote != "`":
                    escaped = True
                elif character == quote:
                    quote = ""
            elif character in {'"', "'", "`"}:
                quote = character
            elif character == "#" or line.startswith("//", index):
                line = line[:index]
                break
            index += 1
        if line.strip():
            cleaned.append(line)
    return "\n".join(cleaned)


def console_projection(
    path: Path,
    literal_pattern: str,
    shared_pattern: str,
    expected: str,
) -> str | None:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None
    text = without_comments(text)
    literal = re.search(literal_pattern, text)
    if literal:
        return literal.group(1)
    imports_shared_config = re.search(
        r'import\s+\{[^}]*\bapiConfig\b[^}]*\}\s+from\s+["\']@/lib/api/config["\']',
        text,
    )
    if imports_shared_config and re.search(shared_pattern, text):
        return expected
    return None


def dockerfile_has_exact_version_guards(text: str, version_paths: tuple[str, ...]) -> bool:
    body = without_comments(text)
    for version_path in set(version_paths):
        required = version_paths.count(version_path)
        if body.count(f"cmp -s /tmp/expected-version {version_path}") < required:
            return False
        if body.count(f"wc -l < {version_path}") < required:
            return False
        marker = f"grep -Eq '{DOCKER_PRODUCT_VERSION_ERE}' {version_path}"
        if body.count(marker) < required:
            return False
    return body.count("printf '%s\\n' \"$VERSION\" > /tmp/expected-version") >= len(
        version_paths
    )


def console_image_version(path: Path, expected: str) -> str | None:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None
    literal = re.search(r"(?m)^ARG VITE_HEXDNS_APP_VERSION=(.+)$", text)
    if literal:
        return literal.group(1)
    if (
        re.search(r"(?m)^ARG VITE_HEXDNS_APP_VERSION\s*$", text)
        and 'test "$VITE_HEXDNS_APP_VERSION" = "$VERSION"' in text
        and dockerfile_has_exact_version_guards(text, ("/app/VERSION", "/app/VERSION"))
    ):
        return expected
    return None


def console_package_version(path: Path) -> str | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None
    value = data.get("version")
    return value if isinstance(value, str) else None


def console_config_version(root: Path, expected: str) -> str | None:
    try:
        config = (root / "hexdns-console/src/lib/api/config.ts").read_text(encoding="utf-8")
        vite = (root / "hexdns-console/vite.config.ts").read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None
    config = without_comments(config)
    vite = without_comments(vite)
    if (
        re.search(r"(?m)^\s*appVersion:\s*__HEXDNS_PRODUCT_VERSION__,\s*$", config)
        and "__HEXDNS_PRODUCT_VERSION__: JSON.stringify(productVersion)" in vite
        and '"VITE_HEXDNS_APP_VERSION"' in vite
        and '"HEXDNS_PRODUCT_VERSION"' in vite
    ):
        return expected
    return first_match(
        root / "hexdns-console/src/lib/api/config.ts",
        r'appVersion:.*?\?\?\s*"([^"]+)"',
    )


def make_recipe(makefile: str, target: str) -> str:
    match = re.search(rf"(?ms)^{re.escape(target)}:\s*\n((?:\t[^\n]*(?:\n|$))+)", makefile)
    return match.group(1) if match else ""


def continued_shell_command(source: str, prefix: str) -> str:
    lines = without_comments(source).splitlines()
    for index, line in enumerate(lines):
        if not line.strip().startswith(prefix):
            continue
        command = [line]
        while command[-1].rstrip().endswith("\\") and index + len(command) < len(lines):
            command.append(lines[index + len(command)])
        return "\n".join(command)
    return ""


def shell_segments(source: str) -> list[str]:
    source = source.replace("\\\n", " ")
    segments: list[str] = []
    start = 0
    quote = ""
    escaped = False
    index = 0
    while index < len(source):
        character = source[index]
        if escaped:
            escaped = False
        elif quote:
            if character == "\\" and quote != "`":
                escaped = True
            elif character == quote:
                quote = ""
        elif character in {'"', "'", "`"}:
            quote = character
        elif character == ";" or source.startswith("&&", index) or source.startswith("||", index) or character == "|":
            segment = source[start:index].strip()
            if segment:
                segments.append(segment)
            width = 2 if source.startswith(("&&", "||"), index) else 1
            index += width
            start = index
            continue
        index += 1
    tail = source[start:].strip()
    if tail:
        segments.append(tail)
    return segments


def docker_instructions(source: str, directive: str) -> list[str]:
    lines = without_comments(source).splitlines()
    instructions: list[str] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        if not re.match(rf"^\s*{re.escape(directive)}(?:\s|$)", line, re.IGNORECASE):
            index += 1
            continue
        instruction = [line]
        while instruction[-1].rstrip().endswith("\\") and index + len(instruction) < len(lines):
            instruction.append(lines[index + len(instruction)])
        instructions.append("\n".join(instruction))
        index += len(instruction)
    return instructions


def braced_block_after(source: str, pattern: str) -> str:
    match = re.search(pattern, source)
    if not match:
        return ""
    start = source.find("{", match.end())
    if start < 0:
        return ""
    depth = 0
    quote = ""
    escaped = False
    for index in range(start, len(source)):
        character = source[index]
        if escaped:
            escaped = False
            continue
        if quote:
            if character == "\\" and quote != "`":
                escaped = True
            elif character == quote:
                quote = ""
            continue
        if character in {'"', "'", "`"}:
            quote = character
        elif character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
            if depth == 0:
                return source[start : index + 1]
    return ""


def go_function(source: str, name: str) -> str:
    match = re.search(rf"(?m)^func\s+{re.escape(name)}\s*\(", source)
    if not match:
        return ""
    start = source.find("{", match.end())
    if start < 0:
        return ""
    depth = 0
    quote = ""
    escaped = False
    for index in range(start, len(source)):
        character = source[index]
        if escaped:
            escaped = False
            continue
        if quote:
            if character == "\\" and quote != "`":
                escaped = True
            elif character == quote:
                quote = ""
            continue
        if character in {'"', "'", "`"}:
            quote = character
        elif character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
            if depth == 0:
                return source[start : index + 1]
    return ""


def bundle_command_has_version(body: str, component: str) -> bool:
    source = without_comments(body)
    legacy = re.search(
        rf'(?m)^\s*"\$DOCKER"\s+run[^\n]*-w\s+/workspace/{re.escape(component)}[^\n]*\\\s*\n'
        r'\s*go build[^\n]*-ldflags "-X main\.buildVersion=\$PRODUCT_VERSION"',
        source,
    )
    if legacy:
        return True
    output = {
        "services/manager-api": "hexdns-manager",
        "services/agent": "hexdns-agent",
    }.get(component)
    if output is None:
        return False
    function = re.search(r"(?ms)^build_binary\(\)\s*\{\n(.*?)^\}", source)
    if not function:
        return False
    body = function.group(1)
    if not (
        "go build" in body
        and '-ldflags "-X main.buildVersion=$PRODUCT_VERSION"' in body
        and '"./cmd/$output_name"' in body
    ):
        return False
    return bool(
        re.search(
            rf'(?m)^build_binary\s+"\$REPO_ROOT/{re.escape(component)}"\s+{re.escape(output)}\s*$',
            source,
        )
    )


def lab_manager_run_script(source: str) -> str:
    body = without_comments(source)
    match = re.search(
        r"(?m)^x-hexdns-manager-run-script:\s*&hexdns-manager-run-script\s*\|\s*$",
        body,
    )
    if not match:
        return ""
    lines: list[str] = []
    for line in body[match.end() :].splitlines():
        if not line.strip():
            if lines:
                break
            continue
        if not line.startswith("  "):
            break
        lines.append(line[2:])
    return "\n".join(lines)


def yaml_service_body(source: str, service: str) -> str:
    match = re.search(rf"(?m)^  {re.escape(service)}:\s*$", source)
    if not match:
        return ""
    lines: list[str] = []
    for line in source[match.end() :].splitlines():
        if line and not line.startswith(" "):
            break
        if re.match(r"^  [A-Za-z0-9_.-]+:\s*$", line):
            break
        lines.append(line)
    return "\n".join(lines)


def lab_manager_compose_has_version(source: str) -> bool:
    body = without_comments(source)
    script = lab_manager_run_script(body)
    required_script_markers = (
        "version_file=/workspace/VERSION",
        '[ ! -f "$$version_file" ]',
        '[ -L "$$version_file" ]',
        'cmp -s - "$$version_file"',
        f"grep -Eq '{DOCKER_PRODUCT_VERSION_ERE}'",
        'case "$${1:-}" in',
        "migrate) set -- migrate ;;",
        "serve) set -- ;;",
        'exec go run -trimpath -ldflags "-X main.buildVersion=$$version" '
        './cmd/hexdns-manager "$$@"',
    )
    if not script or any(marker not in script for marker in required_script_markers):
        return False
    if re.search(r"\beval\b", script):
        return False
    for service, mode in (("manager-migrate", "migrate"), ("manager-api", "serve")):
        service_body = yaml_service_body(body, service)
        if not re.search(
            rf"(?ms)^\s{{4}}command:\s*$.*?^\s{{6}}- \*hexdns-manager-run-script\s*$"
            rf".*?^\s{{6}}- hexdns-manager-versioned\s*$.*?^\s{{6}}- {mode}\s*$",
            service_body,
        ):
            return False
    return True


def agent_smoke_has_version(source: str, expected_runs: int) -> bool:
    body = without_comments(source)
    if not re.search(
        r'(?m)^if ! PRODUCT_VERSION="\$\(python3 scripts/release/product_version\.py\)"; then\s*$',
        body,
    ):
        return False
    run_lines = re.findall(
        r"(?m)^.*\bgo run\b[^\n]*\./cmd/hexdns-agent(?:\s|$)[^\n]*$", body
    )
    if len(run_lines) != expected_runs:
        return False
    return all(
        "-trimpath" in line
        and '-ldflags "-X main.buildVersion=$PRODUCT_VERSION"' in line
        for line in run_lines
    ) and not re.search(r"\beval\b", body)


def observed_versions(root: Path) -> dict[str, str | None]:
    openapi = root / "services/manager-api/openapi/openapi.yaml"
    expected, _ = canonical_product_version(root)
    return {
        "manager_default": first_match(
            root / "services/manager-api/cmd/hexdns-manager/main.go",
            r'var\s+buildVersion\s*=\s*"([^"]+)"',
        ),
        "agent_binary": first_match(
            root / "services/agent/cmd/hexdns-agent/main.go",
            r'var\s+buildVersion\s*=\s*"([^"]+)"',
        ),
        # Retain the legacy key until the historical seven-entry allowlist is
        # removed; the source is now a build-defined package projection, not a fallback.
        "console_fallback": console_config_version(root, expected),
        "console_sidebar_label": console_projection(
            root / "hexdns-console/src/components/app/SidebarNav.tsx",
            r"Airgap\s+·\s+v([0-9][0-9A-Za-z.+-]*)",
            r"Airgap\s+·\s+v\{apiConfig\.appVersion\}",
            expected,
        ),
        "console_login_offline_label": console_projection(
            root / "hexdns-console/src/routes/login.tsx",
            r"v([0-9][0-9A-Za-z.+-]*)\s+·\s+offline channel",
            r"v\{apiConfig\.appVersion\}\s+·\s+offline channel",
            expected,
        ),
        "console_login_footer_label": console_projection(
            root / "hexdns-console/src/routes/login.tsx",
            r'font-mono[^>]*>\s*v([0-9][0-9A-Za-z.+-]*)\s*</span>',
            r'font-mono[^>]*>\s*v\{apiConfig\.appVersion\}\s*</span>',
            expected,
        ),
        "console_env_example": first_match(
            root / "hexdns-console/.env.example",
            r"^VITE_HEXDNS_APP_VERSION=(.+)$",
            re.MULTILINE,
        ),
        "console_image_arg": console_image_version(
            root / "deploy/onprem/images/console.Dockerfile", expected
        ),
        "console_package": console_package_version(root / "hexdns-console/package.json"),
        "openapi_info": first_match(openapi, r"(?m)^  version:\s*([^\s]+)\s*$"),
        "openapi_contract": first_match(
            openapi,
            r"(?ms)^x-hexdns-contract:.*?^  version:\s*([^\s]+)\s*$",
        ),
        "make_rc_fallback": (
            expected
            if "$(RC_VERSION)" not in (root / "Makefile").read_text(encoding="utf-8")
            and 'version="$$(python3 scripts/release/product_version.py)"' in (
                root / "Makefile"
            ).read_text(encoding="utf-8")
            else first_match(root / "Makefile", r"RC_VERSION \?=.*?echo\s+([^\s)]+)")
        ),
    }


def source_contract_errors(root: Path) -> list[str]:
    expected, version_error = canonical_product_version(root)
    if version_error:
        return [version_error]
    errors: list[str] = []

    def read(relative: str) -> str:
        try:
            return (root / relative).read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            errors.append(f"missing or unreadable version source {relative}")
            return ""

    manager_main = read("services/manager-api/cmd/hexdns-manager/main.go")
    manager_config = read("services/manager-api/internal/config/config.go")
    agent_main = read("services/agent/cmd/hexdns-agent/main.go")
    diagnostics = read("services/agent/internal/diagnostics/diagnostics.go")
    console_config = read("hexdns-console/src/lib/api/config.ts")
    vite_config = read("hexdns-console/vite.config.ts")
    topbar = read("hexdns-console/src/components/app/TopBar.tsx")
    makefile = read("Makefile")
    manager_image = read("deploy/onprem/images/manager-api.Dockerfile")
    console_image = read("deploy/onprem/images/console.Dockerfile")
    image_builder = read("deploy/onprem/scripts/build-dev-images.sh")
    offline = read("scripts/airgap/create-offline-bundle.sh")
    dev_offline = read("scripts/airgap/create-dev-offline-bundle.sh")
    rc_bundle = read("scripts/release/create-rc-bundle.sh")
    rc_validate = read("scripts/release/rc-validate.sh")
    configure_onprem = read("deploy/onprem/scripts/configure-single-host-dev.sh")
    reset_onprem = read("deploy/onprem/scripts/reset-single-host-dev.sh")
    lab_compose = read("deploy/lab/docker-compose.yml")
    private_lab_compose = read("deploy/lab/docker-compose.private.yml")
    agent_smoke = read("scripts/dev/lab-agent-smoke.sh")
    secure_agent_smoke = read("scripts/dev/lab-agent-secure-smoke.sh")
    service_health_smoke = read("scripts/dev/lab-service-health-smoke.sh")
    log_redaction_smoke = read("scripts/dev/log-redaction-smoke.sh")
    dockerignore = read(".dockerignore")
    frontend_quality_wrapper = read("scripts/quality/frontend-docker.sh")
    frontend_quality_image = read("hexdns-console/Dockerfile.quality")

    manager_code = without_comments(manager_main)
    agent_code = without_comments(agent_main)
    console_code = without_comments(console_config)
    vite_code = without_comments(vite_config)
    topbar_code = without_comments(topbar)
    manager_image_code = without_comments(manager_image)
    console_image_code = without_comments(console_image)
    image_builder_code = without_comments(image_builder)

    if 'var buildVersion = "development"' not in manager_code:
        errors.append("Manager lacks an explicit development build identity")
    if "config.Load(buildVersion)" not in manager_code:
        errors.append("Manager does not pass its embedded identity into configuration")
    manager_entrypoint = go_function(manager_code, "main")
    if "api.NewServer(api.ServerConfig{" not in manager_entrypoint or not re.search(
        r"(?m)^\s*Version:\s+cfg\.Version,\s*$", manager_entrypoint
    ):
        errors.append("Manager does not propagate validated configuration identity into the API server")
    if "resolveProductVersion" not in manager_config or "defaultVersionFromFile" in manager_config:
        errors.append("Manager runtime version resolution is not embedded/conflict based")
    if 'var buildVersion = "development"' not in agent_code:
        errors.append("Agent lacks an explicit development build identity")
    if "Snapshot(cfg, st, buildVersion)" not in agent_code or '"agentVersion"' not in diagnostics:
        errors.append("Agent diagnostics does not use the validated embedded identity")
    enrollment_function = go_function(agent_code, "newEnrollmentRequest")
    if "return enrollment.Request{" not in enrollment_function or not re.search(
        r"(?m)^\s*AgentVersion:\s*buildVersion,\s*$", enrollment_function
    ):
        errors.append("Agent enrollment does not use the validated embedded identity")
    if "newEnrollmentRequest(cfg, token, csrPEM)" not in go_function(agent_code, "cmdEnroll"):
        errors.append("Agent enrollment command bypasses its versioned protocol payload")
    heartbeat_function = go_function(agent_code, "newHeartbeat")
    if "return enrollment.Heartbeat{" not in heartbeat_function or not re.search(
        r"(?m)^\s*AgentVersion:\s*buildVersion,\s*$", heartbeat_function
    ):
        errors.append("Agent heartbeat does not use the validated embedded identity")
    if "newHeartbeat(cfg, st," not in go_function(agent_code, "sendHeartbeat"):
        errors.append("Agent heartbeat command bypasses its versioned protocol payload")
    if topbar_code.count("apiConfig.appVersion") < 2:
        errors.append("console TopBar does not use the shared version for both projections")
    if not re.search(r"(?m)^\s*appVersion:\s*__HEXDNS_PRODUCT_VERSION__,\s*$", console_code):
        errors.append("console runtime configuration does not use the build-defined product identity")
    vite_root = braced_block_after(vite_code, r"export\s+default\s+defineConfig\s*\(")
    vite_options = braced_block_after(vite_root, r"(?m)^\s*vite:\s*")
    vite_defines = braced_block_after(vite_options, r"(?m)^\s*define:\s*")
    if not re.search(
        r"(?m)^\s*__HEXDNS_PRODUCT_VERSION__:\s*JSON\.stringify\(productVersion\),\s*$",
        vite_defines,
    ):
        errors.append("console Vite define block does not project the validated package identity")
    for marker in (
        '"HEXDNS_PRODUCT_VERSION"',
        '"VITE_HEXDNS_APP_VERSION"',
        'requireProductVersion("package.json version", packageMetadata.version)',
    ):
        if marker not in vite_code:
            errors.append(f"console build configuration lacks fail-closed version wiring: {marker}")

    if "$(RC_VERSION)" in makefile:
        errors.append("Make interpolates caller-controlled RC_VERSION into recipe text")
    unexported = set(
        token
        for match in re.finditer(r"(?m)^unexport\s+(.+)$", makefile)
        for token in match.group(1).split()
    )
    for variable in (
        "RC_VERSION",
        "HEXDNS_PRODUCT_VERSION",
        "HEXDNS_RC_VERSION",
        "VITE_HEXDNS_APP_VERSION",
        "OFFLINE_BUNDLE_DIR",
        "RC_BUNDLE_DIR",
        "BUNDLE_DIR",
        "BUNDLE_ROOT",
        "WORK_DIR",
        "WORK_ROOT",
        "RC_BUNDLE_ROOT",
    ):
        if variable not in unexported:
            errors.append(f"Make does not block command-line function expansion for {variable}")
    if re.search(r"(?m)^(?:OFFLINE_BUNDLE_DIR|RC_BUNDLE_DIR)\s*[?:+]?=", makefile):
        errors.append("Make retains caller-overridable bundle path variables")
    for target in ("build-manager", "build-agent", "run-manager", "run-agent"):
        recipe = without_comments(make_recipe(makefile, target))
        recipe_segments = shell_segments(recipe)
        if not any(
            re.fullmatch(
                r'version="\$\$\(python3 scripts/release/product_version\.py\)"',
                segment,
            )
            for segment in recipe_segments
        ):
            errors.append(f"Make {target} does not capture canonical VERSION inside its shell")
        action = "go build" if target.startswith("build-") else "go run"
        launcher = "$(GO_DOCKER)" if target.startswith("build-") else "$(DOCKER)"
        if not any(
            launcher in segment
            and action in segment
            and '-ldflags "-X main.buildVersion=$$version"' in segment
            for segment in recipe_segments
        ):
            errors.append(f"Make {target} does not inject its captured canonical identity")
    if not re.search(r"(?m)^frontend-build:\s+frontend-quality-build\s*$", makefile):
        errors.append("Make frontend-build does not route through the Docker quality build")
    if "PRODUCT_VERSION=$(python3 scripts/release/product_version.py)" not in frontend_quality_wrapper:
        errors.append("frontend quality wrapper does not capture canonical VERSION")
    for variable in ("HEXDNS_PRODUCT_VERSION", "VITE_HEXDNS_APP_VERSION"):
        if f'--env "{variable}=$PRODUCT_VERSION"' not in frontend_quality_wrapper:
            errors.append(f"frontend quality wrapper does not pass canonical {variable}")
    if "org.opencontainers.image.version=$VERSION" not in frontend_quality_image:
        errors.append("frontend quality image does not label canonical VERSION")
    if "$(RC_BUNDLE_DIR)" in make_recipe(makefile, "rc-bundle"):
        errors.append("Make rc-bundle interpolates caller-controlled output paths into shell text")
    for pattern, label in (
        (r"(?m)^\s*ENV\s+HEXDNS_MANAGER_VERSION=\$VERSION\s*$", "runtime environment"),
        (r"(?m)^\s*LABEL\s+org\.opencontainers\.image\.version=\$VERSION\s*$", "OCI label"),
    ):
        if not re.search(pattern, manager_image_code):
            errors.append(f"Manager image lacks required version {label}")
    manager_build_segments = [
        segment
        for instruction in docker_instructions(manager_image_code, "RUN")
        for segment in shell_segments(instruction)
    ]
    if not any(
        "go build" in segment
        and '-ldflags "-X main.buildVersion=$VERSION"' in segment
        for segment in manager_build_segments
    ):
        errors.append("Manager image build command does not inject image VERSION")
    if len(re.findall(r"(?m)^\s*ARG\s+VERSION\s*$", manager_image_code)) < 2:
        errors.append("Manager image does not propagate VERSION across both stages")
    if not dockerfile_has_exact_version_guards(manager_image, ("/src/VERSION", "/app/VERSION")):
        errors.append("Manager image does not validate exact canonical VERSION bytes and grammar")

    for pattern, label in (
        (r"(?m)^\s*ARG\s+VITE_HEXDNS_APP_VERSION\s*$", "Vite input"),
        (r"(?m)^\s*LABEL\s+org\.opencontainers\.image\.version=\$VERSION\s*$", "OCI label"),
    ):
        if not re.search(pattern, console_image_code):
            errors.append(f"console image lacks required version {label}")
    if "ENV HEXDNS_PRODUCT_VERSION=$VERSION" not in console_image_code:
        errors.append("console image does not bind Vite package validation to image VERSION")
    if len(re.findall(r"(?m)^\s*ARG\s+VERSION\s*$", console_image_code)) < 2:
        errors.append("console image does not propagate VERSION across both stages")
    if not dockerfile_has_exact_version_guards(console_image, ("/app/VERSION", "/app/VERSION")):
        errors.append("console image does not validate exact canonical VERSION bytes and grammar")
    console_build_instruction = next(
        (
            instruction
            for instruction in docker_instructions(console_image_code, "RUN")
            if "bun run build" in instruction
        ),
        "",
    )
    build_position = console_build_instruction.find("bun run build")
    guard_position = console_build_instruction.find('test "$VITE_HEXDNS_APP_VERSION" = "$VERSION"')
    if build_position < 0 or guard_position < 0 or guard_position > build_position:
        errors.append("console version equality guard must run before the Vite build")

    if not re.search(
        r'(?m)^version=\$\(python3 "\$repo_dir/scripts/release/product_version\.py"\)\s*$',
        image_builder_code,
    ):
        errors.append("supported image builder does not read canonical VERSION")
    for image, prefix in (
        ("Manager", 'build_if_missing "$manager_image"'),
        ("console", 'build_if_missing "$console_image"'),
    ):
        command = continued_shell_command(image_builder_code, prefix)
        if '--build-arg VERSION="$version"' not in command:
            errors.append(f"supported image builder does not pass VERSION to the {image} image")
        if image == "console" and '--build-arg VITE_HEXDNS_APP_VERSION="$version"' not in command:
            errors.append("supported image builder does not pass canonical VITE version to the console image")
    if "0.22.0-rc3" in image_builder_code:
        errors.append("supported image builder retains a hard-coded release fallback")

    for name, body in (
        ("base lab Manager Compose", lab_compose),
        ("private lab Manager Compose", private_lab_compose),
    ):
        if not lab_manager_compose_has_version(body):
            errors.append(
                f"{name} does not fail closed and inject exact canonical VERSION into every Manager run"
            )
    for name, body, expected_runs in (
        ("lab Agent smoke", agent_smoke, 1),
        ("secure lab Agent smoke", secure_agent_smoke, 1),
        ("service-health lab Agent smoke", service_health_smoke, 1),
        ("log-redaction Agent smoke", log_redaction_smoke, 2),
    ):
        if not agent_smoke_has_version(body, expected_runs):
            errors.append(
                f"{name} does not validate and inject exact canonical VERSION into every Agent run"
            )

    for name, body in (
        ("offline bundle", offline),
        ("development offline bundle", dev_offline),
    ):
        if not re.search(
            r"(?m)^PRODUCT_VERSION=\$\(python3 scripts/release/product_version\.py\)\s*$",
            without_comments(body),
        ):
            errors.append(f"{name} does not read canonical VERSION")
        for component in ("services/manager-api", "services/agent"):
            if not bundle_command_has_version(body, component):
                errors.append(f"{name} does not inject binary identity for {component}")
    for name, body, assignment in (
        ("RC bundle", rc_bundle, "VERSION"),
        ("RC validator", rc_validate, "SOURCE_VERSION"),
    ):
        clean_body = without_comments(body)
        if not re.search(
            rf"(?m)^{assignment}=\$\(python3 scripts/release/product_version\.py\)\s*$",
            clean_body,
        ):
            errors.append(f"{name} does not use validated canonical VERSION")
        if "tr -d '[:space:]'" in clean_body:
            errors.append(f"{name} normalizes malformed VERSION input")

    for name, body in (
        ("on-prem configurator", configure_onprem),
        ("on-prem reset", reset_onprem),
    ):
        if not re.search(
            r'(?m)^\s*version=\$\(python3 "\$repo_dir/scripts/release/product_version\.py"\)\s*$',
            without_comments(body),
        ):
            errors.append(f"{name} bypasses canonical VERSION validation")
        if re.search(r"cat\s+[^\n]*VERSION|0\.22\.0-rc3", without_comments(body)):
            errors.append(f"{name} retains a competing VERSION source or fallback")
    if not re.search(
        r'(?ms)if \[ "\$remove_images" = true \]; then\s+.*?python3 "\$repo_dir/scripts/release/product_version\.py".*?\nfi[ \t]*\n"\$script_dir/stop-all\.sh"',
        without_comments(reset_onprem),
    ):
        errors.append("on-prem reset does not validate optional image identity before destructive cleanup")

    dockerignore_lines = {
        line.strip() for line in dockerignore.splitlines() if line.strip() and not line.lstrip().startswith("#")
    }
    for marker in ("**/.env", "**/.env.*", "deploy/onprem/.local"):
        if marker not in dockerignore_lines:
            errors.append(f"Docker build context does not exclude sensitive local input: {marker}")

    observed = observed_versions(root)
    for source, value in observed.items():
        target = "development" if source in DEVELOPMENT_SOURCES else expected
        if value != target:
            errors.append(f"{source} does not match its required source contract")
    return errors


def load_allowlist(path: Path | None, root: Path) -> tuple[dict[str, str], list[str]]:
    if path is None:
        return {}, []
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
        "VERSION",
        "Makefile",
        "scripts/release/product_version.py",
        "scripts/release/create-rc-bundle.sh",
        "scripts/release/rc-validate.sh",
        "scripts/airgap/create-offline-bundle.sh",
        "scripts/airgap/create-dev-offline-bundle.sh",
        "scripts/airgap/resolve-output-path.py",
        "services/manager-api/internal/config/config.go",
        "services/manager-api/cmd/hexdns-manager/main.go",
        "services/agent/cmd/hexdns-agent/main.go",
        "services/agent/internal/diagnostics/diagnostics.go",
        "hexdns-console/src/lib/api/config.ts",
        "hexdns-console/src/vite-env.d.ts",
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
        ".dockerignore",
        "services/manager-api/openapi/openapi.yaml",
    ]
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
                    f"version input changed without reviewed worktree hash: {input_path}"
                )
    if data.get("removal_gate") != "HDNS-SPRINT-01":
        errors.append("known-deviation removal_gate must be HDNS-SPRINT-01")
    return (
        {str(k): str(v) for k, v in data.get("version_mismatches", {}).items()},
        errors,
    )


def manager_image_has_version_source(path: Path) -> bool:
    text = path.read_text(encoding="utf-8")
    stages = list(re.finditer(r"(?mi)^\s*FROM\s+[^\n]+$", text))
    final_stage = text[stages[-1].start() :] if stages else text
    runtime_arg = re.search(r"(?mi)^\s*ARG\s+VERSION(?:\s*=.*)?$", final_stage)
    runtime_env = re.search(
        r"(?mi)^\s*ENV\s+HEXDNS_MANAGER_VERSION(?:=|\s+)(?:\$\{VERSION\}|\$VERSION)\s*$",
        final_stage,
    )
    return bool(runtime_arg and runtime_env)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--allow-known", type=Path)
    args = parser.parse_args()
    root = args.root.resolve()
    expected, version_error = canonical_product_version(root)
    observed = observed_versions(root)
    allowed, errors = load_allowlist(args.allow_known, root)
    if version_error:
        errors.append(version_error)
    known = 0

    for source, value in observed.items():
        target = "development" if source in DEVELOPMENT_SOURCES else expected
        if value == target:
            print(f"PASS {source}={value}")
            if source in allowed:
                errors.append(f"obsolete version allowlist entry for {source}")
            continue
        if allowed.get(source) == value:
            known += 1
            print(f"KNOWN {source}={value!r}; expected {target!r}")
        else:
            errors.append(f"{source}={value!r}; expected {target!r}")

    manager_image = root / "deploy/onprem/images/manager-api.Dockerfile"
    packaging_key = "manager_image_version_source"
    if manager_image_has_version_source(manager_image):
        print("PASS production Manager image has an explicit version source")
        if packaging_key in allowed:
            errors.append(f"obsolete version allowlist entry for {packaging_key}")
    elif allowed.get(packaging_key) == "missing":
        known += 1
        print("KNOWN production Manager image has no explicit version source")
    else:
        errors.append("production Manager image has no explicit version source")

    errors.extend(source_contract_errors(root))

    unknown_allowed = set(allowed) - set(observed) - {packaging_key}
    errors.extend(f"unknown version allowlist key {key}" for key in sorted(unknown_allowed))
    for error in errors:
        print(f"ERROR {error}")
    print(
        f"version consistency: expected={expected} sources={len(observed) + 1} "
        f"known={known} errors={len(errors)}"
    )
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
