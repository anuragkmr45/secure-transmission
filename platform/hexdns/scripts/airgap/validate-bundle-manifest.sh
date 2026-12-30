#!/usr/bin/env bash
set -euo pipefail

manifest="${1:-}"
if [ -z "$manifest" ]; then
  printf 'usage: %s <manifest.json>\n' "$0" >&2
  exit 2
fi
if [ ! -f "$manifest" ]; then
  printf 'validate-bundle-manifest: missing manifest: %s\n' "$manifest" >&2
  exit 1
fi

python3 - "$manifest" <<'PY'
import datetime as dt
import hashlib
import json
import posixpath
import re
import stat
import sys
from pathlib import Path

PRODUCT_VERSION_RE = re.compile(
    r"^(0|[1-9][0-9]*)\."
    r"(0|[1-9][0-9]*)\."
    r"(0|[1-9][0-9]*)"
    r"(?:-((?:0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9A-Za-z-][0-9A-Za-z-]*))*))?$"
)


class DuplicateJSONKey(ValueError):
    pass


def json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateJSONKey("duplicate JSON key")
        result[key] = value
    return result


def valid_repository_name(name):
    if (
        not isinstance(name, str)
        or not name
        or name == "sha256"
        or name.startswith("/")
        or name.endswith("/")
        or "//" in name
    ):
        return False
    components = name.split("/")
    ordinary = re.compile(r"[a-z0-9]+(?:[._-][a-z0-9]+)*")
    first = components[0]
    if ":" in first:
        host, separator, port = first.rpartition(":")
        if (
            not separator
            or not port.isdigit()
            or re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", host) is None
        ):
            return False
        components = components[1:]
    return bool(components) and all(ordinary.fullmatch(component) for component in components)


def image_reference_matches(reference, expected_tag):
    if (
        not isinstance(reference, str)
        or not reference
        or len(reference) > 255
        or "@" in reference
        or any(character.isspace() or ord(character) < 32 for character in reference)
    ):
        return False
    name, separator, tag = reference.rpartition(":")
    return (
        bool(separator)
        and valid_repository_name(name)
        and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", tag) is not None
        and tag == expected_tag
    )


def valid_builder_reference(reference):
    if not isinstance(reference, str) or not reference:
        return False
    if "@" in reference:
        name, separator, digest = reference.rpartition("@")
        return (
            bool(separator)
            and valid_repository_name(name)
            and re.fullmatch(r"sha256:[0-9a-f]{64}", digest) is not None
        )
    if (
        len(reference) > 255
        or any(character.isspace() or ord(character) < 32 for character in reference)
    ):
        return False
    name, separator, tag = reference.rpartition(":")
    return (
        bool(separator)
        and valid_repository_name(name)
        and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", tag) is not None
        and tag != "latest"
    )


def valid_manifest_text(value):
    return (
        isinstance(value, str)
        and bool(value)
        and all(ord(character) >= 32 for character in value)
    )


def valid_unique_text_list(values, *, allow_empty=False):
    return (
        isinstance(values, list)
        and (allow_empty or bool(values))
        and all(valid_manifest_text(value) for value in values)
        and len(values) == len(set(values))
    )


def valid_utc_timestamp(value):
    if not isinstance(value, str) or not value.endswith("Z"):
        return False
    try:
        parsed = dt.datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        return False
    return parsed.utcoffset() == dt.timedelta(0)


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def bundle_files(root):
    files = set()
    for path in root.rglob("*"):
        if path.is_symlink():
            files.add(path.relative_to(root).as_posix())
            continue
        if path.is_dir():
            continue
        files.add(path.relative_to(root).as_posix())
    return files


def bundle_directories_are_owner_controlled(root):
    try:
        for path in root.rglob("*"):
            if path.is_symlink():
                continue
            if path.is_dir() and stat.S_IMODE(path.stat().st_mode) & 0o022:
                return False
    except OSError:
        return False
    return True


def parse_checksums(body):
    if not body.endswith("\n"):
        return None
    checksums = {}
    for line in body.splitlines():
        parts = line.split("  ", 1)
        if len(parts) != 2 or re.fullmatch(r"[0-9a-f]{64}", parts[0]) is None:
            return None
        path = parts[1]
        if (
            not path
            or path in checksums
            or "\\" in path
            or path.startswith("/")
            or posixpath.normpath(path) != path
            or path in {".", ".."}
            or path.startswith("../")
        ):
            return None
        checksums[path] = parts[0]
    return checksums


manifest_path = sys.argv[1]
manifest_input = Path(manifest_path)
try:
    manifest_parent = manifest_input.parent
    if (
        manifest_input.is_symlink()
        or manifest_parent.is_symlink()
        or not manifest_input.is_file()
        or manifest_input.stat().st_nlink != 1
        or stat.S_IMODE(manifest_input.stat().st_mode) & 0o022
    ):
        raise OSError
except OSError:
    print("validate-bundle-manifest: manifest control metadata is invalid", file=sys.stderr)
    sys.exit(1)
manifest_file = manifest_input.resolve()
bundle_root = manifest_file.parent
try:
    if stat.S_IMODE(bundle_root.stat().st_mode) & 0o022:
        raise OSError
except OSError:
    print("validate-bundle-manifest: manifest control metadata is invalid", file=sys.stderr)
    sys.exit(1)
if not bundle_directories_are_owner_controlled(bundle_root):
    print("validate-bundle-manifest: bundle inventory metadata is invalid", file=sys.stderr)
    sys.exit(1)
try:
    with open(manifest_file, "r", encoding="utf-8") as handle:
        manifest = json.load(handle, object_pairs_hook=json_object)
except (OSError, UnicodeError, json.JSONDecodeError, DuplicateJSONKey, TypeError):
    print("validate-bundle-manifest: manifest JSON is invalid", file=sys.stderr)
    sys.exit(1)

required = {
    "schemaVersion", "product", "productVersion", "bundleVersion", "builtAt",
    "git", "buildHost", "supportedInstallModes", "requiredRuntimeTools",
    "requiredPorts", "minimumResources", "components", "artifacts",
    "buildInputs", "releaseImages", "antiRollback", "advisoryIngestion",
    "signature", "warnings",
}
missing = [key for key in required if key not in manifest]
if missing:
    print(f"validate-bundle-manifest: missing required keys: {', '.join(missing)}", file=sys.stderr)
    sys.exit(1)
git = manifest.get("git")
if (
    set(manifest) != required
    or manifest.get("product") != "HexDNS Airgap"
    or not isinstance(manifest.get("productVersion"), str)
    or PRODUCT_VERSION_RE.fullmatch(manifest["productVersion"]) is None
    or manifest.get("bundleVersion") != manifest.get("productVersion")
    or not valid_utc_timestamp(manifest.get("builtAt"))
    or not isinstance(git, dict)
    or set(git) != {"commit", "dirty"}
    or not isinstance(git.get("commit"), str)
    or re.fullmatch(r"[0-9a-f]{7,40}", git["commit"]) is None
    or not isinstance(git.get("dirty"), bool)
):
    print("validate-bundle-manifest: identity metadata is invalid", file=sys.stderr)
    sys.exit(1)

if manifest["schemaVersion"] != "hexdns.airgap.bundle/v1":
    print("validate-bundle-manifest: unsupported schemaVersion", file=sys.stderr)
    sys.exit(1)

version_file = bundle_root / "VERSION"
try:
    version_body = version_file.read_text(encoding="ascii")
except (OSError, UnicodeDecodeError):
    print("validate-bundle-manifest: version metadata is invalid", file=sys.stderr)
    sys.exit(1)
if (
    version_file.is_symlink()
    or not version_file.is_file()
    or version_body != f"{manifest['productVersion']}\n"
):
    print("validate-bundle-manifest: version metadata is invalid", file=sys.stderr)
    sys.exit(1)

build_host = manifest.get("buildHost")
required_ports = manifest.get("requiredPorts")
minimum_resources = manifest.get("minimumResources")
if (
    not isinstance(build_host, dict)
    or set(build_host) != {"os", "arch", "python"}
    or any(not valid_manifest_text(build_host.get(key)) for key in ("os", "arch", "python"))
    or not valid_unique_text_list(manifest.get("supportedInstallModes"))
    or not valid_unique_text_list(manifest.get("requiredRuntimeTools"))
    or not valid_unique_text_list(manifest.get("components"))
    or not valid_unique_text_list(manifest.get("warnings"), allow_empty=True)
    or not isinstance(required_ports, list)
    or not required_ports
    or any(not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535 for port in required_ports)
    or len(required_ports) != len(set(required_ports))
    or not isinstance(minimum_resources, dict)
    or set(minimum_resources) != {"cpuCores", "memoryMiB", "diskGiB"}
    or any(
        not isinstance(minimum_resources[key], int)
        or isinstance(minimum_resources[key], bool)
        or minimum_resources[key] <= 0
        for key in minimum_resources
    )
):
    print("validate-bundle-manifest: runtime metadata is invalid", file=sys.stderr)
    sys.exit(1)

if not isinstance(manifest.get("artifacts"), list) or not manifest["artifacts"]:
    print("validate-bundle-manifest: artifacts must be a non-empty list", file=sys.stderr)
    sys.exit(1)

artifact_paths = set()
artifact_metadata = {}
for artifact in manifest["artifacts"]:
    if not isinstance(artifact, dict) or set(artifact) != {"path", "component", "sizeBytes", "sha256", "mode"}:
        print("validate-bundle-manifest: artifact metadata is invalid", file=sys.stderr)
        sys.exit(1)
    path_value = artifact.get("path")
    if (
        not isinstance(path_value, str)
        or not path_value
        or path_value != path_value.strip()
        or path_value.startswith("/")
        or "\\" in path_value
        or "\x00" in path_value
        or posixpath.normpath(path_value) != path_value
        or path_value in {".", ".."}
        or path_value.startswith("../")
    ):
        print("validate-bundle-manifest: artifact metadata is invalid", file=sys.stderr)
        sys.exit(1)
    if path_value in artifact_paths:
        print("validate-bundle-manifest: artifact metadata is invalid", file=sys.stderr)
        sys.exit(1)
    artifact_paths.add(path_value)
    artifact_metadata[path_value] = artifact
    expected_component = "metadata" if path_value == "checksums.sha256" else path_value.split("/", 1)[0]
    if artifact.get("component") != expected_component:
        print("validate-bundle-manifest: artifact metadata is invalid", file=sys.stderr)
        sys.exit(1)
    if not isinstance(artifact.get("sizeBytes"), int) or isinstance(artifact.get("sizeBytes"), bool) or artifact["sizeBytes"] < 0:
        print("validate-bundle-manifest: artifact metadata is invalid", file=sys.stderr)
        sys.exit(1)
    if not isinstance(artifact.get("sha256"), str) or re.fullmatch(r"[0-9a-f]{64}", artifact["sha256"]) is None:
        print("validate-bundle-manifest: artifact metadata is invalid", file=sys.stderr)
        sys.exit(1)
    if not isinstance(artifact.get("mode"), str) or re.fullmatch(r"0o[0-7]{3}", artifact["mode"]) is None:
        print("validate-bundle-manifest: artifact metadata is invalid", file=sys.stderr)
        sys.exit(1)

build_inputs = manifest.get("buildInputs")
if (
    not isinstance(build_inputs, dict)
    or set(build_inputs) != {"goImageReference", "goImageId", "goImagePlatform"}
    or not valid_builder_reference(build_inputs.get("goImageReference"))
    or not isinstance(build_inputs.get("goImageId"), str)
    or re.fullmatch(r"sha256:[0-9a-f]{64}", build_inputs["goImageId"]) is None
    or not isinstance(build_inputs.get("goImagePlatform"), str)
    or re.fullmatch(r"linux/[a-z0-9][a-z0-9_.-]*", build_inputs["goImagePlatform"]) is None
):
    print("validate-bundle-manifest: buildInputs metadata is invalid", file=sys.stderr)
    sys.exit(1)

release_images = manifest.get("releaseImages")
if not isinstance(release_images, dict) or set(release_images) != {"manager", "console"}:
    print("validate-bundle-manifest: releaseImages must name manager and console", file=sys.stderr)
    sys.exit(1)
for component in ("manager", "console"):
    if not image_reference_matches(release_images[component], manifest.get("productVersion")):
        print("validate-bundle-manifest: releaseImages metadata is invalid", file=sys.stderr)
        sys.exit(1)

signature = manifest.get("signature")
signature_file = bundle_root / "manifest.sig"
try:
    if signature_file.is_symlink() or not signature_file.is_file() or stat.S_IMODE(signature_file.stat().st_mode) & 0o022:
        raise OSError
    if signature_file.stat().st_nlink != 1:
        raise OSError
except OSError:
    print("validate-bundle-manifest: signature metadata is invalid", file=sys.stderr)
    sys.exit(1)
if (
    not isinstance(signature, dict)
    or set(signature) != {
        "enabled",
        "algorithm",
        "keyId",
        "signatureFile",
        "publicKeyRequired",
    }
    or not isinstance(signature.get("enabled"), bool)
    or signature.get("signatureFile") != "manifest.sig"
):
    print("validate-bundle-manifest: signature metadata is invalid", file=sys.stderr)
    sys.exit(1)
if signature["enabled"]:
    if (
        signature.get("algorithm") != "Ed25519"
        or signature.get("publicKeyRequired") is not True
        or not isinstance(signature.get("keyId"), str)
        or re.fullmatch(r"[0-9a-f]{16}", signature["keyId"]) is None
        or signature_file.stat().st_size == 0
    ):
        print("validate-bundle-manifest: signature metadata is invalid", file=sys.stderr)
        sys.exit(1)
elif (
    signature.get("algorithm") != "none"
    or signature.get("publicKeyRequired") is not False
    or signature.get("keyId") != ""
    or signature_file.read_bytes() != b"SIGNING_DISABLED\n"
):
    print("validate-bundle-manifest: signature metadata is invalid", file=sys.stderr)
    sys.exit(1)

anti_rollback = manifest.get("antiRollback")
if (
    not isinstance(anti_rollback, dict)
    or anti_rollback.get("enabled") is not True
    or anti_rollback.get("policyVersion") != 1
    or anti_rollback.get("minimumAcceptedBundleVersion") != manifest.get("bundleVersion")
    or anti_rollback.get("sourceCommit") != manifest.get("git", {}).get("commit")
    or anti_rollback.get("rejectOlderBundleVersion") is not True
    or anti_rollback.get("rejectUnknownInstalledVersion") is not True
):
    print("validate-bundle-manifest: antiRollback metadata is invalid", file=sys.stderr)
    sys.exit(1)

advisory_ingestion = manifest.get("advisoryIngestion")
if (
    not isinstance(advisory_ingestion, dict)
    or advisory_ingestion.get("enabled") is not True
    or advisory_ingestion.get("policyVersion") != 1
    or advisory_ingestion.get("advisoryFile") != "security/advisories.json"
    or advisory_ingestion.get("offlineOnly") is not True
    or advisory_ingestion.get("networkFetchAllowed") is not False
    or advisory_ingestion.get("failClosedOnInvalidAdvisory") is not True
    or advisory_ingestion.get("humanTriageRequiredForAffected") is not True
):
    print("validate-bundle-manifest: advisoryIngestion metadata is invalid", file=sys.stderr)
    sys.exit(1)

if advisory_ingestion["advisoryFile"] not in artifact_paths:
    print("validate-bundle-manifest: advisory manifest artifact is missing", file=sys.stderr)
    sys.exit(1)

required_release_artifacts = {
    "VERSION",
    "bin/hexdns-manager",
    "bin/hexdns-agent",
    "images/images.txt",
    "checksums.sha256",
}
missing_release = sorted(required_release_artifacts - artifact_paths)
if missing_release:
    print("validate-bundle-manifest: bundle inventory metadata is invalid", file=sys.stderr)
    sys.exit(1)

required_compliance_artifacts = {
    "licenses/LICENSES_SUMMARY.md",
    "licenses/OSS_NOTICES.md",
    "packages/README.md",
    "packages/package-list.rpm.txt",
    "packages/package-list.deb.txt",
    "sbom/sbom-placeholder.json",
    "scripts/verify-packages.sh",
    "security/vulnerability-report-placeholder.json",
}
missing_compliance = sorted(required_compliance_artifacts - artifact_paths)
if missing_compliance:
    print(
        "validate-bundle-manifest: compliance artifact is missing: "
        + ", ".join(missing_compliance),
        file=sys.stderr,
    )
    sys.exit(1)

actual_files = bundle_files(bundle_root)
expected_bundle_files = artifact_paths | {"manifest.json", "manifest.sha256", "manifest.sig"}
if actual_files != expected_bundle_files:
    print("validate-bundle-manifest: bundle inventory metadata is invalid", file=sys.stderr)
    sys.exit(1)
for relative, artifact in artifact_metadata.items():
    artifact_file = bundle_root / relative
    if artifact_file.is_symlink() or not artifact_file.is_file():
        print("validate-bundle-manifest: bundle inventory metadata is invalid", file=sys.stderr)
        sys.exit(1)
    artifact_stat = artifact_file.stat()
    if (
        artifact["sizeBytes"] != artifact_stat.st_size
        or artifact["sha256"] != sha256_file(artifact_file)
        or artifact["mode"] != oct(stat.S_IMODE(artifact_stat.st_mode))
        or artifact_stat.st_nlink != 1
        or stat.S_IMODE(artifact_stat.st_mode) & 0o022
    ):
        print("validate-bundle-manifest: bundle inventory metadata is invalid", file=sys.stderr)
        sys.exit(1)
for relative in ("bin/hexdns-manager", "bin/hexdns-agent"):
    if stat.S_IMODE((bundle_root / relative).stat().st_mode) & 0o111 == 0:
        print("validate-bundle-manifest: bundle inventory metadata is invalid", file=sys.stderr)
        sys.exit(1)
checksums_path = bundle_root / "checksums.sha256"
manifest_checksum_path = bundle_root / "manifest.sha256"
if (
    checksums_path.is_symlink()
    or manifest_checksum_path.is_symlink()
    or not manifest_checksum_path.is_file()
    or manifest_checksum_path.stat().st_nlink != 1
    or stat.S_IMODE(manifest_checksum_path.stat().st_mode) & 0o022
):
    print("validate-bundle-manifest: bundle inventory metadata is invalid", file=sys.stderr)
    sys.exit(1)
checksums = parse_checksums(checksums_path.read_text(encoding="ascii"))
if (
    checksums is None
    or set(checksums) != artifact_paths - {"checksums.sha256"}
    or any(checksums[relative] != artifact_metadata[relative]["sha256"] for relative in checksums)
):
    print("validate-bundle-manifest: bundle inventory metadata is invalid", file=sys.stderr)
    sys.exit(1)
expected_manifest_checksum = f"{sha256_file(manifest_file)}  manifest.json\n"
if manifest_checksum_path.read_text(encoding="ascii") != expected_manifest_checksum:
    print("validate-bundle-manifest: bundle inventory metadata is invalid", file=sys.stderr)
    sys.exit(1)

print(f"validate-bundle-manifest: PASS {len(manifest['artifacts'])} artifacts")
PY
