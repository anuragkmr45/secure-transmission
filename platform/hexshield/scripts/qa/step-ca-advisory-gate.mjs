#!/usr/bin/env node
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, resolve, sep } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { resolveRepoInputPath } from "./repo-paths.mjs";

const repoRoot = fileURLToPath(new URL("../..", import.meta.url));
const args = new Set(process.argv.slice(2));
const runtimeMode = args.has("--runtime");
const composePath = resolveRepoInputPath(
  process.env.HEXSHIELD_STEP_CA_COMPOSE_FILE ?? "deploy/compose/docker-compose.yml",
  "step-ca advisory Compose input",
);
const dockerfilePath = resolveRepoInputPath(
  process.env.HEXSHIELD_STEP_CA_DOCKERFILE ?? "deploy/docker/step-ca.Dockerfile",
  "step-ca advisory Dockerfile input",
);
const serviceName = "hexshield-step-ca";
const targetImage = process.env.HEXSHIELD_STEP_CA_IMAGE ?? "hexshield/step-ca:0.30.2-go1.26.2-s17c";
const runtimeBase = "smallstep/step-ca:0.30.2@sha256:a2b17872915c193259b75a5474c398326f41bd199f0842093e52cf4182bc8270";
const builderBase = "golang:1.26.2-alpine@sha256:f85330846cde1e57ca9ec309382da3b8e6ae3ab943d2739500e08c86393a21b1";
const goInspectorImage = builderBase;
const patchedGoVersion = "go1.26.2";
const stepCaModule = {
  path: "github.com/smallstep/certificates",
  command: "github.com/smallstep/certificates/cmd/step-ca",
  version: "v0.30.2",
};
const stepModule = {
  path: "github.com/smallstep/cli",
  command: "github.com/smallstep/cli/cmd/step",
  version: "v0.30.2",
};
const advisory = {
  id: "GO-2026-4870",
  cve: "CVE-2026-32283",
  title: "Go crypto/tls TLS 1.3 multiple KeyUpdate denial of service",
  finding_id: "HS-SEC-0026",
  affected_go_range: "before go1.25.9 and from go1.26.0-0 before go1.26.2",
};

const checks = [];
const commands = [];
const composeText = readText(composePath, "compose_file_readable", checks);
const dockerfileText = readText(dockerfilePath, "dockerfile_readable", checks);
const stepCaBlock = composeText ? extractComposeServiceBlock(composeText, serviceName) : "";
const ports = extractPorts(stepCaBlock);
const fromReferences = extractFromReferences(dockerfileText ?? "");
const installTargets = extractGoInstallTargets(dockerfileText ?? "");
const imageReference = extractImageReference(stepCaBlock);

checks.push(
  {
    id: "step_ca_service_present",
    ok: stepCaBlock.length > 0,
  },
  {
    id: "step_ca_not_host_published",
    ok: ports.length === 0,
    expected: "no host-published ports for hexshield-step-ca",
    observed: ports,
  },
  {
    id: "worker_uses_internal_acme_url",
    ok: /HEXSHIELD_STEP_CA_ACME_DIRECTORY_URL:\s+https:\/\/hexshield-step-ca:9000\/acme\/acme\/directory/.test(composeText ?? ""),
    expected: "worker reaches step-ca through the internal Compose DNS name",
  },
  {
    id: "step_ca_compose_image_tagged",
    ok: imageReference === targetImage,
    expected: targetImage,
    observed: imageReference || null,
  },
  {
    id: "step_ca_builder_base_pinned",
    ok: fromReferences.includes(builderBase),
    expected: builderBase,
    observed: fromReferences,
  },
  {
    id: "step_ca_runtime_base_pinned",
    ok: fromReferences.includes(runtimeBase),
    expected: runtimeBase,
    observed: fromReferences,
  },
  {
    id: "step_ca_source_version_pinned",
    ok: installTargets.includes(`${stepCaModule.command}@${stepCaModule.version}`),
    expected: `${stepCaModule.command}@${stepCaModule.version}`,
    observed: installTargets,
  },
  {
    id: "step_cli_source_version_pinned",
    ok: installTargets.includes(`${stepModule.command}@${stepModule.version}`),
    expected: `${stepModule.command}@${stepModule.version}`,
    observed: installTargets,
  },
  {
    id: "runtime_binaries_replaced_from_builder",
    ok: /COPY --from=step_ca_builder .*\/out\/step-ca .*\/usr\/local\/bin\/step-ca/.test(dockerfileText ?? "") &&
      /COPY --from=step_ca_builder .*\/out\/step .*\/usr\/local\/bin\/step/.test(dockerfileText ?? ""),
    expected: "final image copies both step-ca and step from patched builder output",
  },
  {
    id: "affected_step_kms_plugin_removed",
    ok: /rm\s+\/usr\/local\/bin\/step-kms-plugin/.test(dockerfileText ?? ""),
    expected: "final image removes the unused step-kms-plugin binary from the affected runtime base",
  },
);

let runtimeEvidence = null;
if (runtimeMode) {
  runtimeEvidence = inspectRuntimeImage();
}

const staticOk = checks.every((check) => check.ok === true);
const runtimeOk = runtimeMode ? runtimeEvidence?.ok === true : true;
const ok = staticOk && runtimeOk;
emit({
  schema_version: 1,
  ok,
  classification: ok
    ? (runtimeMode ? "APPROVED_REBUILD_VERSION_ASSERTION_PASSED" : "APPROVED_REBUILD_CONFIGURED")
    : "FAILED",
  advisory,
  service: serviceName,
  compose_path: printablePath(composePath, "deploy/compose/docker-compose.yml"),
  dockerfile_path: printablePath(dockerfilePath, "deploy/docker/step-ca.Dockerfile"),
  image_reference: imageReference || null,
  target_image: targetImage,
  builder_base: builderBase,
  runtime_base: runtimeBase,
  patched_go_version: patchedGoVersion,
  security_result: ok
    ? "The reference step-ca image is configured for a source rebuild from pinned step-ca/step modules using patched Go 1.26.2, and the CA listener remains internal to the Compose network."
    : "The reference step-ca advisory baseline is not satisfied.",
  finding_closed: false,
  production_gate_eligible: false,
  closure_remaining: [
    "independent retest",
    "QA/UAT and production approval",
  ],
  contains_live_hexdns_evidence: false,
  contains_human_qa_signoff: false,
  contains_secret_material: false,
  checks,
  runtime_evidence: runtimeEvidence,
  commands,
});
process.exitCode = ok ? 0 : 1;

function inspectRuntimeImage() {
  const tempDir = mkdtempSync(join(tmpdir(), "hexshield-step-ca-advisory-"));
  const containerName = `hexshield-step-ca-advisory-${process.pid}`;
  const evidence = {
    ok: false,
    build_image_id: null,
    binary_metadata: {},
    cleanup: {
      temporary_workspace_removed: false,
      inspection_container_removed: false,
    },
  };
  try {
    const build = runCommand("docker", ["build", "-t", targetImage, "-f", printablePath(dockerfilePath), "."], {
      command: `docker build -t ${targetImage} -f ${printablePath(dockerfilePath, "deploy/docker/step-ca.Dockerfile")} .`,
    });
    if (build.status !== 0) {
      return { ...evidence, failure: "docker_build_failed" };
    }

    const inspect = runCommand("docker", ["image", "inspect", targetImage, "--format", "{{.Id}}"], {
      command: `docker image inspect ${targetImage} --format {{.Id}}`,
    });
    evidence.build_image_id = inspect.stdout.trim() || null;
    if (inspect.status !== 0) {
      return { ...evidence, failure: "docker_image_inspect_failed" };
    }

    const create = runCommand("docker", ["create", "--name", containerName, targetImage], {
      command: `docker create --name ${containerName} ${targetImage}`,
    });
    if (create.status !== 0) {
      return { ...evidence, failure: "docker_create_failed" };
    }

    for (const binary of ["step-ca", "step"]) {
      const copy = runCommand("docker", ["cp", `${containerName}:/usr/local/bin/${binary}`, join(tempDir, binary)], {
        command: `docker cp ${containerName}:/usr/local/bin/${binary} $HEXSHIELD_STEP_CA_ADVISORY_WORKDIR/${binary}`,
      });
      if (copy.status !== 0) {
        return { ...evidence, failure: `docker_cp_${binary}_failed` };
      }
    }

    const removeContainer = runCommand("docker", ["rm", "-f", containerName], {
      command: `docker rm -f ${containerName}`,
    });
    evidence.cleanup.inspection_container_removed = removeContainer.status === 0;

    const metadata = inspectBinaryMetadata(tempDir);
    evidence.binary_metadata = metadata;
    evidence.ok = metadata["step-ca"]?.ok === true && metadata.step?.ok === true;
    return evidence;
  } finally {
    const cleanupContainer = runCommand("docker", ["rm", "-f", containerName], {
      command: `docker rm -f ${containerName}`,
      record: false,
    });
    evidence.cleanup.inspection_container_removed ||= cleanupContainer.status === 0;
    rmSync(tempDir, { recursive: true, force: true });
    evidence.cleanup.temporary_workspace_removed = true;
  }
}

function inspectBinaryMetadata(tempDir) {
  const metadata = {};
  for (const [binary, module] of Object.entries({ "step-ca": stepCaModule, step: stepModule })) {
    const result = runCommand("docker", [
      "run",
      "--rm",
      "--read-only",
      "--cap-drop",
      "ALL",
      "--security-opt",
      "no-new-privileges:true",
      "--memory",
      "512m",
      "--cpus",
      "1",
      "--pids-limit",
      "128",
      "--tmpfs",
      "/tmp:rw,nosuid,nodev,noexec,size=64m",
      "--mount",
      `type=bind,src=${tempDir},dst=/scan,readonly`,
      "--network",
      "none",
      goInspectorImage,
      "sh",
      "-lc",
      `/usr/local/go/bin/go version -m /scan/${binary}`,
    ], {
      command: `docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges:true --memory 512m --cpus 1 --pids-limit 128 --tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m --mount type=bind,src=$HEXSHIELD_STEP_CA_ADVISORY_WORKDIR,dst=/scan,readonly --network none ${goInspectorImage} sh -lc '/usr/local/go/bin/go version -m /scan/${binary}'`,
    });
    const parsed = parseGoVersionMetadata(result.stdout);
    metadata[binary] = {
      ok: result.status === 0 &&
        parsed.go_version === patchedGoVersion &&
        parsed.module_path === module.path &&
        parsed.module_version === module.version,
      go_version: parsed.go_version,
      module_path: parsed.module_path,
      module_version: parsed.module_version,
      expected_module_path: module.path,
      expected_module_version: module.version,
      command_status: result.status,
    };
  }
  return metadata;
}

function parseGoVersionMetadata(text) {
  return {
    go_version: text.match(/^[^\n]+:\s+(go\d+\.\d+\.\d+)/m)?.[1] ?? null,
    module_path: text.match(/^\s*mod\s+([^\s]+)\s+([^\s]+)\s+/m)?.[1] ?? null,
    module_version: text.match(/^\s*mod\s+([^\s]+)\s+([^\s]+)\s+/m)?.[2] ?? null,
  };
}

function runCommand(command, args, options = {}) {
  const result = spawnSync(command, args, {
    cwd: process.cwd(),
    encoding: "utf8",
    maxBuffer: 1024 * 1024 * 20,
  });
  if (options.record !== false) {
    commands.push({
      command: options.command ?? [command, ...args].join(" "),
      status: result.status,
      stderr_tail: tailLines(result.stderr),
    });
  }
  return result;
}

function readText(path, id, issues) {
  try {
    const text = readFileSync(path, "utf8");
    issues.push({ id, ok: true, path: printablePath(path) });
    return text;
  } catch (error) {
    issues.push({ id, ok: false, message: error.code === "ENOENT" ? "file not found" : "file could not be read" });
    return "";
  }
}

function extractComposeServiceBlock(compose, name) {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return compose.match(new RegExp(`\\n  ${escaped}:\\n([\\s\\S]*?)(?:\\n  [a-z0-9][^:\\n]*:|\\nnetworks:|\\nvolumes:|$)`))?.[1] ?? "";
}

function extractPorts(serviceBlock) {
  const match = serviceBlock.match(/^\s+ports:\n((?:\s+-\s+.*\n?)*)/m);
  if (!match) {
    return [];
  }
  return match[1]
    .split("\n")
    .map((line) => line.trim().replace(/^-\s*/, ""))
    .filter(Boolean);
}

function extractImageReference(serviceBlock) {
  return serviceBlock.match(/^\s+image:\s+([^\s#]+)\s*$/m)?.[1] ?? "";
}

function extractFromReferences(dockerfile) {
  return [...dockerfile.matchAll(/^FROM\s+([^\s]+)(?:\s+AS\s+\S+)?\s*$/gim)].map((match) => match[1]);
}

function extractGoInstallTargets(dockerfile) {
  return [...dockerfile.matchAll(/go install\s+([^\s\\]+)/g)].map((match) => match[1]);
}

function printablePath(path, preferred) {
  if (preferred && path.endsWith(preferred)) {
    return preferred;
  }
  const relativePath = relative(repoRoot, resolve(path));
  if (relativePath.startsWith("..") || relativePath.includes(`..${sep}`)) {
    return "EXTERNAL_TEST_FIXTURE";
  }
  return relativePath;
}

function tailLines(text, limit = 6) {
  return (text ?? "").split("\n").filter(Boolean).slice(-limit);
}

function emit(value) {
  process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
}
