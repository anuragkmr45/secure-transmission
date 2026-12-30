#!/usr/bin/env node
import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import { promisify } from "node:util";

import { requireHexshieldComposeProject } from "../qa/docker-projects.mjs";

const execFileAsync = promisify(execFile);
const projectName = requireHexshieldComposeProject(process.env.HEXSHIELD_COMPOSE_PROJECT ?? "hexshield-cp3");
const composeFile = new URL("../../deploy/compose/docker-compose.yml", import.meta.url).pathname;
const privateKeyPaths = {
  gatewayServer: "/var/lib/hexshield/pki/live/app.hexshield.test/gateway-server.key",
  gatewayServerRotated: "/var/lib/hexshield/pki/live/app.hexshield.test/gateway-server-v2.key",
  gatewayClient: "/var/lib/hexshield/pki/live/gateway-a.hexshield.test/gateway-client.key",
  backendServer: "/var/lib/hexshield/pki/live/backend.hexshield.test/backend-server.key",
  xdsServer: "/var/lib/hexshield/pki/live/xds.hexshield.test/xds-server.key",
  sdsServer: "/var/lib/hexshield/pki/live/sds.hexshield.test/sds-server.key",
  controlPlaneClient: "/var/lib/hexshield/pki/live/control-plane.hexshield.test/control-plane-client.key",
};
const runtimeTrustBundlePath = "/var/lib/hexshield/pki/trust/root_ca.crt";
const runtimeServiceMatrix = [
  {
    service: "envoy-gateway-a",
    required: ["gatewayServer", "gatewayServerRotated", "gatewayClient"],
    dynamicLiveRoot: true,
    forbidden: ["backendServer", "xdsServer", "sdsServer", "controlPlaneClient"],
  },
  {
    service: "hexshield-test-backend",
    required: ["backendServer"],
    dynamicLiveRoot: false,
    forbidden: ["gatewayServer", "gatewayServerRotated", "gatewayClient", "xdsServer", "sdsServer", "controlPlaneClient"],
  },
  {
    service: "hexshield-xds",
    required: ["xdsServer"],
    dynamicLiveRoot: false,
    forbidden: ["gatewayServer", "gatewayServerRotated", "gatewayClient", "backendServer", "sdsServer", "controlPlaneClient"],
  },
  {
    service: "hexshield-sds",
    required: ["sdsServer", "gatewayServer", "gatewayServerRotated"],
    dynamicLiveRoot: true,
    forbidden: ["gatewayClient", "backendServer", "xdsServer", "controlPlaneClient"],
  },
  {
    service: "hexshield-probe",
    required: ["controlPlaneClient"],
    dynamicLiveRoot: false,
    forbidden: ["gatewayServer", "gatewayServerRotated", "gatewayClient", "backendServer", "xdsServer", "sdsServer"],
  },
];

function gatewayBlock(composeText) {
  return composeText.match(/\n  envoy-gateway-a:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\nnetworks:)/)?.[1] ?? "";
}

function workerBlock(composeText) {
  return composeText.match(/\n  hexshield-worker:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\nnetworks:)/)?.[1] ?? "";
}

async function composeExec(service, command) {
  const { stdout } = await execFileAsync("docker", [
    "compose",
    "-f",
    composeFile,
    "-p",
    projectName,
    "--profile",
    "pki",
    "--profile",
    "gateway",
    "exec",
    "-T",
    service,
    "/bin/sh",
    "-c",
    command,
  ], {
    env: {
      ...process.env,
      HEXSHIELD_DB_SECRET: process.env.HEXSHIELD_DB_SECRET ?? "local-dev-only",
      HEXSHIELD_CP2_ISSUANCE_ENABLED: process.env.HEXSHIELD_CP2_ISSUANCE_ENABLED ?? "true",
    },
    maxBuffer: 1024 * 1024,
  });
  return stdout.trim();
}

function parseStatLine(line) {
  const [mode, uid, gid, ...pathParts] = line.trim().split(/\s+/);
  return {
    mode,
    uid: Number.parseInt(uid, 10),
    gid: Number.parseInt(gid, 10),
    path: pathParts.join(" "),
  };
}

const composeText = await readFile(composeFile, "utf8");
const gatewayCompose = gatewayBlock(composeText);
const workerCompose = workerBlock(composeText);
const composeNonRootUser = /user:\s*"101:101"/.test(gatewayCompose) && /ENVOY_UID:\s*"101"/.test(gatewayCompose);
const composeRuntimeOwner = /HEXSHIELD_PKI_RUNTIME_OWNER_UID:\s*"101"/.test(workerCompose) &&
  /HEXSHIELD_PKI_RUNTIME_OWNER_GID:\s*"101"/.test(workerCompose);
const broadPkiArtifactMountAbsent = !/hexshield-pki-artifacts:\/var\/lib\/hexshield\/pki(?::|$)/.test(composeText);
const requestAndAccountMountsAbsentFromRuntime = ["envoy-gateway-a", "hexshield-test-backend", "hexshield-xds", "hexshield-sds", "hexshield-probe"].every((service) => {
  const block = serviceBlock(composeText, service);
  return !/hexshield-pki-requests:|hexshield-pki-accounts:|hexshield-step-ca:\/step-ca:ro/.test(block);
});
const runtimeMountsScoped = runtimeServiceMatrix.every(({ service, required }) => {
  const block = serviceBlock(composeText, service);
  return required.every((key) => block.includes(volumeNameForKey(key)));
});

const idOutput = await composeExec("envoy-gateway-a", "printf '%s %s' \"$(id -u)\" \"$(id -g)\"");
const [uidText, gidText] = idOutput.split(/\s+/);
const envoyUid = Number.parseInt(uidText, 10);
const envoyGid = Number.parseInt(gidText, 10);
const runtimeNonRoot = envoyUid === 101 && envoyGid === 101;

const serviceResults = [];
for (const serviceConfig of runtimeServiceMatrix) {
  serviceResults.push(await checkServiceAccess(serviceConfig));
}
const runtimeKeysOwnerOnly = serviceResults.every((result) =>
  result.required_private_key_stats.length === result.required_private_keys.length &&
  result.required_private_key_stats.every((item) => item.mode === "600" && item.uid === 101 && item.gid === 101),
);
const runtimeTrustBundleReadable = serviceResults.every((result) =>
  result.trust_bundle_readable === true && result.trust_bundle_stat?.mode === "644",
);
const dynamicLivePkiMountsScoped = runtimeServiceMatrix.every(({ service, dynamicLiveRoot }) => {
  const mounted = serviceBlock(composeText, service).includes("hexshield-pki-live:/var/lib/hexshield/pki/live:ro");
  return dynamicLiveRoot ? mounted : !mounted;
});
const foreignPrivateKeysBlocked = serviceResults.every((result) =>
  result.forbidden_private_keys.every((item) => item.readable === false),
);

const ok = composeNonRootUser &&
  composeRuntimeOwner &&
  broadPkiArtifactMountAbsent &&
  requestAndAccountMountsAbsentFromRuntime &&
  runtimeMountsScoped &&
  dynamicLivePkiMountsScoped &&
  runtimeNonRoot &&
  runtimeKeysOwnerOnly &&
  runtimeTrustBundleReadable &&
  foreignPrivateKeysBlocked;

console.log(JSON.stringify({
  ok,
  compose_non_root_user: composeNonRootUser,
  compose_runtime_owner: composeRuntimeOwner,
  broad_pki_artifact_mount_absent: broadPkiArtifactMountAbsent,
  request_and_account_mounts_absent_from_runtime: requestAndAccountMountsAbsentFromRuntime,
  runtime_mounts_scoped: runtimeMountsScoped,
  dynamic_live_pki_mounts_scoped: dynamicLivePkiMountsScoped,
  envoy_uid: envoyUid,
  envoy_gid: envoyGid,
  runtime_non_root: runtimeNonRoot,
  runtime_keys_owner_only: runtimeKeysOwnerOnly,
  runtime_trust_bundle_readable: runtimeTrustBundleReadable,
  foreign_private_keys_blocked: foreignPrivateKeysBlocked,
  service_results: serviceResults,
}, null, 2));

process.exitCode = ok ? 0 : 1;

async function checkServiceAccess({ service, required, forbidden }) {
  const requiredPaths = required.map((key) => privateKeyPaths[key]);
  const forbiddenPaths = forbidden.map((key) => privateKeyPaths[key]);
  const accessLines = await composeExec(service, [
    ...requiredPaths.map((path) => `if test -r ${path}; then printf 'required readable %s\\n' ${path}; else printf 'required blocked %s\\n' ${path}; fi`),
    ...forbiddenPaths.map((path) => `if test -r ${path}; then printf 'forbidden readable %s\\n' ${path}; else printf 'forbidden blocked %s\\n' ${path}; fi`),
    `if test -r ${runtimeTrustBundlePath}; then printf 'trust readable %s\\n' ${runtimeTrustBundlePath}; else printf 'trust blocked %s\\n' ${runtimeTrustBundlePath}; fi`,
    `stat -c 'stat %a %u %g %n' ${requiredPaths.join(" ")} ${runtimeTrustBundlePath}`,
  ].join(" && "));
  const lines = accessLines.split("\n").filter(Boolean);
  const requiredPrivateKeys = lines
    .filter((line) => line.startsWith("required "))
    .map(parseAccessLine);
  const forbiddenPrivateKeys = lines
    .filter((line) => line.startsWith("forbidden "))
    .map(parseAccessLine);
  const trustBundle = lines.find((line) => line.startsWith("trust "));
  const stats = lines
    .filter((line) => line.startsWith("stat "))
    .map((line) => parseStatLine(line.slice("stat ".length)));
  return {
    service,
    required_private_keys: requiredPrivateKeys,
    forbidden_private_keys: forbiddenPrivateKeys,
    required_private_key_stats: stats.filter((item) => item.path.endsWith(".key")),
    trust_bundle_readable: parseAccessLine(trustBundle).readable,
    trust_bundle_stat: stats.find((item) => item.path === runtimeTrustBundlePath) ?? null,
  };
}

function parseAccessLine(line = "") {
  const [scope, result, ...pathParts] = line.trim().split(/\s+/);
  return {
    scope,
    readable: result === "readable",
    path: pathParts.join(" "),
  };
}

function serviceBlock(composeText, service) {
  return composeText.match(new RegExp(`\\n  ${escapeRegExp(service)}:\\n([\\s\\S]*?)(?:\\n  [a-z0-9][^:\\n]*:|\\nnetworks:)`))?.[1] ?? "";
}

function volumeNameForKey(key) {
  return {
    gatewayServer: "hexshield-pki-app",
    gatewayServerRotated: "hexshield-pki-app",
    gatewayClient: "hexshield-pki-gateway-client",
    backendServer: "hexshield-pki-backend",
    xdsServer: "hexshield-pki-xds",
    sdsServer: "hexshield-pki-sds",
    controlPlaneClient: "hexshield-pki-control",
  }[key];
}

function escapeRegExp(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
