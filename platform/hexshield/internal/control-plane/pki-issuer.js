import { createHash, createPrivateKey, randomUUID, X509Certificate } from "node:crypto";
import { access, chmod, chown, mkdir, open, readFile, rename, rm } from "node:fs/promises";
import { basename, dirname, join } from "node:path";
import https from "node:https";
import acme from "acme-client";

import { createHexDnsDns01Provider } from "../integrations/hexdns/dns01.js";
import { redactObject, redactSensitive } from "../logging/redaction.js";
import {
  findCertificateRequest,
  markCertificateRequestFailed,
  markCertificateRequestIssuing,
  persistIssuedCertificate,
} from "./certificates.js";

export const CP2_ISSUER_MODE = "cp2-real-stepca-dns01";

export class CertificateIssuanceError extends Error {
  constructor({ code = "certificate_issuance_failed", message = "certificate issuance failed", retryable = false, details = {}, redaction = {} } = {}) {
    super(redactSensitive(message, redaction));
    this.name = "CertificateIssuanceError";
    this.code = code;
    this.retryable = retryable;
    this.details = redactObject(details, redaction);
  }

  toJSON() {
    return {
      name: this.name,
      code: this.code,
      message: this.message,
      retryable: this.retryable,
      details: this.details,
    };
  }
}

export function createCp2IssuerFromEnv() {
  return createCp2Issuer({
    acmeDirectoryUrl: process.env.HEXSHIELD_STEP_CA_ACME_DIRECTORY_URL,
    trustBundlePath: process.env.HEXSHIELD_STEP_CA_TRUST_BUNDLE,
    hexdnsManagerUrl: process.env.HEXSHIELD_HEXDNS_DNS01_MANAGER_URL,
    hexdnsTokenFile: process.env.HEXSHIELD_HEXDNS_DNS01_TOKEN_FILE ?? process.env.HEXDNS_SCOPED_TOKEN_FILE,
    hexdnsManagerCaFile: process.env.HEXSHIELD_HEXDNS_DNS01_CA_FILE ?? process.env.HEXDNS_MANAGER_CA_FILE ?? process.env.HEXDNS_MANAGER_TRUST_BUNDLE_FILE,
    hexdnsManagerClientCertFile: process.env.HEXSHIELD_HEXDNS_DNS01_CLIENT_CERT_FILE ?? process.env.HEXDNS_MANAGER_CLIENT_CERT_FILE,
    hexdnsManagerClientKeyFile: process.env.HEXSHIELD_HEXDNS_DNS01_CLIENT_KEY_FILE ?? process.env.HEXDNS_MANAGER_CLIENT_KEY_FILE,
    hexdnsAllowHttp: process.env.HEXSHIELD_HEXDNS_DNS01_ALLOW_HTTP === "true",
    artifactRoot: process.env.HEXSHIELD_PKI_ARTIFACT_ROOT ?? "/var/lib/hexshield/pki",
    runtimeOwnerUid: process.env.HEXSHIELD_PKI_RUNTIME_OWNER_UID,
    runtimeOwnerGid: process.env.HEXSHIELD_PKI_RUNTIME_OWNER_GID,
    zone: process.env.HEXSHIELD_HEXDNS_DNS01_ZONE ?? "hexshield.test",
  });
}

export function createCp2Issuer(options = {}) {
  const config = normalizeIssuerConfig(options);
  const dnsProvider = options.dnsProvider ?? createHexDnsDns01Provider({
    manager_api_url: config.hexdnsManagerUrl,
    token_file: config.hexdnsTokenFile,
    ca_file: config.hexdnsManagerCaFile,
    client_cert_file: config.hexdnsManagerClientCertFile,
    client_key_file: config.hexdnsManagerClientKeyFile,
  }, { allowHttp: config.hexdnsAllowHttp });

  return {
    async issueRequest(pool, requestId, workerContext = {}) {
      return issueCertificateForRequest(pool, requestId, { ...config, dnsProvider, workerContext });
    },
  };
}

export async function issueRuntimeCertificateForIdentity(identity, options = {}) {
  const config = normalizeIssuerConfig(options);
  const dnsProvider = options.dnsProvider ?? createHexDnsDns01Provider({
    manager_api_url: config.hexdnsManagerUrl,
    token_file: config.hexdnsTokenFile,
    ca_file: config.hexdnsManagerCaFile,
    client_cert_file: config.hexdnsManagerClientCertFile,
    client_key_file: config.hexdnsManagerClientKeyFile,
  }, { allowHttp: config.hexdnsAllowHttp });
  const profileId = options.profileId ?? "runtime-service";
  const request = {
    id: options.requestId ?? runtimeRequestId(profileId, identity),
    profile_id: profileId,
    identity_id: normalizeRuntimeIdentity(identity),
  };
  const issued = await runAcmeDns01Issuance(request, { ...config, dnsProvider }, { knownSensitiveValues: [] });
  return { ok: true, mode: CP2_ISSUER_MODE, profile_id: profileId, identity_id: request.identity_id, issued };
}

export async function issueCertificateForRequest(pool, requestId, options = {}) {
  const request = await findCertificateRequest(pool, requestId);
  if (!request) {
    throw new CertificateIssuanceError({
      code: "certificate_request_not_found",
      message: "certificate request was not found",
      details: { requestId },
    });
  }
  if (!["REQUESTED", "ISSUING", "FAILED"].includes(request.status)) {
    return {
      ok: false,
      mode: CP2_ISSUER_MODE,
      skipped: true,
      reason: "certificate_request_not_issuable",
      request_status: request.status,
    };
  }

  const existing = await pool.query("SELECT * FROM certificate_versions WHERE request_id = $1", [request.id]);
  if (existing.rowCount > 0) {
    return { ok: true, mode: CP2_ISSUER_MODE, certificate: existing.rows[0], idempotent: true };
  }

  const config = normalizeIssuerConfig(options);
  const redaction = { knownSensitiveValues: [] };
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await markCertificateRequestIssuing(client, request.id);
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    client.release();
    throw error;
  }
  client.release();

  try {
    const issued = await runAcmeDns01Issuance(request, config, redaction);
    const persistClient = await pool.connect();
    try {
      await persistClient.query("BEGIN");
      const certificate = await persistIssuedCertificate(persistClient, request, issued);
      await persistClient.query(
        `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
         VALUES ('certificate.issued', 'worker', $1, $2, $3)`,
        [request.correlation_id, request.application_id, {
          certificate_id: certificate.id,
          request_id: request.id,
          profile_id: request.profile_id,
          subject: request.identity_id,
          fingerprint: certificate.fingerprint,
          dns01_cleanup: dns01CleanupAuditDetails(issued.cleanupResult),
        }],
      );
      await persistClient.query("COMMIT");
      return { ok: true, mode: CP2_ISSUER_MODE, certificate };
    } catch (error) {
      await persistClient.query("ROLLBACK").catch(() => {});
      throw error;
    } finally {
      persistClient.release();
    }
  } catch (error) {
    const safe = issuanceErrorFrom(error, redaction);
    const failureClient = await pool.connect();
    try {
      await failureClient.query("BEGIN");
      await markCertificateRequestFailed(failureClient, request.id, {
        code: safe.code,
        reason: safe.message,
        details: safe.details,
        retryable: safe.retryable,
      });
      await failureClient.query(
        `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
         VALUES ('certificate.failed', 'worker', $1, $2, $3)`,
        [request.correlation_id, request.application_id, {
          request_id: request.id,
          code: safe.code,
          dns01_cleanup: dns01CleanupAuditDetails(safe.details?.cleanupResult),
        }],
      );
      await failureClient.query("COMMIT");
    } catch (persistError) {
      await failureClient.query("ROLLBACK").catch(() => {});
      throw persistError;
    } finally {
      failureClient.release();
    }
    throw safe;
  }
}

async function runAcmeDns01Issuance(request, config, redaction) {
  await preflightDns01Provider(config);

  const workDir = join(config.artifactRoot, "requests", request.id);
  const artifactName = safeArtifactName(request.profile_id ?? "gateway-server");
  await mkdir(workDir, { recursive: true, mode: 0o700 });
  const accountKeyPath = join(config.artifactRoot, "accounts", "step-ca-acme-account.key");
  await mkdir(dirname(accountKeyPath), { recursive: true, mode: 0o700 });

  const trustBundle = await readFile(config.trustBundlePath, "utf8");
  const trustBundleVersion = createHash("sha256").update(trustBundle).digest("hex");
  const runtimeTrustBundlePath = await publishRuntimeTrustBundle(config, trustBundle);
  const accountKey = await readOrCreateAccountKey(accountKeyPath);
  acme.axios.defaults.httpsAgent = new https.Agent({ ca: trustBundle });
  acme.axios.defaults.proxy = false;

  const acmeClient = new acme.Client({
    directoryUrl: config.acmeDirectoryUrl,
    accountKey,
    backoffAttempts: 6,
    backoffMin: 1000,
    backoffMax: 5000,
  });
  await acmeClient.createAccount({ termsOfServiceAgreed: true });

  const [privateKey, csr] = await acme.crypto.createCsr({
    commonName: request.identity_id,
    altNames: [request.identity_id],
  });
  const keyPath = join(workDir, `${artifactName}.key`);
  const csrPath = join(workDir, `${artifactName}.csr`);
  await writePrivateFile(keyPath, privateKey);
  await writeAtomicFile(csrPath, csr, { mode: 0o600 });
  redaction.knownSensitiveValues.push(String(privateKey), String(csr));

  const order = await acmeClient.createOrder({
    identifiers: [{ type: "dns", value: request.identity_id }],
  });
  const authorizations = await acmeClient.getAuthorizations(order);
  const authz = authorizations.find((item) => item.identifier?.type === "dns" && item.identifier?.value === request.identity_id) ?? authorizations[0];
  const challenge = authz?.challenges?.find((item) => item.type === "dns-01");
  if (!challenge) {
    throw new CertificateIssuanceError({
      code: "dns01_challenge_unavailable",
      message: "step-ca did not return a DNS-01 challenge",
      retryable: false,
      details: { authorizationStatus: authz?.status },
    });
  }

  const dnsValue = await acmeClient.getChallengeKeyAuthorization(challenge);
  redaction.knownSensitiveValues.push(dnsValue, challenge.token);
  const challengeFqdn = `_acme-challenge.${request.identity_id}`;
  let cleanupResult = null;
  try {
    const providerIdempotencyPrefix = providerIdempotencyKeyPrefix(config, request);
    await config.dnsProvider.present({
      zone: config.zone,
      fqdn: request.identity_id,
      challengeFqdn,
      value: dnsValue,
      ttl: 60,
      idempotencyKey: `${providerIdempotencyPrefix}:present`,
    });
    const checkResult = await config.dnsProvider.check({
      zone: config.zone,
      challengeFqdn,
      expectedValue: dnsValue,
      idempotencyKey: `${providerIdempotencyPrefix}:check`,
    });
    if (checkResult.propagated !== true) {
      throw new CertificateIssuanceError({
        code: "dns01_check_not_propagated",
        message: "HexDNS DNS-01 check did not observe the expected TXT record",
        retryable: true,
        details: { challengeFqdn },
      });
    }

    await acmeClient.completeChallenge(challenge);
    await acmeClient.waitForValidStatus(challenge);
    await acmeClient.waitForValidStatus(authz);
    const finalized = await acmeClient.finalizeOrder(order, csr);
    const validOrder = await acmeClient.waitForValidStatus(finalized);
    const certificatePem = await acmeClient.getCertificate(validOrder);
    const certificatePath = join(workDir, `${artifactName}.crt`);
    const chainPath = join(workDir, `${artifactName}-chain.pem`);
    const validation = validateIssuedCertificate({
      certificatePem,
      privateKeyPem: String(privateKey),
      trustBundle,
      identity: request.identity_id,
    });
    await writeAtomicFile(certificatePath, certificatePem, { mode: 0o644 });
    await writeAtomicFile(chainPath, certificatePem, { mode: 0o644 });
    const liveArtifacts = await publishGatewayRuntimeArtifacts(config, request.identity_id, {
      artifactName,
      keyPem: privateKey,
      certificatePem,
    });
    cleanupResult = await config.dnsProvider.cleanup({
      zone: config.zone,
      challengeFqdn,
      value: dnsValue,
      idempotencyKey: `${providerIdempotencyPrefix}:cleanup`,
    });

    return {
      ...validation,
      keyReference: `file:${keyPath}`,
      trustBundleVersion,
      runtimeTrustBundlePath,
      certificatePath,
      chainPath,
      liveCertificatePath: liveArtifacts.certificatePath,
      liveKeyPath: liveArtifacts.keyPath,
      issuedAt: new Date().toISOString(),
      cleanupResult,
    };
  } catch (error) {
    try {
      cleanupResult = await config.dnsProvider.cleanup({
        zone: config.zone,
        challengeFqdn,
        value: dnsValue,
        idempotencyKey: `${providerIdempotencyKeyPrefix(config, request)}:cleanup`,
      });
    } catch {
      cleanupResult = { ok: false };
    }
    throw issuanceErrorFrom(error, { ...redaction, cleanupResult });
  }
}

async function preflightDns01Provider(config) {
  if (typeof config.dnsProvider?.capabilities !== "function") {
    return;
  }
  await config.dnsProvider.capabilities({ zone: config.zone });
}

export function providerIdempotencyKeyPrefix(config, request) {
  const workerKey = config.workerContext?.idempotencyKey;
  return typeof workerKey === "string" && workerKey.length > 0
    ? `cp2:${workerKey}:${dns01AttemptPart(config.workerContext?.attempt)}`
    : typeof config.issuanceId === "string" && config.issuanceId.length > 0
      ? `cp2:${request.id}:${config.issuanceId}`
    : `cp2:${request.id}`;
}

function dns01AttemptPart(value) {
  const attempt = Number(value);
  return Number.isSafeInteger(attempt) && attempt > 0 ? `attempt-${attempt}` : "attempt-unknown";
}

export function validateIssuedCertificate({ certificatePem, privateKeyPem, trustBundle, identity }) {
  const certs = splitPemCertificates(certificatePem);
  if (certs.length === 0) {
    throw new CertificateIssuanceError({ code: "certificate_missing", message: "step-ca returned no certificate" });
  }
  const leaf = new X509Certificate(certs[0]);
  const intermediates = certs.slice(1).map((pem) => new X509Certificate(pem));
  const trustAnchors = splitPemCertificates(trustBundle).map((pem) => new X509Certificate(pem));
  const now = Date.now();
  const notBefore = leaf.validFromDate;
  const notAfter = leaf.validToDate;
  const issues = [];

  if (now < notBefore.getTime()) {
    issues.push("certificate_not_yet_valid");
  }
  if (now >= notAfter.getTime()) {
    issues.push("certificate_expired");
  }
  if (leaf.checkHost(identity) !== identity) {
    issues.push("certificate_san_mismatch");
  }
  if (leaf.subjectAltName?.includes("IP Address:")) {
    issues.push("certificate_ip_san_forbidden");
  }
  if (Array.isArray(leaf.keyUsage) && leaf.keyUsage.length > 0) {
    const usages = leaf.keyUsage.join(" ");
    if (!/server|1\.3\.6\.1\.5\.5\.7\.3\.1/i.test(usages)) {
      issues.push("certificate_server_eku_missing");
    }
  }
  if (!leaf.checkPrivateKey(createPrivateKey(privateKeyPem))) {
    issues.push("certificate_key_mismatch");
  }
  if (!hasTrustedCertificatePath({ leaf, intermediates, trustAnchors, now })) {
    issues.push("certificate_chain_untrusted");
  }
  if (issues.length > 0) {
    throw new CertificateIssuanceError({
      code: "certificate_validation_failed",
      message: "issued certificate failed HexShield validation",
      details: { issues },
    });
  }
  const sans = parseDnsSans(leaf.subjectAltName);
  return {
    subject: leaf.subject,
    issuer: leaf.issuer,
    serialNumber: leaf.serialNumber,
    fingerprint: leaf.fingerprint256,
    sans,
    notBefore: notBefore.toISOString(),
    notAfter: notAfter.toISOString(),
  };
}

function hasTrustedCertificatePath({ leaf, intermediates, trustAnchors, now }) {
  if (trustAnchors.length === 0) {
    return false;
  }
  const trustedFingerprints = new Set(trustAnchors.map((certificate) => certificate.fingerprint256));
  const issuers = [...intermediates, ...trustAnchors];

  function walk(certificate, visited) {
    if (!certificateIsValidAt(certificate, now)) {
      return false;
    }
    if (trustedFingerprints.has(certificate.fingerprint256)) {
      return certificate.ca;
    }

    const nextVisited = new Set(visited).add(certificate.fingerprint256);
    return issuers.some((issuer) => {
      if (nextVisited.has(issuer.fingerprint256) || !issuer.ca || !certificateIsValidAt(issuer, now)) {
        return false;
      }
      if (!certificate.checkIssued(issuer) || !certificate.verify(issuer.publicKey)) {
        return false;
      }
      return walk(issuer, nextVisited);
    });
  }

  return walk(leaf, new Set());
}

function certificateIsValidAt(certificate, now) {
  return now >= certificate.validFromDate.getTime() && now < certificate.validToDate.getTime();
}

async function readOrCreateAccountKey(accountKeyPath) {
  try {
    return await readFile(accountKeyPath, "utf8");
  } catch {
    const key = await acme.crypto.createPrivateKey();
    await writePrivateFile(accountKeyPath, key);
    return String(key);
  }
}

export async function writePrivateFile(filePath, contents) {
  await writeAtomicFile(filePath, contents, { mode: 0o600 });
}

async function writeAtomicFile(filePath, contents, { mode }) {
  const directory = dirname(filePath);
  const tempPath = join(directory, `.${basename(filePath)}.${process.pid}.${randomUUID()}.tmp`);
  let tempHandle;

  await mkdir(directory, { recursive: true, mode: 0o700 });
  try {
    tempHandle = await open(tempPath, "wx", mode);
    await tempHandle.writeFile(contents);
    await tempHandle.chmod(mode);
    await tempHandle.sync();
    await tempHandle.close();
    tempHandle = undefined;

    await rename(tempPath, filePath);
    await syncDirectory(directory);
  } catch (error) {
    await tempHandle?.close().catch(() => {});
    await rm(tempPath, { force: true }).catch(() => {});
    throw error;
  } finally {
    await rm(tempPath, { force: true }).catch(() => {});
  }
}

export async function publishGatewayRuntimeArtifacts(config, identity, { artifactName = "gateway-server", keyPem, certificatePem }) {
  const liveRoot = join(config.artifactRoot, "live");
  const liveDir = join(liveRoot, identity);
  const safeName = safeArtifactName(artifactName);
  const manifestPath = join(liveDir, `${safeName}.current.json`);
  const hadCurrentManifest = await pathExists(manifestPath);
  const generationsDir = join(liveDir, ".generations");
  const generationId = `${safeName}-${createHash("sha256").update(`${identity}:${safeName}:${certificatePem}`).digest("hex").slice(0, 16)}-${randomUUID()}`;
  const generationDir = join(generationsDir, generationId);
  const compatibilityCertificatePath = join(liveDir, `${safeName}.crt`);
  const compatibilityKeyPath = join(liveDir, `${safeName}.key`);
  const stagingDir = join(generationsDir, `.publish-${safeName}.${process.pid}.${randomUUID()}`);
  const stagedCertificatePath = join(stagingDir, `${safeName}.crt`);
  const stagedKeyPath = join(stagingDir, `${safeName}.key`);
  const certificatePath = join(generationDir, `${safeName}.crt`);
  const keyPath = join(generationDir, `${safeName}.key`);
  await mkdir(liveRoot, { recursive: true, mode: 0o711 });
  await mkdir(liveDir, { recursive: true, mode: 0o700 });
  await mkdir(generationsDir, { recursive: true, mode: 0o700 });
  await applyRuntimeDirectoryOwner({ directory: generationsDir, runtimeOwner: config.runtimeOwner });
  await mkdir(stagingDir, { mode: 0o700 });
  try {
    await writeStagedArtifact(stagedKeyPath, keyPem, { mode: 0o600 });
    await writeStagedArtifact(stagedCertificatePath, certificatePem, { mode: 0o644 });
    await applyRuntimeArtifactOwner({
      liveDir: stagingDir,
      keyPath: stagedKeyPath,
      certificatePath: stagedCertificatePath,
      runtimeOwner: config.runtimeOwner,
    });
    await config.publishHooks?.beforePromote?.({
      identity,
      artifactName: safeName,
      stagingDir,
      certificatePath,
      keyPath,
    });
    await rename(stagingDir, generationDir);
    await syncDirectory(generationsDir);
    await applyRuntimeArtifactOwner({ liveDir: generationDir, keyPath, certificatePath, runtimeOwner: config.runtimeOwner });
    await config.publishHooks?.afterGenerationPromote?.({
      identity,
      artifactName: safeName,
      generationDir,
      certificatePath,
      keyPath,
      manifestPath,
    });
    const manifest = buildRuntimeArtifactManifest({
      identity,
      artifactName: safeName,
      generationId,
      certificatePath,
      keyPath,
      certificatePem,
    });
    await writeAtomicFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, { mode: 0o644 });
    await applyRuntimePublicFileOwner({ filePath: manifestPath, runtimeOwner: config.runtimeOwner });
    await config.publishHooks?.afterCurrentManifestPromote?.({
      identity,
      artifactName: safeName,
      generationDir,
      certificatePath,
      keyPath,
      manifestPath,
    });

    const compatibilityStatus = await publishCompatibilityRuntimeArtifacts({
      config,
      liveDir,
      certificatePath: compatibilityCertificatePath,
      keyPath: compatibilityKeyPath,
      certificatePem,
      keyPem,
      skipCompatibilityUpdate: hadCurrentManifest,
    });
    return {
      certificatePath,
      keyPath,
      manifestPath,
      generationId,
      compatibilityCertificatePath,
      compatibilityKeyPath,
      compatibilityStatus,
    };
  } finally {
    await rm(stagingDir, { force: true, recursive: true }).catch(() => {});
  }
}

function buildRuntimeArtifactManifest({ identity, artifactName, generationId, certificatePath, keyPath, certificatePem }) {
  const keyReference = `file:${keyPath}`;
  const body = {
    schema_version: 1,
    kind: "hexshield-runtime-artifact-manifest",
    identity,
    artifact_name: artifactName,
    generation_id: generationId,
    certificate_path: certificatePath,
    key_path: keyPath,
    certificate_sha256: createHash("sha256").update(String(certificatePem)).digest("hex"),
    key_reference_sha256: createHash("sha256").update(keyReference).digest("hex"),
    private_key_bytes_recorded: false,
    selection_pointer_authoritative: true,
    compatibility_artifacts_authoritative: false,
    promoted_at: new Date().toISOString(),
  };
  return {
    ...body,
    manifest_digest: createHash("sha256").update(JSON.stringify(body, Object.keys(body).sort())).digest("hex"),
  };
}

async function publishCompatibilityRuntimeArtifacts({
  config,
  liveDir,
  certificatePath,
  keyPath,
  certificatePem,
  keyPem,
  skipCompatibilityUpdate = false,
}) {
  if (skipCompatibilityUpdate) {
    const cleanupResults = await Promise.allSettled([
      rm(certificatePath, { force: true }),
      rm(keyPath, { force: true }),
    ]);
    const cleanupFailure = cleanupResults.find((result) => result.status === "rejected");
    const syncResult = cleanupFailure ? null : await Promise.resolve(syncDirectory(liveDir))
      .then(() => ({ status: "fulfilled" }))
      .catch((error) => ({ status: "rejected", reason: error }));
    if (!cleanupFailure && syncResult?.status !== "rejected") {
      return {
        ok: true,
        code: "compatibility_artifacts_removed_current_manifest_authoritative",
        compatibility_artifacts_authoritative: false,
        current_manifest_authoritative: true,
      };
    }
    const failureReason = cleanupFailure?.reason ?? syncResult?.reason;
    return {
      ok: false,
      code: safeCompatibilityErrorCode(failureReason?.code),
      compatibility_artifacts_authoritative: false,
      current_manifest_authoritative: true,
    };
  }
  try {
    await writeAtomicFile(certificatePath, certificatePem, { mode: 0o644 });
    await config.publishHooks?.afterCompatibilityCertificatePromote?.();
    await writeAtomicFile(keyPath, keyPem, { mode: 0o600 });
    await syncDirectory(liveDir);
    await applyRuntimeArtifactOwner({
      liveDir,
      keyPath,
      certificatePath,
      runtimeOwner: config.runtimeOwner,
    });
    await config.publishHooks?.afterCompatibilityPromote?.();
    return {
      ok: true,
      compatibility_artifacts_authoritative: false,
      current_manifest_authoritative: true,
    };
  } catch (error) {
    return {
      ok: false,
      code: safeCompatibilityErrorCode(error?.code),
      compatibility_artifacts_authoritative: false,
      current_manifest_authoritative: true,
    };
  }
}

async function pathExists(path) {
  try {
    await access(path);
    return true;
  } catch {
    return false;
  }
}

async function publishRuntimeTrustBundle(config, trustBundle) {
  const trustDir = join(config.artifactRoot, "trust");
  const trustBundlePath = join(trustDir, "root_ca.crt");
  await mkdir(trustDir, { recursive: true, mode: 0o755 });
  await chmod(trustDir, 0o755);
  await writeAtomicFile(trustBundlePath, trustBundle, { mode: 0o644 });
  await chmod(trustBundlePath, 0o644);
  return trustBundlePath;
}

async function writeStagedArtifact(filePath, contents, { mode }) {
  let fileHandle;
  try {
    fileHandle = await open(filePath, "wx", mode);
    await fileHandle.writeFile(contents);
    await fileHandle.chmod(mode);
    await fileHandle.sync();
  } finally {
    await fileHandle?.close().catch(() => {});
  }
}

async function syncDirectory(directory) {
  const directoryHandle = await open(directory, "r");
  try {
    await directoryHandle.sync();
  } finally {
    await directoryHandle.close().catch(() => {});
  }
}

async function applyRuntimeArtifactOwner({ liveDir, keyPath, certificatePath, runtimeOwner }) {
  if (!runtimeOwner) {
    return;
  }
  await chown(liveDir, runtimeOwner.uid, runtimeOwner.gid);
  await chown(keyPath, runtimeOwner.uid, runtimeOwner.gid);
  await chown(certificatePath, runtimeOwner.uid, runtimeOwner.gid);
  await chmod(liveDir, 0o700);
  await chmod(keyPath, 0o600);
  await chmod(certificatePath, 0o644);
}

async function applyRuntimeDirectoryOwner({ directory, runtimeOwner }) {
  if (!runtimeOwner) {
    return;
  }
  await chown(directory, runtimeOwner.uid, runtimeOwner.gid);
  await chmod(directory, 0o700);
}

async function applyRuntimePublicFileOwner({ filePath, runtimeOwner }) {
  if (!runtimeOwner) {
    return;
  }
  await chown(filePath, runtimeOwner.uid, runtimeOwner.gid);
  await chmod(filePath, 0o644);
}

function runtimeRequestId(profileId, identity) {
  const digest = createHash("sha256").update(`${profileId}:${identity}`).digest("hex").slice(0, 16);
  return `${safeArtifactName(profileId)}-${digest}`;
}

function normalizeRuntimeIdentity(identity) {
  const text = String(identity ?? "").trim().toLowerCase();
  if (!/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/.test(text)) {
    throw new CertificateIssuanceError({
      code: "runtime_certificate_identity_invalid",
      message: "runtime certificate identity must be a DNS name",
      details: { identity },
    });
  }
  return text;
}

function safeArtifactName(value) {
  const text = String(value ?? "").toLowerCase().replace(/[^a-z0-9-]/g, "-").replace(/-+/g, "-").replace(/^-|-$/g, "");
  if (!text) {
    throw new CertificateIssuanceError({
      code: "runtime_certificate_profile_invalid",
      message: "runtime certificate profile must produce a safe artifact name",
    });
  }
  return text;
}

function safeCompatibilityErrorCode(code) {
  const text = String(code ?? "");
  return /^[a-z0-9_:-]{1,120}$/i.test(text) ? text : "runtime_artifact_compatibility_publish_failed";
}

function splitPemCertificates(pem) {
  return String(pem).match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [];
}

function parseDnsSans(subjectAltName = "") {
  return subjectAltName
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry.startsWith("DNS:"))
    .map((entry) => entry.slice("DNS:".length));
}

function normalizeIssuerConfig(options = {}) {
  if (!options.dnsProvider && options.hexdnsToken) {
    throw new CertificateIssuanceError({
      code: "hexdns_inline_token_forbidden",
      message: "CP2 certificate issuer requires HexDNS DNS-01 token_file custody, not an inline token",
      details: {
        rawTokenAccepted: false,
        tokenFileRequired: true,
      },
    });
  }
  const missing = [];
  for (const [key, value] of Object.entries({
    acmeDirectoryUrl: options.acmeDirectoryUrl,
    trustBundlePath: options.trustBundlePath,
    hexdnsManagerUrl: options.hexdnsManagerUrl,
    hexdnsTokenFile: options.dnsProvider ? "injected" : options.hexdnsTokenFile,
    artifactRoot: options.artifactRoot,
    zone: options.zone,
  })) {
    if (!value) {
      missing.push(key);
    }
  }
  if (missing.length > 0) {
    throw new CertificateIssuanceError({
      code: "certificate_issuer_config_missing",
      message: "CP2 certificate issuer configuration is incomplete",
      details: { missing },
    });
  }
  return {
    ...options,
    issuanceId: options.issuanceId ?? randomUUID(),
    runtimeOwner: normalizeRuntimeOwner(options),
  };
}

function normalizeRuntimeOwner(options) {
  const uid = options.runtimeOwnerUid;
  const gid = options.runtimeOwnerGid;
  if (uid === undefined && gid === undefined) {
    return null;
  }
  if (uid === undefined || gid === undefined) {
    throw new CertificateIssuanceError({
      code: "runtime_artifact_owner_incomplete",
      message: "runtime artifact owner requires both uid and gid",
      details: { hasUid: uid !== undefined, hasGid: gid !== undefined },
    });
  }
  const parsedUid = parseRuntimeOwnerPart(uid, "uid");
  const parsedGid = parseRuntimeOwnerPart(gid, "gid");
  if (parsedUid === 0 || parsedGid === 0) {
    throw new CertificateIssuanceError({
      code: "runtime_artifact_owner_root_forbidden",
      message: "runtime artifact owner must be non-root",
      details: { uid: parsedUid, gid: parsedGid },
    });
  }
  return { uid: parsedUid, gid: parsedGid };
}

function parseRuntimeOwnerPart(value, field) {
  const text = String(value ?? "").trim();
  if (!/^[0-9]+$/.test(text)) {
    throw new CertificateIssuanceError({
      code: "runtime_artifact_owner_invalid",
      message: "runtime artifact owner uid and gid must be positive integers",
      details: { field },
    });
  }
  return Number.parseInt(text, 10);
}

export function issuanceErrorFrom(error, redaction = {}) {
  if (error instanceof CertificateIssuanceError) {
    return error;
  }
  const errorMessage = String(error?.message ?? "certificate issuance failed");
  const retrySignal = `${error?.code ?? ""} ${errorMessage}`;
  return new CertificateIssuanceError({
    code: error?.code ?? "certificate_issuance_failed",
    message: "certificate issuance failed",
    retryable: error?.retryable === true || /timeout|ECONN|pending|processing|not propagated|not ready/i.test(retrySignal),
    details: {
      error: errorMessage,
      managerCode: error?.details?.managerCode ?? null,
      externalGate: error?.details?.externalGate ?? null,
      blockedExternal: error?.details?.blockedExternal === true,
      cleanupResult: redaction.cleanupResult,
    },
    redaction,
  });
}

export function dns01CleanupAuditDetails(cleanupResult = null) {
  if (!cleanupResult || typeof cleanupResult !== "object") {
    return {
      attempted: false,
      status: "NOT_ATTEMPTED",
      removed_count: 0,
    };
  }
  const removed = Number(cleanupResult.removed ?? cleanupResult.removed_count ?? cleanupResult.cleanedRecords ?? cleanupResult.cleaned_records ?? 0);
  const ok = cleanupResult.ok === true || removed > 0;
  return {
    attempted: true,
    status: ok ? "CLEANUP_COMPLETE" : "CLEANUP_PENDING",
    removed_count: Number.isFinite(removed) ? removed : 0,
    provider: safeAuditLabel(cleanupResult.provider),
    operation: safeAuditLabel(cleanupResult.operation),
    request_id_present: typeof cleanupResult.requestId === "string" && cleanupResult.requestId.length > 0,
    raw_dns01_value_recorded: false,
  };
}

function safeAuditLabel(value) {
  const text = String(value ?? "").trim();
  if (!text) {
    return null;
  }
  return text.replace(/[^a-zA-Z0-9._:-]/g, "_").slice(0, 120);
}
