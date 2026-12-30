import {
  createHash,
  createPrivateKey,
  constants as cryptoConstants,
  X509Certificate,
} from 'node:crypto';
import { createServer as createHttpServer } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';
import {
  chmod,
  lstat,
  mkdir,
  unlink,
} from 'node:fs/promises';
import { dirname, posix as posixPath } from 'node:path';
import { isIP } from 'node:net';
import { GatewayAgentError } from './errors.mjs';
import { readProtectedFile } from './protected-file.mjs';
import {
  normalizeCertificateThumbprint,
  requireUuid,
} from './validation.mjs';
import { deviceCertificateIkeIdentities } from './device-ike-identity.mjs';

const MAX_ADMISSION_BODY_BYTES = 64 * 1024;
const CERTIFICATE_THUMBPRINT_HEADER = 'x-secure-transmission-client-cert-sha256';
const SERVER_AUTH_EKU = '1.3.6.1.5.5.7.3.1';
const CLIENT_AUTH_EKU = '1.3.6.1.5.5.7.3.2';
const FORBIDDEN_ADMISSION_PROPERTY_PATTERN =
  /(?:pfx|pkcs12|private[-_]?key|password|passwd|pwd|secret|seed|raw[-_]?key|token|credential)/iu;

function isPlainObject(value) {
  return value !== null
    && typeof value === 'object'
    && !Array.isArray(value)
    && Object.getPrototypeOf(value) === Object.prototype;
}

function rejectForbiddenProperties(value) {
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_ADMISSION_PROPERTY_PATTERN.test(key)) {
      throw new GatewayAgentError(
        'FORBIDDEN_ADMISSION_MATERIAL',
        'Admission payload contains forbidden secret-material fields',
      );
    }
  }
}

function requireExactAdmissionKeys(value) {
  const allowed = new Set([
    'assertion',
    'certificate_der_base64',
    'certificate_thumbprint_sha256',
    'device_id',
    'remote_identity',
  ]);
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) {
      throw new GatewayAgentError(
        'INVALID_ADMISSION_REQUEST',
        'Admission payload contains an unsupported field',
      );
    }
  }
}

function writeJson(response, statusCode, payload) {
  const body = `${JSON.stringify(payload)}\n`;
  response.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'content-length': Buffer.byteLength(body),
  });
  response.end(body);
}

async function readBody(request) {
  const chunks = [];
  let total = 0;
  for await (const chunk of request) {
    total += chunk.byteLength;
    if (total > MAX_ADMISSION_BODY_BYTES) {
      throw new GatewayAgentError(
        'ADMISSION_REQUEST_TOO_LARGE',
        'Admission request body is too large',
      );
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function removeStaleSocket(socketPath, platform) {
  let stat;
  try {
    stat = await lstat(socketPath);
  } catch (error) {
    if (error?.code === 'ENOENT') return;
    throw new GatewayAgentError(
      'ADMISSION_SOCKET_INSPECT_FAILED',
      'Unable to inspect admission socket path',
      { cause: error },
    );
  }
  if (
    !stat.isSocket()
    || stat.isSymbolicLink()
    || (platform !== 'win32' && (stat.mode & 0o077) !== 0)
  ) {
    throw new GatewayAgentError(
      'UNSAFE_ADMISSION_SOCKET',
      'Admission socket path exists but is not a private Unix socket',
    );
  }
  await unlink(socketPath);
}

function authenticatedPeerCertificate(request) {
  const socket = request.socket;
  if (
    socket?.authorized !== true
    || typeof socket.getPeerCertificate !== 'function'
  ) {
    throw new GatewayAgentError(
      'ADMISSION_MTLS_REQUIRED',
      'Network admission requires an authenticated client certificate',
    );
  }
  const peer = socket.getPeerCertificate(true);
  if (
    peer === null
    || typeof peer !== 'object'
    || !Buffer.isBuffer(peer.raw)
    || peer.raw.byteLength < 128
    || peer.raw.byteLength > 65_536
  ) {
    throw new GatewayAgentError(
      'ADMISSION_CLIENT_CERTIFICATE_INVALID',
      'Network admission client certificate evidence is invalid',
    );
  }
  return peer;
}

function decodeSerializedSanValue(value) {
  const trimmed = value.trim();
  if (!trimmed.startsWith('"')) return trimmed;
  try {
    const decoded = JSON.parse(trimmed);
    return typeof decoded === 'string' ? decoded : null;
  } catch {
    return null;
  }
}

function parsedSubjectAlternativeNames(certificate) {
  const entries = [];
  const serializedSans = String(certificate.subjectAltName ?? '');
  for (const component of serializedSans.split(/,\s+(?=[A-Za-z][A-Za-z ]*:)/gu)) {
    const separator = component.indexOf(':');
    if (separator < 1) continue;
    const type = component.slice(0, separator).trim().toUpperCase();
    const value = decodeSerializedSanValue(component.slice(separator + 1));
    if (value === null) continue;
    if (
      type === 'DNS'
      && /^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/u.test(value)
    ) {
      entries.push({ type, value });
    } else if (
      type === 'URI'
      && /^[A-Za-z][A-Za-z0-9+.-]*:[^\0\r\n\s]{1,500}$/u.test(value)
    ) {
      entries.push({ type, value });
    }
  }
  return entries;
}

function splitCertificatePemBundle(value, minimum, maximum) {
  const text = String(value);
  const pattern = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/gu;
  const certificates = [];
  let cursor = 0;
  for (const match of text.matchAll(pattern)) {
    if (text.slice(cursor, match.index).trim().length !== 0) {
      throw new Error('certificate PEM contains non-certificate material');
    }
    certificates.push(match[0]);
    cursor = match.index + match[0].length;
  }
  if (
    text.slice(cursor).trim().length !== 0
    || certificates.length < minimum
    || certificates.length > maximum
  ) {
    throw new Error('certificate PEM count is invalid');
  }
  return certificates;
}

function certificateIsValidAt(certificate, timestamp) {
  const notBefore = Date.parse(certificate.validFrom);
  const notAfter = Date.parse(certificate.validTo);
  return Number.isFinite(notBefore)
    && Number.isFinite(notAfter)
    && notBefore <= timestamp
    && timestamp < notAfter;
}

function certificateMatchesExactIdentity(certificate, identity) {
  if (isIP(identity) !== 0) {
    return certificate.checkIP(identity, { subject: 'never' }) === identity;
  }
  const match = certificate.checkHost(identity, {
    subject: 'never',
    wildcards: false,
    partialWildcards: false,
    multiLabelWildcards: false,
    singleLabelSubdomains: false,
  });
  return typeof match === 'string'
    && match.toLowerCase() === identity.toLowerCase();
}

export function validateNetworkAdmissionCredentials({
  config,
  gatewayId,
  certificatePem,
  privateKeyPem,
  clientCaPem,
  createX509CertificateImplementation = (raw) => new X509Certificate(raw),
  createPrivateKeyImplementation = createPrivateKey,
  nowImplementation = () => new Date(),
}) {
  try {
    const now = nowImplementation();
    const timestamp = now instanceof Date ? now.getTime() : Number.NaN;
    if (!Number.isFinite(timestamp)) throw new Error('invalid credential-validation clock');

    const serverCertificates = splitCertificatePemBundle(certificatePem, 1, 8)
      .map((pem) => createX509CertificateImplementation(pem));
    const [serverCertificate, ...serverChain] = serverCertificates;
    const clientCaCertificates = splitCertificatePemBundle(clientCaPem, 1, 1)
      .map((pem) => createX509CertificateImplementation(pem));
    const [clientCaCertificate] = clientCaCertificates;
    const privateKey = createPrivateKeyImplementation(privateKeyPem);
    const expectedGatewayUri = `urn:secure-transmission:gateway:${gatewayId}`;
    const subject = String(serverCertificate.subject ?? '')
      .replaceAll(/\r?\n/gu, ', ')
      .trim();
    const extendedKeyUsage = serverCertificate.keyUsage;
    const sanEntries = parsedSubjectAlternativeNames(serverCertificate);

    if (
      serverCertificate.ca !== false
      || subject !== `CN=${gatewayId}`
      || !Array.isArray(extendedKeyUsage)
      || extendedKeyUsage.length !== 1
      || extendedKeyUsage[0] !== SERVER_AUTH_EKU
      || extendedKeyUsage.includes(CLIENT_AUTH_EKU)
      || !certificateIsValidAt(serverCertificate, timestamp)
      || typeof serverCertificate.checkPrivateKey !== 'function'
      || serverCertificate.checkPrivateKey(privateKey) !== true
      || !certificateMatchesExactIdentity(serverCertificate, config.serverIdentity)
      || !sanEntries.some((entry) => (
        entry.type === 'URI' && entry.value === expectedGatewayUri
      ))
      || serverChain.some((certificate) => (
        certificate.ca !== true || !certificateIsValidAt(certificate, timestamp)
      ))
      || clientCaCertificate.ca !== true
      || !certificateIsValidAt(clientCaCertificate, timestamp)
    ) {
      throw new Error('admission TLS certificate profile is invalid');
    }
  } catch (error) {
    throw new GatewayAgentError(
      'INVALID_ADMISSION_TLS_CREDENTIALS',
      'Admission TLS credentials do not match the commissioned gateway identity and client CA profile',
      { cause: error },
    );
  }
}

function certificateAdmissionEvidence(peer, deviceId, createX509Certificate) {
  let certificate;
  try {
    certificate = createX509Certificate(peer.raw);
  } catch (error) {
    throw new GatewayAgentError(
      'ADMISSION_CLIENT_CERTIFICATE_INVALID',
      'Network admission client certificate cannot be decoded',
      { cause: error },
    );
  }
  const subject = String(certificate.subject ?? '').replaceAll(/\r?\n/gu, ', ').trim();
  const legacySubject = certificate.toLegacyObject?.().subject;
  const commonName = typeof legacySubject?.CN === 'string'
    ? legacySubject.CN.trim()
    : null;
  const ike = deviceCertificateIkeIdentities(deviceId, certificate.serialNumber);
  const sanEntries = parsedSubjectAlternativeNames(certificate);
  if (!sanEntries.some((entry) => entry.type === 'URI' && entry.value === ike.deviceUri)) {
    throw new GatewayAgentError(
      'ADMISSION_DEVICE_SAN_MISMATCH',
      'The mTLS certificate URI SAN does not match the commissioned device',
    );
  }
  const firstSan = sanEntries[0];
  if (
    subject !== ike.subjectDn
    || commonName !== ike.ikeIdentity
    || firstSan?.type !== 'DNS'
    || firstSan.value !== ike.ikeIdentity
    || !sanEntries.some((entry) => entry.type === 'URI' && entry.value === ike.credentialUri)
  ) {
    throw new GatewayAgentError(
      'ADMISSION_IKE_IDENTITY_MISMATCH',
      'The device certificate lacks its generation-unique device IKE identity',
    );
  }
  return Object.freeze({
    certificateThumbprint: createHash('sha256').update(peer.raw).digest('hex'),
    allowedIkeIdentities: ike.allowedIkeIdentities,
  });
}

async function listenServer(server, options, errorCode) {
  await new Promise((resolve, reject) => {
    const fail = (error) => {
      server.off('listening', done);
      reject(new GatewayAgentError(
        errorCode,
        'Unable to listen on the strongSwan admission ingress',
        { cause: error },
      ));
    };
    const done = () => {
      server.off('error', fail);
      resolve();
    };
    server.once('error', fail);
    server.once('listening', done);
    server.listen(options);
  });
}

async function closeServer(server) {
  if (server === null) return;
  await new Promise((resolve, reject) => {
    server.close((error) => {
      if (error) reject(error);
      else resolve();
    });
  }).catch((error) => {
    if (error?.code !== 'ERR_SERVER_NOT_RUNNING') throw error;
  });
}

export class StrongSwanAdmissionServer {
  #config;
  #gatewayId;
  #admissionCache;
  #unixServer;
  #networkServer = null;
  #platform;
  #createHttpsServer;
  #readProtectedFile;
  #mkdir;
  #chmod;
  #removeStaleSocket;
  #createX509Certificate;
  #validateNetworkAdmissionCredentials;

  constructor({
    config,
    gatewayId,
    admissionCache,
    platform = process.platform,
    createHttpServerImplementation = createHttpServer,
    createHttpsServerImplementation = createHttpsServer,
    readProtectedFileImplementation = readProtectedFile,
    mkdirImplementation = mkdir,
    chmodImplementation = chmod,
    removeStaleSocketImplementation = removeStaleSocket,
    createX509CertificateImplementation = (raw) => new X509Certificate(raw),
    validateNetworkAdmissionCredentialsImplementation =
      validateNetworkAdmissionCredentials,
  }) {
    if (
      config === null
      || typeof config !== 'object'
      || typeof config.admissionSocketPath !== 'string'
    ) {
      throw new GatewayAgentError(
        'INVALID_ADMISSION_SERVER',
        'strongSwan admission server requires a socket path',
      );
    }
    if (
      typeof gatewayId !== 'string'
      || !/^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$/u.test(gatewayId)
    ) {
      throw new GatewayAgentError(
        'INVALID_ADMISSION_SERVER',
        'strongSwan admission server requires the commissioned gateway ID',
      );
    }
    this.#config = config;
    this.#gatewayId = gatewayId;
    this.#admissionCache = admissionCache;
    this.#platform = platform;
    this.#createHttpsServer = createHttpsServerImplementation;
    this.#readProtectedFile = readProtectedFileImplementation;
    this.#mkdir = mkdirImplementation;
    this.#chmod = chmodImplementation;
    this.#removeStaleSocket = removeStaleSocketImplementation;
    this.#createX509Certificate = createX509CertificateImplementation;
    this.#validateNetworkAdmissionCredentials =
      validateNetworkAdmissionCredentialsImplementation;
    this.#unixServer = createHttpServerImplementation((request, response) => {
      this.#handle(request, response, false).catch((error) => {
        writeJson(response, error?.code === 'ADMISSION_EVIDENCE_NOT_FOUND'
          ? 409
          : error instanceof GatewayAgentError ? 400 : 500, {
          error: error.code ?? 'ADMISSION_REQUEST_FAILED',
        });
      });
    });
  }

  async listen() {
    if (this.#platform === 'win32') {
      throw new GatewayAgentError(
        'UNSUPPORTED_PLATFORM',
        'strongSwan admission socket requires a Unix gateway',
      );
    }
    const socketPath = this.#config.admissionSocketPath;
    if (
      posixPath.normalize(socketPath) !== socketPath
      || !socketPath.startsWith('/')
      || socketPath.includes('/../')
      || socketPath.endsWith('/..')
    ) {
      throw new GatewayAgentError(
        'INVALID_ADMISSION_SOCKET',
        'Admission socket path is invalid',
      );
    }
    await this.#mkdir(dirname(socketPath), { recursive: true, mode: 0o700 });
    await this.#removeStaleSocket(socketPath, this.#platform);
    await listenServer(
      this.#unixServer,
      { path: socketPath, exclusive: true },
      'ADMISSION_SOCKET_LISTEN_FAILED',
    );
    await this.#chmod(socketPath, 0o600);

    if (this.#config.networkAdmission) {
      try {
        await this.#listenNetwork();
      } catch (error) {
        await closeServer(this.#unixServer);
        throw error;
      }
    }
  }

  async close() {
    await Promise.all([
      closeServer(this.#networkServer),
      closeServer(this.#unixServer),
    ]);
  }

  async #listenNetwork() {
    const config = this.#config.networkAdmission;
    const [cert, key, ca] = await Promise.all([
      this.#readProtectedFile(config.serverCertificateFile, {
        name: 'Admission TLS server certificate',
        maxBytes: 65_536,
      }),
      this.#readProtectedFile(config.serverKeyFile, {
        name: 'Admission TLS server private key',
        maxBytes: 32_768,
      }),
      this.#readProtectedFile(config.clientCaFile, {
        name: 'Admission TLS client CA',
        maxBytes: 65_536,
      }),
    ]);
    this.#validateNetworkAdmissionCredentials({
      config,
      gatewayId: this.#gatewayId,
      certificatePem: cert,
      privateKeyPem: key,
      clientCaPem: ca,
    });
    this.#networkServer = this.#createHttpsServer({
      cert,
      key,
      ca,
      requestCert: true,
      rejectUnauthorized: true,
      minVersion: 'TLSv1.3',
      maxVersion: 'TLSv1.3',
      honorCipherOrder: true,
      secureOptions: cryptoConstants.SSL_OP_NO_RENEGOTIATION,
    }, (request, response) => {
      this.#handle(request, response, true).catch((error) => {
        writeJson(response, error?.code === 'ADMISSION_EVIDENCE_NOT_FOUND'
          ? 409
          : error instanceof GatewayAgentError ? 400 : 500, {
          error: error.code ?? 'ADMISSION_REQUEST_FAILED',
        });
      });
    });
    await listenServer(
      this.#networkServer,
      {
        host: config.listenAddress,
        port: config.listenPort,
        exclusive: true,
      },
      'ADMISSION_NETWORK_LISTEN_FAILED',
    );
  }

  async #handle(request, response, networkMtls) {
    if (
      request.method === 'POST'
      && request.url === '/admission-evidence'
    ) {
      await this.#handleEvidence(request, response, networkMtls);
      return;
    }
    if (request.method !== 'POST' || request.url !== '/admissions') {
      writeJson(response, 404, { error: 'not_found' });
      return;
    }
    if (!String(request.headers['content-type'] ?? '').startsWith('application/json')) {
      throw new GatewayAgentError(
        'INVALID_ADMISSION_CONTENT_TYPE',
        'Admission request must be application/json',
      );
    }
    const peerCertificate = networkMtls
      ? authenticatedPeerCertificate(request)
      : null;
    const certificateThumbprint = networkMtls
      ? createHash('sha256').update(peerCertificate.raw).digest('hex')
      : request.headers[CERTIFICATE_THUMBPRINT_HEADER];
    if (!networkMtls && (
      typeof certificateThumbprint !== 'string'
      || certificateThumbprint.length === 0
    )) {
      throw new GatewayAgentError(
        'ADMISSION_CERTIFICATE_THUMBPRINT_MISSING',
        'Local admission request lacks the client certificate thumbprint header',
      );
    }
    if (
      networkMtls
      && request.headers[CERTIFICATE_THUMBPRINT_HEADER] !== undefined
    ) {
      throw new GatewayAgentError(
        'ADMISSION_FORWARDED_CERTIFICATE_FORBIDDEN',
        'Network admission does not accept forwarded certificate identity',
      );
    }
    let body;
    try {
      body = JSON.parse(await readBody(request));
    } catch (error) {
      throw new GatewayAgentError(
        'INVALID_ADMISSION_JSON',
        'Admission request body is not valid JSON',
        { cause: error },
      );
    }
    if (!isPlainObject(body)) {
      throw new GatewayAgentError(
        'INVALID_ADMISSION_REQUEST',
        'Admission request body must be an object',
      );
    }
    rejectForbiddenProperties(body);
    requireExactAdmissionKeys(body);
    if (networkMtls && body.certificate_der_base64 !== undefined) {
      throw new GatewayAgentError(
        'ADMISSION_FORWARDED_CERTIFICATE_FORBIDDEN',
        'Network admission does not accept caller-supplied certificate material',
      );
    }
    if (
      body.certificate_thumbprint_sha256 !== undefined
      && body.certificate_thumbprint_sha256 !== certificateThumbprint
    ) {
      throw new GatewayAgentError(
        'ADMISSION_CERTIFICATE_THUMBPRINT_MISMATCH',
        'Admission body and mTLS certificate thumbprint do not match',
      );
    }
    let evidencePeerCertificate = peerCertificate;
    if (!networkMtls) {
      if (
        typeof body.certificate_der_base64 !== 'string'
        || body.certificate_der_base64.length < 172
        || body.certificate_der_base64.length > 8_192
        || !/^[A-Za-z0-9+/]+={0,2}$/u.test(body.certificate_der_base64)
      ) {
        throw new GatewayAgentError(
          'ADMISSION_CLIENT_CERTIFICATE_INVALID',
          'Private Unix admission requires one canonical public certificate',
        );
      }
      const raw = Buffer.from(body.certificate_der_base64, 'base64');
      if (
        raw.byteLength < 128
        || raw.toString('base64') !== body.certificate_der_base64
      ) {
        throw new GatewayAgentError(
          'ADMISSION_CLIENT_CERTIFICATE_INVALID',
          'Private Unix admission certificate is invalid',
        );
      }
      evidencePeerCertificate = { raw };
    }
    const deviceId = requireUuid(body.device_id, 'admission.deviceId');
    const certificateEvidence = certificateAdmissionEvidence(
      evidencePeerCertificate,
      deviceId,
      this.#createX509Certificate,
    );
    if (
      normalizeCertificateThumbprint(certificateThumbprint)
      !== certificateEvidence.certificateThumbprint
    ) {
      throw new GatewayAgentError(
        'ADMISSION_CERTIFICATE_THUMBPRINT_MISMATCH',
        'Admission certificate digest does not match its certificate',
      );
    }
    this.#admissionCache.submit({
      remoteIdentity: body.remote_identity,
      certificateThumbprint: certificateEvidence.certificateThumbprint,
      allowedIkeIdentities: certificateEvidence.allowedIkeIdentities,
      assertion: body.assertion,
      deviceId,
    });
    response.writeHead(204, {
      'cache-control': 'no-store',
    });
    response.end();
  }

  async #handleEvidence(request, response, networkMtls) {
    if (!networkMtls) {
      throw new GatewayAgentError(
        'ADMISSION_EVIDENCE_MTLS_REQUIRED',
        'Authenticated IKE evidence is available only to the network mTLS peer',
      );
    }
    if (!String(request.headers['content-type'] ?? '').startsWith('application/json')) {
      throw new GatewayAgentError(
        'INVALID_ADMISSION_CONTENT_TYPE',
        'Admission evidence request must be application/json',
      );
    }
    if (request.headers[CERTIFICATE_THUMBPRINT_HEADER] !== undefined) {
      throw new GatewayAgentError(
        'ADMISSION_FORWARDED_CERTIFICATE_FORBIDDEN',
        'Admission evidence does not accept forwarded certificate identity',
      );
    }
    const peerCertificate = authenticatedPeerCertificate(request);
    let body;
    try {
      body = JSON.parse(await readBody(request));
    } catch (error) {
      throw new GatewayAgentError(
        'INVALID_ADMISSION_JSON',
        'Admission evidence request body is not valid JSON',
        { cause: error },
      );
    }
    if (!isPlainObject(body)) {
      throw new GatewayAgentError(
        'INVALID_ADMISSION_REQUEST',
        'Admission evidence request body must be an object',
      );
    }
    rejectForbiddenProperties(body);
    const expectedKeys = new Set([
      'certificate_thumbprint_sha256',
      'device_id',
      'remote_identity',
    ]);
    if (
      Object.keys(body).some((key) => !expectedKeys.delete(key))
      || expectedKeys.size !== 0
    ) {
      throw new GatewayAgentError(
        'INVALID_ADMISSION_REQUEST',
        'Admission evidence request contains missing or unsupported fields',
      );
    }
    const deviceId = requireUuid(body.device_id, 'admission evidence device ID');
    const certificateEvidence = certificateAdmissionEvidence(
      peerCertificate,
      deviceId,
      this.#createX509Certificate,
    );
    const suppliedThumbprint = normalizeCertificateThumbprint(
      body.certificate_thumbprint_sha256,
    );
    if (suppliedThumbprint !== certificateEvidence.certificateThumbprint) {
      throw new GatewayAgentError(
        'ADMISSION_CERTIFICATE_THUMBPRINT_MISMATCH',
        'Admission evidence certificate digest does not match its mTLS peer',
      );
    }
    const evidence = this.#admissionCache.claimEvidence({
      admissionIdentity: body.remote_identity,
      certificateThumbprint: suppliedThumbprint,
      deviceId,
    });
    if (!certificateEvidence.allowedIkeIdentities.includes(
      evidence.authenticatedIkeIdentity,
    )) {
      throw new GatewayAgentError(
        'ADMISSION_IKE_IDENTITY_MISMATCH',
        'Authenticated IKE evidence is not bound to this certificate generation',
      );
    }
    writeJson(response, 200, {
      kind: 'secure-transmission.ike-admission-evidence.v1',
      device_id: evidence.deviceId,
      tunnel_instance_id: evidence.tunnelInstanceId,
      certificate_thumbprint_sha256: evidence.certificateThumbprint,
      authenticated_ike_identity: evidence.authenticatedIkeIdentity,
    });
  }
}
