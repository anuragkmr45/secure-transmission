import { createPrivateKey, X509Certificate } from 'node:crypto';
import { request as httpsRequest } from 'node:https';
import { allowedOrigins } from './config.mjs';
import { ClientError, httpsUrl, parseJson, readProtected, requireCondition } from './security.mjs';

export class NodeTransport {
  constructor(config, credential = null) { this.config = config; this.credential = credential; this.origins = new Set(allowedOrigins(config)); }
  async request({ url, method = 'GET', headers = {}, body, clientCertificate = false }) {
    const destination = httpsUrl(url);
    requireCondition(this.origins.has(destination.origin) && ['GET', 'POST'].includes(method), 'HTTP_DESTINATION_REJECTED', 'HTTP destination is outside commissioned trust.');
    const ca = await readProtected(this.config.caPath);
    const options = { method, ca, rejectUnauthorized: true, minVersion: 'TLSv1.2', maxHeaderSize: 16384, agent: false,
      headers: { accept: 'application/json', ...headers } };
    if (clientCertificate) {
      requireCondition(this.config.acceptanceMode && this.credential?.certificatePath && this.credential?.privateKeyPath, 'DEVICE_CREDENTIAL_REQUIRED', 'An enrolled native device credential is required.');
      Object.assign(options, await loadClientIdentity(this.config, this.credential));
    }
    const mapped = this.config.tlsHosts?.[destination.hostname];
    if (mapped) options.lookup = (_host, settings, callback) => settings?.all
      ? callback(null, [{ address: mapped, family: 4 }]) : callback(null, mapped, 4);
    const bytes = body === undefined ? null : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body));
    if (bytes) { requireCondition(bytes.length <= 131072, 'HTTP_BODY_TOO_LARGE', 'Request exceeds the client body limit.'); options.headers['content-type'] ??= 'application/json'; options.headers['content-length'] = bytes.length; }
    return new Promise((resolve, reject) => {
      let completed = false;
      const finish = (error, result) => { if (completed) return; completed = true; clearTimeout(timer); error ? reject(error) : resolve(result); };
      const request = httpsRequest(destination, options, (response) => {
        const chunks = []; let size = 0;
        response.on('data', (chunk) => { size += chunk.length; if (size > 1024 * 1024) request.destroy(new ClientError('HTTP_RESPONSE_TOO_LARGE', 'Response exceeds its size limit.')); else chunks.push(chunk); });
        response.on('error', () => finish(new ClientError('HTTP_TRANSPORT_FAILED', 'The authenticated server response failed.')));
        response.on('end', () => {
          try {
            const text = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks));
            const parsed = text.length && /application\/(?:[a-z.+-]*\+)?json/iu.test(String(response.headers['content-type'] ?? '')) ? parseJson(text) : text;
            finish(null, { status: response.statusCode, headers: response.headers, body: parsed });
          } catch { finish(new ClientError('HTTP_RESPONSE_INVALID', 'Server response was malformed.')); }
        });
      });
      const timer = setTimeout(() => request.destroy(new ClientError('HTTP_TIMEOUT', 'The authenticated request timed out.')), this.config.requestTimeoutMs);
      request.on('error', (error) => finish(error instanceof ClientError ? error : new ClientError('HTTP_TRANSPORT_FAILED', 'Unable to reach the authenticated endpoint.')));
      if (bytes) request.write(bytes); request.end();
    });
  }
}

// Revalidate persisted enrollment material before each mTLS operation. In
// particular, Node/OpenSSL does not discover intermediates from the CA trust
// option: they must accompany the leaf in the client's transmitted chain.
export async function loadClientIdentity(config, credential) {
  requireCondition(credential?.certificatePath && credential?.privateKeyPath && credential?.caPath && config.deviceCaPath,
    'DEVICE_CREDENTIAL_REQUIRED', 'The complete enrolled device credential is required.');
  const [leafPem, issuerPem, anchorPem, key] = await Promise.all([
    readProtected(credential.certificatePath, { maximumBytes: 131072 }),
    readProtected(credential.caPath, { maximumBytes: 131072 }),
    readProtected(config.deviceCaPath, { maximumBytes: 131072 }),
    readProtected(credential.privateKeyPath, { secret: true, maximumBytes: 131072 }),
  ]);
  try {
    const [leaf] = certificates(leafPem, 1);
    const issuers = certificates(issuerPem, 8);
    const [anchor] = certificates(anchorPem, 1);
    const chain = [leaf, ...issuers]; const root = issuers.at(-1); const now = Date.now();
    requireCondition(root.raw.equals(anchor.raw) && root.ca && root.subject === root.issuer && root.verify(root.publicKey),
      'DEVICE_CERTIFICATE_CHAIN_INVALID', 'The device certificate chain does not end at its commissioned root.');
    requireCondition(new Set(chain.map((certificate) => certificate.raw.toString('base64'))).size === chain.length,
      'DEVICE_CERTIFICATE_CHAIN_INVALID', 'The device certificate chain contains duplicate certificates.');
    for (let index = 0; index < chain.length; index++) {
      const certificate = chain[index];
      requireCondition(Date.parse(certificate.validFrom) <= now && Date.parse(certificate.validTo) > now,
        'DEVICE_CERTIFICATE_EXPIRED', 'The device certificate chain is not currently valid.');
      if (index + 1 < chain.length) {
        const issuer = chain[index + 1];
        requireCondition(issuer.ca && certificate.checkIssued(issuer) && certificate.verify(issuer.publicKey),
          'DEVICE_CERTIFICATE_CHAIN_INVALID', 'The ordered device certificate chain is invalid.');
      }
    }
    requireCondition(!leaf.ca && leaf.keyUsage?.includes('1.3.6.1.5.5.7.3.2'),
      'DEVICE_CERTIFICATE_INVALID', 'The device leaf requires client authentication usage.');
    requireCondition(leaf.checkPrivateKey(createPrivateKey(key)), 'DEVICE_KEY_MISMATCH', 'The private key does not match the enrolled device certificate.');
    // A root is already independently pinned by the peer. Send only the leaf
    // and the validated intermediates, in issuer order.
    return { cert: chain.slice(0, -1).map((certificate) => certificate.toString()).join(''), key };
  } catch (error) {
    if (error instanceof ClientError) throw error;
    throw new ClientError('DEVICE_CERTIFICATE_INVALID', 'The stored device certificate or key is malformed.');
  }
}

function certificates(pem, maximum) {
  const blocks = pem.match(/-----BEGIN CERTIFICATE-----[\r\n]+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----/gu) ?? [];
  requireCondition(blocks.length > 0 && blocks.length <= maximum
    && pem.replace(/-----BEGIN CERTIFICATE-----[\r\n]+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----/gu, '').trim() === '',
  'DEVICE_CERTIFICATE_INVALID', 'Expected only a bounded PEM certificate chain.');
  return blocks.map((block) => new X509Certificate(block));
}
export async function expectResponse(transport, request, expected = [200]) {
  const response = await transport.request(request);
  requireCondition(response && expected.includes(response.status), `HTTP_${response?.status ?? 'INVALID'}`, 'The authenticated endpoint rejected this operation.');
  return response;
}
