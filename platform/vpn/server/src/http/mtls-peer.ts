import { X509Certificate } from 'node:crypto';
import { BlockList, isIP } from 'node:net';
import type { TLSSocket } from 'node:tls';
import type { FastifyRequest } from 'fastify';
import { normalizeCertificateThumbprintSha256 } from '../domain/tunnel-assertion.js';
import { DomainError } from '../errors.js';

export interface MtlsProxyHeaderConfig {
  trustMtlsProxyHeaders: boolean;
  mtlsProxyCidrs: readonly string[];
}

export function directPeerThumbprint(request: FastifyRequest): string | null {
  const socket = request.raw.socket as TLSSocket;
  if (!socket.authorized || typeof socket.getPeerCertificate !== 'function') return null;
  const certificate = socket.getPeerCertificate();
  if (!certificate || typeof certificate.fingerprint256 !== 'string') return null;
  return normalizeCertificateThumbprintSha256(certificate.fingerprint256);
}

export function immediatePeerIsAllowed(remoteAddress: string | undefined, cidrs: readonly string[]): boolean {
  if (!remoteAddress) return false;
  const normalizedAddress = remoteAddress.startsWith('::ffff:') && isIP(remoteAddress.slice(7)) === 4
    ? remoteAddress.slice(7)
    : remoteAddress;
  const family = isIP(normalizedAddress);
  if (family === 0) return false;
  const allowlist = new BlockList();
  for (const entry of cidrs) {
    const separator = entry.lastIndexOf('/');
    const address = separator === -1 ? entry : entry.slice(0, separator);
    const addressFamily = isIP(address);
    const maximumPrefix = addressFamily === 4 ? 32 : 128;
    const prefix = separator === -1 ? maximumPrefix : Number(entry.slice(separator + 1));
    allowlist.addSubnet(address, prefix, addressFamily === 4 ? 'ipv4' : 'ipv6');
  }
  return allowlist.check(normalizedAddress, family === 4 ? 'ipv4' : 'ipv6');
}

export function proxyPeerThumbprint(
  request: FastifyRequest,
  config: MtlsProxyHeaderConfig,
): string | null {
  if (!config.trustMtlsProxyHeaders) return null;
  const verified = request.headers['x-st-client-cert-verified'];
  const encodedCertificate = request.headers['x-st-client-cert'];
  const legacyThumbprint = request.headers['x-st-client-cert-sha256'];
  const hasIdentityHeader = verified !== undefined || encodedCertificate !== undefined || legacyThumbprint !== undefined;
  if (!immediatePeerIsAllowed(request.raw.socket.remoteAddress, config.mtlsProxyCidrs)) {
    if (hasIdentityHeader) {
      throw new DomainError(
        'UNTRUSTED_MTLS_PROXY',
        'Client certificate identity headers came from an untrusted immediate peer',
        400,
      );
    }
    return null;
  }
  if (
    verified !== 'SUCCESS'
    || typeof encodedCertificate !== 'string'
    || encodedCertificate.length < 256
    || encodedCertificate.length > 16_384
    || legacyThumbprint !== undefined
  ) {
    return null;
  }
  try {
    const pem = decodeURIComponent(encodedCertificate);
    if (
      !/^-----BEGIN CERTIFICATE-----\r?\n[\s\S]+-----END CERTIFICATE-----\r?\n?$/u.test(pem)
      || pem.includes('\0')
    ) {
      return null;
    }
    const certificate = new X509Certificate(pem);
    const now = Date.now();
    if (Date.parse(certificate.validFrom) > now || Date.parse(certificate.validTo) <= now) return null;
    return normalizeCertificateThumbprintSha256(certificate.fingerprint256);
  } catch {
    return null;
  }
}

export function peerThumbprint(
  request: FastifyRequest,
  config: MtlsProxyHeaderConfig,
): string {
  const direct = directPeerThumbprint(request);
  const proxied = proxyPeerThumbprint(request, config);
  if (direct && proxied && direct !== proxied) {
    throw new DomainError('AMBIGUOUS_DEVICE_CERTIFICATE', 'Device certificate identities disagree', 400);
  }
  const value = direct ?? proxied;
  if (!value) {
    throw new DomainError('DEVICE_CERTIFICATE_REQUIRED', 'A verified device certificate is required', 401);
  }
  return value;
}
