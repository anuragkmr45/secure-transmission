import { isIP } from 'node:net';
import { DomainError } from '../errors.js';
import type { Application, BackendTarget } from '../types.js';

type PublishedApplicationManifest = Pick<Application, 'status' | 'vip_address' | 'listener_protocol' | 'listener_port' | 'backends' | 'tls_mode'>;

function ipv4Octets(value: string): number[] | null {
  if (isIP(value) !== 4) return null;
  const octets = value.split('.').map((octet) => Number.parseInt(octet, 10));
  return octets.length === 4 && octets.every((octet) => Number.isInteger(octet) && octet >= 0 && octet <= 255)
    ? octets
    : null;
}

function isSiteRoutableUnicastIpv4(value: string): boolean {
  const octets = ipv4Octets(value);
  if (octets === null) return false;
  const first = octets[0]!;
  const second = octets[1]!;
  const third = octets[2]!;
  const fourth = octets[3]!;

  if (first === 0) return false;
  if (first === 10) return true;
  if (first === 172 && second >= 16 && second <= 31) return true;
  if (first === 192 && second === 168) return true;
  if (first === 100 && second >= 64 && second <= 127) return true;
  if (first === 198 && (second === 18 || second === 19)) return true;
  if (first === 127) return false;
  if (first === 169 && second === 254) return false;
  if (first >= 224) return false;
  if (first === 255 && second === 255 && third === 255 && fourth === 255) return false;
  if (first === 192 && second === 0 && third === 0) return false;
  if (first === 192 && second === 0 && third === 2) return false;
  if (first === 198 && second === 51 && third === 100) return false;
  if (first === 203 && second === 0 && third === 113) return false;

  return true;
}

function normalizedBackendName(backend: BackendTarget): string {
  return backend.name.trim().toLowerCase();
}

function backendTuple(backend: BackendTarget): string {
  return `${backend.host}:${backend.port}/${backend.protocol}`;
}

function collectPublishedApplicationManifestErrors(application: PublishedApplicationManifest): string[] {
  if (application.status !== 'published') return [];

  const errors: string[] = [];
  if (application.vip_address === null || !isSiteRoutableUnicastIpv4(application.vip_address)) {
    errors.push('a site-routable unicast IPv4 VIP');
  }
  if (application.listener_protocol !== 'tcp'
    || !Number.isSafeInteger(application.listener_port)
    || application.listener_port < 1
    || application.listener_port > 65_535) {
    errors.push('one valid TCP frontend listener');
  }
  if (application.backends.length === 0) {
    errors.push('at least one backend target');
    return errors;
  }

  const backendNames = application.backends.map(normalizedBackendName);
  if (new Set(backendNames).size !== backendNames.length) {
    errors.push('unique backend target names');
  }

  const backendTuples = application.backends.map(backendTuple);
  if (new Set(backendTuples).size !== backendTuples.length) {
    errors.push('unique backend host/port/protocol tuples');
  }

  for (const backend of application.backends) {
    if (!isSiteRoutableUnicastIpv4(backend.host)) {
      errors.push('backend targets with site-routable unicast IPv4 addresses');
      break;
    }
  }

  if (['reencrypt', 'mtls'].includes(application.tls_mode)
    && application.backends.some((backend) => backend.protocol !== 'https')) {
    errors.push('HTTPS backend targets for re-encrypt or mTLS modes');
  }

  if (application.vip_address !== null) {
    const backendUsesVip = application.backends.some((backend) => backend.host === application.vip_address);
    if (backendUsesVip) {
      errors.push('backend targets that are separate from the protected VIP');
    }

    const backendCollidesWithListener = application.backends.some(
      (backend) => backend.host === application.vip_address && backend.port === application.listener_port,
    );
    if (backendCollidesWithListener) {
      errors.push('backend targets that do not collide with the frontend listener');
    }
  }

  return errors;
}

export function hasCompletePublishedApplicationManifest(
  application: PublishedApplicationManifest,
): boolean {
  return collectPublishedApplicationManifestErrors(application).length === 0;
}

export function validatePublishedApplicationManifest(
  application: PublishedApplicationManifest,
): void {
  const errors = collectPublishedApplicationManifestErrors(application);
  if (errors.length > 0) {
    throw new DomainError(
      'PUBLISHED_APPLICATION_MANIFEST_INVALID',
      `Published applications require ${errors.join(', ')}`,
      422,
    );
  }
}
