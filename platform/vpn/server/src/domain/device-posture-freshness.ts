import type { DevicePostureReport } from '../types.js';

export const DEFAULT_DEVICE_POSTURE_MAX_AGE_SECONDS = 15 * 60;

export type DevicePostureFreshnessReason =
  | 'fresh'
  | 'missing'
  | 'stale'
  | 'received_at_invalid'
  | 'certificate_binding_changed'
  | 'assessment_rejected';

export interface DevicePostureFreshness {
  fresh: boolean;
  reason: DevicePostureFreshnessReason;
  expiresAtMs: number | null;
}

/**
 * Evaluates only server-authoritative posture metadata. The device's
 * self-reported observation timestamp is intentionally not an authorization
 * clock; freshness starts when the broker committed the report.
 */
export function evaluateDevicePostureFreshness(
  report: DevicePostureReport | null,
  expectedCertificateThumbprintSha256: string,
  evaluatedAtMs: number,
  maximumAgeSeconds = DEFAULT_DEVICE_POSTURE_MAX_AGE_SECONDS,
): DevicePostureFreshness {
  if (!Number.isFinite(evaluatedAtMs) || !validMaximumAge(maximumAgeSeconds)) {
    return { fresh: false, reason: 'received_at_invalid', expiresAtMs: null };
  }
  if (!report) return { fresh: false, reason: 'missing', expiresAtMs: null };

  const receivedAtMs = Date.parse(report.received_at);
  if (!Number.isFinite(receivedAtMs) || receivedAtMs > evaluatedAtMs) {
    return { fresh: false, reason: 'received_at_invalid', expiresAtMs: null };
  }
  const expiresAtMs = receivedAtMs + maximumAgeSeconds * 1000;
  // The instant at the age boundary is stale. This keeps the server decision,
  // client gate, and gateway policy revalidation deadline unambiguous.
  if (evaluatedAtMs >= expiresAtMs) {
    return { fresh: false, reason: 'stale', expiresAtMs };
  }
  if (
    !/^[a-f0-9]{64}$/u.test(expectedCertificateThumbprintSha256)
    || report.certificate_thumbprint_sha256 !== expectedCertificateThumbprintSha256
  ) {
    return { fresh: false, reason: 'certificate_binding_changed', expiresAtMs };
  }
  if (report.assessment === 'quarantine' || report.auto_quarantined) {
    return { fresh: false, reason: 'assessment_rejected', expiresAtMs };
  }
  return { fresh: true, reason: 'fresh', expiresAtMs };
}

function validMaximumAge(value: number): boolean {
  return Number.isSafeInteger(value) && value >= 360 && value <= 3_600;
}
