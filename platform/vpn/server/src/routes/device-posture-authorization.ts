import {
  evaluateDevicePostureFreshness,
  type DevicePostureFreshness,
} from '../domain/device-posture-freshness.js';
import { DomainError } from '../errors.js';
import type { ControlPlaneStore } from '../store/types.js';
import type { DevicePostureReport } from '../types.js';

export interface FreshDevicePostureAuthorization {
  report: DevicePostureReport;
  freshness: DevicePostureFreshness & { fresh: true; expiresAtMs: number };
}

export async function inspectRecentAcceptedDevicePosture(
  store: ControlPlaneStore,
  deviceId: string,
  certificateThumbprintSha256: string,
  evaluatedAtMs: number,
  maximumAgeSeconds: number,
): Promise<{ report: DevicePostureReport | null; freshness: DevicePostureFreshness }> {
  const report = await store.getLatestDevicePostureReport(deviceId);
  // A report may commit between the caller capturing its request timestamp and
  // this authoritative read. Evaluate no earlier than the completed read so a
  // just-committed server receipt is not misclassified as future data.
  const authorizationAtMs = Math.max(evaluatedAtMs, Date.now());
  return {
    report,
    freshness: evaluateDevicePostureFreshness(
      report,
      certificateThumbprintSha256,
      authorizationAtMs,
      maximumAgeSeconds,
    ),
  };
}

export async function requireRecentAcceptedDevicePosture(
  store: ControlPlaneStore,
  deviceId: string,
  certificateThumbprintSha256: string,
  evaluatedAtMs: number,
  maximumAgeSeconds: number,
): Promise<FreshDevicePostureAuthorization> {
  const inspected = await inspectRecentAcceptedDevicePosture(
    store,
    deviceId,
    certificateThumbprintSha256,
    evaluatedAtMs,
    maximumAgeSeconds,
  );
  if (!inspected.report || !inspected.freshness.fresh || inspected.freshness.expiresAtMs === null) {
    throw postureFreshnessError(inspected.freshness);
  }
  return {
    report: inspected.report,
    freshness: inspected.freshness as DevicePostureFreshness & { fresh: true; expiresAtMs: number },
  };
}

export function postureFreshnessError(freshness: DevicePostureFreshness): DomainError {
  switch (freshness.reason) {
    case 'missing':
      return new DomainError(
        'DEVICE_POSTURE_REPORT_REQUIRED',
        'A certificate-bound device safety check must be accepted before application access',
        403,
      );
    case 'stale':
      return new DomainError(
        'DEVICE_POSTURE_REPORT_STALE',
        'The last accepted device safety check is too old; synchronize posture and reconnect',
        403,
      );
    case 'certificate_binding_changed':
      return new DomainError(
        'DEVICE_POSTURE_CERTIFICATE_BINDING_CHANGED',
        'The latest device safety check is not bound to the active device certificate',
        403,
      );
    case 'assessment_rejected':
      return new DomainError(
        'DEVICE_POSTURE_REJECTED',
        'The latest device safety assessment does not permit application access',
        403,
      );
    default:
      return new DomainError(
        'DEVICE_POSTURE_REPORT_INVALID',
        'The authoritative device safety timestamp or freshness configuration is invalid',
        503,
      );
  }
}
