import { describe, expect, it } from 'vitest';
import {
  evaluateDevicePostureFreshness,
} from '../src/domain/device-posture-freshness.js';
import type { DevicePostureReport } from '../src/types.js';

const evaluatedAt = Date.parse('2026-08-09T10:30:00.000Z');
const thumbprint = 'a'.repeat(64);

function report(patch: Partial<DevicePostureReport> = {}): DevicePostureReport {
  return {
    id: '11111111-1111-4111-8111-111111111111',
    device_id: '22222222-2222-4222-8222-222222222222',
    generation: 1,
    nonce_sha256: 'b'.repeat(64),
    certificate_thumbprint_sha256: thumbprint,
    observed_at: '2026-08-09T10:29:00.000Z',
    received_at: '2026-08-09T10:29:00.000Z',
    compared_to_report_id: null,
    report_sha256: 'c'.repeat(64),
    measurements: {},
    assessment: 'healthy',
    auto_quarantined: false,
    correlation_id: 'd'.repeat(32),
    created_at: '2026-08-09T10:29:00.000Z',
    ...patch,
  };
}

describe('device posture authorization freshness', () => {
  it('requires a report and expires it at the exact configured age boundary', () => {
    expect(evaluateDevicePostureFreshness(null, thumbprint, evaluatedAt, 900)).toMatchObject({
      fresh: false,
      reason: 'missing',
    });
    expect(evaluateDevicePostureFreshness(report(), thumbprint, evaluatedAt, 900)).toMatchObject({
      fresh: true,
      reason: 'fresh',
    });
    expect(evaluateDevicePostureFreshness(report({
      received_at: '2026-08-09T10:15:00.000Z',
    }), thumbprint, evaluatedAt, 900)).toMatchObject({
      fresh: false,
      reason: 'stale',
      expiresAtMs: evaluatedAt,
    });
  });

  it('fails closed on a future receipt, certificate change, or quarantine assessment', () => {
    expect(evaluateDevicePostureFreshness(report({
      received_at: '2026-08-09T10:30:00.001Z',
    }), thumbprint, evaluatedAt, 900).reason).toBe('received_at_invalid');
    expect(evaluateDevicePostureFreshness(
      report(),
      'e'.repeat(64),
      evaluatedAt,
      900,
    ).reason).toBe('certificate_binding_changed');
    expect(evaluateDevicePostureFreshness(report({
      assessment: 'quarantine',
      auto_quarantined: true,
    }), thumbprint, evaluatedAt, 900).reason).toBe('assessment_rejected');
  });
});
