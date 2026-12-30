import { describe, expect, it } from 'vitest';
import {
  assessDevicePosture,
  type DevicePostureMeasurements,
  type UnixDevicePostureMeasurements,
} from '../src/domain/device-posture.js';

const hash = (value: string) => value.repeat(64).slice(0, 64);

function baseline(): DevicePostureMeasurements {
  return {
    installation_binding_sha256: hash('a'),
    hardware_identity_hmac_sha256: hash('b'),
    tpm_present: true,
    tpm_ek_public_sha256: hash('c'),
    secure_boot_enabled: true,
    os: { family: 'windows', version: '11', build: '26100.1000', architecture: 'x64' },
    client: { version: '1.0.0', executable_sha256: hash('d') },
    wfp: { enforced: true, policy_sha256: hash('e') },
    protected_dns: { enforced: true, policy_sha256: hash('f') },
    network_identity_hmac_sha256: hash('1'),
  };
}

describe('device posture assessment', () => {
  it('keeps network-only drift review-only and does not claim hardware attestation', () => {
    const previous = baseline();
    const current = { ...previous, network_identity_hmac_sha256: hash('2') };
    const result = assessDevicePosture({
      current,
      previous,
      expectedInstallationBindingSha256: previous.installation_binding_sha256,
    });

    expect(result).toMatchObject({ assessment: 'review', auto_quarantine: false });
    expect(result.findings).toEqual([
      expect.objectContaining({
        code: 'network_identity_changed',
        severity: 'info',
        disposition: 'review',
        re_enrollment_required: false,
      }),
    ]);
    expect(result.findings[0]?.guidance).toMatch(/Do not quarantine solely/u);
  });

  it('auto-quarantines only a server-known issued installation binding mismatch', () => {
    const current = { ...baseline(), installation_binding_sha256: hash('9') };
    const result = assessDevicePosture({
      current,
      previous: baseline(),
      expectedInstallationBindingSha256: hash('a'),
    });

    expect(result).toMatchObject({ assessment: 'quarantine', auto_quarantine: true });
    expect(result.findings).toContainEqual(expect.objectContaining({
      code: 'installation_binding_not_issued',
      severity: 'critical',
      disposition: 'auto_quarantine',
      re_enrollment_required: true,
    }));
  });

  it('reports control regressions without presenting self-measurement as remote attestation', () => {
    const previous = baseline();
    const current = {
      ...previous,
      secure_boot_enabled: false,
      wfp: { ...previous.wfp, enforced: false },
      protected_dns: { ...previous.protected_dns, enforced: false },
    };
    const result = assessDevicePosture({
      current,
      previous,
      expectedInstallationBindingSha256: previous.installation_binding_sha256,
    });

    expect(result.auto_quarantine).toBe(false);
    expect(result.findings.map((finding) => finding.code)).toEqual(expect.arrayContaining([
      'secure_boot_disabled',
      'wfp_not_enforced',
      'protected_dns_not_enforced',
    ]));
    expect(result.findings.map((finding) => finding.guidance).join(' ')).toMatch(/remote.attestation/u);
  });

  it('detects unavailable keyed fingerprints without inventing raw or attested identity', () => {
    const previous = baseline();
    const current = {
      ...previous,
      hardware_identity_hmac_sha256: null,
      network_identity_hmac_sha256: null,
    };
    const result = assessDevicePosture({
      current,
      previous,
      expectedInstallationBindingSha256: previous.installation_binding_sha256,
    });

    expect(result).toMatchObject({ assessment: 'review', auto_quarantine: false });
    expect(result.findings.map((finding) => finding.code)).toEqual([
      'hardware_identity_unavailable',
      'network_identity_unavailable',
    ]);
    expect(result.findings.every((finding) => !finding.re_enrollment_required)).toBe(true);
    expect(result.findings.map((finding) => finding.guidance).join(' ')).toMatch(/Raw identifiers must never/u);
  });
});

describe('platform-specific device posture', () => {
  function unix(family: 'linux' | 'macos'): UnixDevicePostureMeasurements {
    const { wfp, os: _os, ...common } = baseline();
    return { ...common, os: { family, version: '24.04', build: '1.0', architecture: 'arm64' },
      traffic_protection: { engine: family === 'linux' ? 'nftables' : 'pf', ...wfp } };
  }
  for (const platform of ['linux', 'macos'] as const) {
    it(`evaluates ${platform} native enforcement without inventing WFP`, () => {
      const current = unix(platform); const previous = structuredClone(current);
      current.traffic_protection.enforced = false;
      const result = assessDevicePosture({ current, previous, expectedInstallationBindingSha256: current.installation_binding_sha256 });
      expect(result.findings).toContainEqual(expect.objectContaining({ code: 'traffic_protection_not_enforced', field: 'traffic_protection.enforced' }));
      expect(result.findings.some((finding) => finding.code.startsWith('wfp'))).toBe(false);
    });
  }
  it('requires re-enrollment when the enrolled operating-system family changes', () => {
    const result = assessDevicePosture({ current: unix('linux'), previous: baseline(), expectedInstallationBindingSha256: hash('a') });
    expect(result).toMatchObject({ assessment: 'quarantine', auto_quarantine: true });
    expect(result.findings).toContainEqual(expect.objectContaining({ code: 'os_platform_changed', re_enrollment_required: true }));
  });
});
