import { describe, expect, it, vi } from 'vitest';
import type { AuditService } from '../src/audit/service.js';
import { verifyDeviceBootstrapAuthorization } from '../src/domain/device-bootstrap-authorization.js';
import { issueApprovedDeviceBootstrap } from '../src/domain/device-bootstrap-issuance.js';
import type { ControlPlaneStore } from '../src/store/types.js';

const deviceId = '22222222-2222-4222-8222-222222222222';
const configuration = { hmacSecret: 'isolated-bootstrap-fixture-at-least-thirty-two-bytes', maximumLifetimeSeconds: 900 };
function input({ status = 'active', enrolled = false } = {}) {
  const store = { getDevice: async () => ({ id: deviceId, status }), getDeviceTunnelCredential: async () => enrolled ? { device_id: deviceId } : null } as unknown as ControlPlaneStore;
  const mutate = vi.fn(async (_record, operation) => operation(store));
  return { deviceId, configuration, store, audit: { mutate } as unknown as AuditService, approver: 'PKI test owner', changeId: 'TEST-ENROLL-001', lifetimeSeconds: 300, mutate };
}
describe('audited cross-platform bootstrap issuance', () => {
  it('issues a device-bound short-lived one-use bearer and audits the approval without its secret', async () => {
    const options = input(); const issued = await issueApprovedDeviceBootstrap(options);
    expect(verifyDeviceBootstrapAuthorization(configuration, `Bearer ${issued.authorization}`, deviceId).deviceId).toBe(deviceId);
    const record = options.mutate.mock.calls[0]?.[0];
    expect(record).toMatchObject({ action: 'device_certificate.bootstrap_authorize', details: { approved_by: 'PKI test owner', change_id: 'TEST-ENROLL-001' } });
    expect(JSON.stringify(record)).not.toContain(issued.authorization);
  });
  it('rejects already enrolled or inactive devices rather than replacing their credential', async () => {
    await expect(issueApprovedDeviceBootstrap(input({ enrolled: true }))).rejects.toMatchObject({ code: 'DEVICE_ALREADY_ENROLLED' });
    await expect(issueApprovedDeviceBootstrap(input({ status: 'quarantined' }))).rejects.toMatchObject({ code: 'DEVICE_NOT_ACTIVE' });
  });
  it('rejects missing approval/change and excessive lifetime before issuance', async () => {
    for (const invalid of [{ approver: '' }, { changeId: '' }, { lifetimeSeconds: 901 }, { lifetimeSeconds: 0 }]) {
      await expect(issueApprovedDeviceBootstrap({ ...input(), ...invalid })).rejects.toMatchObject({ code: 'BOOTSTRAP_APPROVAL_INVALID' });
    }
  });
});
