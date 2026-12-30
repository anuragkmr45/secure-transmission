import type { AuditService } from '../audit/service.js';
import { createDeviceBootstrapAuthorization, type DeviceBootstrapAuthorizationConfiguration } from './device-bootstrap-authorization.js';
import { DomainError } from '../errors.js';
import type { ControlPlaneStore } from '../store/types.js';

export async function issueApprovedDeviceBootstrap(input: {
  deviceId: string;
  approver: string;
  changeId: string;
  lifetimeSeconds: number;
  configuration: DeviceBootstrapAuthorizationConfiguration;
  store: ControlPlaneStore;
  audit: AuditService;
}) {
  if (!/^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u.test(input.deviceId)
      || !/^[A-Za-z0-9][A-Za-z0-9 ._@:-]{2,127}$/u.test(input.approver)
      || !/^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/u.test(input.changeId)
      || !Number.isSafeInteger(input.lifetimeSeconds) || input.lifetimeSeconds < 60
      || input.lifetimeSeconds > Math.min(900, input.configuration.maximumLifetimeSeconds)) {
    throw new DomainError('BOOTSTRAP_APPROVAL_INVALID', 'A device UUID, named approver, change reference and bounded lifetime are required.', 422);
  }
  return input.audit.mutate({ actor_type: 'system', actor_id: 'device-bootstrap-cli',
    action: 'device_certificate.bootstrap_authorize', resource_type: 'device', resource_id: input.deviceId,
    result: 'success', details: { approved_by: input.approver, change_id: input.changeId, lifetime_seconds: input.lifetimeSeconds } },
  async (transaction) => {
    const device = await transaction.getDevice(input.deviceId);
    if (!device || device.status !== 'active') throw new DomainError('DEVICE_NOT_ACTIVE', 'Register and approve an active device before bootstrap.', 403);
    if (await transaction.getDeviceTunnelCredential(input.deviceId)) throw new DomainError('DEVICE_ALREADY_ENROLLED', 'Bootstrap cannot replace an existing device credential; use the governed lifecycle.', 409);
    return createDeviceBootstrapAuthorization(input.configuration, input.deviceId, input.lifetimeSeconds);
  });
}
