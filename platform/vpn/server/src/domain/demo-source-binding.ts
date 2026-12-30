import { isIP } from 'node:net';
import { DomainError } from '../errors.js';
import {
  isUsableIpv4HostInCidr,
  type Ipv4Cidr,
} from './ipv4-cidr.js';

export type DemoSourceBindingMode = 'exact-ip' | 'shared-nat';

export interface DemoObservedSource {
  mode: DemoSourceBindingMode;
  observedSourceIp: string;
}

export interface DemoSourceBinding {
  mode: DemoSourceBindingMode;
  observedSourceIp: string;
  expectedSourceIp: string;
}

export interface DemoSourceBindingInput {
  expectedSourceIp: unknown;
  observedSourceIp: string;
  demoLanCidr?: Ipv4Cidr | undefined;
  demoSharedNatSourceIp?: string | undefined;
}

export type DemoObservedSourceInput = Omit<
  DemoSourceBindingInput,
  'expectedSourceIp'
>;

/**
 * Classifies the framework-derived source before a token lookup reveals the
 * expected device address. A normal source must be a usable demo-LAN host; the
 * only exception is the one exact shared-NAT address from validated config.
 */
export function requireDemoObservedSource(
  input: DemoObservedSourceInput,
): DemoObservedSource {
  const observedSourceIp = normalizeIpv4(input.observedSourceIp);
  if (!input.demoLanCidr || !observedSourceIp) throw sourceRejected();
  if (isUsableIpv4HostInCidr(observedSourceIp, input.demoLanCidr)) {
    return { mode: 'exact-ip', observedSourceIp };
  }
  if (
    input.demoSharedNatSourceIp
    && observedSourceIp === input.demoSharedNatSourceIp
  ) {
    return { mode: 'shared-nat', observedSourceIp };
  }
  throw sourceRejected();
}

/**
 * Classifies a server-derived source address for a LAN-demo device.
 *
 * Callers must pass the framework's trusted `request.ip`; this helper never
 * reads forwarding headers. Shared-NAT mode is deliberately limited to one
 * exact address that was validated at configuration load time.
 */
export function requireDemoSourceBinding(
  input: DemoSourceBindingInput,
): DemoSourceBinding {
  const expectedSourceIp = typeof input.expectedSourceIp === 'string'
    ? normalizeIpv4(input.expectedSourceIp)
    : null;
  if (
    !input.demoLanCidr
    || !expectedSourceIp
    || !isUsableIpv4HostInCidr(expectedSourceIp, input.demoLanCidr)
  ) {
    throw sourceRejected();
  }

  const observed = requireDemoObservedSource(input);

  if (
    observed.mode === 'exact-ip'
    && observed.observedSourceIp === expectedSourceIp
  ) {
    return {
      mode: 'exact-ip',
      observedSourceIp: observed.observedSourceIp,
      expectedSourceIp,
    };
  }

  if (observed.mode === 'shared-nat') {
    return {
      mode: 'shared-nat',
      observedSourceIp: observed.observedSourceIp,
      expectedSourceIp,
    };
  }

  throw sourceRejected();
}

function normalizeIpv4(value: string): string | null {
  const normalized = value.startsWith('::ffff:') ? value.slice(7) : value;
  return isIP(normalized) === 4 ? normalized : null;
}

function sourceRejected(): DomainError {
  return new DomainError(
    'DEMO_SOURCE_REJECTED',
    'The request did not originate from an approved demo source boundary.',
    403,
  );
}
