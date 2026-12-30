import { describe, expect, it } from 'vitest';
import {
  requireDemoObservedSource,
  requireDemoSourceBinding,
} from '../src/domain/demo-source-binding.js';
import { parseIpv4Cidr } from '../src/domain/ipv4-cidr.js';

const demoLanCidr = parseIpv4Cidr('192.168.50.0/24');

describe('demo source binding', () => {
  it('accepts the exact approved LAN host, including IPv4-mapped transport form', () => {
    expect(requireDemoSourceBinding({
      expectedSourceIp: '192.168.50.30',
      observedSourceIp: '::ffff:192.168.50.30',
      demoLanCidr,
    })).toEqual({
      mode: 'exact-ip',
      observedSourceIp: '192.168.50.30',
      expectedSourceIp: '192.168.50.30',
    });
  });

  it('accepts only the configured shared-NAT address as the demo exception', () => {
    expect(requireDemoObservedSource({
      observedSourceIp: '10.83.0.1',
      demoLanCidr,
      demoSharedNatSourceIp: '10.83.0.1',
    })).toEqual({ mode: 'shared-nat', observedSourceIp: '10.83.0.1' });
    expect(requireDemoSourceBinding({
      expectedSourceIp: '192.168.50.30',
      observedSourceIp: '10.83.0.1',
      demoLanCidr,
      demoSharedNatSourceIp: '10.83.0.1',
    })).toEqual({
      mode: 'shared-nat',
      observedSourceIp: '10.83.0.1',
      expectedSourceIp: '192.168.50.30',
    });
  });

  it.each([
    '192.168.50.31',
    '192.168.50.0',
    '192.168.50.255',
    '10.83.0.2',
    'not-an-address',
  ])('rejects unapproved observed source %s', (observedSourceIp) => {
    expect(() => requireDemoSourceBinding({
      expectedSourceIp: '192.168.50.30',
      observedSourceIp,
      demoLanCidr,
      demoSharedNatSourceIp: '10.83.0.1',
    })).toThrowError(expect.objectContaining({ code: 'DEMO_SOURCE_REJECTED' }));
  });
});
