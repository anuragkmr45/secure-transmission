import { describe, expect, it } from 'vitest';
import {
  ipv4CidrsOverlap,
  isUsableIpv4HostInCidr,
  parseIpv4Cidr,
} from '../src/domain/ipv4-cidr.js';

describe('IPv4 tunnel pools', () => {
  it('canonicalizes a CIDR and accepts only usable host addresses', () => {
    const pool = parseIpv4Cidr('10.90.8.45/24');
    expect(pool.canonical).toBe('10.90.8.0/24');
    expect(isUsableIpv4HostInCidr('10.90.8.1', pool)).toBe(true);
    expect(isUsableIpv4HostInCidr('10.90.8.254', pool)).toBe(true);
    expect(isUsableIpv4HostInCidr('10.90.8.0', pool)).toBe(false);
    expect(isUsableIpv4HostInCidr('10.90.8.255', pool)).toBe(false);
    expect(isUsableIpv4HostInCidr('10.90.9.1', pool)).toBe(false);
    expect(isUsableIpv4HostInCidr('2001:db8::1', pool)).toBe(false);
  });

  it('detects overlap and rejects malformed input', () => {
    expect(ipv4CidrsOverlap(parseIpv4Cidr('10.1.0.0/24'), parseIpv4Cidr('10.1.0.128/25'))).toBe(true);
    expect(ipv4CidrsOverlap(parseIpv4Cidr('10.1.0.0/24'), parseIpv4Cidr('10.1.1.0/24'))).toBe(false);
    expect(() => parseIpv4Cidr('10.1.0.0/99')).toThrow(/prefix/u);
    expect(() => parseIpv4Cidr('not-an-address/24')).toThrow(/IPv4/u);
  });
});
