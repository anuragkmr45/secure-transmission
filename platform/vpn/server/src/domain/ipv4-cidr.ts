import { isIP } from 'node:net';

export interface Ipv4Cidr {
  canonical: string;
  prefix: number;
  network: number;
  broadcast: number;
}

function ipv4ToNumber(value: string): number {
  if (isIP(value) !== 4) throw new Error(`Invalid IPv4 address: ${value}`);
  return value
    .split('.')
    .map(Number)
    .reduce((result, octet) => ((result << 8) | octet) >>> 0, 0);
}

function numberToIpv4(value: number): string {
  const normalized = value >>> 0;
  return [
    normalized >>> 24,
    (normalized >>> 16) & 0xff,
    (normalized >>> 8) & 0xff,
    normalized & 0xff,
  ].join('.');
}

export function parseIpv4Cidr(value: string): Ipv4Cidr {
  const match = /^([^/]+)\/(\d{1,2})$/u.exec(value);
  if (!match?.[1] || !match[2]) throw new Error(`Invalid IPv4 CIDR: ${value}`);
  const prefix = Number(match[2]);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
    throw new Error(`Invalid IPv4 CIDR prefix: ${value}`);
  }
  const address = ipv4ToNumber(match[1]);
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const network = (address & mask) >>> 0;
  const broadcast = (network | (~mask >>> 0)) >>> 0;
  return {
    canonical: `${numberToIpv4(network)}/${prefix}`,
    prefix,
    network,
    broadcast,
  };
}

export function isUsableIpv4HostInCidr(address: string, cidr: Ipv4Cidr): boolean {
  let numeric: number;
  try {
    numeric = ipv4ToNumber(address);
  } catch {
    return false;
  }
  return numeric > cidr.network && numeric < cidr.broadcast;
}

export function ipv4CidrsOverlap(left: Ipv4Cidr, right: Ipv4Cidr): boolean {
  return left.network <= right.broadcast && right.network <= left.broadcast;
}
