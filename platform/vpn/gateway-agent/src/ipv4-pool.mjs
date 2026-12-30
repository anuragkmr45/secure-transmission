import { GatewayAgentError } from './errors.mjs';
import { integerToIpv4, ipv4ToInteger, parseIpv4Cidr } from './validation.mjs';

export class Ipv4Pool {
  #cidr;
  #reserved;
  #allocated = new Set();
  #cursor;

  constructor(poolConfig, initiallyAllocated = []) {
    this.#cidr = parseIpv4Cidr(poolConfig.cidr, 'Gateway pool CIDR');
    this.#reserved = new Set(poolConfig.reservedIps.map((ip) => ipv4ToInteger(ip).toString()));
    this.#cursor = this.#cidr.network + 1n;
    for (const ip of initiallyAllocated) this.reserve(ip);
  }

  allocate() {
    const first = this.#cidr.network + 1n;
    const last = this.#cidr.broadcast - 1n;
    const capacity = last - first + 1n;
    let candidate = this.#cursor;
    for (let checked = 0n; checked < capacity; checked += 1n) {
      if (candidate > last) candidate = first;
      const key = candidate.toString();
      if (!this.#reserved.has(key) && !this.#allocated.has(key)) {
        this.#allocated.add(key);
        this.#cursor = candidate + 1n;
        return integerToIpv4(candidate);
      }
      candidate += 1n;
    }
    throw new GatewayAgentError('IP_POOL_EXHAUSTED', 'This gateway has no unallocated tunnel IPv4 addresses');
  }

  reserve(ip) {
    const value = ipv4ToInteger(ip, 'Tunnel session IP');
    if (value <= this.#cidr.network || value >= this.#cidr.broadcast) {
      throw new GatewayAgentError('IP_OUTSIDE_POOL', 'Tunnel session IP is outside this gateway pool');
    }
    const key = value.toString();
    if (this.#reserved.has(key) || this.#allocated.has(key)) {
      throw new GatewayAgentError('IP_ALREADY_ALLOCATED', 'Tunnel session IP is reserved or already allocated');
    }
    this.#allocated.add(key);
    if (value === this.#cursor) this.#cursor += 1n;
  }

  release(ip) {
    const value = ipv4ToInteger(ip, 'Tunnel session IP');
    this.#allocated.delete(value.toString());
  }

  has(ip) {
    return this.#allocated.has(ipv4ToInteger(ip).toString());
  }

  get netmask() {
    return this.#cidr.netmask;
  }

  get allocatedCount() {
    return this.#allocated.size;
  }
}
