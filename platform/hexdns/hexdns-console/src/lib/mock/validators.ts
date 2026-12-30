import type { RecordType } from "./types";

export const fqdnRe = /^(?=.{1,253}$)([a-z0-9_]([a-z0-9-_]{0,61}[a-z0-9_])?\.)+[a-z]{2,}$/i;
export const labelRe =
  /^(@|\*|[a-z0-9_]([a-z0-9-_]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9-_]{0,61}[a-z0-9_])?)*)$/i;
export const ipv4Re = /^(25[0-5]|2[0-4]\d|[01]?\d?\d)(\.(25[0-5]|2[0-4]\d|[01]?\d?\d)){3}$/;
export const ipv6Re = /^[0-9a-f:]+$/i;

export function validateRecord(type: RecordType, value: string): string | null {
  const v = value.trim();
  if (!v) return "Value is required";
  switch (type) {
    case "A":
      return ipv4Re.test(v) ? null : "Must be a valid IPv4 address";
    case "AAAA":
      return ipv6Re.test(v) && v.includes(":") ? null : "Must be a valid IPv6 address";
    case "CNAME":
    case "NS":
      return fqdnRe.test(v) ? null : "Must be a fully-qualified domain name";
    case "MX": {
      const [pref, host] = v.split(/\s+/);
      if (!pref || !host) return "Format: <preference> <hostname>";
      if (!/^\d+$/.test(pref)) return "Preference must be numeric";
      if (!fqdnRe.test(host)) return "Hostname must be a valid FQDN";
      return null;
    }
    case "SRV": {
      const parts = v.split(/\s+/);
      if (parts.length !== 4) return "Format: <priority> <weight> <port> <target>";
      if (!fqdnRe.test(parts[3])) return "Target must be a valid FQDN";
      return null;
    }
    case "TXT":
      return v.length <= 512 ? null : "TXT value too long";
    case "PTR":
      return fqdnRe.test(v) ? null : "PTR must point to a valid FQDN";
    case "CAA": {
      const parts = v.split(/\s+/);
      if (parts.length < 3) return "Format: <flags> <tag> <value>";
      return null;
    }
    case "SOA":
      return null;
    default:
      return null;
  }
}

export function validateLabel(name: string): string | null {
  if (!name) return "Name is required";
  if (name === "@") return null;
  if (!labelRe.test(name)) return "Invalid hostname label";
  return null;
}

export function riskScore(input: {
  type: RecordType;
  isDelete: boolean;
  isApex: boolean;
  zoneIsProd: boolean;
}): { score: number; risk: "low" | "medium" | "high" | "critical" } {
  let s = 10;
  if (input.isDelete) s += 25;
  if (input.isApex) s += 30;
  if (input.zoneIsProd) s += 25;
  if (input.type === "NS" || input.type === "SOA" || input.type === "MX") s += 20;
  if (input.type === "CAA") s += 10;
  const risk: "low" | "medium" | "high" | "critical" =
    s >= 75 ? "critical" : s >= 50 ? "high" : s >= 30 ? "medium" : "low";
  return { score: Math.min(s, 100), risk };
}
