import { describe, expect, it } from "bun:test";
import {
  hexShieldApplicationRecordScopes,
  hexShieldDNS01Scopes,
  scopesToText,
} from "./api-token-templates";

describe("api token templates", () => {
  it("generates exact HexShield DNS-01 scopes", () => {
    expect(hexShieldDNS01Scopes({ zone: "hexmon.internal" })).toEqual([
      "dns01:read",
      "dns01:present",
      "dns01:cleanup",
      "dns01:check",
      "dns01:zone:hexmon.internal.",
    ]);
  });

  it("generates exact HexShield application-record scopes", () => {
    expect(
      hexShieldApplicationRecordScopes({
        zone: "hexmon.internal.",
        environment: "lab",
        site: "local-lab",
        applicationId: "a5550aff-79b3-45ea-b6ac-633de91cf432",
        fqdn: "DNS.Hexmon.Internal",
        recordType: "a",
        gatewayId: "gateway-a",
        gatewayValue: "A:192.168.1.124",
        maxTtl: "60",
      }),
    ).toEqual([
      "hexshield:read",
      "hexshield:application_records:write",
      "hexshield:zone:hexmon.internal.",
      "hexshield:environment:lab",
      "hexshield:site:local-lab",
      "hexshield:application:a5550aff-79b3-45ea-b6ac-633de91cf432",
      "hexshield:fqdn:dns.hexmon.internal",
      "hexshield:record-type:A",
      "hexshield:gateway:gateway-a",
      "hexshield:gateway-value:A:192.168.1.124",
      "hexshield:max-ttl:60",
    ]);
  });

  it("keeps copied template scopes one per line and unique", () => {
    expect(scopesToText(["dns01:read", "dns01:read", "dns01:check"])).toBe(
      "dns01:read\ndns01:check",
    );
  });

  it("rejects incomplete or unsafe scope fields", () => {
    expect(() => hexShieldDNS01Scopes({ zone: "" })).toThrow("zone is required");
    expect(() =>
      hexShieldApplicationRecordScopes({
        zone: "hexmon.internal.",
        environment: "lab env",
        site: "local-lab",
        applicationId: "app",
        fqdn: "dns.hexmon.internal",
        recordType: "A",
        gatewayId: "gateway-a",
        gatewayValue: "A:192.168.1.124",
        maxTtl: "60",
      }),
    ).toThrow("environment must not contain whitespace");
  });
});
