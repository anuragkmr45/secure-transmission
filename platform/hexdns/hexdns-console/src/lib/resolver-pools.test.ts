import { describe, expect, test } from "bun:test";
import { resolverPoolFormToPayload, splitResolverList } from "./resolver-pools";

describe("resolver pool form helpers", () => {
  test("splits comma, newline, and whitespace separated values with stable de-duplication", () => {
    expect(splitResolverList("10.0.0.0/8, 172.16.0.0/12\n10.0.0.0/8 192.168.0.0/16")).toEqual([
      "10.0.0.0/8",
      "172.16.0.0/12",
      "192.168.0.0/16",
    ]);
  });

  test("builds a trimmed Manager resolver pool payload", () => {
    expect(
      resolverPoolFormToPayload({
        name: " core-resolvers ",
        site: " iad-1 ",
        authServers: "10.20.0.10,10.20.0.11",
        trustedCidrs: "10.0.0.0/8",
        strictAirgap: true,
        status: "",
      }),
    ).toEqual({
      payload: {
        name: "core-resolvers",
        site: "iad-1",
        authServers: ["10.20.0.10", "10.20.0.11"],
        trustedCidrs: ["10.0.0.0/8"],
        strictAirgap: true,
        status: "active",
      },
    });
  });

  test("requires a name and site before posting to Manager", () => {
    expect(
      resolverPoolFormToPayload({
        name: "",
        site: "iad-1",
        authServers: "",
        trustedCidrs: "",
        strictAirgap: false,
        status: "active",
      }),
    ).toEqual({ error: "Name and site are required" });
  });
});
