import { compileNftTransaction } from "../src/nft-compiler.mjs";

process.stdout.write(
  compileNftTransaction(
    {
      generation: 42,
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
      tuples: [
        {
          sourceIp: "10.64.0.10",
          destinationIp: "10.80.0.20",
          protocol: "tcp",
          destinationPort: 443,
        },
        {
          sourceIp: "fd00:64::10",
          destinationIp: "fd00:80::20",
          protocol: "udp",
          destinationPort: 8443,
        },
      ],
    },
    {
      tableName: "st_gateway",
      tunnelInterface: "st-vpn0",
      protectedInterface: "st-app0",
    },
    { replaceExisting: process.argv.includes("--replace") },
  ),
);
