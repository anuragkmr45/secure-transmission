import { CommandError, ValidationError } from "./errors.mjs";
import path from "node:path";
import {
  compileNftTransaction,
  validateFirewallConfig,
} from "./nft-compiler.mjs";

const KERNEL_EXECUTABLE = /^\/[A-Za-z0-9._+/@:-]{1,4095}$/u;

export function validateKernelExecutable(value, name) {
  if (
    typeof value !== "string" ||
    !KERNEL_EXECUTABLE.test(value) ||
    path.posix.normalize(value) !== value ||
    value.split("/").includes("..") ||
    value.split("/").includes(".") ||
    value.endsWith("/")
  ) {
    throw new ValidationError(`${name} is invalid`);
  }
  return value;
}

export class NftablesAdapter {
  constructor({
    processRunner,
    nftBinary = "/usr/sbin/nft",
    firewallConfig,
  }) {
    this.processRunner = processRunner;
    this.nftBinary = validateKernelExecutable(nftBinary, "nftBinary");
    this.firewallConfig = validateFirewallConfig(firewallConfig);
  }

  async tableExists() {
    const result = await this.processRunner.run(this.nftBinary, [
      "list",
      "tables",
    ]);
    if (result.code !== 0) {
      throw new CommandError("nft list tables failed", result);
    }
    const expected = `table inet ${this.firewallConfig.tableName}`;
    return result.stdout
      .split(/\r?\n/u)
      .map((line) => line.trim())
      .includes(expected);
  }

  async prepare(snapshot) {
    const replaceExisting = await this.tableExists();
    const script = compileNftTransaction(snapshot, this.firewallConfig, {
      replaceExisting,
    });
    const result = await this.processRunner.run(
      this.nftBinary,
      ["--check", "--file", "-"],
      { input: script },
    );
    if (result.code !== 0) {
      throw new CommandError("nftables transaction validation failed", result);
    }
    return Object.freeze({ script });
  }

  async applyPrepared(prepared) {
    if (
      prepared === null ||
      typeof prepared !== "object" ||
      typeof prepared.script !== "string"
    ) {
      throw new ValidationError("prepared nftables transaction is invalid");
    }
    const result = await this.processRunner.run(
      this.nftBinary,
      ["--file", "-"],
      { input: prepared.script },
    );
    if (result.code !== 0) {
      throw new CommandError("atomic nftables transaction failed", result);
    }
  }

  async applySnapshot(snapshot) {
    const prepared = await this.prepare(snapshot);
    await this.applyPrepared(prepared);
  }
}

export class ConntrackAdapter {
  constructor({
    processRunner,
    conntrackBinary = "/usr/sbin/conntrack",
  }) {
    this.processRunner = processRunner;
    this.conntrackBinary = validateKernelExecutable(
      conntrackBinary,
      "conntrackBinary",
    );
  }

  async deleteTuple(tuple) {
    const family = tuple.sourceIp.includes(":") ? "ipv6" : "ipv4";
    const result = await this.processRunner.run(this.conntrackBinary, [
      "--delete",
      "--family",
      family,
      "--proto",
      tuple.protocol,
      "--orig-src",
      tuple.sourceIp,
      "--orig-dst",
      tuple.destinationIp,
      "--dport",
      String(tuple.destinationPort),
    ]);
    // conntrack-tools uses exit 1 for both "zero matches" and some real
    // errors. Suppress only its explicit zero-deletion result; permission,
    // syntax, and netlink failures remain durable cleanup failures.
    const noMatch =
      result.code === 1 &&
      /^\s*(?:conntrack[^\r\n]*:\s*)?0 flow entries have been deleted\.?\s*$/u.test(
        result.stderr,
      );
    if (result.code !== 0 && !noMatch) {
      throw new CommandError("conntrack tuple deletion failed", result);
    }
    return { deleted: !noMatch };
  }
}
