#!/usr/bin/env node
import path from "node:path";
import process from "node:process";
import { setTimeout as delay } from "node:timers/promises";
import {
  ApplyAcknowledgementPublisher,
  ConntrackAdapter,
  FirewallReconciler,
  NftablesAdapter,
  ProcessRunner,
  StateStore,
  readJsonFile,
  readAcknowledgementPrivateKeyFile,
  validateKeyring,
  validateRuntimeConfig,
} from "../src/index.mjs";
import { commandMlDsa65Provider } from "../../shared/ml-dsa65-command-provider.mjs";

function usage() {
  return [
    "Usage:",
    "  firewall-reconciler apply --config FILE --snapshot FILE",
    "  firewall-reconciler enforce --config FILE",
    "  firewall-reconciler watch --config FILE --snapshot FILE",
  ].join("\n");
}

function parseArguments(argv) {
  const [command, ...rest] = argv;
  if (!["apply", "enforce", "watch"].includes(command)) {
    throw new Error(usage());
  }
  const options = {};
  for (let index = 0; index < rest.length; index += 2) {
    const name = rest[index];
    const value = rest[index + 1];
    if (
      !["--config", "--snapshot"].includes(name) ||
      value === undefined ||
      value.startsWith("--")
    ) {
      throw new Error(usage());
    }
    if (options[name] !== undefined) throw new Error(`duplicate option ${name}`);
    options[name] = value;
  }
  if (!options["--config"]) throw new Error("--config is required");
  if (command !== "enforce" && !options["--snapshot"]) {
    throw new Error("--snapshot is required");
  }
  if (command === "enforce" && options["--snapshot"]) {
    throw new Error("--snapshot is not valid for enforce");
  }
  return {
    command,
    configFile: path.resolve(options["--config"]),
    snapshotFile: options["--snapshot"]
      ? path.resolve(options["--snapshot"])
      : undefined,
  };
}

async function createRuntime(configFile) {
  const config = validateRuntimeConfig(
    await readJsonFile(configFile, 1024 * 1024),
    path.dirname(configFile),
  );
  const keyring = validateKeyring(
    await readJsonFile(config.keyringFile, 4 * 1024 * 1024),
  );
  const processRunner = new ProcessRunner();
  const stateStore = new StateStore({
    directory: config.stateDirectory,
    gatewayId: config.gatewayId,
  });
  const nftables = new NftablesAdapter({
    processRunner,
    nftBinary: config.nftBinary,
    firewallConfig: config,
  });
  const conntrack = new ConntrackAdapter({
    processRunner,
    conntrackBinary: config.conntrackBinary,
  });
  const acknowledgementPublisher =
    config.acknowledgement === null
      ? null
      : new ApplyAcknowledgementPublisher({
          gatewayId: config.gatewayId,
          keyId: config.acknowledgement.keyId,
          privateKeyPem: await readAcknowledgementPrivateKeyFile(
            config.acknowledgement.privateKeyFile,
          ),
          acknowledgementFile: config.acknowledgement.file,
          signedEnvelopeV2:
            config.acknowledgement.signedEnvelopeV2 === null
              ? null
              : {
                  mlDsa65KeyId:
                    config.acknowledgement.signedEnvelopeV2.mlDsa65KeyId,
                  mlDsa65Provider: commandMlDsa65Provider(
                    config.acknowledgement.signedEnvelopeV2
                      .mlDsa65ProviderCommand,
                  ),
                  previousGeneration:
                    config.acknowledgement.signedEnvelopeV2
                      .previousGeneration,
                },
        });
  return {
    config,
    reconciler: new FirewallReconciler({
      gatewayId: config.gatewayId,
      keyring,
      stateStore,
      nftables,
      conntrack,
      maximumTuples: config.maximumTuples,
      maximumLifetimeMs: config.maximumLifetimeMs,
      futureClockSkewMs: config.futureClockSkewMs,
      allowIpv6Tuples: config.allowIpv6Tuples,
      minimumPolicyEpoch: config.minimumPolicyEpoch,
      acknowledgementPublisher,
    }),
  };
}

function report(result) {
  process.stdout.write(`${JSON.stringify({ at: new Date().toISOString(), ...result })}\n`);
}

async function watch(runtime, snapshotFile) {
  let stopping = false;
  let previousContents;
  const stop = () => {
    stopping = true;
  };
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
  report(await runtime.reconciler.enforce());

  while (!stopping) {
    try {
      const contents = await readJsonFile(snapshotFile);
      const serialized = JSON.stringify(contents);
      if (serialized !== previousContents) {
        report(await runtime.reconciler.reconcile(contents));
        previousContents = serialized;
      } else {
        report(await runtime.reconciler.enforce());
      }
    } catch (error) {
      // The known state is re-enforced even if the inbox is unreadable. An
      // expired known state becomes deny-all in enforce().
      try {
        report(await runtime.reconciler.enforce());
      } catch (enforceError) {
        throw new AggregateError([error, enforceError], "watchdog enforcement failed");
      }
      process.stderr.write(
        `${JSON.stringify({
          at: new Date().toISOString(),
          level: "error",
          code: error.code ?? "WATCH_INPUT_ERROR",
          message: error.message,
        })}\n`,
      );
    }
    await delay(runtime.config.watchdogIntervalMs);
  }
}

async function main() {
  const arguments_ = parseArguments(process.argv.slice(2));
  const runtime = await createRuntime(arguments_.configFile);
  if (arguments_.command === "apply") {
    report(
      await runtime.reconciler.reconcile(
        await readJsonFile(arguments_.snapshotFile),
      ),
    );
  } else if (arguments_.command === "enforce") {
    report(await runtime.reconciler.enforce());
  } else {
    await watch(runtime, arguments_.snapshotFile);
  }
}

main().catch((error) => {
  process.stderr.write(
    `${JSON.stringify({
      at: new Date().toISOString(),
      level: "fatal",
      code: error.code ?? "FATAL",
      message: error.message,
    })}\n`,
  );
  process.exitCode = 1;
});
