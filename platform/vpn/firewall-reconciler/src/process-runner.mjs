import { spawn } from "node:child_process";
import { CommandError, ValidationError } from "./errors.mjs";

const PROCESS_PATH = /^\/[^\0\r\n\t ]{1,4095}$/u;
const PROCESS_ARGUMENT = /^[^\0\r\n]{0,4096}$/u;

export function createHardenedProcessEnvironment() {
  return Object.freeze({
    LANG: "C",
    LC_ALL: "C",
    PATH: "/usr/sbin:/usr/bin:/sbin:/bin",
    TZ: "UTC",
  });
}

export function buildHardenedSpawnOptions() {
  return Object.freeze({
    cwd: "/",
    env: createHardenedProcessEnvironment(),
    shell: false,
    windowsHide: true,
    stdio: ["pipe", "pipe", "pipe"],
  });
}

export class ProcessRunner {
  constructor({ timeoutMs = 15_000, maximumOutputBytes = 1024 * 1024 } = {}) {
    this.timeoutMs = timeoutMs;
    this.maximumOutputBytes = maximumOutputBytes;
  }

  run(executable, args, { input = "" } = {}) {
    if (
      typeof executable !== "string" ||
      !PROCESS_PATH.test(executable) ||
      !Array.isArray(args) ||
      args.some((argument) => (
        typeof argument !== "string" ||
        !PROCESS_ARGUMENT.test(argument)
      )) ||
      typeof input !== "string"
    ) {
      throw new ValidationError("invalid process invocation");
    }

    return new Promise((resolve, reject) => {
      const child = spawn(executable, args, buildHardenedSpawnOptions());
      const stdout = [];
      const stderr = [];
      let stdoutBytes = 0;
      let stderrBytes = 0;
      let settled = false;

      const finish = (callback) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        callback();
      };
      const tooMuchOutput = () => {
        child.kill("SIGKILL");
        finish(() =>
          reject(
            new CommandError(
              `command output exceeded ${this.maximumOutputBytes} bytes`,
              undefined,
            ),
          ),
        );
      };
      child.stdout.on("data", (chunk) => {
        stdoutBytes += chunk.length;
        if (stdoutBytes > this.maximumOutputBytes) return tooMuchOutput();
        stdout.push(chunk);
      });
      child.stderr.on("data", (chunk) => {
        stderrBytes += chunk.length;
        if (stderrBytes > this.maximumOutputBytes) return tooMuchOutput();
        stderr.push(chunk);
      });
      child.once("error", (error) => {
        finish(() =>
          reject(
            new CommandError(`failed to execute ${executable}`, undefined, {
              cause: error,
            }),
          ),
        );
      });
      child.once("close", (code, signal) => {
        finish(() =>
          resolve({
            code: code ?? -1,
            signal,
            stdout: Buffer.concat(stdout).toString("utf8"),
            stderr: Buffer.concat(stderr).toString("utf8"),
          }),
        );
      });
      child.stdin.on("error", (error) => {
        if (error.code !== "EPIPE") {
          finish(() =>
            reject(
              new CommandError(
                `failed writing input to ${executable}`,
                undefined,
                { cause: error },
              ),
            ),
          );
        }
      });
      child.stdin.end(input);

      const timer = setTimeout(() => {
        child.kill("SIGKILL");
        finish(() =>
          reject(
            new CommandError(
              `command exceeded ${this.timeoutMs} millisecond timeout`,
              undefined,
            ),
          ),
        );
      }, this.timeoutMs);
      timer.unref();
    });
  }
}
