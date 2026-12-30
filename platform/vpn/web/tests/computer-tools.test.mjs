import assert from "node:assert/strict";
import { access, readFile, stat } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const testsDir = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(testsDir, "..");
const rootDir = path.resolve(webDir, "..");

test("blank computer import template contains only the exact safe headers", async () => {
  const template = await readFile(path.join(webDir, "tools", "computers-import-template.csv"), "utf8");
  assert.equal(template.replace(/\r\n/g, "\n"), "hostname,ipv4_address,mac_address,label\n");
});

test("Windows app displays routed physical adapter details and saves only import fields", async () => {
  const projectDir = path.join(
    rootDir,
    "client",
    "windows",
    "src",
    "SecureTransmission.ComputerCollector",
  );
  const [project, manifest, inventory, form, buildScript] = await Promise.all([
    readFile(path.join(projectDir, "SecureTransmission.ComputerCollector.csproj"), "utf8"),
    readFile(path.join(projectDir, "app.manifest"), "utf8"),
    readFile(path.join(projectDir, "ComputerInventory.cs"), "utf8"),
    readFile(path.join(projectDir, "CollectorForm.cs"), "utf8"),
    readFile(path.join(rootDir, "scripts", 'windows', 'build-windows-computer-collector.ps1'), "utf8"),
  ]);

  assert.match(project, /<OutputType>WinExe<\/OutputType>/u);
  assert.match(project, /<UseWindowsForms>true<\/UseWindowsForms>/u);
  assert.doesNotMatch(project, /PackageReference/u);
  assert.match(manifest, /requestedExecutionLevel level="asInvoker"/u);
  assert.doesNotMatch(manifest, /requireAdministrator|highestAvailable/u);

  assert.match(inventory, /NetworkInterface\.GetAllNetworkInterfaces\(\)/u);
  assert.match(inventory, /OperationalStatus\.Up/u);
  assert.match(inventory, /NetworkInterfaceType\.Wireless80211/u);
  assert.match(inventory, /GatewayAddresses/u);
  assert.match(inventory, /169[^\n]+254/u, "app must reject APIPA addresses");
  assert.match(inventory, /octets\[0\] is not 0 and not 127/u, "app must reject loopback addresses");
  assert.match(inventory, /public const string Header = "hostname,ipv4_address,mac_address,label"/u);
  assert.match(inventory, /new UTF8Encoding\(false\)/u);
  assert.match(form, /Text = "Save CSV"/u);
  assert.match(form, /SaveFileDialog/u);
  assert.match(form, /sends nothing over the network/u);

  for (const forbidden of [
    "HttpClient",
    "WebClient",
    "Registry",
    "ServiceController",
    "WindowsFilteringPlatform",
    "powershell.exe",
    "Process.Start",
    "password",
    "private_key",
    "access_token",
    "refresh_token",
    "totp",
  ]) {
    assert.doesNotMatch(`${inventory}\n${form}`, new RegExp(forbidden, "iu"), `app unexpectedly references ${forbidden}`);
  }

  assert.match(buildScript, /AuthenticodeCertificateThumbprint/u);
  assert.match(buildScript, /PublishSingleFile=true/u);
  assert.match(buildScript, /--self-contained true/u);
  assert.match(buildScript, /EnableCompressionInSingleFile=true/u);
  assert.match(buildScript, /signtool/u);
  assert.match(buildScript, /\/fd SHA256/u);
  assert.match(buildScript, /\/td SHA256/u);
  assert.match(buildScript, /\/tr \$AuthenticodeTimestampUrl/u);
  assert.match(buildScript, /SkipRestore/u);
  assert.match(buildScript, /AllowUnsignedDevelopment/u);
  assert.match(buildScript, /Authenticode signing is required/u);
});

test("web image publishes a bounded Windows PE app and template under the tools path", async () => {
  const executablePath = path.join(webDir, "tools", "SecureTransmissionComputerCollector.exe");
  const [dockerfile, executable, executableStat] = await Promise.all([
    readFile(path.join(rootDir, "Dockerfile"), "utf8"),
    readFile(executablePath),
    stat(executablePath),
  ]);
  assert.match(
    dockerfile,
    /COPY --chown=10001:10001 web\/tools\/ \/usr\/share\/nginx\/html\/tools\//u,
  );
  assert.equal(executable.subarray(0, 2).toString("ascii"), "MZ");
  assert.ok(executableStat.size > 1_000_000, "self-contained app is unexpectedly small");
  assert.ok(executableStat.size < 80 * 1024 * 1024, "compressed app exceeds the 80 MiB publication limit");
  await assert.rejects(
    access(path.join(webDir, "tools", "Collect-SecureTransmissionComputer.ps1")),
    { code: "ENOENT" },
  );
});
