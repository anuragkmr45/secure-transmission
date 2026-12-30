import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  buildInventoryAdoptionRequest,
  inventoryAdoptionIneligibleMessage,
  loadComputerCollection,
  mergeDeviceCsvSources,
  MAX_DEVICE_IMPORT_FILES,
  MAX_DEVICE_IMPORT_ROWS,
  parseCsv,
  shouldUseRegistryFallback,
  validateDeviceCsv,
  validateManualDevice,
} from "../js/demo-onboarding.js";
import { evidenceStatus, VERIFIED_LABEL } from "../js/pqc.js";

const testDir = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(testDir, "..");

test("computer management falls back only when demo onboarding is unavailable", () => {
  assert.equal(shouldUseRegistryFallback({ status: 404, code: "DEMO_ONBOARDING_DISABLED" }), true);
  assert.equal(shouldUseRegistryFallback({ status: 404, code: "NOT_FOUND" }), true);
  assert.equal(shouldUseRegistryFallback({ status: 503, code: "SERVICE_UNAVAILABLE" }), false);
  assert.equal(shouldUseRegistryFallback({ status: 401, code: "UNAUTHENTICATED" }), false);
});

test("production Computers falls back to the normal registry and does not probe demo mode again", async () => {
  const calls = [];
  const client = {
    request: async (path) => {
      calls.push(["request", path]);
      throw { status: 404, code: "DEMO_ONBOARDING_DISABLED" };
    },
    collection: async (path, query) => {
      calls.push(["collection", path, query]);
      return { items: [{ id: "device-1", hostname: "client-01" }], total: 1, page: 1, page_size: 100 };
    },
  };
  const observedModes = [];
  const fallback = await loadComputerCollection(client, "detecting", (mode) => observedModes.push(mode));
  assert.equal(fallback.mode, "registry");
  assert.deepEqual(fallback.payload.items, [{ id: "device-1", hostname: "client-01" }]);
  assert.deepEqual(observedModes, ["registry"]);
  assert.deepEqual(calls, [
    ["request", "/demo-onboarding/devices"],
    ["collection", "/devices", { page: 1, page_size: 100 }],
  ]);

  calls.length = 0;
  await loadComputerCollection(client, "registry");
  assert.deepEqual(calls, [["collection", "/devices", { page: 1, page_size: 100 }]]);
});

test("computer CSV parser handles quoted commas and normalizes collected details", () => {
  const source = [
    "hostname,ipv4_address,mac_address,label",
    'DESKTOP-ONE,192.168.0.21,AA-BB-CC-DD-EE-01,"Lab, north"',
    "desktop-two,192.168.0.22,aa:bb:cc:dd:ee:02,Lab south",
  ].join("\r\n");
  assert.equal(parseCsv(source)[1][3], "Lab, north");
  assert.deepEqual(validateDeviceCsv(source), {
    headers: ["hostname", "ipv4_address", "mac_address", "label"],
    rows: [
      { hostname: "desktop-one", ipv4_address: "192.168.0.21", mac_address: "aa:bb:cc:dd:ee:01", label: "Lab, north" },
      { hostname: "desktop-two", ipv4_address: "192.168.0.22", mac_address: "aa:bb:cc:dd:ee:02", label: "Lab south" },
    ],
    errors: [],
    valid: true,
  });
});

test("device CSV validation rejects malformed, duplicate, unsupported, and oversized batches", () => {
  const malformed = validateDeviceCsv([
    "hostname,ipv4_address,mac_address,unexpected",
    "host-one,999.1.1.1,not-a-mac,value",
    "host-one,192.168.0.22,aa:bb:cc:dd:ee:02,value",
  ].join("\n"));
  assert.equal(malformed.valid, false);
  assert.ok(malformed.errors.some((issue) => issue.message.includes("Unsupported column")));
  assert.ok(malformed.errors.some((issue) => issue.field === "ipv4_address"));
  assert.ok(malformed.errors.some((issue) => issue.field === "mac_address"));
  assert.ok(malformed.errors.some((issue) => issue.message.includes("Duplicate of row")));

  const uneven = validateDeviceCsv("hostname,ipv4_address,mac_address\nhost-one,192.168.0.22,aa:bb:cc:dd:ee:02,extra");
  assert.ok(uneven.errors.some((issue) => issue.message.includes("Expected 3 columns")));

  const multicast = validateDeviceCsv("hostname,ipv4_address,mac_address\nhost-one,192.168.0.22,01:00:5e:00:00:01");
  assert.ok(multicast.errors.some((issue) => issue.message.includes("physical Ethernet or Wi-Fi adapter")));

  const allZero = validateDeviceCsv("hostname,ipv4_address,mac_address\nhost-one,192.168.0.22,00:00:00:00:00:00");
  assert.ok(allZero.errors.some((issue) => issue.message.includes("all-zero address")));

  const longLabel = validateDeviceCsv(`hostname,ipv4_address,mac_address,label\nhost-one,192.168.0.22,02:00:00:00:00:01,${"a".repeat(101)}`);
  assert.ok(longLabel.errors.some((issue) => issue.message.includes("100 characters")));

  const tooMany = ["hostname,ipv4_address,mac_address"];
  for (let index = 0; index <= MAX_DEVICE_IMPORT_ROWS; index += 1) {
    tooMany.push(`host-${index},10.10.0.${(index % 250) + 1},02:00:00:00:${String(Math.floor(index / 256)).padStart(2, "0")}:${String(index % 256).padStart(2, "0")}`);
  }
  assert.ok(validateDeviceCsv(tooMany.join("\n")).errors.some((issue) => issue.message.includes("no more than 100")));

  const longComputerName = "a".repeat(64);
  assert.ok(validateDeviceCsv(`hostname,ipv4_address,mac_address\n${longComputerName},192.168.0.30,02:00:00:00:00:30`).errors.some((issue) => issue.field === "hostname"));
});

test("manual computer entry normalizes one valid device and rejects unsafe adapter details", () => {
  assert.deepEqual(validateManualDevice({
    hostname: " CLIENT-LAPTOP ",
    ipv4_address: " 192.168.1.50 ",
    mac_address: "AA-BB-CC-DD-EE-02",
    label: " Reception laptop ",
  }), {
    device: {
      hostname: "client-laptop",
      ipv4_address: "192.168.1.50",
      mac_address: "aa:bb:cc:dd:ee:02",
      label: "Reception laptop",
    },
    errors: [],
    valid: true,
  });

  const invalid = validateManualDevice({
    hostname: "bad computer name",
    ipv4_address: "999.1.1.1",
    mac_address: "01:00:5e:00:00:01",
  });
  assert.equal(invalid.valid, false);
  assert.deepEqual(new Set(invalid.errors.map((issue) => issue.field)), new Set(["hostname", "ipv4_address", "mac_address"]));
});

test("multiple collector files merge into one import and omit a blank optional label", () => {
  const merged = mergeDeviceCsvSources([
    { name: "computer-one.csv", text: "hostname,ipv4_address,mac_address,label\nCOMPUTER-ONE,192.168.0.21,AA-BB-CC-DD-EE-01," },
    { name: "computer-two.csv", text: "hostname,ipv4_address,mac_address,label\nCOMPUTER-TWO,192.168.0.22,AA-BB-CC-DD-EE-02,Reception" },
  ]);
  assert.equal(merged.valid, true);
  assert.equal(merged.rows.length, 2);
  assert.deepEqual(merged.rows[0], {
    hostname: "computer-one",
    ipv4_address: "192.168.0.21",
    mac_address: "aa:bb:cc:dd:ee:01",
  });
  assert.equal(merged.origins[1].file, "computer-two.csv");

  const duplicate = mergeDeviceCsvSources([
    { name: "first.csv", text: "hostname,ipv4_address,mac_address\ncomputer-one,192.168.0.21,aa:bb:cc:dd:ee:01" },
    { name: "second.csv", text: "hostname,ipv4_address,mac_address\ncomputer-one,192.168.0.22,aa:bb:cc:dd:ee:02" },
  ]);
  assert.equal(duplicate.valid, false);
  assert.ok(duplicate.errors.some((issue) => issue.file === "second.csv" && issue.field === "hostname"));
  assert.equal(MAX_DEVICE_IMPORT_FILES, 100);
});

test("hybrid capability label is impossible unless the evidence API verifies the record", () => {
  for (const evidence of [null, {}, { verified: false }, { verified: "true" }, { verified: 1 }]) {
    assert.notEqual(evidenceStatus(evidence).label, VERIFIED_LABEL);
  }
  assert.equal(evidenceStatus({ verified: true }).label, VERIFIED_LABEL);
});

test("access portal is CSP-constrained, external-scripted, and contains the complete journey", async () => {
  const [html, script] = await Promise.all([
    readFile(path.join(webDir, "access", "index.html"), "utf8"),
    readFile(path.join(webDir, "js", "access.js"), "utf8"),
  ]);
  assert.match(html, /Content-Security-Policy/);
  assert.match(html, /script-src 'self'/);
  assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)[^>]*>/i);
  assert.match(html, /Set up this computer in four simple steps/);
  assert.match(script, /\/access\/activate/);
  assert.match(script, /\/access\/signup/);
  assert.match(script, /\/access\/totp\/confirm/);
  assert.match(script, /\/access\/signin/);
  assert.match(script, /\/access\/download/);
  assert.match(script, /fragment\.get\("portal_launch_token"\)/);
  assert.doesNotMatch(script, /params\.get\("portal_launch_token"\)/);
  assert.match(script, /force_login/);
  assert.match(script, /mfa_enrollment/);
  assert.match(script, /DEVICE_CERTIFICATE_REQUIRED/);
  assert.match(script, /Windows app made for this computer/);
  assert.match(script, /open Secure Transmission and select Sign in/);
  assert.match(script, /startAutoRefresh/);
  assert.doesNotMatch(script, /localStorage|sessionStorage|innerHTML|outerHTML|insertAdjacentHTML/);
});

test("administrator installer build material is memory-only and downloaded as JSON", async () => {
  const script = await readFile(path.join(webDir, "js", "demo-onboarding.js"), "utf8");
  assert.match(script, /client_commissioning/);
  assert.match(script, /Download installer build file/);
  assert.match(script, /application\/json/);
  assert.match(script, /URL\.revokeObjectURL/);
  assert.match(script, /uninstall_key/);
  assert.match(script, /protected offline administrator vault/);
  assert.doesNotMatch(script, /Download one-time key file|downloadUninstallKeyFile/);
  assert.match(script, /device_binding/);
  assert.doesNotMatch(script, /localStorage|sessionStorage|console\.|innerHTML|outerHTML|insertAdjacentHTML/);
});

test("administrator can issue a fresh browser activation after an earlier code was redeemed", async () => {
  const script = await readFile(path.join(webDir, "js", "demo-onboarding.js"), "utf8");
  assert.match(script, /button\(canApprove \? "Approve and create setup code" : "Create new setup code"/u);
  assert.match(script, /disabled: state\.busy/u);
  assert.doesNotMatch(script, /disabled: state\.busy \|\| status\.toLowerCase\(\) === "redeemed"/u);
});

test("administrator inventory adoption is exact and blocks the VPN control-plane host", async () => {
  assert.deepEqual(buildInventoryAdoptionRequest({
    id: "11111111-1111-4111-8111-111111111111",
    version: 3,
    hostname: "CLIENT-ONE",
    attributes: {
      ipv4_address: "192.168.0.21",
      mac_address: "AA:BB:CC:DD:EE:01",
    },
  }), {
    expected_version: 3,
    hostname: "CLIENT-ONE",
    ipv4_address: "192.168.0.21",
    mac_address: "AA:BB:CC:DD:EE:01",
  });
  assert.match(
    inventoryAdoptionIneligibleMessage("control_plane_host"),
    /runs Secure Transmission and cannot also be used/u,
  );
  const script = await readFile(path.join(webDir, "js", "demo-onboarding.js"), "utf8");
  assert.match(script, /Use this computer/u);
  assert.match(script, /\/devices\/\$\{encodeURIComponent\(String\(id\)\)\}\/adopt/u);
  assert.match(script, /expected_version/u);
  assert.match(script, /remain blocked until you approve its setup/u);
});

test("computer setup exposes exact installers without a fleet fallback", async () => {
  const script = await readFile(path.join(webDir, "js", "demo-onboarding.js"), "utf8");
  const access = await readFile(path.join(webDir, "js", "access.js"), "utf8");
  assert.doesNotMatch(script, /generic-package/u);
  assert.doesNotMatch(script, /genericPackageStatus/u);
  assert.doesNotMatch(script, /generic Windows/u);
  assert.doesNotMatch(access, /generic|fallback/ui);
  assert.match(script, /Prepare replacement installer/u);
  assert.match(script, /finished installer works only on the matching approved computer/u);
  assert.match(access, /app made for this computer/u);
});

test("Computers is the single setup workflow and has no separate guided or application wizard", async () => {
  const [html, app, resources, script] = await Promise.all([
    readFile(path.join(webDir, "index.html"), "utf8"),
    readFile(path.join(webDir, "js", "app.js"), "utf8"),
    readFile(path.join(webDir, "js", "resources.js"), "utf8"),
    readFile(path.join(webDir, "js", "demo-onboarding.js"), "utf8"),
  ]);
  assert.doesNotMatch(html, /Guided setup|data-route="demo-onboarding"/u);
  assert.doesNotMatch(resources, /"demo-onboarding"\s*:/u);
  assert.match(app, /state\.route === "devices"[\s\S]*computers\.show/u);
  assert.match(app, /#\/devices/u);
  assert.match(script, /createComputerManagementWorkspace/u);
  assert.match(script, /client\.collection\("\/devices", \{ page: 1, page_size: 100 \}\)/u);
  assert.match(script, /Automated demo setup is disabled on this installation/u);
  assert.match(script, /onRegisterDevice/u);
  assert.match(script, /Add one computer manually/u);
  assert.match(script, /manual-computer-form/u);
  assert.match(script, /client\.create\(`\$\{DEMO_ONBOARDING_PATH\}\/devices`, validation\.device\)/u);
  assert.match(script, /Physical adapter MAC address/u);
  assert.match(script, /multiple:\s*true/u);
  assert.match(script, /\/tools\/SecureTransmissionComputerCollector\.exe/u);
  assert.match(script, /Download computer details app/u);
  assert.doesNotMatch(script, /Run with PowerShell|Collect-SecureTransmissionComputer\.ps1/u);
  assert.match(script, /\/tools\/computers-import-template\.csv/u);
  assert.doesNotMatch(script, /renderGrantWizard|Publish application and exact grant|Demo onboarding/u);
});

test("PQC capability presentation refreshes while the UI remains active", async () => {
  const [presentation, admin, access] = await Promise.all([
    readFile(path.join(webDir, "js", "pqc.js"), "utf8"),
    readFile(path.join(webDir, "js", "app.js"), "utf8"),
    readFile(path.join(webDir, "js", "access.js"), "utf8"),
  ]);
  assert.match(presentation, /startAutoRefresh/);
  assert.match(presentation, /visibilitychange/);
  assert.match(presentation, /window\.addEventListener\("focus"/);
  assert.match(admin, /pqcPresentation\.startAutoRefresh\(\)/);
  assert.match(access, /pqc\.startAutoRefresh\(\)/);
});
