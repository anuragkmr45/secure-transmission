import { button, element, pageHeader, panel, stateBox } from "./dom.js";
import { displayText, formatDateTime, humanize, isIpv4 } from "./utils.js";

export const DEMO_ONBOARDING_PATH = "/demo-onboarding";
export const MAX_DEVICE_IMPORT_ROWS = 100;
export const MAX_DEVICE_IMPORT_FILES = 100;
export const MAX_DEVICE_IMPORT_BYTES = 512 * 1024;

export function shouldUseRegistryFallback(error) {
  return String(error?.code ?? "").toUpperCase() === "DEMO_ONBOARDING_DISABLED"
    || Number(error?.status) === 404;
}

export async function loadComputerCollection(client, mode = "detecting", onModeChange = () => {}) {
  if (mode === "registry") {
    return {
      mode: "registry",
      payload: await client.collection("/devices", { page: 1, page_size: 100 }),
    };
  }
  try {
    return {
      mode: "onboarding",
      payload: await client.request(`${DEMO_ONBOARDING_PATH}/devices`),
    };
  } catch (error) {
    if (!shouldUseRegistryFallback(error)) throw error;
    onModeChange("registry");
    return {
      mode: "registry",
      payload: await client.collection("/devices", { page: 1, page_size: 100 }),
    };
  }
}

const MAC_PATTERN = /^(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i;
const HOSTNAME_PATTERN = /^(?=.{1,63}$)(?!.*\.\.)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$/i;
const REQUIRED_HEADERS = ["hostname", "ipv4_address", "mac_address"];
const ALLOWED_HEADERS = new Set([...REQUIRED_HEADERS, "label"]);
const FRIENDLY_FIELDS = Object.freeze({
  csv: "file",
  hostname: "computer name",
  ipv4_address: "IP address",
  mac_address: "network adapter address",
  label: "friendly label",
});

export function parseCsv(text) {
  const rows = [];
  let row = [];
  let value = "";
  let quoted = false;
  const source = String(text ?? "").replace(/^\uFEFF/, "");

  for (let index = 0; index < source.length; index += 1) {
    const character = source[index];
    if (quoted) {
      if (character === '"' && source[index + 1] === '"') {
        value += '"';
        index += 1;
      } else if (character === '"') {
        quoted = false;
      } else {
        value += character;
      }
    } else if (character === '"' && value === "") {
      quoted = true;
    } else if (character === ",") {
      row.push(value);
      value = "";
    } else if (character === "\n") {
      row.push(value.replace(/\r$/, ""));
      rows.push(row);
      row = [];
      value = "";
    } else {
      value += character;
    }
  }
  if (quoted) throw new Error("The CSV contains an unterminated quoted field.");
  if (value || row.length) {
    row.push(value.replace(/\r$/, ""));
    rows.push(row);
  }
  return rows.filter((values) => values.some((item) => item.trim() !== ""));
}

function normalizedMac(value) {
  return value.trim().toLowerCase().replace(/-/g, ":");
}

export function validateManualDevice(input, row = 1) {
  const device = {
    hostname: String(input?.hostname ?? "").trim().toLowerCase(),
    ipv4_address: String(input?.ipv4_address ?? "").trim(),
    mac_address: normalizedMac(String(input?.mac_address ?? "")),
    label: String(input?.label ?? "").trim(),
  };
  const errors = [];
  if (!HOSTNAME_PATTERN.test(device.hostname)) errors.push({ row, field: "hostname", message: "Enter a valid Windows computer name of no more than 63 characters." });
  if (!isIpv4(device.ipv4_address)) errors.push({ row, field: "ipv4_address", message: "Enter a valid IPv4 address." });
  if (!MAC_PATTERN.test(String(input?.mac_address ?? "").trim())) errors.push({ row, field: "mac_address", message: "Enter a six-octet MAC address." });
  else if (device.mac_address === "00:00:00:00:00:00") errors.push({ row, field: "mac_address", message: "Use the active physical network adapter; the all-zero address is not usable." });
  else if ((Number.parseInt(device.mac_address.slice(0, 2), 16) & 1) !== 0) errors.push({ row, field: "mac_address", message: "Use the address of a physical Ethernet or Wi-Fi adapter." });
  if (device.label.length > 100) errors.push({ row, field: "label", message: "Label must not exceed 100 characters." });
  if (/[\u0000-\u001f\u007f]/.test(device.label)) errors.push({ row, field: "label", message: "Label cannot contain control characters." });
  if (!device.label) delete device.label;
  return { device, errors, valid: errors.length === 0 };
}

export function validateDeviceCsv(text) {
  let parsed;
  try {
    parsed = parseCsv(text);
  } catch (error) {
    return { headers: [], rows: [], errors: [{ row: 1, field: "csv", message: error.message }], valid: false };
  }
  if (!parsed.length) {
    return { headers: [], rows: [], errors: [{ row: 1, field: "csv", message: "Choose a CSV with a header row." }], valid: false };
  }

  const headers = parsed[0].map((value) => value.trim().toLowerCase());
  const errors = [];
  for (const required of REQUIRED_HEADERS) {
    if (!headers.includes(required)) errors.push({ row: 1, field: required, message: `Missing required column: ${required}.` });
  }
  headers.forEach((header, index) => {
    if (!header) errors.push({ row: 1, field: `column_${index + 1}`, message: "Column names cannot be empty." });
    else if (!ALLOWED_HEADERS.has(header)) errors.push({ row: 1, field: header, message: `Unsupported column: ${header}.` });
    else if (headers.indexOf(header) !== index) errors.push({ row: 1, field: header, message: `Duplicate column: ${header}.` });
  });

  const sourceRows = parsed.slice(1);
  if (!sourceRows.length) errors.push({ row: 2, field: "csv", message: "Add at least one computer row." });
  if (sourceRows.length > MAX_DEVICE_IMPORT_ROWS) {
    errors.push({ row: MAX_DEVICE_IMPORT_ROWS + 2, field: "csv", message: `Import no more than ${MAX_DEVICE_IMPORT_ROWS} computers at a time.` });
  }

  const seen = { hostname: new Map(), ipv4_address: new Map(), mac_address: new Map() };
  const rows = sourceRows.slice(0, MAX_DEVICE_IMPORT_ROWS).map((values, rowIndex) => {
    const record = {};
    headers.forEach((header, index) => {
      if (ALLOWED_HEADERS.has(header)) record[header] = String(values[index] ?? "").trim();
    });
    const number = rowIndex + 2;
    if (values.length !== headers.length) errors.push({ row: number, field: "csv", message: `Expected ${headers.length} columns but found ${values.length}.` });
    const validation = validateManualDevice(record, number);
    errors.push(...validation.errors);
    const normalizedRecord = validation.device;
    for (const field of ["hostname", "ipv4_address", "mac_address"]) {
      const value = normalizedRecord[field];
      if (!value) continue;
      const firstRow = seen[field].get(value);
      if (firstRow) errors.push({ row: number, field, message: `Duplicate of row ${firstRow}.` });
      else seen[field].set(value, number);
    }
    return normalizedRecord;
  });

  return { headers, rows, errors, valid: errors.length === 0 };
}

function boundedSourceName(value, index) {
  const candidate = String(value ?? "").trim().slice(0, 180);
  return candidate || `selected file ${index + 1}`;
}

export function mergeDeviceCsvSources(sources) {
  const selected = Array.isArray(sources) ? sources.slice(0, MAX_DEVICE_IMPORT_FILES) : [];
  const rows = [];
  const origins = [];
  const errors = [];
  if (!selected.length) {
    return {
      headers: [],
      rows: [],
      origins: [],
      errors: [{ row: 1, field: "csv", message: "Select at least one CSV file." }],
      valid: false,
    };
  }
  if (sources.length > MAX_DEVICE_IMPORT_FILES) {
    errors.push({ row: 1, field: "csv", message: `Select no more than ${MAX_DEVICE_IMPORT_FILES} files at a time.` });
  }

  selected.forEach((source, sourceIndex) => {
    const file = boundedSourceName(source?.name, sourceIndex);
    const result = validateDeviceCsv(source?.text ?? "");
    errors.push(...result.errors.map((issue) => ({ ...issue, file })));
    result.rows.forEach((record, rowIndex) => {
      rows.push(record);
      origins.push({ file, row: rowIndex + 2, sourceIndex });
    });
  });

  if (rows.length > MAX_DEVICE_IMPORT_ROWS) {
    errors.push({
      row: MAX_DEVICE_IMPORT_ROWS + 2,
      field: "csv",
      message: `The selected files contain ${rows.length} computers. Import no more than ${MAX_DEVICE_IMPORT_ROWS} at a time.`,
    });
  }

  const seen = {
    hostname: new Map(),
    ipv4_address: new Map(),
    mac_address: new Map(),
  };
  rows.forEach((record, index) => {
    for (const field of ["hostname", "ipv4_address", "mac_address"]) {
      const previous = seen[field].get(record[field]);
      const origin = origins[index];
      if (previous && previous.sourceIndex !== origin.sourceIndex) {
        errors.push({
          file: origin.file,
          row: origin.row,
          field,
          message: `Duplicate of ${previous.file}, row ${previous.row}.`,
        });
      } else if (!previous) {
        seen[field].set(record[field], origin);
      }
    }
  });

  return {
    headers: [...REQUIRED_HEADERS, "label"],
    rows: rows.slice(0, MAX_DEVICE_IMPORT_ROWS),
    origins: origins.slice(0, MAX_DEVICE_IMPORT_ROWS),
    errors,
    valid: rows.length > 0 && rows.length <= MAX_DEVICE_IMPORT_ROWS && errors.length === 0,
  };
}

function collectionItems(payload, fallbackKey) {
  if (Array.isArray(payload)) return payload;
  if (Array.isArray(payload?.items)) return payload.items;
  if (Array.isArray(payload?.[fallbackKey])) return payload[fallbackKey];
  return [];
}

function deviceState(device) {
  if (device.onboarding_eligible === true || device.onboarding_ineligible_reason) return "inventory_only";
  return displayText(device.activation?.state ?? device.invite_status ?? device.activation_status ?? device.status, "quarantined");
}

function deviceAddress(device) {
  return device.approved_source_ip ?? device.ipv4_address ?? device.attributes?.ipv4_address;
}

function deviceMac(device) {
  return device.mac_address ?? device.attributes?.mac_address;
}

export function buildInventoryAdoptionRequest(device) {
  return {
    expected_version: Number(device?.version),
    hostname: String(device?.hostname ?? ""),
    ipv4_address: String(deviceAddress(device) ?? ""),
    mac_address: String(deviceMac(device) ?? ""),
  };
}

export function inventoryAdoptionIneligibleMessage(reason) {
  if (reason === "control_plane_host") {
    return "This computer runs Secure Transmission and cannot also be used as a protected client.";
  }
  if (reason === "existing_tunnel_credential") {
    return "This computer is already securely enrolled. Open its details to manage it.";
  }
  return "This system record is not a Windows client computer and cannot be prepared here.";
}

function friendlyFieldName(field) {
  return FRIENDLY_FIELDS[field] ?? String(field ?? "value").replaceAll("_", " ");
}

function serverImportMessage(issue) {
  if (issue?.code === "outside_demo_lan") return "This IP address is not on the configured local network.";
  if (issue?.code === "duplicate_in_import") return `This ${friendlyFieldName(issue.field)} appears more than once in the selected files.`;
  if (issue?.code === "inventory_conflict") return `This ${friendlyFieldName(issue.field)} is already assigned to another computer.`;
  return `Check this ${friendlyFieldName(issue?.field)}.`;
}

function setupStateLabel(status) {
  const normalized = String(status ?? "").toLowerCase();
  if (normalized === "inventory_only") return "Needs review";
  if (["quarantined", "not_issued", "pending"].includes(normalized)) return "Waiting for approval";
  if (["approved", "issued"].includes(normalized)) return "Setup code ready";
  if (normalized === "redeemed") return "Setup started";
  if (normalized === "expired") return "Setup code expired";
  if (normalized === "revoked") return "Needs a new setup code";
  if (normalized === "active") return "Approved";
  return humanize(normalized || "waiting");
}

function installerStateLabel(status) {
  const normalized = String(status ?? "not_generated").toLowerCase();
  if (normalized === "ready") return "Build file ready";
  if (normalized === "expired") return "Needs refresh";
  return "Not prepared";
}

export function createComputerManagementWorkspace(options) {
  const {
    client,
    notify,
    errorMessage,
    onViewDevice = () => {},
    onRegisterDevice = () => {},
  } = options;
  const state = {
    devices: [],
    mode: "detecting",
    loading: false,
    loadId: 0,
    selectionId: 0,
    busy: false,
    error: "",
    manual: {
      values: { hostname: "", ipv4_address: "", mac_address: "", label: "" },
      errors: [],
      submitError: "",
    },
    csv: { headers: [], rows: [], origins: [], errors: [], valid: false },
    fileNames: [],
    approval: null,
  };
  let container = null;
  let active = false;

  function renderImportPreview() {
    if (!state.csv.rows.length && !state.csv.errors.length) {
      return stateBox({
        headingLevel: "h3",
        symbol: "PC",
        title: "No computer files selected",
        message: "Use the computer details app so the computer name, IP address, and network adapter address are filled in for you.",
      });
    }
    const errorList = state.csv.errors.length
      ? element(
          "div",
          { className: "inline-alert inline-alert--danger", role: "alert" },
          element("strong", { text: `${state.csv.errors.length} validation issue${state.csv.errors.length === 1 ? "" : "s"}` }),
          element("ul", {}, state.csv.errors.slice(0, 20).map((issue) => element("li", {
            text: `${issue.file ? `${issue.file}, ` : ""}row ${issue.row}, ${friendlyFieldName(issue.field)}: ${issue.message}`,
          }))),
        )
      : element("div", { className: "inline-alert inline-alert--info", role: "status", text: `${state.csv.rows.length} computer${state.csv.rows.length === 1 ? " is" : "s are"} ready to add.` });
    const rows = state.csv.rows.map((record, index) => element(
      "tr",
      {},
      element("td", { text: state.csv.origins[index]?.file ?? "Selected CSV" }),
      element("td", { text: record.hostname }),
      element("td", { text: record.ipv4_address }),
      element("td", { className: "mono-cell", text: record.mac_address }),
      element("td", { text: record.label || "-" }),
    ));
    return element(
      "div",
      {},
      errorList,
      element(
        "div",
        { className: "table-scroll onboarding-preview" },
        element(
          "table",
          { className: "data-table" },
          element("caption", { text: `Preview of ${state.fileNames.length} selected file${state.fileNames.length === 1 ? "" : "s"}` }),
          element("thead", {}, element("tr", {}, ["Source file", "Computer name", "IP address", "Network adapter", "Friendly label"].map((label) => element("th", { scope: "col", text: label })))),
          element("tbody", {}, rows),
        ),
      ),
    );
  }

  async function selectCsv(event) {
    const files = [...(event.currentTarget.files ?? [])].slice(0, MAX_DEVICE_IMPORT_FILES + 1);
    if (!files.length) return;
    const selectionId = state.selectionId + 1;
    state.selectionId = selectionId;
    state.fileNames = files.map((file) => file.name.slice(0, 180));
    const totalBytes = files.reduce((sum, file) => sum + Number(file.size ?? 0), 0);
    if (files.length > MAX_DEVICE_IMPORT_FILES) {
      state.csv = { headers: [], rows: [], origins: [], errors: [{ row: 1, field: "csv", message: `Select no more than ${MAX_DEVICE_IMPORT_FILES} files at a time.` }], valid: false };
    } else if (totalBytes > MAX_DEVICE_IMPORT_BYTES) {
      state.csv = { headers: [], rows: [], origins: [], errors: [{ row: 1, field: "csv", message: "The selected files are too large. Select up to 100 computer CSV files or a combined CSV smaller than 512 KiB." }], valid: false };
    } else {
      try {
        const sources = await Promise.all(files.map(async (file) => ({ name: file.name, text: await file.text() })));
        if (selectionId !== state.selectionId) return;
        state.csv = mergeDeviceCsvSources(sources);
      } catch {
        if (selectionId !== state.selectionId) return;
        state.csv = { headers: [], rows: [], origins: [], errors: [{ row: 1, field: "csv", message: "One of the selected files could not be read." }], valid: false };
      }
    }
    render();
  }

  async function importDevices() {
    if (!state.csv.valid || state.busy) return;
    state.busy = true;
    state.error = "";
    render();
    try {
      const result = await client.create(`${DEMO_ONBOARDING_PATH}/bulk-import`, { devices: state.csv.rows });
      const imported = Number(result?.imported_count ?? result?.imported ?? state.csv.rows.length);
      notify(`${imported} computer${imported === 1 ? " was" : "s were"} added and ${imported === 1 ? "is" : "are"} ready for approval.`);
      state.csv = { headers: [], rows: [], origins: [], errors: [], valid: false };
      state.fileNames = [];
      await load();
    } catch (error) {
      const serverIssues = Array.isArray(error?.details?.errors)
        ? error.details.errors.slice(0, 50).map((issue) => {
            const dataIndex = Math.max(0, Number(issue?.row ?? 1) - 1);
            const origin = state.csv.origins[dataIndex];
            return {
              file: origin?.file,
              row: origin?.row ?? Number(issue?.row ?? 1) + 1,
              field: String(issue?.field ?? "csv"),
              message: serverImportMessage(issue),
            };
          })
        : [];
      if (serverIssues.length) {
        state.csv = { ...state.csv, errors: serverIssues, valid: false };
        state.error = "Some computers could not be added. Fix the items shown below and select the corrected files.";
      } else {
        state.error = errorMessage(error);
      }
      notify("The computers were not added. Review the highlighted issue.", "danger");
    } finally {
      state.busy = false;
      render();
    }
  }

  async function addManualDevice(event) {
    event.preventDefault();
    if (state.busy) return;
    const data = new FormData(event.currentTarget);
    const values = {
      hostname: String(data.get("hostname") ?? ""),
      ipv4_address: String(data.get("ipv4_address") ?? ""),
      mac_address: String(data.get("mac_address") ?? ""),
      label: String(data.get("label") ?? ""),
    };
    const validation = validateManualDevice(values);
    state.manual = { values, errors: validation.errors, submitError: "" };
    if (!validation.valid) {
      render();
      return;
    }

    state.busy = true;
    render();
    try {
      const created = await client.create(`${DEMO_ONBOARDING_PATH}/devices`, validation.device);
      notify(`${displayText(created?.hostname, validation.device.hostname)} was added and is ready for approval.`);
      state.manual = {
        values: { hostname: "", ipv4_address: "", mac_address: "", label: "" },
        errors: [],
        submitError: "",
      };
      await load();
    } catch (error) {
      const serverIssues = Array.isArray(error?.details?.errors)
        ? error.details.errors.slice(0, 10).map((issue) => ({
            row: 1,
            field: String(issue?.field ?? "computer"),
            message: serverImportMessage(issue),
          }))
        : [];
      state.manual = {
        values,
        errors: serverIssues,
        submitError: serverIssues.length ? "Correct the highlighted computer details." : errorMessage(error),
      };
      notify("The computer was not added. Review the highlighted issue.", "danger");
    } finally {
      state.busy = false;
      render();
    }
  }

  function renderManualField(name, label, options = {}) {
    const issue = state.manual.errors.find((item) => item.field === name);
    const errorId = `manual-computer-${name}-error`;
    return element(
      "div",
      { className: `field${options.wide ? " field--wide" : ""}` },
      element("label", { htmlFor: `manual-computer-${name}`, text: label }),
      element("input", {
        id: `manual-computer-${name}`,
        name,
        type: "text",
        value: state.manual.values[name] ?? "",
        maxLength: options.maxLength,
        placeholder: options.placeholder,
        autocomplete: "off",
        spellcheck: false,
        disabled: state.busy,
        attributes: {
          "aria-invalid": issue ? "true" : undefined,
          "aria-describedby": issue ? errorId : options.hint ? `manual-computer-${name}-hint` : undefined,
        },
      }),
      issue ? element("p", { id: errorId, className: "field__error", text: issue.message }) : null,
      !issue && options.hint ? element("p", { id: `manual-computer-${name}-hint`, className: "field__hint", text: options.hint }) : null,
    );
  }

  function renderManualComputerForm() {
    return element(
      "form",
      { className: "manual-computer-form", on: { submit: addManualDevice } },
      element("p", { text: "Enter one Windows computer directly. It will remain quarantined until you approve it and create its setup code." }),
      state.manual.submitError ? element("div", { className: "inline-alert inline-alert--danger", role: "alert", text: state.manual.submitError }) : null,
      element(
        "div",
        { className: "form-grid" },
        renderManualField("hostname", "Computer name", { maxLength: 63, placeholder: "client-laptop", hint: "Use the Windows device name shown in Settings > System > About." }),
        renderManualField("ipv4_address", "IPv4 address", { maxLength: 15, placeholder: "192.168.1.50", hint: "Use the address assigned to this computer on the demo LAN." }),
        renderManualField("mac_address", "Physical adapter MAC address", { maxLength: 17, placeholder: "AA-BB-CC-DD-EE-FF", hint: "Use the active physical Ethernet or Wi-Fi adapter, not a virtual or VPN adapter." }),
        renderManualField("label", "Friendly label (optional)", { maxLength: 100, placeholder: "Reception laptop" }),
      ),
      button(state.busy ? "Adding computer..." : "Add computer", {
        type: "submit",
        className: "button button--primary",
        disabled: state.busy,
      }),
    );
  }

  async function adoptInventoryDevice(device) {
    const id = device.id ?? device.device_id;
    if (!id || state.busy || device.onboarding_eligible !== true) return;
    const hostname = displayText(device.hostname, "This computer");
    if (!window.confirm(`Use ${hostname} as a protected client computer? It will remain blocked until you approve its setup.`)) return;
    state.busy = true;
    state.error = "";
    state.approval = null;
    render();
    try {
      await client.create(
        `${DEMO_ONBOARDING_PATH}/devices/${encodeURIComponent(String(id))}/adopt`,
        buildInventoryAdoptionRequest(device),
      );
      notify(`${hostname} is ready for review. Approve it when you are ready to give the user its setup code.`);
      await load();
    } catch (error) {
      state.error = errorMessage(error);
      notify("The computer was not added.", "danger");
    } finally {
      state.busy = false;
      render();
    }
  }

  async function approveDevice(device) {
    const id = device.id ?? device.device_id;
    if (!id || state.busy) return;
    state.busy = true;
    state.approval = null;
    render();
    try {
      const result = await client.create(`${DEMO_ONBOARDING_PATH}/devices/${encodeURIComponent(String(id))}/approve`, {});
      state.approval = {
        hostname: device.hostname,
        code: result?.activation_code ?? result?.code ?? "",
        expiresAt: result?.expires_at ?? result?.activation_expires_at ?? null,
        uninstallKey: result?.uninstall_key ?? "",
        uninstallKeyVersion: result?.uninstall_key_version ?? null,
        releaseId: result?.release_id ?? null,
        commissioning: result?.client_commissioning && typeof result.client_commissioning === "object"
          ? result.client_commissioning
          : null,
      };
      notify(`${displayText(device.hostname, "Computer")} approved. Record the display-once values now.`);
      await load({ preserveApproval: true });
    } catch (error) {
      state.error = errorMessage(error);
      notify("Computer approval failed.", "danger");
    } finally {
      state.busy = false;
      render();
    }
  }

  async function generateDeviceRelease(device) {
    const id = device.id ?? device.device_id;
    if (!id || state.busy) return;
    if (!window.confirm("Prepare a replacement installer build file and replace this computer's six-digit uninstall key? The new key is shown once.")) return;
    state.busy = true;
    state.error = "";
    state.approval = null;
    render();
    try {
      const result = await client.create(`${DEMO_ONBOARDING_PATH}/devices/${encodeURIComponent(String(id))}/release`, {});
      state.approval = {
        hostname: device.hostname,
        code: "",
        expiresAt: result?.client_commissioning?.expires_at ?? null,
        uninstallKey: result?.uninstall_key ?? "",
        uninstallKeyVersion: result?.uninstall_key_version ?? null,
        releaseId: result?.release_id ?? null,
        commissioning: result?.client_commissioning && typeof result.client_commissioning === "object"
          ? result.client_commissioning
          : null,
      };
      notify(`${displayText(device.hostname, "Computer")} installer build file is ready. Record the uninstall key in the protected offline administrator vault now.`);
      await load({ preserveApproval: true });
    } catch (error) {
      state.error = errorMessage(error);
      notify("The replacement installer could not be prepared.", "danger");
    } finally {
      state.busy = false;
      render();
    }
  }

  function downloadCommissioningRecord() {
    const commissioning = state.approval?.commissioning;
    if (!commissioning || typeof commissioning !== "object") return;
    if (
      commissioning.kind !== "secure-transmission.local-windows-device-bootstrap.v2"
      || !commissioning.device_binding
      || !commissioning.uninstall_key_verifier
    ) {
      state.error = "The server did not return a complete installer build file.";
      render();
      return;
    }
    const serialized = `${JSON.stringify(commissioning, null, 2)}\n`;
    if (serialized.length > 32 * 1024) {
      state.error = "The installer build file exceeded the safe download limit.";
      render();
      return;
    }
    const hostname = String(state.approval?.hostname ?? "device")
      .toLowerCase()
      .replace(/[^a-z0-9._-]+/g, "-")
      .replace(/^-|-$/g, "")
      .slice(0, 80) || "device";
    const url = URL.createObjectURL(new Blob([serialized], { type: "application/json" }));
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `secure-transmission-${hostname}-installer-build.json`;
    anchor.rel = "noopener";
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1_000);
    notify("Installer build file downloaded. Keep it on the protected administrator computer.");
  }

  function renderDeviceTable() {
    if (!state.devices.length) return stateBox({ headingLevel: "h3", symbol: "PC", title: "No computers yet", message: "Open the computer details app on each client computer, save its CSV file, then select all of the files above." });
    return element(
      "div",
      { className: "table-scroll" },
      element(
        "table",
        { className: "data-table" },
        element("caption", { text: "Computers and setup status" }),
        element("thead", {}, element("tr", {}, ["Computer", "IP address", "Network adapter", "Setup", "Installer", "Actions"].map((label) => element("th", { scope: "col", text: label })))),
        element("tbody", {}, state.devices.map((device) => {
          const status = deviceState(device);
          const canApprove = ["quarantined", "not_issued", "expired", "revoked", "pending"].includes(status.toLowerCase());
          return element(
            "tr",
            {},
            element("td", {}, element("strong", { text: displayText(device.hostname, "Unnamed computer") }), element("span", { className: "secondary-cell", text: displayText(device.label ?? device.attributes?.label, "No friendly label") })),
            element("td", { className: "mono-cell", text: displayText(deviceAddress(device), "-") }),
            element("td", { className: "mono-cell", text: displayText(deviceMac(device), "-") }),
            element("td", {}, element("span", { className: `badge badge--${status === "redeemed" ? "success" : status === "approved" ? "info" : "warning"}`, text: setupStateLabel(status) })),
            element("td", {},
              element("span", { className: `badge badge--${device.device_release?.state === "ready" ? "success" : "warning"}`, text: installerStateLabel(device.device_release?.state) }),
              element("span", { className: "secondary-cell", text: formatDateTime(device.device_release?.expires_at) }),
            ),
            element("td", { className: "onboarding-device-actions" },
              status === "inventory_only"
                ? device.onboarding_eligible === true
                  ? button("Use this computer", {
                      className: "button button--secondary button--small",
                      disabled: state.busy,
                      on: { click: () => adoptInventoryDevice(device) },
                    })
                  : element("p", {
                      className: "field__hint",
                      text: inventoryAdoptionIneligibleMessage(device.onboarding_ineligible_reason),
                    })
                : button(canApprove ? "Approve and create setup code" : "Create new setup code", {
                    className: "button button--secondary button--small",
                    disabled: state.busy,
                    on: { click: () => approveDevice(device) },
                  }),
              status !== "inventory_only" && device.status === "active" ? button("Prepare replacement installer", {
                className: "button button--primary button--small",
                disabled: state.busy,
                on: { click: () => generateDeviceRelease(device) },
              }) : null,
              button("Manage computer", {
                className: "button button--quiet button--small",
                disabled: state.busy,
                on: { click: () => onViewDevice(device) },
              }),
            ),
          );
        })),
      ),
    );
  }

  function registryCertificateState(device) {
    if (device.certificate_status === "revoked" || device.certificate_revoked_at) return { label: "Revoked - re-enroll required", tone: "danger" };
    const expiry = Date.parse(String(device.certificate_not_after ?? ""));
    if (Number.isFinite(expiry) && expiry <= Date.now()) return { label: "Expired - renew required", tone: "warning" };
    return { label: "Current", tone: "success" };
  }

  function renderRegistryDeviceTable() {
    if (!state.devices.length) {
      return stateBox({
        headingLevel: "h3",
        symbol: "PC",
        title: "No computers are registered",
        message: "Register the first computer after its identity and certificate details have been approved.",
        action: { label: "Register computer", onClick: onRegisterDevice },
      });
    }
    return element(
      "div",
      { className: "table-scroll" },
      element(
        "table",
        { className: "data-table" },
        element("caption", { text: "Computers in the production device registry" }),
        element("thead", {}, element("tr", {}, ["Computer", "Group", "Posture", "Certificate", "Access state", "Last seen", "Actions"].map((label) => element("th", { scope: "col", text: label })))),
        element("tbody", {}, state.devices.map((device) => {
          const certificate = registryCertificateState(device);
          return element(
            "tr",
            {},
            element("td", {}, element("strong", { text: displayText(device.hostname, "Unnamed computer") }), element("span", { className: "secondary-cell", text: displayText(device.external_id, device.id) })),
            element("td", { text: displayText(device.device_group) }),
            element("td", {}, element("span", { className: `badge badge--${device.posture_state === "compliant" ? "success" : device.posture_state === "noncompliant" ? "danger" : "warning"}`, text: humanize(device.posture_state ?? "unknown") })),
            element("td", {}, element("span", { className: `badge badge--${certificate.tone}`, text: certificate.label }), element("span", { className: "secondary-cell", text: device.certificate_not_after ? `Until ${formatDateTime(device.certificate_not_after)}` : "Expiry unavailable" })),
            element("td", {}, element("span", { className: `badge badge--${device.status === "active" ? "success" : "warning"}`, text: humanize(device.status ?? "unknown") })),
            element("td", { text: formatDateTime(device.last_seen_at) }),
            element("td", {}, button("Manage computer", { className: "button button--quiet button--small", on: { click: () => onViewDevice(device) } })),
          );
        })),
      ),
    );
  }

  function renderRegistryWorkspace() {
    container.replaceChildren(
      pageHeader({
        eyebrow: "Computer access",
        title: "Registered computers",
        description: "Review production device records, register approved computers, and open each record for access controls and certificate lifecycle actions.",
        actions: [
          button("Register computer", { className: "button button--primary", on: { click: onRegisterDevice } }),
          button("Refresh", { className: "button button--secondary", disabled: state.loading, on: { click: () => load() } }),
        ],
      }),
      element("div", {
        className: "inline-alert inline-alert--info",
        role: "status",
        text: "Automated demo setup is disabled on this installation, so this page is using the production device registry. Registration records an already approved certificate; it does not issue one. Use the certificate lifecycle control in a computer's security details for permanent revocation and re-enrollment guidance.",
      }),
    );
    if (state.error) container.append(element("div", { className: "inline-alert inline-alert--danger", role: "alert", text: state.error }));
    container.append(panel("Computer registry", state.loading ? element("p", { text: "Loading registered computers..." }) : renderRegistryDeviceTable()));
  }

  function render() {
    if (!container || !active) return;
    if (state.mode === "registry") {
      renderRegistryWorkspace();
      return;
    }
    if (state.mode === "detecting") {
      container.replaceChildren(
        pageHeader({
          eyebrow: "Computer access",
          title: "Add and manage computers",
          description: "Checking which secure registration workflow is enabled on this installation.",
          actions: [button("Refresh", { className: "button button--secondary", disabled: state.loading, on: { click: () => load() } })],
        }),
        stateBox({ headingLevel: "h2", symbol: "PC", title: "Loading computer management", message: "Secure Transmission is checking the available device-registration service.", busy: true }),
      );
      return;
    }
    container.replaceChildren(
      pageHeader({
        eyebrow: "Computer access",
        title: "Add and manage computers",
        description: "Add Windows computers, approve setup, and prepare the installer made for each computer.",
        actions: [button("Refresh", { className: "button button--secondary", disabled: state.loading, on: { click: () => load() } })],
      }),
    );
    if (state.error) container.append(element("div", { className: "inline-alert inline-alert--danger", role: "alert", text: state.error }));
    if (state.approval) {
      const hasActivationCode = Boolean(state.approval.code);
      const hasUninstallKey = /^\d{6}$/.test(String(state.approval.uninstallKey ?? ""));
      container.append(element(
        "section",
        { className: "activation-code-card", role: "status", attributes: { "aria-labelledby": "activation-code-heading" } },
        element("div", {}, element("p", { className: "eyebrow", text: "Display once" }), element("h2", { id: "activation-code-heading", text: `Setup information for ${displayText(state.approval.hostname, "computer")}` })),
        hasActivationCode ? element("div", {}, element("strong", { text: "User setup code" }), element("code", { text: state.approval.code })) : null,
        hasUninstallKey ? element("div", {}, element("strong", { text: `Six-digit uninstall key - version ${displayText(state.approval.uninstallKeyVersion, "new")}` }), element("code", { text: state.approval.uninstallKey })) : element("p", { text: "The existing uninstall key was not shown again. Prepare a replacement installer only when a new key is required." }),
        element("p", { text: state.approval.expiresAt ? `Expires ${formatDateTime(state.approval.expiresAt)}.` : "The activation window is 24 hours." }),
        hasUninstallKey ? element("p", { className: "field__hint", text: "Record this key in the protected offline administrator vault before dismissing it. The browser does not download or retain a plaintext key file." }) : null,
        element("p", { className: "field__hint", text: "The build file never contains the plaintext uninstall key. The finished installer works only on the matching approved computer." }),
        state.approval.commissioning ? button("Download installer build file", { className: "button button--secondary", on: { click: downloadCommissioningRecord } }) : null,
        button("Dismiss", { className: "button button--quiet", on: { click: () => { state.approval = null; render(); } } }),
      ));
    }
    container.append(
      panel("Add one computer manually", renderManualComputerForm()),
      panel("Add many computers from files", element(
        "div",
        { className: "onboarding-section" },
        element(
          "div",
          { className: "computer-collector" },
          element("div", {},
            element("h3", { text: "Let the Windows app fill in the details" }),
            element("p", { text: "The app shows the computer name and active physical network adapter before saving. It needs no administrator access and does not install a service, connect to the network, or change system settings." }),
          ),
          element("div", { className: "computer-collector__actions" },
            element("a", {
              className: "button button--primary",
              href: "/tools/SecureTransmissionComputerCollector.exe",
              download: "SecureTransmissionComputerCollector.exe",
              text: "Download computer details app",
            }),
            element("a", {
              className: "button button--secondary",
              href: "/tools/computers-import-template.csv",
              download: "computers-import-template.csv",
              text: "Download blank CSV template",
            }),
          ),
          element("ol", { className: "computer-collector__steps" },
            element("li", { text: "Copy the downloaded app to each Windows client computer and double-click it." }),
            element("li", { text: "Review the displayed details, add an optional label, and select Save CSV." }),
            element("li", { text: "Bring the saved CSV files back to this administrator computer and select all of them below." }),
          ),
        ),
        element("div", { className: "field" },
          element("label", { htmlFor: "device-csv", text: "Select computer files" }),
          element("input", { id: "device-csv", type: "file", accept: ".csv,text/csv", multiple: true, disabled: state.busy, on: { change: selectCsv } }),
          element("p", { className: "field__hint", text: `Select one combined CSV or up to ${MAX_DEVICE_IMPORT_FILES} files saved by the app. A maximum of ${MAX_DEVICE_IMPORT_ROWS} computers is accepted at once.` }),
        ),
        renderImportPreview(),
        button(
          state.busy
            ? "Adding computers..."
            : state.csv.rows.length
              ? `Add ${state.csv.rows.length} computer${state.csv.rows.length === 1 ? "" : "s"}`
              : "Add computers",
          { className: "button button--primary", disabled: !state.csv.valid || state.busy, on: { click: importDevices } },
        ),
      )),
      panel("Review and prepare computers", state.loading ? element("p", { text: "Loading computers..." }) : renderDeviceTable()),
    );
  }

  async function load(loadOptions = {}) {
    const loadId = state.loadId + 1;
    state.loadId = loadId;
    state.loading = true;
    state.error = "";
    if (!loadOptions.preserveApproval) state.approval = null;
    render();
    try {
      const result = await loadComputerCollection(client, state.mode, (mode) => { state.mode = mode; });
      if (state.loadId !== loadId) return;
      state.mode = result.mode;
      state.devices = collectionItems(result.payload, "devices");
    } catch (error) {
      if (state.loadId !== loadId) return;
      if (error.status !== 401) state.error = errorMessage(error);
    } finally {
      if (state.loadId !== loadId) return;
      state.loading = false;
      render();
    }
  }

  return {
    show(target, options = {}) {
      container = target;
      active = true;
      render();
      if (options.refresh || (!state.devices.length && !state.loading)) load();
    },
    hide() {
      active = false;
      container = null;
    },
    load,
    getState: () => state,
  };
}
