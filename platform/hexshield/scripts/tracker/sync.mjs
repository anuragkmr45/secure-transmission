#!/usr/bin/env node
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

const TRACKER_MD = "trackers/HEXSHIELD_DEV_VERIFICATION_TRACKER.md";
const TRACKER_CSV = "trackers/HEXSHIELD_DEV_VERIFICATION_TRACKER.csv";
const TRACKER_JSON = "trackers/HEXSHIELD_DEV_VERIFICATION_TRACKER.json";

export function splitMarkdownRow(line) {
  const trimmed = line.trim();
  if (!trimmed.startsWith("|") || !trimmed.endsWith("|")) {
    return [];
  }
  return trimmed
    .slice(1, -1)
    .split("|")
    .map((cell) => cell.trim());
}

export function parseTrackerMarkdown(markdown) {
  const lines = markdown.split("\n");
  const tableStart = lines.findIndex((line) => line.startsWith("| Row ID |"));
  if (tableStart === -1) {
    throw new Error("tracker markdown table header not found");
  }

  const headers = splitMarkdownRow(lines[tableStart]);
  const rows = [];
  for (let index = tableStart + 2; index < lines.length; index += 1) {
    const line = lines[index];
    if (!line.startsWith("|")) {
      break;
    }
    const values = splitMarkdownRow(line);
    if (values.length !== headers.length) {
      throw new Error(`tracker row ${index + 1} has ${values.length} cells, expected ${headers.length}`);
    }
    rows.push(Object.fromEntries(headers.map((header, column) => [header, values[column]])));
  }

  return { headers, rows };
}

export function parseCsv(csv) {
  const rows = [];
  let row = [];
  let value = "";
  let quoted = false;

  for (let index = 0; index < csv.length; index += 1) {
    const char = csv[index];
    const next = csv[index + 1];
    if (quoted) {
      if (char === "\"" && next === "\"") {
        value += "\"";
        index += 1;
      } else if (char === "\"") {
        quoted = false;
      } else {
        value += char;
      }
    } else if (char === "\"") {
      quoted = true;
    } else if (char === ",") {
      row.push(value);
      value = "";
    } else if (char === "\n") {
      row.push(value);
      rows.push(row);
      row = [];
      value = "";
    } else if (char !== "\r") {
      value += char;
    }
  }

  if (value.length > 0 || row.length > 0) {
    row.push(value);
    rows.push(row);
  }

  if (rows.length === 0) {
    return { headers: [], rows: [] };
  }
  const [headers, ...data] = rows;
  return {
    headers,
    rows: data.map((values) => Object.fromEntries(headers.map((header, column) => [header, values[column] ?? ""]))),
  };
}

export function toCsv(headers, rows) {
  const escapeCell = (value) => `"${String(value ?? "").replaceAll("\"", "\"\"")}"`;
  return [
    headers.map(escapeCell).join(","),
    ...rows.map((row) => headers.map((header) => escapeCell(row[header])).join(",")),
  ].join("\n") + "\n";
}

export function canonicalRows(rows) {
  return rows.map((row) => Object.fromEntries(Object.entries(row).map(([key, value]) => [key, String(value ?? "")])));
}

export function syncTracker({ write = true } = {}) {
  const markdown = readFileSync(resolve(TRACKER_MD), "utf8");
  const parsed = parseTrackerMarkdown(markdown);
  const rows = canonicalRows(parsed.rows);
  const csv = toCsv(parsed.headers, rows);
  const json = `${JSON.stringify(rows, null, 2)}\n`;

  if (write) {
    writeFileSync(resolve(TRACKER_CSV), csv);
    writeFileSync(resolve(TRACKER_JSON), json);
  }

  return { headers: parsed.headers, rows, csv, json };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  syncTracker();
  console.log("tracker sync complete");
}
