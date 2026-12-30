#!/usr/bin/env node
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";

const SKIP_DIRS = new Set([".git", ".playwright-mcp", "node_modules", "coverage", "dist", "build", "tmp"]);
const SKIP_PREFIXES = ["docs/requirements/"];
const EXTENSIONS = new Set([".js", ".mjs", ".json", ".md", ".yaml", ".yml", ".sql"]);

function extension(path) {
  const index = path.lastIndexOf(".");
  return index === -1 ? "" : path.slice(index);
}

function collect(dir = ".") {
  const files = [];
  for (const entry of readdirSync(dir)) {
    if (SKIP_DIRS.has(entry) || entry.endsWith(".docx") || entry.endsWith(".pdf") || entry.endsWith(".png") || entry.endsWith(".xlsx")) {
      continue;
    }
    const path = join(dir, entry);
    const stat = statSync(path);
    if (stat.isDirectory()) {
      files.push(...collect(path));
    } else if (EXTENSIONS.has(extension(path))) {
      files.push(path);
    }
  }
  return files.sort();
}

let failed = false;

for (const file of collect()) {
  if (SKIP_PREFIXES.some((prefix) => file.startsWith(prefix))) {
    continue;
  }
  const text = readFileSync(file, "utf8");
  if (!text.endsWith("\n")) {
    console.error(`${file}: missing trailing newline`);
    failed = true;
  }

  const lines = text.split("\n");
  lines.forEach((line, index) => {
    if (/[ \t]$/.test(line)) {
      console.error(`${file}:${index + 1}: trailing whitespace`);
      failed = true;
    }
  });
}

process.exitCode = failed ? 1 : 0;
