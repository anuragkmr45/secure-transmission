import { dirname, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

export const repoRoot = fileURLToPath(new URL("../..", import.meta.url));
const workspaceRoot = dirname(repoRoot);
const defaultHexdnsRoot = resolve(workspaceRoot, "hexdns");

export function resolveHexdnsRepoRoot(value = defaultHexdnsRoot) {
  const absolute = resolve(value);
  if (absolute === defaultHexdnsRoot || isInside(repoRoot, absolute)) {
    return absolute;
  }
  throw new Error("HexDNS repo root must be the sibling hexdns repository or a repo-local fixture");
}

export function resolveHexdnsContractRoot(value, hexdnsRoot) {
  const absolute = resolve(value ?? resolve(hexdnsRoot, "contracts/hexdns-hexshield/v1"));
  if (absolute === hexdnsRoot || isInside(hexdnsRoot, absolute)) {
    return absolute;
  }
  throw new Error("HexDNS contract root must stay inside the selected HexDNS repo root");
}

export function displayHexdnsPath(path, hexdnsRoot = defaultHexdnsRoot) {
  const absolute = resolve(path);
  if (absolute === hexdnsRoot) {
    return hexdnsRoot === defaultHexdnsRoot ? "../hexdns" : displayRepoPath(absolute);
  }
  if (isInside(hexdnsRoot, absolute)) {
    return `${displayHexdnsPath(hexdnsRoot, hexdnsRoot)}/${relative(hexdnsRoot, absolute)}`;
  }
  return displayRepoPath(absolute);
}

export function redactHexdnsMessage(value, hexdnsRoot = defaultHexdnsRoot) {
  return String(value ?? "")
    .replaceAll(repoRoot, "<hexshield-repo>")
    .replaceAll(hexdnsRoot, "<hexdns-root>")
    .replaceAll(workspaceRoot, "<workspace>");
}

function displayRepoPath(absolute) {
  if (absolute === repoRoot) {
    return ".";
  }
  if (isInside(repoRoot, absolute)) {
    return relative(repoRoot, absolute);
  }
  if (absolute === defaultHexdnsRoot || isInside(defaultHexdnsRoot, absolute)) {
    return `../${relative(workspaceRoot, absolute)}`;
  }
  return "EXTERNAL_HEXDNS_PATH";
}

function isInside(root, path) {
  const relativePath = relative(root, path);
  return relativePath !== "" && relativePath !== ".." && !relativePath.startsWith(`..${sep}`);
}
