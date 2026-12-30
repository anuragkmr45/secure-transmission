import { relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

export const repoRoot = fileURLToPath(new URL("../..", import.meta.url));

export function resolveRepoInputPath(path, label = "Input path") {
  const absolute = resolve(repoRoot, path);
  const relativePath = relative(repoRoot, absolute);
  if (relativePath === ".." || relativePath.startsWith(`..${sep}`)) {
    throw new Error(`${label} must stay inside repository`);
  }
  return absolute;
}

export function resolveRepoInputPaths(paths, label = "Input path") {
  return paths.map((path) => resolveRepoInputPath(path, label));
}

export function repoRelativePath(path, label = "Input path") {
  return relative(repoRoot, resolveRepoInputPath(path, label));
}
