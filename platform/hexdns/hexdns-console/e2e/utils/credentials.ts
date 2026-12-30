import { lstatSync, readFileSync } from "node:fs";

const qualityContainer = process.env.HEXDNS_FRONTEND_QUALITY_CONTAINER === "true";

function credential(name: string, fileName: string) {
  const file = process.env[fileName];
  if (file) {
    const metadata = lstatSync(file);
    if (!metadata.isFile() || metadata.isSymbolicLink()) {
      throw new Error(`${fileName} must identify a regular non-symlink file`);
    }
    const value = readFileSync(file, "utf8").replace(/\r?\n$/, "");
    if (!value || /[\r\n\0]/.test(value)) {
      throw new Error(`${fileName} contains an invalid credential value`);
    }
    return value;
  }
  if (qualityContainer) {
    throw new Error(`${fileName} is required in the frontend quality container`);
  }
  const value = process.env[name];
  if (!value || /[\r\n\0]/.test(value)) {
    throw new Error(`${name} is required and must contain one valid credential value`);
  }
  return value;
}

export function adminCredentials() {
  return {
    username: credential("E2E_ADMIN_USERNAME", "E2E_ADMIN_USERNAME_FILE"),
    password: credential("E2E_ADMIN_PASSWORD", "E2E_ADMIN_PASSWORD_FILE"),
  };
}

export function workflowRequesterToken() {
  return credential("E2E_WORKFLOW_REQUESTER_TOKEN", "E2E_WORKFLOW_REQUESTER_TOKEN_FILE");
}
