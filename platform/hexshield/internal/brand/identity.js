export const BRAND = Object.freeze({
  productName: "HexShield",
  cliName: "hexshield",
  packageName: "hexshield",
  configFileName: "hexshield.yaml",
  configRootKey: "hex_shield",
  localDomain: "hexshield.local",
  commandPath: "cmd/hexshield/hexshield.js",
  offlineBundleName: "hexshield-offline",
  offlineManifestFile: "manifest.hexshield.json",
  offlineSbomFile: "SBOM.hexshield.json",
  metricPrefix: "hexshield",
  minimalSbomFormat: "hexshield-minimal-sbom-v1",
  deviceDenylistKind: "hexshield-device-denylist",
  deviceConfigPlaceholder: "<hexshield-config>",
  deviceTrustBundleFile: "trust/hexshield-ca-bundle.pem",
});

export function commandText(...parts) {
  return [BRAND.cliName, ...parts].filter(Boolean).join(" ");
}

export function configPath(path = "") {
  return path ? `${BRAND.configRootKey}.${path}` : BRAND.configRootKey;
}

export function metricName(name) {
  return `${BRAND.metricPrefix}_${name}`;
}
