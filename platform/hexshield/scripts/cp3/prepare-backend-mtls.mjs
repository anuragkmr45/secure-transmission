#!/usr/bin/env node
import { issueRuntimeCertificateForIdentity } from "../../internal/control-plane/pki-issuer.js";

const identities = [
  { identity: "backend.hexshield.test", profileId: "backend-server" },
  { identity: "gateway-a.hexshield.test", profileId: "gateway-client" },
  { identity: "xds.hexshield.test", profileId: "xds-server" },
  { identity: "sds.hexshield.test", profileId: "sds-server" },
  { identity: "control-plane.hexshield.test", profileId: "control-plane-client" },
  { identity: "app.hexshield.test", profileId: "gateway-server-v2" },
];

const config = {
  acmeDirectoryUrl: process.env.HEXSHIELD_STEP_CA_ACME_DIRECTORY_URL,
  trustBundlePath: process.env.HEXSHIELD_STEP_CA_TRUST_BUNDLE,
  hexdnsManagerUrl: process.env.HEXSHIELD_HEXDNS_DNS01_MANAGER_URL,
  hexdnsTokenFile: process.env.HEXSHIELD_HEXDNS_DNS01_TOKEN_FILE ?? process.env.HEXDNS_SCOPED_TOKEN_FILE,
  hexdnsManagerCaFile: process.env.HEXSHIELD_HEXDNS_DNS01_CA_FILE ?? process.env.HEXDNS_MANAGER_CA_FILE ?? process.env.HEXDNS_MANAGER_TRUST_BUNDLE_FILE,
  hexdnsManagerClientCertFile: process.env.HEXSHIELD_HEXDNS_DNS01_CLIENT_CERT_FILE ?? process.env.HEXDNS_MANAGER_CLIENT_CERT_FILE,
  hexdnsManagerClientKeyFile: process.env.HEXSHIELD_HEXDNS_DNS01_CLIENT_KEY_FILE ?? process.env.HEXDNS_MANAGER_CLIENT_KEY_FILE,
  hexdnsAllowHttp: process.env.HEXSHIELD_HEXDNS_DNS01_ALLOW_HTTP === "true",
  artifactRoot: process.env.HEXSHIELD_PKI_ARTIFACT_ROOT ?? "/var/lib/hexshield/pki",
  runtimeOwnerUid: process.env.HEXSHIELD_PKI_RUNTIME_OWNER_UID,
  runtimeOwnerGid: process.env.HEXSHIELD_PKI_RUNTIME_OWNER_GID,
  zone: process.env.HEXSHIELD_HEXDNS_DNS01_ZONE ?? "hexshield.test",
};

const issued = [];
for (const item of identities) {
  const result = await issueRuntimeCertificateForIdentity(item.identity, {
    ...config,
    profileId: item.profileId,
  });
  issued.push({
    identity: result.identity_id,
    profile_id: result.profile_id,
    certificate_path: result.issued.liveCertificatePath,
    key_path_present: Boolean(result.issued.liveKeyPath),
    fingerprint_present: Boolean(result.issued.fingerprint),
    serial_present: Boolean(result.issued.serialNumber),
  });
}

console.log(JSON.stringify({
  ok: true,
  issued,
}, null, 2));
