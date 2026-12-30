import { X509Certificate } from "node:crypto";

export const BACKEND_IDENTITY_POLICIES = Object.freeze({
  DNS_SAN: "DNS_SAN",
  SPIFFE_URI_SAN: "SPIFFE_URI_SAN",
});

const DNS_NAME_PATTERN = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/;
const SPIFFE_ID_PATTERN = /^spiffe:\/\/([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*)\/[a-z0-9][a-z0-9._/-]*[a-z0-9]$/;

export class BackendIdentityPolicyError extends Error {
  constructor({ code, message, details = {} }) {
    super(message);
    this.name = "BackendIdentityPolicyError";
    this.code = code;
    this.details = details;
  }

  toJSON() {
    return {
      name: this.name,
      code: this.code,
      message: this.message,
      details: this.details,
    };
  }
}

export function normalizeBackendIdentityPolicy({ policy = BACKEND_IDENTITY_POLICIES.DNS_SAN, identity }) {
  if (policy === BACKEND_IDENTITY_POLICIES.DNS_SAN) {
    return normalizeDnsBackendIdentity(identity);
  }
  if (policy === BACKEND_IDENTITY_POLICIES.SPIFFE_URI_SAN) {
    return normalizeSpiffeBackendIdentity(identity);
  }
  throw new BackendIdentityPolicyError({
    code: "backend_identity_policy_unsupported",
    message: "backend identity policy must be DNS_SAN or SPIFFE_URI_SAN",
    details: { policy },
  });
}

export function buildBackendIdentityCsrRequest({ policy = BACKEND_IDENTITY_POLICIES.DNS_SAN, identity, commonName = "hexshield-backend" }) {
  const normalized = normalizeBackendIdentityPolicy({ policy, identity });
  return {
    policy: normalized.policy,
    commonName: normalized.policy === BACKEND_IDENTITY_POLICIES.DNS_SAN ? normalized.identity : commonName,
    subjectAltNames: {
      dnsNames: normalized.policy === BACKEND_IDENTITY_POLICIES.DNS_SAN ? [normalized.identity] : [],
      uriNames: normalized.policy === BACKEND_IDENTITY_POLICIES.SPIFFE_URI_SAN ? [normalized.identity] : [],
    },
  };
}

export function buildEnvoySubjectAltNameMatcher({ policy = BACKEND_IDENTITY_POLICIES.DNS_SAN, identity }) {
  const normalized = normalizeBackendIdentityPolicy({ policy, identity });
  return {
    san_type: normalized.envoySanType,
    matcher: {
      exact: normalized.identity,
    },
  };
}

export function validateBackendCertificateIdentity({ certificatePem, trustBundlePem = null, policy = BACKEND_IDENTITY_POLICIES.DNS_SAN, identity, now = new Date() }) {
  const normalized = normalizeBackendIdentityPolicy({ policy, identity });
  const certificate = certificatePem instanceof X509Certificate ? certificatePem : new X509Certificate(certificatePem);
  const validityIssues = certificateValidityIssues(certificate, now);
  if (validityIssues.length > 0) {
    throw new BackendIdentityPolicyError({
      code: "backend_certificate_validity_failed",
      message: "backend certificate is not currently valid",
      details: { issues: validityIssues },
    });
  }
  if (trustBundlePem && !isCertificateIssuedByTrustBundle(certificate, trustBundlePem)) {
    throw new BackendIdentityPolicyError({
      code: "backend_certificate_untrusted_chain",
      message: "backend certificate is not issued by the configured trust bundle",
      details: { policy: normalized.policy },
    });
  }
  const sans = parseCertificateSubjectAltNames(certificate);
  if (normalized.policy === BACKEND_IDENTITY_POLICIES.DNS_SAN) {
    if (certificate.checkHost(normalized.identity) !== normalized.identity || !sans.dns.includes(normalized.identity)) {
      throw new BackendIdentityPolicyError({
        code: "backend_certificate_dns_san_mismatch",
        message: "backend certificate does not contain the expected DNS SAN",
        details: { policy: normalized.policy },
      });
    }
  } else if (!sans.uri.includes(normalized.identity)) {
    throw new BackendIdentityPolicyError({
      code: "backend_certificate_spiffe_uri_san_mismatch",
      message: "backend certificate does not contain the expected SPIFFE URI SAN",
      details: { policy: normalized.policy },
    });
  }
  if (sans.ip.length > 0) {
    throw new BackendIdentityPolicyError({
      code: "backend_certificate_ip_san_forbidden",
      message: "backend certificate must not use IP SANs for application backend identity",
      details: { policy: normalized.policy },
    });
  }
  return {
    ok: true,
    policy: normalized.policy,
    identity: normalized.identity,
    sans,
    serialNumber: certificate.serialNumber,
    fingerprint: certificate.fingerprint256,
    notBefore: certificate.validFromDate.toISOString(),
    notAfter: certificate.validToDate.toISOString(),
  };
}

export function parseCertificateSubjectAltNames(certificateOrSubjectAltName) {
  const subjectAltName = certificateOrSubjectAltName instanceof X509Certificate
    ? certificateOrSubjectAltName.subjectAltName
    : certificateOrSubjectAltName;
  const sans = {
    dns: [],
    uri: [],
    ip: [],
    other: [],
  };
  for (const entry of splitSubjectAltName(subjectAltName)) {
    if (entry.startsWith("DNS:")) {
      sans.dns.push(entry.slice("DNS:".length));
    } else if (entry.startsWith("URI:")) {
      sans.uri.push(entry.slice("URI:".length));
    } else if (entry.startsWith("IP Address:")) {
      sans.ip.push(entry.slice("IP Address:".length));
    } else if (entry) {
      sans.other.push(entry);
    }
  }
  return sans;
}

function normalizeDnsBackendIdentity(identity) {
  const text = String(identity ?? "").trim().toLowerCase();
  if (!DNS_NAME_PATTERN.test(text)) {
    throw new BackendIdentityPolicyError({
      code: "backend_dns_identity_invalid",
      message: "DNS_SAN backend identity must be a DNS name",
      details: { policy: BACKEND_IDENTITY_POLICIES.DNS_SAN },
    });
  }
  return {
    policy: BACKEND_IDENTITY_POLICIES.DNS_SAN,
    identity: text,
    envoySanType: "DNS",
  };
}

function normalizeSpiffeBackendIdentity(identity) {
  const text = String(identity ?? "").trim();
  if (!SPIFFE_ID_PATTERN.test(text)) {
    throw new BackendIdentityPolicyError({
      code: "backend_spiffe_identity_invalid",
      message: "SPIFFE_URI_SAN backend identity must be an exact spiffe:// URI",
      details: { policy: BACKEND_IDENTITY_POLICIES.SPIFFE_URI_SAN },
    });
  }
  return {
    policy: BACKEND_IDENTITY_POLICIES.SPIFFE_URI_SAN,
    identity: text,
    envoySanType: "URI",
  };
}

function certificateValidityIssues(certificate, now) {
  const at = now instanceof Date ? now.getTime() : new Date(now).getTime();
  const issues = [];
  if (at < certificate.validFromDate.getTime()) {
    issues.push("certificate_not_yet_valid");
  }
  if (at >= certificate.validToDate.getTime()) {
    issues.push("certificate_expired");
  }
  return issues;
}

function isCertificateIssuedByTrustBundle(certificate, trustBundlePem) {
  return splitPemCertificates(trustBundlePem).some((pem) => certificate.checkIssued(new X509Certificate(pem)));
}

function splitPemCertificates(pem) {
  return String(pem).match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [];
}

function splitSubjectAltName(subjectAltName = "") {
  return String(subjectAltName)
    .split(/,\s*/)
    .map((entry) => entry.trim())
    .filter(Boolean);
}
