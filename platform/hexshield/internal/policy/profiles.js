export const SUPPORTED_ENVIRONMENTS = Object.freeze(["dev", "lab", "stage", "prod"]);

export const SUPPORTED_PROFILES = Object.freeze([
  "dev-local",
  "tls-server",
  "mtls-service",
  "mtls-device",
  "db-native-tls",
  "legacy-sidecar",
  "mesh-strict-mtls",
  "pq-tls-experimental",
]);

const PROFILE_POLICIES = Object.freeze({
  "dev-local": Object.freeze({
    profile: "dev-local",
    description: "Local development profile. Plain HTTP is allowed only in dev or lab.",
    productionAllowed: false,
    minTlsVersion: "TLS1.2",
    httpsRequired: false,
    plainHttpAllowedEnvironments: Object.freeze(["dev", "lab"]),
    mtlsRequired: false,
    nativeTlsRequired: false,
    serverNameVerificationRequired: true,
    clientCertificateRequired: false,
    pqExperimental: false,
  }),
  "tls-server": Object.freeze({
    profile: "tls-server",
    description: "Production HTTPS/TLS server profile.",
    productionAllowed: true,
    minTlsVersion: "TLS1.3",
    httpsRequired: true,
    plainHttpAllowedEnvironments: Object.freeze([]),
    mtlsRequired: false,
    nativeTlsRequired: false,
    serverNameVerificationRequired: true,
    clientCertificateRequired: false,
    pqExperimental: false,
  }),
  "mtls-service": Object.freeze({
    profile: "mtls-service",
    description: "Service-to-service mTLS profile.",
    productionAllowed: true,
    minTlsVersion: "TLS1.3",
    httpsRequired: true,
    plainHttpAllowedEnvironments: Object.freeze([]),
    mtlsRequired: true,
    nativeTlsRequired: false,
    serverNameVerificationRequired: true,
    clientCertificateRequired: true,
    pqExperimental: false,
  }),
  "mtls-device": Object.freeze({
    profile: "mtls-device",
    description: "Device-to-server mTLS profile.",
    productionAllowed: true,
    minTlsVersion: "TLS1.3",
    httpsRequired: true,
    plainHttpAllowedEnvironments: Object.freeze([]),
    mtlsRequired: true,
    nativeTlsRequired: false,
    serverNameVerificationRequired: true,
    clientCertificateRequired: true,
    pqExperimental: false,
  }),
  "db-native-tls": Object.freeze({
    profile: "db-native-tls",
    description: "Native database/cache/object-storage TLS profile.",
    productionAllowed: true,
    minTlsVersion: "TLS1.3",
    httpsRequired: false,
    plainHttpAllowedEnvironments: Object.freeze([]),
    mtlsRequired: false,
    nativeTlsRequired: true,
    serverNameVerificationRequired: true,
    clientCertificateRequired: false,
    pqExperimental: false,
  }),
  "legacy-sidecar": Object.freeze({
    profile: "legacy-sidecar",
    description: "Legacy wrapper profile for loopback-only plaintext boundaries.",
    productionAllowed: true,
    minTlsVersion: "TLS1.3",
    httpsRequired: true,
    plainHttpAllowedEnvironments: Object.freeze([]),
    mtlsRequired: false,
    nativeTlsRequired: false,
    serverNameVerificationRequired: true,
    clientCertificateRequired: false,
    pqExperimental: false,
  }),
  "mesh-strict-mtls": Object.freeze({
    profile: "mesh-strict-mtls",
    description: "Service mesh profile that requires strict mTLS.",
    productionAllowed: true,
    minTlsVersion: "TLS1.3",
    httpsRequired: true,
    plainHttpAllowedEnvironments: Object.freeze([]),
    mtlsRequired: true,
    nativeTlsRequired: false,
    serverNameVerificationRequired: true,
    clientCertificateRequired: true,
    pqExperimental: false,
  }),
  "pq-tls-experimental": Object.freeze({
    profile: "pq-tls-experimental",
    description: "Hybrid post-quantum TLS experiment profile. Not a production default.",
    productionAllowed: true,
    minTlsVersion: "TLS1.3",
    httpsRequired: true,
    plainHttpAllowedEnvironments: Object.freeze([]),
    mtlsRequired: false,
    nativeTlsRequired: false,
    serverNameVerificationRequired: true,
    clientCertificateRequired: false,
    pqExperimental: true,
  }),
});

export function listProfiles() {
  return SUPPORTED_PROFILES.map((profile) => getProfilePolicy(profile));
}

export function getProfilePolicy(profile) {
  const policy = PROFILE_POLICIES[profile];
  if (!policy) {
    return null;
  }

  return { ...policy, plainHttpAllowedEnvironments: [...policy.plainHttpAllowedEnvironments] };
}

export function isSupportedEnvironment(environment) {
  return SUPPORTED_ENVIRONMENTS.includes(environment);
}

export function isProductionLikeEnvironment(environment) {
  return environment === "stage" || environment === "prod";
}

export function profileAllowsPlainHttp(profile, environment) {
  const policy = PROFILE_POLICIES[profile];
  if (!policy) {
    return false;
  }

  return policy.plainHttpAllowedEnvironments.includes(environment);
}

export function resolveEffectivePolicy(config) {
  const profilePolicy = getProfilePolicy(config.profile);
  if (!profilePolicy) {
    return null;
  }

  const tlsPolicy = config.tls_policy ?? {};
  const mtls = config.mtls ?? {};

  return {
    profile: config.profile,
    environment: config.environment,
    minTlsVersion: tlsPolicy.min_version ?? profilePolicy.minTlsVersion,
    httpsRequired: profilePolicy.httpsRequired,
    plainHttpAllowed: profileAllowsPlainHttp(config.profile, config.environment),
    mtlsRequired: profilePolicy.mtlsRequired,
    nativeTlsRequired: profilePolicy.nativeTlsRequired,
    serverNameVerificationRequired: profilePolicy.serverNameVerificationRequired,
    clientCertificateRequired:
      profilePolicy.clientCertificateRequired || mtls.client_auth === "required",
    pqExperimental: profilePolicy.pqExperimental || config.pq_tls?.enabled === true,
    tls12FallbackAllowed: tlsPolicy.allow_tls12_fallback === true,
  };
}
