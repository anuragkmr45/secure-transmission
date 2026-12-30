import { resolveEffectivePolicy } from "../policy/profiles.js";
import { redactObject, redactSensitive } from "../logging/redaction.js";

export const SUPPORTED_NATIVE_TARGETS = Object.freeze(["postgres", "valkey", "minio", "nats", "mqtt"]);

const TARGET_DEFAULTS = Object.freeze({
  postgres: Object.freeze({
    displayName: "PostgreSQL",
    defaultPort: 5432,
    allowedProtocols: Object.freeze(["postgresql:", "postgres:"]),
    insecureProtocols: Object.freeze(["http:", "postgresql+insecure:"]),
  }),
  valkey: Object.freeze({
    displayName: "Valkey",
    defaultPort: 6379,
    allowedProtocols: Object.freeze(["rediss:"]),
    insecureProtocols: Object.freeze(["redis:"]),
  }),
  minio: Object.freeze({
    displayName: "MinIO/S3",
    defaultPort: 9000,
    allowedProtocols: Object.freeze(["https:"]),
    insecureProtocols: Object.freeze(["http:"]),
  }),
  nats: Object.freeze({
    displayName: "NATS",
    defaultPort: 4222,
    allowedProtocols: Object.freeze(["tls:"]),
    insecureProtocols: Object.freeze(["nats:"]),
  }),
  mqtt: Object.freeze({
    displayName: "MQTT",
    defaultPort: 8883,
    allowedProtocols: Object.freeze(["mqtts:"]),
    insecureProtocols: Object.freeze(["mqtt:"]),
  }),
});

const CLIENT_AUTH_PROFILES = new Set(["mtls-service", "mtls-device", "mesh-strict-mtls"]);

export class NativeTlsConfigError extends Error {
  constructor({ code = "native_tls_config_failed", message = "native TLS helper failed", details = {} } = {}) {
    super(redactSensitive(message));
    this.name = "NativeTlsConfigError";
    this.code = code;
    this.details = redactObject(details);
  }

  toJSON() {
    return redactObject({
      name: this.name,
      code: this.code,
      message: this.message,
      details: this.details,
    });
  }
}

export function renderNativeTlsConfig(input = {}) {
  const context = normalizeNativeContext(input);
  const config = renderTargetConfig(context);

  return {
    ok: true,
    target: context.target,
    profile: context.profile,
    environment: context.environment,
    config,
    diagnostics: {
      target: context.target,
      profile: context.profile,
      environment: context.environment,
      minTlsVersion: context.minTlsVersion,
      serverName: context.serverName,
      host: context.host,
      port: context.port,
      tlsRequired: true,
      serverNameVerificationRequired: true,
      clientCertificateRequired: context.clientCertificateRequired,
      privateKeyMaterialRead: false,
      liveConnectionAttempted: false,
      generatedForCopyPaste: true,
    },
  };
}

export function normalizeNativeContext(input = {}) {
  const target = String(input.target ?? "").trim().toLowerCase();
  if (!SUPPORTED_NATIVE_TARGETS.includes(target)) {
    throw new NativeTlsConfigError({
      code: "native_tls_target_unsupported",
      message: `native target must be one of ${SUPPORTED_NATIVE_TARGETS.join(", ")}`,
      details: { target },
    });
  }

  const hexShieldConfig = input.hexShieldConfig;
  if (!hexShieldConfig || typeof hexShieldConfig !== "object") {
    throw new NativeTlsConfigError({
      code: "native_tls_config_required",
      message: "HexShield config is required for native TLS helpers",
    });
  }

  const policy = input.policy ?? resolveEffectivePolicy(hexShieldConfig);
  if (!policy) {
    throw new NativeTlsConfigError({
      code: "native_tls_policy_unavailable",
      message: "could not resolve HexShield policy for native TLS helper",
    });
  }

  const minTlsVersion = normalizeMinTlsVersion(policy.minTlsVersion);
  if (minTlsVersion !== "TLS1.3" && !isDevOrLab(hexShieldConfig.environment)) {
    throw new NativeTlsConfigError({
      code: "native_tls13_required",
      message: "stage and production native helper configs require TLS 1.3",
      details: {
        minTlsVersion,
        environment: hexShieldConfig.environment,
      },
    });
  }

  if (hexShieldConfig.tls_policy?.verify_server_name === false || policy.serverNameVerificationRequired === false) {
    throw new NativeTlsConfigError({
      code: "native_server_name_verification_required",
      message: "native helper configs require DNS/SAN server-name verification",
    });
  }

  const endpoint = normalizeEndpoint(target, input);
  const sslmode = normalizePostgresSslmode(target, input, hexShieldConfig);
  const clientCertificateRequired = shouldRequireClientCertificate(hexShieldConfig, policy);
  const materials = normalizeMaterialPaths(hexShieldConfig, clientCertificateRequired);
  const serverName = normalizeServerName(input.serverName ?? hexShieldConfig.ca?.server_name ?? endpoint.host);

  return {
    target,
    profile: hexShieldConfig.profile,
    environment: hexShieldConfig.environment,
    appId: hexShieldConfig.app_id,
    policy,
    minTlsVersion,
    endpoint,
    host: endpoint.host,
    port: endpoint.port,
    database: normalizeOptionalName(input.database ?? endpoint.database ?? defaultDatabaseName(hexShieldConfig.app_id)),
    username: normalizeOptionalName(input.username ?? endpoint.username),
    sslmode,
    valkeyDatabase: target === "valkey"
      ? normalizeValkeyDatabase(input.database ?? endpoint.database)
      : undefined,
    materials,
    serverName,
    clientCertificateRequired,
  };
}

function renderTargetConfig(context) {
  if (context.target === "postgres") {
    return renderPostgresConfig(context);
  }

  if (context.target === "valkey") {
    return renderValkeyConfig(context);
  }

  if (context.target === "minio") {
    return renderMinioConfig(context);
  }

  if (context.target === "nats") {
    return renderNatsConfig(context);
  }

  return renderMqttConfig(context);
}

function renderPostgresConfig(context) {
  const auth = context.username ? `${encodeURIComponent(context.username)}@` : "";
  const database = encodeURIComponent(context.database);
  const dsn = `postgresql://${auth}${context.host}:${context.port}/${database}?sslmode=verify-full`;
  const tls = tlsOptions(context);

  return pruneUndefined({
    dsn,
    libpq: pruneUndefined({
      host: context.host,
      port: context.port,
      dbname: context.database,
      user: context.username,
      sslmode: "verify-full",
      sslrootcert: context.materials.caFile,
      sslcert: context.materials.certFile,
      sslkey: context.materials.keyFile,
    }),
    nodePostgres: pruneUndefined({
      host: context.host,
      port: context.port,
      database: context.database,
      user: context.username,
      ssl: tls,
    }),
    security: securitySummary(context),
  });
}

function renderValkeyConfig(context) {
  const database = context.valkeyDatabase;
  const uri = `rediss://${context.host}:${context.port}/${database}`;

  return {
    uri,
    nodeRedis: {
      url: uri,
      socket: {
        tls: true,
        ...tlsOptions(context),
      },
    },
    security: securitySummary(context),
  };
}

function renderMinioConfig(context) {
  return {
    endpoint: `https://${context.host}:${context.port}`,
    minioJs: {
      endPoint: context.host,
      port: context.port,
      useSSL: true,
      transportTls: tlsOptions(context),
    },
    awsSdkEndpoint: `https://${context.host}:${context.port}`,
    security: securitySummary(context),
  };
}

function renderNatsConfig(context) {
  return {
    servers: [`tls://${context.host}:${context.port}`],
    natsJs: {
      servers: [`tls://${context.host}:${context.port}`],
      tls: tlsOptions(context),
    },
    security: securitySummary(context),
  };
}

function renderMqttConfig(context) {
  return {
    url: `mqtts://${context.host}:${context.port}`,
    mqttJs: {
      protocol: "mqtts",
      host: context.host,
      port: context.port,
      tls: tlsOptions(context),
    },
    security: securitySummary(context),
  };
}

function tlsOptions(context) {
  return pruneUndefined({
    caFile: context.materials.caFile,
    certFile: context.materials.certFile,
    keyFile: context.materials.keyFile,
    servername: context.serverName,
    rejectUnauthorized: true,
    minVersion: "TLSv1.3",
  });
}

function securitySummary(context) {
  return {
    tlsRequired: true,
    minTlsVersion: context.minTlsVersion,
    serverNameVerification: true,
    clientCertificateRequired: context.clientCertificateRequired,
    privateKeyMaterialRead: false,
  };
}

function normalizeEndpoint(target, input) {
  const defaults = TARGET_DEFAULTS[target];
  if (input.endpointUrl !== undefined) {
    return normalizeEndpointUrl(target, String(input.endpointUrl), defaults);
  }

  const host = normalizeHost(input.host ?? defaultHost(target));
  const port = normalizePort(input.port ?? defaults.defaultPort, "port");
  return {
    host,
    port,
    database: undefined,
    username: undefined,
  };
}

function normalizeEndpointUrl(target, endpointUrl, defaults) {
  let url;
  try {
    url = new URL(endpointUrl);
  } catch {
    throw new NativeTlsConfigError({
      code: "native_endpoint_url_invalid",
      message: "native endpoint URL is invalid",
    });
  }

  if (defaults.insecureProtocols.includes(url.protocol)) {
    throw new NativeTlsConfigError({
      code: "native_endpoint_plaintext_forbidden",
      message: `${defaults.displayName} native helper requires a TLS endpoint scheme`,
      details: {
        protocol: url.protocol.replace(":", ""),
      },
    });
  }

  if (!defaults.allowedProtocols.includes(url.protocol)) {
    throw new NativeTlsConfigError({
      code: "native_endpoint_protocol_unsupported",
      message: `${defaults.displayName} endpoint scheme is not supported by the secure native helper`,
      details: {
        protocol: url.protocol.replace(":", ""),
      },
    });
  }

  if (url.username || url.password) {
    throw new NativeTlsConfigError({
      code: "native_endpoint_credentials_forbidden",
      message: "native helper endpoint URLs must not contain inline credentials",
    });
  }

  if (target === "postgres") {
    const requestedSslmode = url.searchParams.get("sslmode");
    if (requestedSslmode && requestedSslmode.toLowerCase() !== "verify-full") {
      throw new NativeTlsConfigError({
        code: "native_postgres_verify_full_required",
        message: "PostgreSQL helper requires sslmode=verify-full",
        details: {
          sslmode: requestedSslmode,
        },
      });
    }
  }

  return {
    host: normalizeHost(url.hostname),
    port: normalizePort(url.port || defaults.defaultPort, "port"),
    database: normalizeUrlPathDatabase(target, url.pathname),
    username: url.username ? decodeURIComponent(url.username) : undefined,
  };
}

function normalizePostgresSslmode(target, input, hexShieldConfig) {
  if (target !== "postgres") {
    if (input.sslmode !== undefined) {
      throw new NativeTlsConfigError({
        code: "native_sslmode_postgres_only",
        message: "sslmode is supported only for PostgreSQL native helpers",
      });
    }

    return undefined;
  }

  const configured = input.sslmode
    ?? hexShieldConfig.native?.postgres_sslmode
    ?? hexShieldConfig.native?.sslmode
    ?? "verify-full";
  const sslmode = String(configured).trim().toLowerCase();
  if (sslmode !== "verify-full") {
    throw new NativeTlsConfigError({
      code: "native_postgres_verify_full_required",
      message: "PostgreSQL helper requires sslmode=verify-full",
      details: {
        sslmode,
      },
    });
  }

  return sslmode;
}

function normalizeMaterialPaths(hexShieldConfig, clientCertificateRequired) {
  const mtls = hexShieldConfig.mtls ?? {};
  const caFile = firstNonEmptyString(mtls.ca_file, hexShieldConfig.ca?.trust_bundle_path);
  if (!caFile) {
    throw new NativeTlsConfigError({
      code: "native_tls_ca_required",
      message: "native TLS helper requires a CA/trust bundle path",
    });
  }

  const certFile = firstNonEmptyString(mtls.cert_file);
  const keyFile = firstNonEmptyString(mtls.key_file);
  if (clientCertificateRequired) {
    if (mtls.enabled !== true) {
      throw new NativeTlsConfigError({
        code: "native_mtls_required",
        message: "selected profile requires mTLS material for native helper config",
      });
    }

    if (mtls.client_auth !== "required" && mtls.require_client_certificate !== true) {
      throw new NativeTlsConfigError({
        code: "native_client_auth_required",
        message: "selected profile requires client certificate authentication",
      });
    }

    if (mtls.verify_client_certificate === false) {
      throw new NativeTlsConfigError({
        code: "native_client_certificate_verification_required",
        message: "client certificate verification cannot be disabled for native helper configs",
      });
    }

    if (!certFile || !keyFile) {
      throw new NativeTlsConfigError({
        code: "native_mtls_material_required",
        message: "mTLS native helper config requires client certificate and key file paths",
      });
    }
  }

  return {
    caFile,
    certFile: clientCertificateRequired ? certFile : undefined,
    keyFile: clientCertificateRequired ? keyFile : undefined,
  };
}

function shouldRequireClientCertificate(hexShieldConfig, policy) {
  return CLIENT_AUTH_PROFILES.has(hexShieldConfig.profile)
    || policy.clientCertificateRequired === true
    || policy.mtlsRequired === true
    || hexShieldConfig.mtls?.client_auth === "required"
    || hexShieldConfig.mtls?.require_client_certificate === true;
}

function normalizeHost(value) {
  if (!nonEmptyString(value)) {
    throw new NativeTlsConfigError({
      code: "native_host_required",
      message: "native helper requires a host",
    });
  }

  const host = String(value).trim();
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(host) || /[\s/]/.test(host)) {
    throw new NativeTlsConfigError({
      code: "native_host_invalid",
      message: "native helper host must be a DNS name or IP literal without a URL scheme",
      details: { host },
    });
  }

  return host;
}

function normalizeServerName(value) {
  if (!nonEmptyString(value)) {
    throw new NativeTlsConfigError({
      code: "native_server_name_required",
      message: "native helper requires a server name for DNS/SAN verification",
    });
  }

  return String(value).trim();
}

function normalizePort(value, name) {
  const port = Number(value);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new NativeTlsConfigError({
      code: "native_port_invalid",
      message: `${name} must be an integer from 1 to 65535`,
      details: { [name]: value },
    });
  }

  return port;
}

function normalizeUrlPathDatabase(target, pathname) {
  const rawPath = String(pathname ?? "").replace(/^\/+/, "");
  if (!rawPath) {
    return undefined;
  }

  if (target === "minio" || target === "nats" || target === "mqtt") {
    return undefined;
  }

  return decodeURIComponent(rawPath);
}

function normalizeValkeyDatabase(value) {
  if (value === undefined || value === null || value === "") {
    return 0;
  }

  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < 0) {
    throw new NativeTlsConfigError({
      code: "native_valkey_database_invalid",
      message: "Valkey database must be a non-negative integer",
      details: { database: value },
    });
  }

  return parsed;
}

function normalizeOptionalName(value) {
  if (value === undefined || value === null || value === "") {
    return undefined;
  }

  const normalized = String(value).trim();
  if (!normalized || /[\r\n]/.test(normalized)) {
    throw new NativeTlsConfigError({
      code: "native_name_invalid",
      message: "native helper names must be non-empty single-line values",
    });
  }

  return normalized;
}

function normalizeMinTlsVersion(value) {
  return String(value ?? "TLS1.3").toUpperCase().replace(/\s+/g, "").replace(/^TLSV/, "TLS");
}

function firstNonEmptyString(...values) {
  for (const value of values) {
    if (nonEmptyString(value)) {
      return String(value).trim();
    }
  }

  return undefined;
}

function defaultDatabaseName(appId) {
  if (!nonEmptyString(appId)) {
    return "hexshield";
  }

  return String(appId).replace(/[^a-z0-9_]+/gi, "_").replace(/^_+|_+$/g, "") || "hexshield";
}

function defaultHost(target) {
  return `${target}.internal`;
}

function isDevOrLab(environment) {
  return environment === "dev" || environment === "lab";
}

function nonEmptyString(value) {
  return typeof value === "string" && value.trim().length > 0;
}

function pruneUndefined(value) {
  if (Array.isArray(value)) {
    return value.map((item) => pruneUndefined(item));
  }

  if (!value || typeof value !== "object") {
    return value;
  }

  return Object.fromEntries(
    Object.entries(value)
      .filter(([, entry]) => entry !== undefined)
      .map(([key, entry]) => [key, pruneUndefined(entry)]),
  );
}
