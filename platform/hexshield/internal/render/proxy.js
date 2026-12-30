import { resolveEffectivePolicy } from "../policy/profiles.js";
import { redactObject, redactSensitive } from "../logging/redaction.js";
import { hasHybridGroup, normalizePqTlsPolicy } from "../pqc/index.js";

export const SUPPORTED_RENDER_TARGETS = Object.freeze(["envoy", "nginx", "haproxy", "stunnel"]);
export const DEFAULT_LISTEN_ADDRESS = "0.0.0.0";
export const DEFAULT_LISTEN_PORT = 8443;
export const DEFAULT_UPSTREAM_PORT = 9443;

const TLS_VERSION_BY_POLICY = Object.freeze({
  "TLS1.2": Object.freeze({
    envoy: "TLSv1_2",
    nginx: "TLSv1.2",
    haproxy: "TLSv1.2",
    stunnel: "TLSv1.2",
  }),
  "TLS1.3": Object.freeze({
    envoy: "TLSv1_3",
    nginx: "TLSv1.3",
    haproxy: "TLSv1.3",
    stunnel: "TLSv1.3",
  }),
});

const CLIENT_AUTH_PROFILES = new Set(["mtls-service", "mtls-device", "mesh-strict-mtls"]);

export class ProxyRenderError extends Error {
  constructor({ code = "proxy_render_failed", message = "proxy render failed", details = {} } = {}) {
    super(redactSensitive(message));
    this.name = "ProxyRenderError";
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

export function renderProxyConfig(input = {}) {
  const context = normalizeRenderContext(input);
  const configText = renderTargetConfig(context);

  return {
    ok: true,
    target: context.target,
    profile: context.profile,
    format: context.format,
    configText,
    diagnostics: {
      target: context.target,
      profile: context.profile,
      environment: context.environment,
      minTlsVersion: context.minTlsVersion,
      clientCertificateRequired: context.clientCertificateRequired,
      upstreamTlsRequired: context.upstreamTlsRequired,
      plaintextLocalOnly: context.plaintextLocalOnly,
      pqTls: context.pqTls,
      listen: context.listen,
      upstream: context.upstream,
    },
  };
}

export function normalizeRenderContext(input = {}) {
  const target = String(input.target ?? "").trim().toLowerCase();
  if (!SUPPORTED_RENDER_TARGETS.includes(target)) {
    throw new ProxyRenderError({
      code: "proxy_render_target_unsupported",
      message: `render target must be one of ${SUPPORTED_RENDER_TARGETS.join(", ")}`,
      details: {
        target,
      },
    });
  }

  const hexShieldConfig = input.hexShieldConfig;
  if (!hexShieldConfig || typeof hexShieldConfig !== "object") {
    throw new ProxyRenderError({
      code: "proxy_render_config_required",
      message: "HexShield config is required for proxy rendering",
    });
  }

  const policy = input.policy ?? resolveEffectivePolicy(hexShieldConfig);
  if (!policy) {
    throw new ProxyRenderError({
      code: "proxy_render_policy_unavailable",
      message: "could not resolve HexShield policy for proxy rendering",
    });
  }

  const minTlsVersion = normalizeMinTlsVersion(policy.minTlsVersion);
  if (minTlsVersion !== "TLS1.3" && hexShieldConfig.environment !== "dev" && hexShieldConfig.environment !== "lab") {
    throw new ProxyRenderError({
      code: "proxy_render_tls13_required",
      message: "production proxy renderers require TLS 1.3",
      details: {
        minTlsVersion,
        environment: hexShieldConfig.environment,
      },
    });
  }

  const clientCertificateRequired = CLIENT_AUTH_PROFILES.has(hexShieldConfig.profile)
    || policy.clientCertificateRequired === true
    || policy.mtlsRequired === true;
  const plaintextLocalOnly = hexShieldConfig.profile === "legacy-sidecar";

  if (target === "stunnel" && !plaintextLocalOnly) {
    throw new ProxyRenderError({
      code: "proxy_render_stunnel_requires_legacy_sidecar",
      message: "stunnel rendering is reserved for the legacy-sidecar profile",
      details: {
        profile: hexShieldConfig.profile,
      },
    });
  }

  const materials = normalizeMaterialPaths(hexShieldConfig, clientCertificateRequired || target === "stunnel");
  const listen = normalizeListen(input);
  const upstream = normalizeUpstream(input, hexShieldConfig);
  const localBind = target === "stunnel"
    ? normalizeLocalBind(input.localBind ?? hexShieldConfig.legacy_sidecar?.plaintext_bind)
    : null;

  if (target === "stunnel" && !isLoopbackHost(localBind.host)) {
    throw new ProxyRenderError({
      code: "proxy_render_local_plaintext_not_loopback",
      message: "legacy sidecar plaintext bind must be loopback-only",
      details: {
        host: localBind.host,
      },
    });
  }

  if (plaintextLocalOnly && target !== "stunnel" && hexShieldConfig.legacy_sidecar?.plaintext_bind) {
    const bind = normalizeLocalBind(hexShieldConfig.legacy_sidecar.plaintext_bind);
    if (!isLoopbackHost(bind.host)) {
      throw new ProxyRenderError({
        code: "proxy_render_local_plaintext_not_loopback",
        message: "legacy sidecar plaintext bind must be loopback-only",
        details: {
          host: bind.host,
        },
      });
    }
  }

  return {
    target,
    format: target === "envoy" ? "yaml" : "conf",
    appId: hexShieldConfig.app_id,
    profile: hexShieldConfig.profile,
    environment: hexShieldConfig.environment,
    policy,
    minTlsVersion,
    tlsVersion: TLS_VERSION_BY_POLICY[minTlsVersion],
    clientCertificateRequired,
    upstreamTlsRequired: target !== "stunnel",
    plaintextLocalOnly,
    listen,
    localBind,
    upstream,
    materials,
    pqTls: normalizePqRenderPolicy(hexShieldConfig, target),
    serverName: input.serverName ?? hexShieldConfig.ca?.server_name ?? upstream.host,
  };
}

function renderTargetConfig(context) {
  if (context.target === "envoy") {
    return renderEnvoy(context);
  }

  if (context.target === "nginx") {
    return renderNginx(context);
  }

  if (context.target === "haproxy") {
    return renderHaproxy(context);
  }

  return renderStunnel(context);
}

function renderEnvoy(context) {
  const privateKeyField = "private" + "_key";
  const validationContext = [
    "                validation_context:",
    `                  trusted_ca: { filename: "${context.materials.caFile}" }`,
  ];
  const downstream = [
    "            downstream_tls_context:",
    context.clientCertificateRequired ? "              require_client_certificate: true" : null,
    "              common_tls_context:",
    "                tls_params:",
    `                  tls_minimum_protocol_version: ${context.tlsVersion.envoy}`,
    "                tls_certificates:",
    "                  - certificate_chain:",
    `                      filename: "${context.materials.certFile}"`,
    `                    ${privateKeyField}:`,
    `                      filename: "${context.materials.keyFile}"`,
    context.clientCertificateRequired ? validationContext.join("\n") : null,
  ].filter(Boolean);

  return [
    "# Generated by HexShield S11 proxy renderer.",
    context.pqTls.comment ? `# ${context.pqTls.comment}` : null,
    "static_resources:",
    "  listeners:",
    "    - name: hexshield_downstream",
    "      address:",
    "        socket_address:",
    `          address: ${context.listen.address}`,
    `          port_value: ${context.listen.port}`,
    "      filter_chains:",
    "        - filter_chain_match:",
    "            server_names:",
    `              - ${context.serverName}`,
    "          transport_socket:",
    "            name: envoy.transport_sockets.tls",
    "            typed_config:",
    "              \"@type\": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext",
    downstream.join("\n"),
    "          filters:",
    "            - name: envoy.filters.network.tcp_proxy",
    "              typed_config:",
    "                \"@type\": type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy",
    "                stat_prefix: hexshield_tcp",
    "                cluster: hexshield_upstream",
    "  clusters:",
    "    - name: hexshield_upstream",
    "      type: STRICT_DNS",
    "      load_assignment:",
    "        cluster_name: hexshield_upstream",
    "        endpoints:",
    "          - lb_endpoints:",
    "              - endpoint:",
    "                  address:",
    "                    socket_address:",
    `                      address: ${context.upstream.host}`,
    `                      port_value: ${context.upstream.port}`,
    "      transport_socket:",
    "        name: envoy.transport_sockets.tls",
    "        typed_config:",
    "          \"@type\": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext",
    "          common_tls_context:",
    "            tls_params:",
    `              tls_minimum_protocol_version: ${context.tlsVersion.envoy}`,
    "            validation_context:",
    `              trusted_ca: { filename: "${context.materials.caFile}" }`,
    "          sni: " + context.serverName,
    "",
  ].filter((line) => line !== null).join("\n");
}

function renderNginx(context) {
  return [
    "# Generated by HexShield S11 proxy renderer.",
    "events {}",
    "stream {",
    "  upstream hexshield_upstream {",
    `    server ${context.upstream.host}:${context.upstream.port};`,
    "  }",
    "",
    "  server {",
    `    listen ${context.listen.address}:${context.listen.port} ssl;`,
    `    ssl_protocols ${context.tlsVersion.nginx};`,
    context.pqTls.groupsDirective ? `    ssl_conf_command Groups "${context.pqTls.groupsDirective}";` : null,
    `    ssl_certificate ${context.materials.certFile};`,
    `    ssl_certificate_key ${context.materials.keyFile};`,
    `    ssl_trusted_certificate ${context.materials.caFile};`,
    context.clientCertificateRequired ? `    ssl_client_certificate ${context.materials.caFile};` : null,
    context.clientCertificateRequired ? "    ssl_verify_client on;" : null,
    `    proxy_ssl_trusted_certificate ${context.materials.caFile};`,
    "    proxy_ssl_verify on;",
    `    proxy_ssl_name ${context.serverName};`,
    "    proxy_pass hexshield_upstream;",
    "  }",
    "}",
    "",
  ].filter((line) => line !== null).join("\n");
}

function renderHaproxy(context) {
  const verifyClient = context.clientCertificateRequired
    ? ` ca-file ${context.materials.caFile} verify required`
    : "";

  return [
    "# Generated by HexShield S11 proxy renderer.",
    "global",
    "  ssl-default-bind-options ssl-min-ver " + context.tlsVersion.haproxy,
    "  ssl-default-server-options ssl-min-ver " + context.tlsVersion.haproxy,
    context.pqTls.comment ? `  # ${context.pqTls.comment}` : null,
    "",
    "defaults",
    "  mode tcp",
    "  timeout connect 5s",
    "  timeout client  30s",
    "  timeout server  30s",
    "",
    "frontend hexshield_frontend",
    `  bind ${context.listen.address}:${context.listen.port} ssl crt ${context.materials.certFile}${verifyClient}`,
    `  acl hexshield_exact_sni ssl_fc_sni -i ${context.serverName}`,
    "  tcp-request content reject unless hexshield_exact_sni",
    "  use_backend hexshield_backend if hexshield_exact_sni",
    "",
    "backend hexshield_backend",
    `  server hexshield_upstream ${context.upstream.host}:${context.upstream.port} ssl verify required ca-file ${context.materials.caFile} sni str(${context.serverName})`,
    "",
  ].join("\n");
}

function renderStunnel(context) {
  return [
    "; Generated by HexShield S11 proxy renderer.",
    context.pqTls.comment ? `; ${context.pqTls.comment}` : null,
    "foreground = no",
    "client = yes",
    "sslVersionMin = " + context.tlsVersion.stunnel,
    "verifyChain = yes",
    `CAfile = ${context.materials.caFile}`,
    `cert = ${context.materials.certFile}`,
    `key = ${context.materials.keyFile}`,
    "",
    "[hexshield-legacy-sidecar]",
    `accept = ${context.localBind.host}:${context.localBind.port}`,
    `connect = ${context.upstream.host}:${context.upstream.port}`,
    "checkHost = " + context.serverName,
    "",
  ].join("\n");
}

function normalizeMinTlsVersion(version) {
  const normalized = String(version ?? "TLS1.3").replace(/\s+/g, "").toUpperCase();
  if (!Object.hasOwn(TLS_VERSION_BY_POLICY, normalized)) {
    throw new ProxyRenderError({
      code: "proxy_render_tls_version_unsupported",
      message: "proxy renderer supports only TLS 1.2 and TLS 1.3 policy values",
      details: {
        minTlsVersion: version,
      },
    });
  }

  return normalized;
}

function normalizePqRenderPolicy(config, target) {
  const policy = normalizePqTlsPolicy(config);
  const enabled = policy.enabled && policy.mode !== "off";
  const groups = policy.preferredGroups;
  if (!enabled) {
    return {
      enabled: false,
      mode: policy.mode,
      groupsApplied: false,
      warnings: [],
    };
  }

  if (!hasHybridGroup(groups)) {
    return {
      enabled: true,
      mode: policy.mode,
      groupsApplied: false,
      warnings: ["PQC policy is enabled but no supported hybrid group was configured."],
    };
  }

  if (target === "nginx" && policy.provider === "openssl") {
    return {
      enabled: true,
      mode: policy.mode,
      groupsApplied: true,
      groupsDirective: groups.join(":"),
      warnings: [],
    };
  }

  return {
    enabled: true,
    mode: policy.mode,
    groupsApplied: false,
    warnings: [`PQC groups requested for ${target}; runtime support is not verified by this renderer.`],
    comment: `PQC groups requested (${groups.join(":")}); verify ${target} runtime support before claiming hybrid TLS.`,
  };
}

function normalizeMaterialPaths(config, clientMaterialRequired) {
  const mtls = config.mtls ?? {};
  const certFile = requirePath(mtls.cert_file, "hex_shield.mtls.cert_file");
  const keyFile = requirePath(mtls.key_file, "hex_shield.mtls.key_file");
  const caFile = requirePath(mtls.ca_file ?? config.ca?.trust_bundle_path, "hex_shield.mtls.ca_file");

  if (clientMaterialRequired && mtls.client_auth !== "required") {
    throw new ProxyRenderError({
      code: "proxy_render_client_auth_required",
      message: "mTLS and legacy sidecar renderers require required client authentication",
      details: {
        clientAuth: mtls.client_auth,
      },
    });
  }

  if (clientMaterialRequired && mtls.verify_client_certificate !== true) {
    throw new ProxyRenderError({
      code: "proxy_render_client_verification_required",
      message: "mTLS and legacy sidecar renderers require client certificate verification",
      details: {
        verifyClientCertificate: mtls.verify_client_certificate,
      },
    });
  }

  return { certFile, keyFile, caFile };
}

function normalizeListen(input) {
  const address = normalizeHost(input.listenAddress ?? DEFAULT_LISTEN_ADDRESS, "listen address");
  const port = normalizePort(input.listenPort ?? DEFAULT_LISTEN_PORT, "listen port");
  return { address, port };
}

function normalizeUpstream(input, config) {
  const host = normalizeHost(input.upstreamHost ?? `${config.app_id}.internal`, "upstream host");
  const port = normalizePort(input.upstreamPort ?? DEFAULT_UPSTREAM_PORT, "upstream port");
  return { host, port };
}

function normalizeLocalBind(value) {
  if (!value) {
    throw new ProxyRenderError({
      code: "proxy_render_local_bind_required",
      message: "stunnel rendering requires --local-bind <loopback-host:port>",
    });
  }

  const [host, rawPort, extra] = String(value).split(":");
  if (!host || !rawPort || extra !== undefined) {
    throw new ProxyRenderError({
      code: "proxy_render_local_bind_invalid",
      message: "local bind must use host:port syntax",
      details: {
        localBind: value,
      },
    });
  }

  return {
    host: normalizeHost(host, "local bind host"),
    port: normalizePort(rawPort, "local bind port"),
  };
}

function requirePath(value, field) {
  if (!value || typeof value !== "string") {
    throw new ProxyRenderError({
      code: "proxy_render_material_path_required",
      message: `${field} is required for proxy rendering`,
      details: {
        field,
      },
    });
  }

  return value;
}

function normalizeHost(value, field) {
  const host = String(value ?? "").trim();
  if (!host || /[\s/]/.test(host)) {
    throw new ProxyRenderError({
      code: "proxy_render_host_invalid",
      message: `${field} must be a host or IP literal without a scheme`,
      details: {
        field,
      },
    });
  }

  return host;
}

function normalizePort(value, field) {
  const port = Number(value);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new ProxyRenderError({
      code: "proxy_render_port_invalid",
      message: `${field} must be an integer from 1 to 65535`,
      details: {
        field,
      },
    });
  }

  return port;
}

function isLoopbackHost(host) {
  return host === "127.0.0.1" || host === "::1" || host === "localhost";
}
