import { validateConfigFile } from "../config/loader.js";
import {
  KUBERNETES_RENDER_TARGET,
  KubernetesRenderError,
  renderKubernetesCertManagerDesign,
} from "../render/kubernetes.js";
import { ProxyRenderError, renderProxyConfig, SUPPORTED_RENDER_TARGETS } from "../render/proxy.js";
import { redactError, redactSensitive } from "../logging/redaction.js";

const ALL_RENDER_TARGETS = Object.freeze([...SUPPORTED_RENDER_TARGETS, KUBERNETES_RENDER_TARGET]);

export const RENDER_HELP = `hexshield render

Usage:
  hexshield render --config <path> [--environment dev|lab|stage|prod]
  hexshield render <envoy|nginx|haproxy|stunnel> --config <path> [--environment dev|lab|stage|prod] [--listen-address <host>] [--listen-port <port>] [--upstream-host <host>] [--upstream-port <port>] [--server-name <name>]
  hexshield render stunnel --config <path> --local-bind <127.0.0.1:port> --upstream-host <host> --upstream-port <port>
  hexshield render kubernetes --config <path> --namespace <namespace> --issuer-name <name> --certificate-name <name> --fqdn <fqdn> --dns-zone <zone> [--json]
  hexshield render --help

S13 status:
  Renders deterministic proxy and sidecar config foundations for Envoy, NGINX,
  HAProxy, and stunnel from validated HexShield policy. Renders a
  cert-manager/HexDNS DNS01 webhook design bundle for Kubernetes.

Security:
  Production renderers require TLS policy enforcement.
  mTLS profiles require client certificate validation.
  stunnel legacy plaintext bind must be loopback-only.
  Kubernetes DNS01 webhook output uses HexDNS Manager API only and Secret
  references only.
  Rendered configs reference file paths but never include key bytes.
`;

export function runRenderCommand(args, io) {
  if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
    write(io.stdout, RENDER_HELP);
    return 0;
  }

  const parsed = parseRenderArgs(args);
  if (parsed.error) {
    writeJson(io.stderr, {
      ok: false,
      command: "render",
      error: {
        code: "render_cli_usage_error",
        message: parsed.error,
      },
    });
    return 2;
  }

  const configLoad = loadRenderConfig(parsed);
  if (configLoad.error) {
    writeJson(io.stderr, {
      ok: false,
      command: renderCommandLabel(parsed),
      error: configLoad.error,
    });
    return configLoad.exitCode;
  }

  const targetResolution = resolveRenderTarget(parsed, configLoad.config);
  if (targetResolution.error) {
    writeJson(io.stderr, {
      ok: false,
      command: "render",
      error: {
        code: "render_cli_target_missing",
        message: targetResolution.error,
      },
    });
    return 2;
  }
  parsed.target = targetResolution.target;

  const targetValidation = validateResolvedRenderArgs(parsed);
  if (targetValidation.error) {
    writeJson(io.stderr, {
      ok: false,
      command: `render ${parsed.target}`,
      error: {
        code: "render_cli_usage_error",
        message: targetValidation.error,
      },
    });
    return 2;
  }

  try {
    const result = parsed.target === KUBERNETES_RENDER_TARGET
      ? renderKubernetesCertManagerDesign({
          hexShieldConfig: configLoad.config,
          policy: configLoad.policy,
          namespace: parsed.namespace,
          issuerName: parsed.issuerName,
          certificateName: parsed.certificateName,
          fqdn: parsed.fqdn,
          dnsZone: parsed.dnsZone,
          secretName: parsed.secretName,
          tokenSecretName: parsed.tokenSecretName,
          tokenSecretKey: parsed.tokenSecretKey,
          webhookImage: parsed.webhookImage,
          managerApiUrl: parsed.managerApiUrl,
          managerNamespace: parsed.managerNamespace,
          managerAppLabel: parsed.managerAppLabel,
          certManagerNamespace: parsed.certManagerNamespace,
        })
      : renderProxyConfig({
          hexShieldConfig: configLoad.config,
          policy: configLoad.policy,
          target: parsed.target,
          listenAddress: parsed.listenAddress,
          listenPort: parsed.listenPort,
          upstreamHost: parsed.upstreamHost,
          upstreamPort: parsed.upstreamPort,
          localBind: parsed.localBind,
          serverName: parsed.serverName,
        });

    if (parsed.json) {
      writeJson(io.stdout, {
        ok: true,
        command: `render ${parsed.target}`,
        target: result.target,
        format: result.format,
        diagnostics: result.diagnostics,
        config: result.configText,
      });
    } else {
      io.stdout.write(result.configText);
    }

    return 0;
  } catch (error) {
    const safeError = error instanceof ProxyRenderError ||
      error instanceof KubernetesRenderError ||
      typeof error.toJSON === "function"
      ? error.toJSON()
      : redactError(error);
    writeJson(io.stderr, {
      ok: false,
      command: `render ${parsed.target}`,
      error: safeError,
    });
    return 1;
  }
}

function parseRenderArgs(args) {
  const first = String(args[0] ?? "").trim().toLowerCase();
  const hasExplicitTarget = first && !first.startsWith("-");
  if (hasExplicitTarget && !ALL_RENDER_TARGETS.includes(first)) {
    return { error: `render target must be one of ${ALL_RENDER_TARGETS.join(", ")}` };
  }

  const parsed = {
    target: hasExplicitTarget ? first : null,
    configPath: null,
    environment: undefined,
    listenAddress: undefined,
    listenPort: undefined,
    upstreamHost: undefined,
    upstreamPort: undefined,
    localBind: undefined,
    serverName: undefined,
    namespace: undefined,
    issuerName: undefined,
    certificateName: undefined,
    fqdn: undefined,
    dnsZone: undefined,
    secretName: undefined,
    tokenSecretName: undefined,
    tokenSecretKey: undefined,
    webhookImage: undefined,
    managerApiUrl: undefined,
    managerNamespace: undefined,
    managerAppLabel: undefined,
    certManagerNamespace: undefined,
    json: false,
  };

  for (let index = hasExplicitTarget ? 1 : 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === "--config" || arg === "-c") {
      parsed.configPath = nextValue(args, index);
      index += 1;
    } else if (arg === "--environment" || arg === "--env") {
      parsed.environment = nextValue(args, index);
      index += 1;
    } else if (arg === "--listen-address") {
      parsed.listenAddress = nextValue(args, index);
      index += 1;
    } else if (arg === "--listen-port") {
      parsed.listenPort = parsePort(nextValue(args, index), "listen-port");
      index += 1;
    } else if (arg === "--upstream-host") {
      parsed.upstreamHost = nextValue(args, index);
      index += 1;
    } else if (arg === "--upstream-port") {
      parsed.upstreamPort = parsePort(nextValue(args, index), "upstream-port");
      index += 1;
    } else if (arg === "--local-bind") {
      parsed.localBind = nextValue(args, index);
      index += 1;
    } else if (arg === "--server-name") {
      parsed.serverName = nextValue(args, index);
      index += 1;
    } else if (arg === "--namespace") {
      parsed.namespace = nextValue(args, index);
      index += 1;
    } else if (arg === "--issuer-name") {
      parsed.issuerName = nextValue(args, index);
      index += 1;
    } else if (arg === "--certificate-name") {
      parsed.certificateName = nextValue(args, index);
      index += 1;
    } else if (arg === "--fqdn") {
      parsed.fqdn = nextValue(args, index);
      index += 1;
    } else if (arg === "--dns-zone" || arg === "--zone") {
      parsed.dnsZone = nextValue(args, index);
      index += 1;
    } else if (arg === "--secret-name") {
      parsed.secretName = nextValue(args, index);
      index += 1;
    } else if (arg === "--token-secret-name") {
      parsed.tokenSecretName = nextValue(args, index);
      index += 1;
    } else if (arg === "--token-secret-key") {
      parsed.tokenSecretKey = nextValue(args, index);
      index += 1;
    } else if (arg === "--webhook-image") {
      parsed.webhookImage = nextValue(args, index);
      index += 1;
    } else if (arg === "--manager-api-url") {
      parsed.managerApiUrl = nextValue(args, index);
      index += 1;
    } else if (arg === "--manager-namespace") {
      parsed.managerNamespace = nextValue(args, index);
      index += 1;
    } else if (arg === "--manager-app-label") {
      parsed.managerAppLabel = nextValue(args, index);
      index += 1;
    } else if (arg === "--cert-manager-namespace") {
      parsed.certManagerNamespace = nextValue(args, index);
      index += 1;
    } else if (arg === "--json") {
      parsed.json = true;
    } else {
      return { error: "unknown render option; run 'hexshield render --help'" };
    }
  }

  if (!parsed.configPath) {
    return { error: "missing required --config <path>" };
  }

  if (parsed.listenPort?.error) {
    return { error: parsed.listenPort.error };
  }

  if (parsed.upstreamPort?.error) {
    return { error: parsed.upstreamPort.error };
  }

  return parsed;
}

function resolveRenderTarget(parsed, config) {
  if (parsed.target) {
    return { target: parsed.target };
  }

  const configuredTarget = String(config?.metadata?.render_target ?? "").trim().toLowerCase();
  if (!configuredTarget) {
    return {
      error: [
        "render target is missing and hex_shield.metadata.render_target is not set",
        `use: hexshield render <${ALL_RENDER_TARGETS.join("|")}> --config <path>`,
      ].join("; "),
    };
  }

  if (!ALL_RENDER_TARGETS.includes(configuredTarget)) {
    return { error: `hex_shield.metadata.render_target must be one of ${ALL_RENDER_TARGETS.join(", ")}` };
  }

  return { target: configuredTarget };
}

function validateResolvedRenderArgs(parsed) {
  if (parsed.target === KUBERNETES_RENDER_TARGET) {
    if (!parsed.fqdn) {
      return { error: "render kubernetes requires --fqdn <fqdn>" };
    }

    if (!parsed.dnsZone) {
      return { error: "render kubernetes requires --dns-zone <zone>" };
    }
  }

  return {};
}

function renderCommandLabel(parsed) {
  return parsed.target ? `render ${parsed.target}` : "render";
}

function loadRenderConfig(parsed) {
  let result;
  try {
    result = validateConfigFile(parsed.configPath, {
      environment: parsed.environment,
    });
  } catch (error) {
    return {
      exitCode: 2,
      error: {
        code: "render_cli_config_read_error",
        message: redactSensitive(error.message),
      },
    };
  }

  if (!result.valid) {
    return {
      exitCode: 1,
      error: {
        code: "render_cli_config_invalid",
        message: "HexShield config is invalid",
        issues: result.issues,
      },
    };
  }

  return {
    config: result.config,
    policy: result.policy,
  };
}

function nextValue(args, index) {
  const value = args[index + 1];
  return value && !value.startsWith("--") ? value : undefined;
}

function parsePort(value, name) {
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) {
    return { error: `${name} must be an integer from 1 to 65535` };
  }

  return parsed;
}

function writeJson(stream, value) {
  stream.write(`${JSON.stringify(redactObjectForCli(value), null, 2)}\n`);
}

function write(stream, value) {
  stream.write(redactSensitive(value));
}

function redactObjectForCli(value) {
  if (value instanceof Error) {
    return redactError(value);
  }

  if (Array.isArray(value)) {
    return value.map((item) => redactObjectForCli(item));
  }

  if (!value || typeof value !== "object") {
    return typeof value === "string" ? redactSensitive(value) : value;
  }

  return Object.fromEntries(
    Object.entries(value).map(([key, entry]) => [
      key,
      key === "config" ? entry : redactObjectForCli(entry),
    ]),
  );
}
