import { HEXDNS_BASE_PATH } from "../dns/hexdns/client.js";
import { redactObject, redactSensitive } from "../logging/redaction.js";
import { resolveEffectivePolicy } from "../policy/profiles.js";

export const KUBERNETES_RENDER_TARGET = "kubernetes";

const DEFAULT_NAMESPACE = "hexshield-system";
const DEFAULT_CERT_MANAGER_NAMESPACE = "cert-manager";
const DEFAULT_MANAGER_NAMESPACE = "hexdns-system";
const DEFAULT_MANAGER_APP_LABEL = "hexdns-manager";
const DEFAULT_WEBHOOK_IMAGE = "registry.local/hexshield/hexdns-dns01-webhook:design-s13";
const DEFAULT_GROUP_NAME = "acme.hexshield.local";
const DEFAULT_SOLVER_NAME = "hexdns";
const DEFAULT_TOKEN_SECRET_NAME = "hexdns-dns01-token";
const DEFAULT_TOKEN_SECRET_KEY = "token";
const DEFAULT_TRUST_BUNDLE_SECRET_NAME = "hexshield-root-ca";
const DEFAULT_WEBHOOK_SERVICE_NAME = "hexshield-hexdns-dns01-webhook";

export class KubernetesRenderError extends Error {
  constructor({ code = "kubernetes_render_failed", message = "Kubernetes render failed", details = {} } = {}) {
    super(redactSensitive(message));
    this.name = "KubernetesRenderError";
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

export function renderKubernetesCertManagerDesign(input = {}) {
  const context = normalizeKubernetesContext(input);
  const documents = [
    renderNamespace(context),
    renderServiceAccount(context),
    renderWebhookDeployment(context),
    renderWebhookService(context),
    renderClusterIssuer(context),
    renderCertificate(context),
    renderTrustBundle(context),
    renderNetworkPolicy(context),
    renderDesignConfigMap(context),
  ];
  const configText = `${documents.join("\n---\n")}\n`;

  return {
    ok: true,
    target: KUBERNETES_RENDER_TARGET,
    format: "yaml",
    configText,
    diagnostics: {
      target: KUBERNETES_RENDER_TARGET,
      profile: context.profile,
      environment: context.environment,
      namespace: context.namespace,
      issuerName: context.issuerName,
      certificateName: context.certificateName,
      fqdn: context.fqdn,
      dnsZone: context.dnsZone,
      managerApiBasePath: HEXDNS_BASE_PATH,
      managerApiTransport: context.managerApiUrl.protocol.replace(":", ""),
      usesHexDnsManagerApiOnly: true,
      tokenSecretRefOnly: true,
      rawDns01ValueRendered: false,
      liveWebhookImplemented: false,
      qaStatus: "QA_PENDING",
    },
  };
}

export function normalizeKubernetesContext(input = {}) {
  const hexShieldConfig = input.hexShieldConfig;
  if (!hexShieldConfig || typeof hexShieldConfig !== "object") {
    throw new KubernetesRenderError({
      code: "kubernetes_config_required",
      message: "HexShield config is required for Kubernetes rendering",
    });
  }

  const policy = input.policy ?? resolveEffectivePolicy(hexShieldConfig);
  if (!policy) {
    throw new KubernetesRenderError({
      code: "kubernetes_policy_unavailable",
      message: "could not resolve HexShield policy for Kubernetes rendering",
    });
  }

  const managerApiUrl = normalizeManagerApiUrl(input.managerApiUrl ?? hexShieldConfig.dns?.manager_api_url);
  const namespace = normalizeKubernetesName(input.namespace ?? DEFAULT_NAMESPACE, "namespace");
  const issuerName = normalizeKubernetesName(input.issuerName ?? "hexshield-step-ca", "issuer-name");
  const certificateName = normalizeKubernetesName(input.certificateName ?? hexShieldConfig.app_id, "certificate-name");
  const fqdn = normalizeDnsName(input.fqdn, "fqdn");
  const dnsZone = normalizeDnsName(input.dnsZone ?? firstConfiguredZone(hexShieldConfig), "dns-zone");
  const secretName = normalizeKubernetesName(input.secretName ?? `${certificateName}-tls`, "secret-name");
  const tokenSecretName = normalizeKubernetesName(input.tokenSecretName ?? DEFAULT_TOKEN_SECRET_NAME, "token-secret-name");
  const tokenSecretKey = normalizeKubernetesKey(input.tokenSecretKey ?? DEFAULT_TOKEN_SECRET_KEY, "token-secret-key");
  const webhookServiceName = normalizeKubernetesName(
    input.webhookServiceName ?? DEFAULT_WEBHOOK_SERVICE_NAME,
    "webhook-service-name",
  );

  if (!isChallengeUnderZone(fqdn, dnsZone)) {
    throw new KubernetesRenderError({
      code: "kubernetes_fqdn_outside_zone",
      message: "certificate FQDN must be inside the configured HexDNS zone",
      details: {
        fqdn,
        dnsZone,
      },
    });
  }

  return {
    appId: hexShieldConfig.app_id,
    profile: hexShieldConfig.profile,
    environment: hexShieldConfig.environment,
    policy,
    namespace,
    certManagerNamespace: normalizeKubernetesName(
      input.certManagerNamespace ?? DEFAULT_CERT_MANAGER_NAMESPACE,
      "cert-manager-namespace",
    ),
    managerNamespace: normalizeKubernetesName(input.managerNamespace ?? DEFAULT_MANAGER_NAMESPACE, "manager-namespace"),
    managerAppLabel: normalizeLabelValue(input.managerAppLabel ?? DEFAULT_MANAGER_APP_LABEL, "manager-app-label"),
    issuerName,
    certificateName,
    fqdn,
    dnsZone,
    secretName,
    tokenSecretName,
    tokenSecretKey,
    webhookServiceName,
    webhookImage: normalizeImage(input.webhookImage ?? DEFAULT_WEBHOOK_IMAGE),
    groupName: normalizeDnsName(input.groupName ?? DEFAULT_GROUP_NAME, "group-name"),
    solverName: normalizeKubernetesName(input.solverName ?? DEFAULT_SOLVER_NAME, "solver-name"),
    managerApiUrl,
    managerApiUrlText: urlWithoutTrailingSlash(managerApiUrl),
    acmeDirectoryUrl: normalizeHttpsUrl(hexShieldConfig.ca?.acme_directory_url, "acme-directory-url"),
    privateKeySecretName: normalizeKubernetesName(
      input.privateKeySecretName ?? `${issuerName}-account-key`,
      "private-key-secret-name",
    ),
    trustBundleSecretName: normalizeKubernetesName(
      input.trustBundleSecretName ?? DEFAULT_TRUST_BUNDLE_SECRET_NAME,
      "trust-bundle-secret-name",
    ),
    trustBundleConfigMapName: normalizeKubernetesName(
      input.trustBundleConfigMapName ?? "hexshield-root-ca",
      "trust-bundle-configmap-name",
    ),
    ttlSeconds: normalizeInteger(input.ttlSeconds ?? hexShieldConfig.dns?.acme_dns01?.ttl_seconds ?? 60, {
      name: "ttl-seconds",
      min: 30,
      max: 300,
    }),
    propagationTimeoutSeconds: normalizeInteger(
      input.propagationTimeoutSeconds ?? hexShieldConfig.dns?.acme_dns01?.propagation_timeout_seconds ?? 120,
      {
        name: "propagation-timeout-seconds",
        min: 1,
        max: 3600,
      },
    ),
  };
}

function renderNamespace(context) {
  return [
    "apiVersion: v1",
    "kind: Namespace",
    "metadata:",
    `  name: ${context.namespace}`,
    "  labels:",
    "    app.kubernetes.io/part-of: hexshield",
    "    hexshield.io/trust-bundle: enabled",
  ].join("\n");
}

function renderServiceAccount(context) {
  return [
    "apiVersion: v1",
    "kind: ServiceAccount",
    "metadata:",
    "  name: hexshield-hexdns-dns01-webhook",
    `  namespace: ${context.namespace}`,
    "  labels:",
    "    app.kubernetes.io/name: hexshield-hexdns-dns01-webhook",
    "    app.kubernetes.io/part-of: hexshield",
  ].join("\n");
}

function renderWebhookDeployment(context) {
  return [
    "apiVersion: apps/v1",
    "kind: Deployment",
    "metadata:",
    "  name: hexshield-hexdns-dns01-webhook",
    `  namespace: ${context.namespace}`,
    "  labels:",
    "    app.kubernetes.io/name: hexshield-hexdns-dns01-webhook",
    "    app.kubernetes.io/part-of: hexshield",
    "spec:",
    "  replicas: 2",
    "  selector:",
    "    matchLabels:",
    "      app.kubernetes.io/name: hexshield-hexdns-dns01-webhook",
    "  template:",
    "    metadata:",
    "      labels:",
    "        app.kubernetes.io/name: hexshield-hexdns-dns01-webhook",
    "        app.kubernetes.io/part-of: hexshield",
    "    spec:",
    "      serviceAccountName: hexshield-hexdns-dns01-webhook",
    "      automountServiceAccountToken: false",
    "      containers:",
    "        - name: webhook",
    `          image: ${yamlString(context.webhookImage)}`,
    "          imagePullPolicy: IfNotPresent",
    "          args:",
    "            - --secure-port=8443",
    "            - --hexdns-manager-api-base-path=" + HEXDNS_BASE_PATH,
    "          ports:",
    "            - name: https",
    "              containerPort: 8443",
    "              protocol: TCP",
    "          env:",
    "            - name: HEXDNS_MANAGER_API_URL",
    `              value: ${yamlString(context.managerApiUrlText)}`,
    "            - name: HEXDNS_MANAGER_API_BASE_PATH",
    `              value: ${yamlString(HEXDNS_BASE_PATH)}`,
    "            - name: HEXDNS_TOKEN_FILE",
    "              value: /var/run/secrets/hexshield/hexdns/token",
    "            - name: HEXDNS_DNS01_ZONE",
    `              value: ${yamlString(context.dnsZone)}`,
    "            - name: HEXDNS_DNS01_TTL_SECONDS",
    `              value: ${yamlString(String(context.ttlSeconds))}`,
    "            - name: HEXDNS_DNS01_PROPAGATION_TIMEOUT_SECONDS",
    `              value: ${yamlString(String(context.propagationTimeoutSeconds))}`,
    "          volumeMounts:",
    "            - name: hexdns-token",
    "              mountPath: /var/run/secrets/hexshield/hexdns",
    "              readOnly: true",
    "      volumes:",
    "        - name: hexdns-token",
    "          secret:",
    `            secretName: ${context.tokenSecretName}`,
    "            items:",
    `              - key: ${context.tokenSecretKey}`,
    "                path: token",
  ].join("\n");
}

function renderWebhookService(context) {
  return [
    "apiVersion: v1",
    "kind: Service",
    "metadata:",
    `  name: ${context.webhookServiceName}`,
    `  namespace: ${context.namespace}`,
    "  labels:",
    "    app.kubernetes.io/name: hexshield-hexdns-dns01-webhook",
    "spec:",
    "  type: ClusterIP",
    "  selector:",
    "    app.kubernetes.io/name: hexshield-hexdns-dns01-webhook",
    "  ports:",
    "    - name: https",
    "      port: 443",
    "      targetPort: https",
  ].join("\n");
}

function renderClusterIssuer(context) {
  return [
    "apiVersion: cert-manager.io/v1",
    "kind: ClusterIssuer",
    "metadata:",
    `  name: ${context.issuerName}`,
    "  labels:",
    "    app.kubernetes.io/part-of: hexshield",
    "spec:",
    "  acme:",
    `    server: ${yamlString(context.acmeDirectoryUrl.toString())}`,
    "    privateKeySecretRef:",
    `      name: ${context.privateKeySecretName}`,
    "    solvers:",
    "      - dns01:",
    "          webhook:",
    `            groupName: ${yamlString(context.groupName)}`,
    `            solverName: ${yamlString(context.solverName)}`,
    "            config:",
    `              managerApiUrl: ${yamlString(context.managerApiUrlText)}`,
    `              managerApiBasePath: ${yamlString(HEXDNS_BASE_PATH)}`,
    "              tokenSecretRef:",
    `                name: ${context.tokenSecretName}`,
    `                key: ${context.tokenSecretKey}`,
    `              zone: ${yamlString(context.dnsZone)}`,
    `              ttlSeconds: ${context.ttlSeconds}`,
    `              propagationTimeoutSeconds: ${context.propagationTimeoutSeconds}`,
    "              cleanupAfterIssue: true",
  ].join("\n");
}

function renderCertificate(context) {
  return [
    "apiVersion: cert-manager.io/v1",
    "kind: Certificate",
    "metadata:",
    `  name: ${context.certificateName}`,
    `  namespace: ${context.namespace}`,
    "  labels:",
    "    app.kubernetes.io/part-of: hexshield",
    "spec:",
    `  secretName: ${context.secretName}`,
    "  issuerRef:",
    "    kind: ClusterIssuer",
    `    name: ${context.issuerName}`,
    "  dnsNames:",
    `    - ${yamlString(context.fqdn)}`,
    "  privateKey:",
    "    rotationPolicy: Always",
    "  usages:",
    "    - server auth",
    "    - client auth",
  ].join("\n");
}

function renderTrustBundle(context) {
  return [
    "apiVersion: trust.cert-manager.io/v1alpha1",
    "kind: Bundle",
    "metadata:",
    `  name: ${context.trustBundleConfigMapName}`,
    "  labels:",
    "    app.kubernetes.io/part-of: hexshield",
    "spec:",
    "  sources:",
    "    - secret:",
    `        name: ${context.trustBundleSecretName}`,
    "        key: ca.crt",
    "  target:",
    "    configMap:",
    "      key: ca.crt",
    "    namespaceSelector:",
    "      matchLabels:",
    "        hexshield.io/trust-bundle: enabled",
  ].join("\n");
}

function renderNetworkPolicy(context) {
  return [
    "apiVersion: networking.k8s.io/v1",
    "kind: NetworkPolicy",
    "metadata:",
    "  name: hexshield-hexdns-dns01-webhook-egress",
    `  namespace: ${context.namespace}`,
    "spec:",
    "  podSelector:",
    "    matchLabels:",
    "      app.kubernetes.io/name: hexshield-hexdns-dns01-webhook",
    "  policyTypes:",
    "    - Ingress",
    "    - Egress",
    "  ingress:",
    "    - from:",
    "        - namespaceSelector:",
    "            matchLabels:",
    `              kubernetes.io/metadata.name: ${context.certManagerNamespace}`,
    "      ports:",
    "        - protocol: TCP",
    "          port: 8443",
    "  egress:",
    "    - to:",
    "        - namespaceSelector:",
    "            matchLabels:",
    `              kubernetes.io/metadata.name: ${context.managerNamespace}`,
    "          podSelector:",
    "            matchLabels:",
    `              app.kubernetes.io/name: ${context.managerAppLabel}`,
    "      ports:",
    "        - protocol: TCP",
    "          port: 443",
    "    - to:",
    "        - namespaceSelector:",
    "            matchLabels:",
    "              kubernetes.io/metadata.name: kube-system",
    "      ports:",
    "        - protocol: UDP",
    "          port: 53",
    "        - protocol: TCP",
    "          port: 53",
  ].join("\n");
}

function renderDesignConfigMap(context) {
  const scopes = [
    "dns01:read",
    "dns01:present",
    "dns01:cleanup",
    "dns01:check",
    `dns01:zone:${context.dnsZone}`,
  ];

  return [
    "apiVersion: v1",
    "kind: ConfigMap",
    "metadata:",
    "  name: hexshield-hexdns-dns01-design",
    `  namespace: ${context.namespace}`,
    "  labels:",
    "    app.kubernetes.io/part-of: hexshield",
    "data:",
    `  managerApiBasePath: ${yamlString(HEXDNS_BASE_PATH)}`,
    `  requiredScopes: ${yamlString(scopes.join(","))}`,
    "  allowedRecordType: TXT",
    "  allowedOwnerPrefix: _acme-challenge.",
    "  rawChallengeValuePolicy: redacted-write-only",
    "  backendAccessPolicy: manager-api-only",
  ].join("\n");
}

function normalizeManagerApiUrl(value) {
  const url = normalizeHttpsUrl(value, "manager-api-url");
  if (url.protocol !== "https:") {
    throw new KubernetesRenderError({
      code: "kubernetes_manager_api_https_required",
      message: "Kubernetes HexDNS webhook design requires an HTTPS Manager API URL",
      details: {
        protocol: url.protocol.replace(":", ""),
      },
    });
  }

  return url;
}

function normalizeHttpsUrl(value, name) {
  if (!nonEmptyString(value)) {
    throw new KubernetesRenderError({
      code: "kubernetes_url_required",
      message: `${name} is required for Kubernetes rendering`,
    });
  }

  let url;
  try {
    url = new URL(String(value));
  } catch {
    throw new KubernetesRenderError({
      code: "kubernetes_url_invalid",
      message: `${name} must be an absolute URL`,
    });
  }

  if (url.protocol !== "https:") {
    throw new KubernetesRenderError({
      code: "kubernetes_https_required",
      message: `${name} must use HTTPS`,
      details: {
        protocol: url.protocol.replace(":", ""),
      },
    });
  }

  return url;
}

function normalizeKubernetesName(value, name) {
  if (!nonEmptyString(value) || !/^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/.test(String(value))) {
    throw new KubernetesRenderError({
      code: "kubernetes_name_invalid",
      message: `${name} must be a valid Kubernetes DNS label`,
      details: { [name]: value },
    });
  }

  return String(value);
}

function normalizeKubernetesKey(value, name) {
  if (!nonEmptyString(value) || !/^[A-Za-z0-9._-]+$/.test(String(value))) {
    throw new KubernetesRenderError({
      code: "kubernetes_secret_key_invalid",
      message: `${name} must be a valid Kubernetes Secret key`,
      details: { [name]: value },
    });
  }

  return String(value);
}

function normalizeLabelValue(value, name) {
  if (!nonEmptyString(value) || !/^[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$/.test(String(value))) {
    throw new KubernetesRenderError({
      code: "kubernetes_label_invalid",
      message: `${name} must be a valid Kubernetes label value`,
      details: { [name]: value },
    });
  }

  return String(value);
}

function normalizeImage(value) {
  if (!nonEmptyString(value) || /[\s]/.test(String(value))) {
    throw new KubernetesRenderError({
      code: "kubernetes_image_invalid",
      message: "webhook image must be a non-empty image reference without whitespace",
    });
  }

  return String(value);
}

function normalizeDnsName(value, name) {
  if (!nonEmptyString(value)) {
    throw new KubernetesRenderError({
      code: "kubernetes_dns_name_required",
      message: `${name} is required for Kubernetes rendering`,
    });
  }

  const normalized = String(value).trim().replace(/\.$/, "");
  if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/i.test(normalized)) {
    throw new KubernetesRenderError({
      code: "kubernetes_dns_name_invalid",
      message: `${name} must be a valid DNS name`,
      details: { [name]: value },
    });
  }

  return normalized;
}

function normalizeInteger(value, { name, min, max }) {
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < min || parsed > max) {
    throw new KubernetesRenderError({
      code: "kubernetes_integer_invalid",
      message: `${name} must be an integer from ${min} to ${max}`,
      details: { [name]: value },
    });
  }

  return parsed;
}

function firstConfiguredZone(config) {
  const zones = config.dns?.zones;
  return Array.isArray(zones) ? zones[0] : undefined;
}

function isChallengeUnderZone(fqdn, zone) {
  return trimDot(fqdn) === trimDot(zone) || trimDot(fqdn).endsWith(`.${trimDot(zone)}`);
}

function trimDot(value) {
  return String(value).replace(/\.$/, "");
}

function yamlString(value) {
  return JSON.stringify(String(value));
}

function urlWithoutTrailingSlash(url) {
  return url.toString().replace(/\/$/, "");
}

function nonEmptyString(value) {
  return typeof value === "string" && value.trim().length > 0;
}
