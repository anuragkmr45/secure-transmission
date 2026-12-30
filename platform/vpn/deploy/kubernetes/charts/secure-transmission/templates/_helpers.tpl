{{- define "secure-transmission.name" -}}
secure-transmission
{{- end -}}

{{- define "secure-transmission.commonLabels" -}}
app.kubernetes.io/name: {{ include "secure-transmission.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | quote }}
{{- end -}}

{{- define "secure-transmission.selectorLabels" -}}
app.kubernetes.io/name: {{ include "secure-transmission.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "secure-transmission.acceptanceAnnotations" -}}
secure-transmission.io/acceptance-evidence-id: {{ .Values.acceptanceEvidenceId | quote }}
secure-transmission.io/acceptance-evidence-manifest-sha256: {{ .Values.acceptanceEvidenceManifestSha256 | quote }}
{{- end -}}

{{- define "secure-transmission.gatewayProtectedNetworkBindings" -}}
{{- $bindings := list -}}
{{- range $gatewayId := .Values.tunnelBroker.gatewayIds -}}
{{- $bindings = append $bindings (printf "%s=%s" $gatewayId (index $.Values.tunnelBroker.gatewayProtectedNetworks $gatewayId)) -}}
{{- end -}}
{{- join "," $bindings -}}
{{- end -}}

{{- define "secure-transmission.gatewayProtectedDnsBindings" -}}
{{- $bindings := list -}}
{{- range $gatewayId := .Values.tunnelBroker.gatewayIds -}}
{{- $bindings = append $bindings (printf "%s=%s" $gatewayId (index $.Values.tunnelBroker.gatewayProtectedDnsServers $gatewayId)) -}}
{{- end -}}
{{- join "," $bindings -}}
{{- end -}}

{{- define "secure-transmission.apiEnv" -}}
- name: NODE_ENV
  value: {{ .Values.api.runtimeEnvironment | quote }}
- name: HOST
  value: 0.0.0.0
- name: PORT
  value: "3000"
- name: LOG_LEVEL
  value: {{ .Values.api.logLevel | quote }}
- name: APPLICATION_RUNTIME_REQUIRE_HEXSHIELD
  value: {{ .Values.api.externalApplicationRuntime.requireHexShield | quote }}
- name: APPLICATION_RUNTIME_REQUIRE_HEXDNS
  value: {{ .Values.api.externalApplicationRuntime.requireHexDns | quote }}
- name: APPLICATION_RUNTIME_MAX_SNAPSHOT_AGE_SECONDS
  value: {{ .Values.api.externalApplicationRuntime.maximumSnapshotAgeSeconds | quote }}
- name: DATABASE_HOST
  value: {{ .Values.database.host | quote }}
- name: DATABASE_PORT
  value: {{ .Values.database.port | quote }}
- name: DATABASE_NAME
  value: {{ .Values.database.name | quote }}
- name: DATABASE_USER
  value: {{ .Values.database.user | quote }}
- name: DATABASE_PASSWORD_FILE
  value: /run/secrets/database-password
- name: DATABASE_SSL
  value: {{ .Values.database.sslMode | quote }}
- name: DATABASE_SSL_CA_FILE
  value: /run/secrets/database-ca.crt
- name: DATABASE_SSL_SERVER_NAME
  value: {{ .Values.database.sslServerName | quote }}
- name: DATABASE_POOL_MAX
  value: {{ .Values.database.poolMaxPerApiPod | quote }}
- name: SESSION_SECRET_FILE
  value: /run/secrets/session-secret
- name: SESSION_TTL_SECONDS
  value: {{ .Values.api.sessionTtlSeconds | quote }}
- name: FIELD_ENCRYPTION_KEY_FILE
  value: /run/secrets/field-encryption-key
- name: POLICY_SIGNING_PRIVATE_KEY_FILE
  value: /run/secrets/policy-signing-private.pem
- name: POLICY_SIGNING_PUBLIC_KEY_FILE
  value: /run/secrets/policy-signing-public.pem
- name: POLICY_SIGNING_KEY_ID
  value: {{ .Values.api.policySigningKeyId | quote }}
- name: RELEASE_ARTIFACT_SIGNING_FORMAT
  value: {{ .Values.api.releaseArtifactSigning.format | quote }}
{{- if eq .Values.api.releaseArtifactSigning.format "v2" }}
- name: RELEASE_ARTIFACT_ML_DSA65_KEY_ID
  value: {{ .Values.api.releaseArtifactSigning.mlDsa65KeyId | quote }}
- name: RELEASE_ARTIFACT_ML_DSA65_PROVIDER_COMMAND_JSON
  value: {{ .Values.api.releaseArtifactSigning.mlDsa65ProviderCommandJson | quote }}
{{- end }}
- name: DEMO_BOOTSTRAP_ENABLED
  value: {{ .Values.acceptance.demoBootstrap.enabled | quote }}
- name: DEVICE_CERTIFICATE_CA_ENABLED
  value: {{ .Values.acceptance.demoBootstrap.deviceCertificateAuthority.enabled | quote }}
{{- if .Values.acceptance.demoBootstrap.enabled }}
- name: DEMO_CLIENT_DOWNLOAD_ROOT
  value: "/run/client-release"
- name: DEMO_LAN_CIDR
  value: {{ .Values.acceptance.demoBootstrap.lanCidr | quote }}
- name: DEMO_OIDC_REDIRECT_URIS
  value: {{ join "," .Values.acceptance.demoBootstrap.oidcRedirectUris | quote }}
- name: DEVICE_CERTIFICATE_CA_CERTIFICATE_FILE
  value: "/run/secrets/demo-device-ca.crt"
- name: DEVICE_CERTIFICATE_CA_PRIVATE_KEY_FILE
  value: "/run/secrets/demo-device-ca.key"
- name: DEVICE_CERTIFICATE_CA_KEY_ID
  value: {{ .Values.acceptance.demoBootstrap.deviceCertificateAuthority.keyId | quote }}
- name: DEVICE_CERTIFICATE_BOOTSTRAP_HMAC_SECRET_FILE
  value: "/run/secrets/demo-device-bootstrap-hmac-secret"
- name: DEVICE_CERTIFICATE_BOOTSTRAP_MAX_LIFETIME_SECONDS
  value: {{ .Values.acceptance.demoBootstrap.deviceCertificateAuthority.bootstrapMaximumLifetimeSeconds | quote }}
- name: DEVICE_CERTIFICATE_CA_LEAF_VALIDITY_DAYS
  value: {{ .Values.acceptance.demoBootstrap.deviceCertificateAuthority.leafValidityDays | quote }}
- name: DEVICE_CERTIFICATE_CA_CRL_VALIDITY_HOURS
  value: {{ .Values.acceptance.demoBootstrap.deviceCertificateAuthority.crlValidityHours | quote }}
- name: DEVICE_CERTIFICATE_ATTESTATION_VERIFIER
  value: {{ .Values.acceptance.demoBootstrap.deviceCertificateAuthority.attestationVerifier | quote }}
- name: DEVICE_CERTIFICATE_CA_ALLOW_UNATTESTED_DEMO_ISSUANCE
  value: {{ .Values.acceptance.demoBootstrap.deviceCertificateAuthority.allowUnattestedDemoIssuance | quote }}
{{- end }}
- name: MIGRATIONS_DIR
  value: /app/migrations
- name: PUBLIC_BASE_URL
  value: {{ .Values.public.baseUrl | quote }}
- name: COOKIE_SECURE
  value: "true"
- name: TRUST_PROXY
  value: {{ .Values.api.trustProxy | quote }}
- name: TUNNEL_BROKER_ENABLED
  value: {{ .Values.tunnelBroker.enabled | quote }}
{{- if .Values.tunnelBroker.enabled }}
- name: TUNNEL_ASSERTION_PRIVATE_KEY_FILE
  value: /run/secrets/tunnel-assertion-private.pem
- name: TUNNEL_ASSERTION_PUBLIC_KEY_FILE
  value: /run/secrets/tunnel-assertion-public.pem
- name: TUNNEL_ASSERTION_SIGNING_KEY_ID
  value: {{ .Values.tunnelBroker.signingKeyId | quote }}
- name: TUNNEL_ASSERTION_SIGNING_FORMAT
  value: {{ .Values.tunnelBroker.assertionSigning.format | quote }}
- name: TUNNEL_ASSERTION_ACCEPTANCE_MODE
  value: {{ .Values.tunnelBroker.assertionSigning.acceptanceMode | quote }}
{{- if eq .Values.tunnelBroker.assertionSigning.format "v2" }}
- name: TUNNEL_ASSERTION_ML_DSA65_KEY_ID
  value: {{ .Values.tunnelBroker.assertionSigning.mlDsa65KeyId | quote }}
- name: TUNNEL_ASSERTION_ACCEPTED_ML_DSA65_KEY_IDS
  value: {{ join "," .Values.tunnelBroker.assertionSigning.acceptedMlDsa65KeyIds | quote }}
- name: TUNNEL_ASSERTION_ML_DSA65_PROVIDER_COMMAND_JSON
  value: {{ .Values.tunnelBroker.assertionSigning.mlDsa65ProviderCommandJson | quote }}
{{- end }}
- name: TUNNEL_BROKER_PUBLIC_ORIGIN
  value: {{ if eq (int .Values.tunnelBroker.publicPort) 443 }}{{ printf "https://%s" .Values.tunnelBroker.publicFqdn | quote }}{{ else }}{{ printf "https://%s:%d" .Values.tunnelBroker.publicFqdn (int .Values.tunnelBroker.publicPort) | quote }}{{ end }}
- name: TUNNEL_GATEWAY_IDS
  value: {{ join "," .Values.tunnelBroker.gatewayIds | quote }}
- name: TUNNEL_GATEWAY_POOLS
  value: {{ join "," .Values.tunnelBroker.gatewayPools | quote }}
- name: TUNNEL_GATEWAY_ENDPOINTS
  value: {{ join "," .Values.tunnelBroker.gatewayEndpoints | quote }}
- name: TUNNEL_GATEWAY_PROTECTED_NETWORKS
  value: {{ include "secure-transmission.gatewayProtectedNetworkBindings" . | quote }}
- name: TUNNEL_GATEWAY_PROTECTED_DNS_SERVERS
  value: {{ include "secure-transmission.gatewayProtectedDnsBindings" . | quote }}
- name: TUNNEL_GATEWAY_RUNTIME_HEARTBEAT_TTL_SECONDS
  value: {{ .Values.tunnelBroker.runtimeHeartbeatTtlSeconds | quote }}
- name: DEVICE_POSTURE_MAX_AGE_SECONDS
  value: {{ .Values.tunnelBroker.devicePostureMaxAgeSeconds | quote }}
- name: TUNNEL_GATEWAY_MAXIMUM_SESSIONS
  value: {{ .Values.capacity.sessionsPerGatewayNode | quote }}
- name: TUNNEL_SOURCE_ZONE
  value: {{ .Values.tunnelBroker.sourceZone | quote }}
- name: TUNNEL_TRUST_MTLS_PROXY_HEADERS
  value: {{ .Values.tunnelBroker.trustMtlsProxyHeaders | quote }}
- name: TUNNEL_MTLS_PROXY_CIDRS
  value: {{ join "," .Values.tunnelBroker.mtlsProxyCidrs | quote }}
- name: TUNNEL_SESSION_TTL_SECONDS
  value: {{ .Values.tunnelBroker.sessionTtlSeconds | quote }}
- name: TUNNEL_HEARTBEAT_LEASE_SECONDS
  value: {{ .Values.tunnelBroker.heartbeatLeaseSeconds | quote }}
- name: FIREWALL_POLICY_SIGNING_PRIVATE_KEY_FILE
  value: /run/secrets/firewall-policy-signing-private.pem
- name: FIREWALL_POLICY_SIGNING_PUBLIC_KEY_FILE
  value: /run/secrets/firewall-policy-signing-public.pem
- name: FIREWALL_POLICY_SIGNING_KEY_ID
  value: {{ .Values.firewallPolicy.signingKeyId | quote }}
- name: FIREWALL_POLICY_SNAPSHOT_TTL_SECONDS
  value: {{ .Values.firewallPolicy.snapshotTtlSeconds | quote }}
{{- end }}
{{- end -}}

{{- define "secure-transmission.apiSecretVolume" -}}
- name: api-secrets
  secret:
    secretName: {{ .Values.existingSecrets.api.name }}
    defaultMode: 0440
    items:
      - key: {{ .Values.existingSecrets.api.keys.databasePassword }}
        path: database-password
      - key: {{ .Values.existingSecrets.api.keys.databaseCa }}
        path: database-ca.crt
      - key: {{ .Values.existingSecrets.api.keys.sessionSecret }}
        path: session-secret
      - key: {{ .Values.existingSecrets.api.keys.fieldEncryptionKey }}
        path: field-encryption-key
      - key: {{ .Values.existingSecrets.api.keys.policySigningPrivateKey }}
        path: policy-signing-private.pem
      - key: {{ .Values.existingSecrets.api.keys.policySigningPublicKey }}
        path: policy-signing-public.pem
{{- if .Values.acceptance.demoBootstrap.enabled }}
      - key: {{ .Values.existingSecrets.api.keys.demoDeviceCaCertificate }}
        path: demo-device-ca.crt
      - key: {{ .Values.existingSecrets.api.keys.demoDeviceCaPrivateKey }}
        path: demo-device-ca.key
      - key: {{ .Values.existingSecrets.api.keys.demoDeviceBootstrapHmacSecret }}
        path: demo-device-bootstrap-hmac-secret
{{- end }}
{{- if .Values.tunnelBroker.enabled }}
      - key: {{ .Values.existingSecrets.api.keys.tunnelAssertionPrivateKey }}
        path: tunnel-assertion-private.pem
      - key: {{ .Values.existingSecrets.api.keys.tunnelAssertionPublicKey }}
        path: tunnel-assertion-public.pem
      - key: {{ .Values.existingSecrets.api.keys.firewallPolicySigningPrivateKey }}
        path: firewall-policy-signing-private.pem
      - key: {{ .Values.existingSecrets.api.keys.firewallPolicySigningPublicKey }}
        path: firewall-policy-signing-public.pem
{{- end }}
{{- end -}}

{{- define "secure-transmission.integrationWorkerEnv" -}}
- name: NODE_ENV
  value: production
- name: LOG_LEVEL
  value: {{ .Values.integrationWorker.logLevel | quote }}
- name: DATABASE_HOST
  value: {{ .Values.database.host | quote }}
- name: DATABASE_PORT
  value: {{ .Values.database.port | quote }}
- name: DATABASE_NAME
  value: {{ .Values.database.name | quote }}
- name: DATABASE_USER
  value: {{ .Values.database.user | quote }}
- name: DATABASE_PASSWORD_FILE
  value: /run/secrets/database-password
- name: DATABASE_SSL
  value: {{ .Values.database.sslMode | quote }}
- name: DATABASE_SSL_CA_FILE
  value: /run/secrets/database-ca.crt
- name: DATABASE_SSL_SERVER_NAME
  value: {{ .Values.database.sslServerName | quote }}
- name: DATABASE_POOL_MAX
  value: {{ .Values.integrationWorker.databasePoolMaxPerPod | quote }}
- name: MIGRATIONS_DIR
  value: /app/migrations
- name: INTEGRATION_WORKER_ID
  valueFrom:
    fieldRef:
      fieldPath: metadata.name
- name: INTEGRATION_WORKER_SOURCES
  value: {{ join "," .Values.integrationWorker.sources | quote }}
- name: INTEGRATION_WORKER_POLL_INTERVAL_MS
  value: {{ .Values.integrationWorker.pollIntervalMs | quote }}
- name: INTEGRATION_WORKER_FENCE_TTL_MS
  value: {{ .Values.integrationWorker.fenceTtlMs | quote }}
- name: INTEGRATION_WORKER_HEARTBEAT_FILE
  value: {{ .Values.integrationWorker.heartbeatFile | quote }}
{{ if has "hexdns" .Values.integrationWorker.sources }}
- name: INTEGRATION_HEXDNS_SNAPSHOT_URL
  value: {{ .Values.integrationWorker.hexdns.snapshotUrl | quote }}
- name: INTEGRATION_HEXDNS_SCHEMA_VERSION
  value: {{ .Values.integrationWorker.hexdns.schemaVersion | quote }}
{{ if eq (int .Values.integrationWorker.hexdns.schemaVersion) 1 }}
- name: INTEGRATION_HEXDNS_BOOTSTRAP_PAYLOAD_DIGEST_SHA256
  value: {{ .Values.integrationWorker.hexdns.bootstrapPayloadDigestSha256 | quote }}
{{ end }}
- name: INTEGRATION_HEXDNS_SIGNING_KEY_IDS
  value: {{ join "," .Values.integrationWorker.hexdns.signingKeyIds | quote }}
- name: INTEGRATION_HEXDNS_ALGORITHMS
  value: {{ join "," .Values.integrationWorker.hexdns.algorithms | quote }}
- name: INTEGRATION_HEXDNS_REQUEST_TIMEOUT_MS
  value: {{ .Values.integrationWorker.hexdns.requestTimeoutMs | quote }}
- name: INTEGRATION_HEXDNS_MAX_BODY_BYTES
  value: {{ .Values.integrationWorker.hexdns.maxBodyBytes | quote }}
- name: INTEGRATION_HEXDNS_API_TOKEN_FILE
  value: /run/integration-secrets/hexdns-api-token
- name: INTEGRATION_HEXDNS_CA_FILE
  value: /run/integration-secrets/hexdns-ca.pem
- name: INTEGRATION_HEXDNS_CLIENT_CERT_FILE
  value: /run/integration-secrets/hexdns-client.crt
- name: INTEGRATION_HEXDNS_CLIENT_KEY_FILE
  value: /run/integration-secrets/hexdns-client.key
- name: INTEGRATION_HEXDNS_SIGNING_PUBLIC_KEY_DIR
  value: /run/integration-secrets/hexdns-signing
{{ end }}
{{ if has "hexshield" .Values.integrationWorker.sources }}
- name: INTEGRATION_HEXSHIELD_SNAPSHOT_URL
  value: {{ .Values.integrationWorker.hexshield.snapshotUrl | quote }}
- name: INTEGRATION_HEXSHIELD_SCHEMA_VERSION
  value: {{ .Values.integrationWorker.hexshield.schemaVersion | quote }}
{{ if eq (int .Values.integrationWorker.hexshield.schemaVersion) 1 }}
- name: INTEGRATION_HEXSHIELD_BOOTSTRAP_PAYLOAD_DIGEST_SHA256
  value: {{ .Values.integrationWorker.hexshield.bootstrapPayloadDigestSha256 | quote }}
{{ else }}
- name: INTEGRATION_HEXSHIELD_PROJECTION_SCOPE_SHA256
  value: {{ .Values.integrationWorker.hexshield.projectionScopeSha256 | quote }}
{{ with .Values.integrationWorker.hexshield.nextProjectionScopeSha256 }}
- name: INTEGRATION_HEXSHIELD_NEXT_PROJECTION_SCOPE_SHA256
  value: {{ . | quote }}
{{ end }}
{{ end }}
- name: INTEGRATION_HEXSHIELD_SIGNING_KEY_IDS
  value: {{ join "," .Values.integrationWorker.hexshield.signingKeyIds | quote }}
- name: INTEGRATION_HEXSHIELD_ALGORITHMS
  value: {{ join "," .Values.integrationWorker.hexshield.algorithms | quote }}
- name: INTEGRATION_HEXSHIELD_REQUEST_TIMEOUT_MS
  value: {{ .Values.integrationWorker.hexshield.requestTimeoutMs | quote }}
- name: INTEGRATION_HEXSHIELD_MAX_BODY_BYTES
  value: {{ .Values.integrationWorker.hexshield.maxBodyBytes | quote }}
- name: INTEGRATION_HEXSHIELD_API_TOKEN_FILE
  value: /run/integration-secrets/hexshield-api-token
- name: INTEGRATION_HEXSHIELD_CA_FILE
  value: /run/integration-secrets/hexshield-ca.pem
- name: INTEGRATION_HEXSHIELD_CLIENT_CERT_FILE
  value: /run/integration-secrets/hexshield-client.crt
- name: INTEGRATION_HEXSHIELD_CLIENT_KEY_FILE
  value: /run/integration-secrets/hexshield-client.key
- name: INTEGRATION_HEXSHIELD_SIGNING_PUBLIC_KEY_DIR
  value: /run/integration-secrets/hexshield-signing
{{ end }}
{{- end -}}

{{- define "secure-transmission.integrationWorkerSecretVolume" -}}
- name: integration-worker-secrets
  secret:
    secretName: {{ .Values.existingSecrets.api.name }}
    defaultMode: 0440
    items:
      - key: {{ .Values.existingSecrets.api.keys.databasePassword }}
        path: database-password
      - key: {{ .Values.existingSecrets.api.keys.databaseCa }}
        path: database-ca.crt
- name: integration-source-secrets
  secret:
    secretName: {{ .Values.existingSecrets.integration.name }}
    defaultMode: 0440
    items:
      {{ if has "hexdns" .Values.integrationWorker.sources }}
      - key: {{ .Values.existingSecrets.integration.keys.hexdnsApiToken }}
        path: hexdns-api-token
      - key: {{ .Values.existingSecrets.integration.keys.hexdnsCa }}
        path: hexdns-ca.pem
      - key: {{ .Values.existingSecrets.integration.keys.hexdnsClientCertificate }}
        path: hexdns-client.crt
      - key: {{ .Values.existingSecrets.integration.keys.hexdnsClientPrivateKey }}
        path: hexdns-client.key
      {{ range $keyId := .Values.integrationWorker.hexdns.signingKeyIds }}
      - key: {{ required (printf "integrationWorker HexDNS signing key ID %s needs a signingPublicKeySecretKeys mapping" $keyId) (index $.Values.integrationWorker.hexdns.signingPublicKeySecretKeys $keyId) }}
        path: hexdns-signing/{{ $keyId }}.pem
      {{ end }}
      {{ end }}
      {{ if has "hexshield" .Values.integrationWorker.sources }}
      - key: {{ .Values.existingSecrets.integration.keys.hexshieldApiToken }}
        path: hexshield-api-token
      - key: {{ .Values.existingSecrets.integration.keys.hexshieldCa }}
        path: hexshield-ca.pem
      - key: {{ .Values.existingSecrets.integration.keys.hexshieldClientCertificate }}
        path: hexshield-client.crt
      - key: {{ .Values.existingSecrets.integration.keys.hexshieldClientPrivateKey }}
        path: hexshield-client.key
      {{ range $keyId := .Values.integrationWorker.hexshield.signingKeyIds }}
      - key: {{ required (printf "integrationWorker HexShield signing key ID %s needs a signingPublicKeySecretKeys mapping" $keyId) (index $.Values.integrationWorker.hexshield.signingPublicKeySecretKeys $keyId) }}
        path: hexshield-signing/{{ $keyId }}.pem
      {{ end }}
      {{ end }}
{{- end -}}

{{- define "secure-transmission.controlScheduling" -}}
nodeSelector:
{{ toYaml .Values.scheduling.controlNodeSelector | indent 2 }}
tolerations:
  - key: {{ .Values.scheduling.controlToleration.key }}
    operator: Equal
    value: {{ .Values.scheduling.controlToleration.value | quote }}
    effect: {{ .Values.scheduling.controlToleration.effect }}
{{- end -}}

{{- define "secure-transmission.validate" -}}
{{- if not (semverCompare ">=4.2.3-0 <5.0.0-0" .Capabilities.HelmVersion.Version) -}}
{{- fail "Helm 4.2.3 or newer Helm 4 is required" -}}
{{- end -}}
{{- if not (semverCompare ">=1.36.0-0 <1.37.0-0" .Capabilities.KubeVersion.Version) -}}
{{- fail "this release is validated only for Kubernetes v1.36.x" -}}
{{- end -}}
{{- if ne .Release.Namespace .Values.namespaces.control -}}
{{- fail "install the release into namespaces.control; the pre-created default-deny namespace is mandatory" -}}
{{- end -}}
{{- if ne .Values.public.baseUrl (printf "https://%s/" .Values.public.fqdn) -}}
{{- fail "public.baseUrl must exactly match https://public.fqdn/" -}}
{{- end -}}
{{- if ne .Values.database.sslMode "verify-full" -}}
{{- fail "database.sslMode must be verify-full with certificate hostname validation" -}}
{{- end -}}
{{- $sentinelValues := deepCopy .Values -}}
{{- if not (has "hexdns" .Values.integrationWorker.sources) -}}
{{- $_ := unset $sentinelValues.integrationWorker "hexdns" -}}
{{- end -}}
{{- if not (has "hexshield" .Values.integrationWorker.sources) -}}
{{- $_ := unset $sentinelValues.integrationWorker "hexshield" -}}
{{- end -}}
{{- if has "hexdns" .Values.integrationWorker.sources -}}
{{- $hexdnsActiveKeyMap := dict -}}
{{- range $keyId := .Values.integrationWorker.hexdns.signingKeyIds -}}
{{- $_ := set $hexdnsActiveKeyMap $keyId (index $.Values.integrationWorker.hexdns.signingPublicKeySecretKeys $keyId) -}}
{{- end -}}
{{- $_ := set $sentinelValues.integrationWorker.hexdns "signingPublicKeySecretKeys" $hexdnsActiveKeyMap -}}
{{- end -}}
{{- if has "hexshield" .Values.integrationWorker.sources -}}
{{- $hexshieldActiveKeyMap := dict -}}
{{- range $keyId := .Values.integrationWorker.hexshield.signingKeyIds -}}
{{- $_ := set $hexshieldActiveKeyMap $keyId (index $.Values.integrationWorker.hexshield.signingPublicKeySecretKeys $keyId) -}}
{{- end -}}
{{- $_ := set $sentinelValues.integrationWorker.hexshield "signingPublicKeySecretKeys" $hexshieldActiveKeyMap -}}
{{- end -}}
{{- if contains "CHANGE_ME" (toJson $sentinelValues) -}}
{{- fail "replace every CHANGE_ME sentinel before rendering" -}}
{{- end -}}
{{- $twoHostFunctionalDemo := .Values.acceptance.twoHostFunctionalDemo -}}
{{- $demoBootstrap := .Values.acceptance.demoBootstrap -}}
{{- $demoDeviceCa := $demoBootstrap.deviceCertificateAuthority -}}
{{- if and $twoHostFunctionalDemo (ne .Values.deploymentStage "acceptance") -}}
{{- fail "acceptance.twoHostFunctionalDemo is allowed only when deploymentStage=acceptance" -}}
{{- end -}}
{{- if $demoBootstrap.enabled -}}
  {{- if ne .Values.deploymentStage "acceptance" -}}
  {{- fail "acceptance.demoBootstrap is allowed only when deploymentStage=acceptance" -}}
  {{- end -}}
  {{- if not $twoHostFunctionalDemo -}}
  {{- fail "acceptance.demoBootstrap requires acceptance.twoHostFunctionalDemo=true" -}}
  {{- end -}}
  {{- if ne .Values.api.runtimeEnvironment "development" -}}
  {{- fail "acceptance.demoBootstrap requires api.runtimeEnvironment=development" -}}
  {{- end -}}
  {{- if not $demoDeviceCa.enabled -}}
  {{- fail "acceptance.demoBootstrap requires its deviceCertificateAuthority.enabled=true" -}}
  {{- end -}}
  {{- if not $demoDeviceCa.allowUnattestedDemoIssuance -}}
  {{- fail "acceptance.demoBootstrap requires allowUnattestedDemoIssuance=true for this explicitly non-production lane" -}}
  {{- end -}}
  {{- if ne $demoDeviceCa.attestationVerifier "disabled" -}}
  {{- fail "acceptance.demoBootstrap supports only attestationVerifier=disabled; use a separately commissioned production identity lane otherwise" -}}
  {{- end -}}
  {{- if eq $demoDeviceCa.keyId "disabled-acceptance-device-ca" -}}
  {{- fail "acceptance.demoBootstrap requires a site-specific demo device CA key ID" -}}
  {{- end -}}
  {{- if eq $demoBootstrap.clientRelease.existingClaim "disabled-acceptance-client-release" -}}
  {{- fail "acceptance.demoBootstrap requires a pre-created read-only client release PVC" -}}
  {{- end -}}
  {{- if not .Values.edgeProxyProtocol.enabled -}}
  {{- fail "acceptance.demoBootstrap requires edgeProxyProtocol.enabled=true so access ingress restores the managed-client source through the commissioned L4 load balancer" -}}
  {{- end -}}
{{- else -}}
  {{- if or $demoDeviceCa.enabled $demoDeviceCa.allowUnattestedDemoIssuance -}}
  {{- fail "demo device CA and unattested issuance must remain disabled when acceptance.demoBootstrap.enabled=false" -}}
  {{- end -}}
  {{- if ne $demoDeviceCa.keyId "disabled-acceptance-device-ca" -}}
  {{- fail "demo device CA key ID must remain the disabled sentinel when acceptance.demoBootstrap.enabled=false" -}}
  {{- end -}}
  {{- if ne $demoBootstrap.clientRelease.existingClaim "disabled-acceptance-client-release" -}}
  {{- fail "demo client release PVC must remain the disabled sentinel when acceptance.demoBootstrap.enabled=false" -}}
  {{- end -}}
{{- end -}}
{{- if $twoHostFunctionalDemo -}}
  {{- if ne (int .Values.scheduling.minimumFailureDomains) 2 -}}
  {{- fail "two-host functional acceptance requires scheduling.minimumFailureDomains=2" -}}
  {{- end -}}
  {{- $functionalPrerequisites := list "externalApiLoadBalancerReady" "cniNetworkPolicyEnforcementValidated" "offlineRegistryReady" "noBypassRoutingValidated" -}}
  {{- range $name := $functionalPrerequisites -}}
    {{- if not (index $.Values.sitePrerequisites $name) -}}
    {{- fail (printf "two-host functional acceptance prerequisite %s must be independently completed and acknowledged" $name) -}}
    {{- end -}}
  {{- end -}}
{{- else -}}
  {{- if lt (int .Values.scheduling.minimumFailureDomains) 3 -}}
  {{- fail "three-failure-domain acceptance and production require scheduling.minimumFailureDomains>=3" -}}
  {{- end -}}
  {{- range $name, $ready := .Values.sitePrerequisites -}}
    {{- if not $ready -}}
    {{- fail (printf "site prerequisite %s must be independently completed and acknowledged" $name) -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- if lt (int .Values.api.replicas) 3 -}}
{{- fail "api.replicas must be at least 3" -}}
{{- end -}}
{{- if lt (int .Values.integrationWorker.replicas) 3 -}}
{{- fail "integrationWorker.replicas must be at least 3" -}}
{{- end -}}
{{- if or (lt (len .Values.integrationWorker.sources) 1) (gt (len .Values.integrationWorker.sources) 2) -}}
{{- fail "integrationWorker.sources must include at least one supported source" -}}
{{- end -}}
{{- if and (not (has "hexdns" .Values.integrationWorker.sources)) (not (has "hexshield" .Values.integrationWorker.sources)) -}}
{{- fail "integrationWorker.sources must include hexdns or hexshield" -}}
{{- end -}}
{{- if ne (len .Values.integrationWorker.egressRules) (len .Values.integrationWorker.sources) -}}
{{- fail "integrationWorker.egressRules must contain exactly one CIDR/port rule for each enabled source" -}}
{{- end -}}
{{- $integrationEgressSources := dict -}}
{{- range $rule := .Values.integrationWorker.egressRules -}}
  {{- if not (has $rule.source $.Values.integrationWorker.sources) -}}
  {{- fail (printf "integrationWorker egress rule references disabled source %s" $rule.source) -}}
  {{- end -}}
  {{- if hasKey $integrationEgressSources $rule.source -}}
  {{- fail (printf "integrationWorker egress rule for source %s is duplicated" $rule.source) -}}
  {{- end -}}
  {{- if or (eq $rule.cidr "0.0.0.0/0") (eq $rule.cidr "::/0") -}}
  {{- fail (printf "integrationWorker egress rule for source %s must not use a default-route CIDR" $rule.source) -}}
  {{- end -}}
  {{- $_ := set $integrationEgressSources $rule.source (int $rule.port) -}}
{{- end -}}
{{- range $source := .Values.integrationWorker.sources -}}
  {{- if not (hasKey $integrationEgressSources $source) -}}
  {{- fail (printf "integrationWorker egress rule for enabled source %s is missing" $source) -}}
  {{- end -}}
{{- end -}}
{{- if and (has "hexdns" .Values.integrationWorker.sources) (not (regexMatch "^https://[^/?#@]+/[^?#]*$" .Values.integrationWorker.hexdns.snapshotUrl)) -}}
{{- fail "integrationWorker HexDNS snapshot URL must be HTTPS without credentials, a query string, or a fragment" -}}
{{- end -}}
{{- if and (has "hexdns" .Values.integrationWorker.sources) (ne (int .Values.integrationWorker.hexdns.schemaVersion) 1) -}}
{{- fail "integrationWorker HexDNS currently requires signed-data snapshot schemaVersion=1" -}}
{{- end -}}
{{- if and (has "hexshield" .Values.integrationWorker.sources) (not (regexMatch "^https://[^/?#@]+/[^?#]*$" .Values.integrationWorker.hexshield.snapshotUrl)) -}}
{{- fail "integrationWorker HexShield snapshot URL must be HTTPS without credentials, a query string, or a fragment" -}}
{{- end -}}
{{- range $source := .Values.integrationWorker.sources -}}
  {{- $sourceConfig := index $.Values.integrationWorker $source -}}
  {{- if or (ne (len $sourceConfig.algorithms) 1) (ne (first $sourceConfig.algorithms) "Ed25519") -}}
  {{- fail (printf "integrationWorker %s production algorithms must contain exactly Ed25519" $source) -}}
  {{- end -}}
  {{- $authority := regexFind "^https://[^/]+" $sourceConfig.snapshotUrl -}}
  {{- $explicitPort := regexFind ":[0-9]+$" $authority -}}
  {{- $effectivePort := 443 -}}
  {{- if $explicitPort -}}
    {{- $effectivePort = int (trimPrefix ":" $explicitPort) -}}
  {{- end -}}
  {{- $egressPort := int (index $integrationEgressSources $source) -}}
  {{- if ne $effectivePort $egressPort -}}
  {{- fail (printf "integrationWorker %s snapshot URL effective port %d must match its egress rule port %d" $source $effectivePort $egressPort) -}}
  {{- end -}}
{{- end -}}
{{- if and (has "hexshield" .Values.integrationWorker.sources) (ne (int .Values.integrationWorker.hexshield.schemaVersion) 2) -}}
{{- fail "integrationWorker HexShield requires full-envelope snapshot schemaVersion=2" -}}
{{- end -}}
{{- if and .Values.integrationWorker.hexshield.nextProjectionScopeSha256 (eq .Values.integrationWorker.hexshield.nextProjectionScopeSha256 .Values.integrationWorker.hexshield.projectionScopeSha256) -}}
{{- fail "integrationWorker HexShield current and next projection scope hashes must be distinct" -}}
{{- end -}}
{{- if and .Values.api.externalApplicationRuntime.requireHexShield (not (has "hexshield" .Values.integrationWorker.sources)) -}}
{{- fail "api external application runtime requires the hexshield integration source" -}}
{{- end -}}
{{- if and .Values.api.externalApplicationRuntime.requireHexDns (not (has "hexdns" .Values.integrationWorker.sources)) -}}
{{- fail "api external application runtime requires the hexdns integration source" -}}
{{- end -}}
{{- if and (has "hexdns" .Values.integrationWorker.sources) (lt (len .Values.integrationWorker.hexdns.signingKeyIds) 1) -}}
{{- fail "integrationWorker HexDNS signingKeyIds must list at least one released key" -}}
{{- end -}}
{{- if and (has "hexshield" .Values.integrationWorker.sources) (lt (len .Values.integrationWorker.hexshield.signingKeyIds) 1) -}}
{{- fail "integrationWorker HexShield signingKeyIds must list at least one released key" -}}
{{- end -}}
{{- if lt (int .Values.web.replicas) 2 -}}
{{- fail "web.replicas must be at least 2" -}}
{{- end -}}
{{- if .Values.supportAssistant.enabled -}}
  {{- if lt (int .Values.supportAssistant.replicas) 3 -}}
  {{- fail "supportAssistant.replicas must be at least 3" -}}
  {{- end -}}
  {{- if not (regexMatch "^[a-f0-9]{64}$" .Values.supportAssistant.knowledgeDigestSha256) -}}
  {{- fail "supportAssistant.knowledgeDigestSha256 must be the lowercase SHA-256 of the signed knowledge bundle" -}}
  {{- end -}}
  {{- if not (regexMatch "^[a-f0-9]{64}$" .Values.supportAssistant.modelDigestSha256) -}}
  {{- fail "supportAssistant.modelDigestSha256 must be the lowercase SHA-256 of the approved model artifact or deterministic fallback record" -}}
  {{- end -}}
  {{- if lt (len .Values.supportAssistant.ingressAllowedCidrs) 1 -}}
  {{- fail "supportAssistant.ingressAllowedCidrs must identify the VPN-only support access path" -}}
  {{- end -}}
{{- end -}}
{{- if ne (len .Values.tunnelBroker.gatewayIds) (len .Values.tunnelBroker.gatewayPools) -}}
{{- fail "tunnelBroker.gatewayIds and gatewayPools must have the same number of entries" -}}
{{- end -}}
{{- if ne (len .Values.tunnelBroker.gatewayIds) (len .Values.tunnelBroker.gatewayEndpoints) -}}
{{- fail "tunnelBroker.gatewayIds and gatewayEndpoints must have the same number of entries" -}}
{{- end -}}
{{- if ne (len .Values.tunnelBroker.gatewayIds) (len .Values.tunnelBroker.gatewayProtectedNetworks) -}}
{{- fail "tunnelBroker.gatewayIds and gatewayProtectedNetworks must have the same gateway keys" -}}
{{- end -}}
{{- if ne (len .Values.tunnelBroker.gatewayIds) (len .Values.tunnelBroker.gatewayProtectedDnsServers) -}}
{{- fail "tunnelBroker.gatewayIds and gatewayProtectedDnsServers must have the same gateway keys" -}}
{{- end -}}
{{- range $gatewayId := .Values.tunnelBroker.gatewayIds -}}
  {{- if not (hasKey $.Values.tunnelBroker.gatewayProtectedNetworks $gatewayId) -}}
  {{- fail (printf "tunnelBroker.gatewayProtectedNetworks is missing gateway %s" $gatewayId) -}}
  {{- end -}}
  {{- if not (hasKey $.Values.tunnelBroker.gatewayProtectedDnsServers $gatewayId) -}}
  {{- fail (printf "tunnelBroker.gatewayProtectedDnsServers is missing gateway %s" $gatewayId) -}}
  {{- end -}}
{{- end -}}
{{- if and .Values.tunnelBroker.enabled (lt (len .Values.tunnelBroker.gatewayIds) (int .Values.capacity.minimumGatewayNodes)) -}}
{{- fail "configured tunnel gateway IDs/pools are fewer than capacity.minimumGatewayNodes" -}}
{{- end -}}
{{- if and .Values.tunnelBroker.enabled (not .Values.tunnelBroker.trustMtlsProxyHeaders) -}}
{{- fail "tunnelBroker requires verified client-certificate forwarding from the web proxy" -}}
{{- end -}}
{{- if and .Values.tunnelBroker.enabled (eq .Values.tunnelBroker.publicFqdn .Values.public.fqdn) -}}
{{- fail "tunnelBroker.publicFqdn must be distinct from the administrator portal FQDN" -}}
{{- end -}}
{{- if and .Values.tunnelBroker.enabled (lt (len .Values.tunnelBroker.mtlsProxyCidrs) 1) -}}
{{- fail "tunnelBroker.mtlsProxyCidrs must identify the immediate web proxy pod network" -}}
{{- end -}}
{{- if and .Values.tunnelBroker.enabled (or (eq (int .Values.tunnelBroker.listenPort) 8080) (eq (int .Values.tunnelBroker.listenPort) 8443) (eq (int .Values.tunnelBroker.listenPort) 8446) (eq (int .Values.tunnelBroker.listenPort) 9443)) -}}
{{- fail "tunnelBroker.listenPort must be a dedicated web-container port distinct from health, access, administrator, and recovery listeners" -}}
{{- end -}}
{{- if and .Values.tunnelBroker.enabled (eq (int .Values.tunnelBroker.ingress.nodePort) (int .Values.controlIngress.nodePort)) -}}
{{- fail "tunnelBroker.ingress.nodePort must be distinct from controlIngress.nodePort" -}}
{{- end -}}
{{- if eq (int .Values.accessIngress.nodePort) (int .Values.controlIngress.nodePort) -}}
{{- fail "accessIngress.nodePort must be distinct from controlIngress.nodePort" -}}
{{- end -}}
{{- if and .Values.tunnelBroker.enabled (eq (int .Values.accessIngress.nodePort) (int .Values.tunnelBroker.ingress.nodePort)) -}}
{{- fail "accessIngress.nodePort must be distinct from tunnelBroker.ingress.nodePort" -}}
{{- end -}}
{{- if or (eq (int .Values.accessIngress.nodePort) (int .Values.dataPlane.gateway.nodePort)) (eq (int .Values.accessIngress.nodePort) (int .Values.dataPlane.gateway.natTraversalNodePort)) -}}
{{- fail "accessIngress.nodePort must be distinct from both gateway UDP NodePorts" -}}
{{- end -}}
{{- if and .Values.tunnelBroker.enabled (or (eq (int .Values.tunnelBroker.ingress.nodePort) (int .Values.dataPlane.gateway.nodePort)) (eq (int .Values.tunnelBroker.ingress.nodePort) (int .Values.dataPlane.gateway.natTraversalNodePort))) -}}
{{- fail "tunnelBroker.ingress.nodePort must be distinct from both gateway UDP NodePorts" -}}
{{- end -}}
{{- if and .Values.edgeProxyProtocol.enabled (has "0.0.0.0/0" .Values.networkPolicy.ingressAllowedCidrs) -}}
{{- fail "edgeProxyProtocol cannot trust all IPv4 sources; networkPolicy.ingressAllowedCidrs must list only commissioned load-balancer CIDRs" -}}
{{- end -}}
{{- if eq .Values.api.policySigningKeyId .Values.tunnelBroker.signingKeyId -}}
{{- fail "policy and tunnel assertion signing key IDs must be distinct" -}}
{{- end -}}
{{- if or (eq .Values.firewallPolicy.signingKeyId .Values.api.policySigningKeyId) (eq .Values.firewallPolicy.signingKeyId .Values.tunnelBroker.signingKeyId) -}}
{{- fail "application policy, tunnel assertion, and firewall policy signing key IDs must all be distinct" -}}
{{- end -}}
{{- if and (eq .Values.deploymentStage "production") (ne .Values.api.runtimeEnvironment "production") -}}
{{- fail "production deploymentStage requires api.runtimeEnvironment=production" -}}
{{- end -}}
{{- if and (eq .Values.api.runtimeEnvironment "production") (ne .Values.api.releaseArtifactSigning.format "v2") -}}
{{- fail "api.runtimeEnvironment=production requires api.releaseArtifactSigning.format=v2" -}}
{{- end -}}
{{- if and (eq .Values.api.runtimeEnvironment "production") .Values.tunnelBroker.enabled (ne .Values.tunnelBroker.assertionSigning.format "v2") -}}
{{- fail "api.runtimeEnvironment=production requires tunnelBroker.assertionSigning.format=v2" -}}
{{- end -}}
{{- if and (eq .Values.api.runtimeEnvironment "production") .Values.tunnelBroker.enabled (ne .Values.tunnelBroker.assertionSigning.acceptanceMode "ga") -}}
{{- fail "api.runtimeEnvironment=production requires tunnelBroker.assertionSigning.acceptanceMode=ga" -}}
{{- end -}}
{{- if and (eq .Values.tunnelBroker.assertionSigning.format "legacy") (ne .Values.tunnelBroker.assertionSigning.acceptanceMode "migration") -}}
{{- fail "legacy tunnel assertion signing is allowed only with migration acceptance mode" -}}
{{- end -}}
{{- if and (eq .Values.tunnelBroker.assertionSigning.format "v2") (not (has .Values.tunnelBroker.assertionSigning.mlDsa65KeyId .Values.tunnelBroker.assertionSigning.acceptedMlDsa65KeyIds)) -}}
{{- fail "tunnelBroker.assertionSigning.acceptedMlDsa65KeyIds must include the active mlDsa65KeyId" -}}
{{- end -}}
{{- $remainingCapacity := mul (sub (int .Values.capacity.minimumGatewayNodes) 1) (int .Values.capacity.sessionsPerGatewayNode) -}}
{{- if lt $remainingCapacity (int .Values.capacity.acceptanceConcurrentSessions) -}}
{{- fail "capacity is below the 300-session N+1 acceptance target after one gateway-node loss" -}}
{{- end -}}
{{- if gt (int .Values.capacity.maxConcurrentAuthorizationsPerGateway) (int .Values.capacity.sessionsPerGatewayNode) -}}
{{- fail "capacity.maxConcurrentAuthorizationsPerGateway must not exceed capacity.sessionsPerGatewayNode" -}}
{{- end -}}
{{- if .Values.dataPlane.kubernetesManaged -}}
  {{- if not .Values.dataPlane.allowExperimentalKubernetesManagedDataPlane -}}
  {{- fail "Kubernetes-managed host firewall/gateway DaemonSets require explicit experimental acknowledgement" -}}
  {{- end -}}
  {{- if not (and .Values.dataPlane.firewall.enabled .Values.dataPlane.gateway.enabled) -}}
  {{- fail "Kubernetes-managed data plane must enable both firewall and gateway; never run a gateway without its firewall gate" -}}
  {{- end -}}
{{- else -}}
  {{- if or .Values.dataPlane.firewall.enabled .Values.dataPlane.gateway.enabled -}}
  {{- fail "DaemonSet feature gates require dataPlane.kubernetesManaged=true" -}}
  {{- end -}}
  {{- if not .Values.dataPlane.nodeResidentSystemdFirewallInstalled -}}
  {{- fail "node-resident systemd firewall acknowledgement is required when Kubernetes-managed data plane is disabled" -}}
  {{- end -}}
{{- end -}}
{{- if eq .Values.deploymentStage "production" -}}
  {{- if not .Values.supportAssistant.enabled -}}
  {{- fail "production requires supportAssistant.enabled=true with commissioned model/knowledge evidence" -}}
  {{- end -}}
  {{- if eq .Values.supportAssistant.modelVersion "deterministic-no-model" -}}
  {{- fail "production support assistant requires the commissioned on-prem model; deterministic help is fallback only" -}}
  {{- end -}}
  {{- if .Values.dataPlane.kubernetesManaged -}}
  {{- fail "production requires the node-resident systemd firewall ordering; the cross-DaemonSet ordering is acceptance-only" -}}
  {{- end -}}
  {{- if or (eq .Values.acceptanceEvidenceId "PENDING_ACCEPTANCE") (lt (len .Values.acceptanceEvidenceId) 12) -}}
  {{- fail "production requires a commissioned acceptance-evidence identifier" -}}
  {{- end -}}
  {{- if not (regexMatch "^[a-f0-9]{64}$" .Values.acceptanceEvidenceManifestSha256) -}}
  {{- fail "production requires the lowercase SHA-256 of the verified acceptance evidence manifest" -}}
  {{- end -}}
  {{- if eq .Values.acceptanceEvidenceManifestSha256 "0000000000000000000000000000000000000000000000000000000000000000" -}}
  {{- fail "production requires a non-placeholder acceptance evidence manifest SHA-256" -}}
  {{- end -}}
{{- end -}}
{{- end -}}
