[CmdletBinding()]
param(
    [string]$HelmBin = 'helm',
    [string]$ChartPath = '.\deploy\kubernetes\charts\secure-transmission',
    [string]$ValuesPath = '.\deploy\kubernetes\validation\ci-values.yaml',
    [string]$ReleaseName = 'secure-transmission',
    [string]$Namespace = 'secure-transmission-control',
    [string]$KubeVersion = '1.36.3',
    [switch]$UseDockerHelm,
    [string]$HelmDockerImage = 'alpine/helm:4.2.3'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}

function Assert-Match {
    param([string]$Value, [string]$Pattern, [string]$Message)
    Assert-True ([regex]::IsMatch($Value, $Pattern, [System.Text.RegularExpressions.RegexOptions]::Multiline)) $Message
}

function Assert-NoMatch {
    param([string]$Value, [string]$Pattern, [string]$Message)
    Assert-True (-not [regex]::IsMatch($Value, $Pattern, [System.Text.RegularExpressions.RegexOptions]::Multiline)) $Message
}

function Get-RepoRelativePath {
    param([string]$Root, [string]$Path)
    $prefix = $Root.TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
    Assert-True ($Path.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) "$Path must be under $Root."
    return $Path.Substring($prefix.Length).Replace('\', '/')
}

function Get-RenderedDocument {
    param([string]$Rendered, [string]$Kind, [string]$Name)
    $documents = [regex]::Split($Rendered, '(?m)^---\s*$') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    $matches = @($documents | Where-Object {
        $_ -match "(?m)^kind:\s+$([regex]::Escape($Kind))\s*$" -and
        $_ -match "(?m)^\s{2}name:\s+$([regex]::Escape($Name))\s*$"
    })
    Assert-True ($matches.Count -eq 1) "Expected one $Kind/$Name; found $($matches.Count)."
    return [string]$matches[0]
}

$chart = (Resolve-Path -LiteralPath $ChartPath).Path
$values = (Resolve-Path -LiteralPath $ValuesPath).Path
$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..\..')).Path

if (-not $UseDockerHelm -and -not (Get-Command $HelmBin -ErrorAction SilentlyContinue)) {
    throw "Helm executable '$HelmBin' was not found; pass -UseDockerHelm for the cached, networkless Helm image."
}
if ($UseDockerHelm -and -not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw 'Docker executable was not found for -UseDockerHelm.'
}

$positiveOverrides = @(
    '--set', 'acceptance.twoHostFunctionalDemo=true',
    '--set', 'scheduling.minimumFailureDomains=2',
    '--set', 'acceptance.demoBootstrap.enabled=true',
    '--set-string', 'acceptance.demoBootstrap.clientRelease.existingClaim=st-windows-client-release',
    '--set', 'acceptance.demoBootstrap.deviceCertificateAuthority.enabled=true',
    '--set-string', 'acceptance.demoBootstrap.deviceCertificateAuthority.keyId=two-host-demo-device-ca-2026-01',
    '--set', 'acceptance.demoBootstrap.deviceCertificateAuthority.allowUnattestedDemoIssuance=true'
)

function Invoke-Render {
    param([string[]]$Overrides)

    if ($UseDockerHelm) {
        $relativeChart = Get-RepoRelativePath -Root $repoRoot -Path $chart
        $relativeValues = Get-RepoRelativePath -Root $repoRoot -Path $values
        $arguments = @(
            'run', '--rm', '--network=none',
            '--volume', "$($repoRoot):/work:ro",
            '--workdir', '/work',
            $HelmDockerImage,
            'template', $ReleaseName, $relativeChart,
            '--namespace', $Namespace,
            '--values', $relativeValues,
            '--kube-version', $KubeVersion
        ) + $Overrides
        $savedPreference = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        $output = & docker @arguments 2>&1
        $exitCode = $LASTEXITCODE
        $ErrorActionPreference = $savedPreference
    }
    else {
        $arguments = @(
            'template', $ReleaseName, $chart,
            '--namespace', $Namespace,
            '--values', $values,
            '--kube-version', $KubeVersion
        ) + $Overrides
        $savedPreference = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        $output = & $HelmBin @arguments 2>&1
        $exitCode = $LASTEXITCODE
        $ErrorActionPreference = $savedPreference
    }

    return [pscustomobject]@{
        ExitCode = $exitCode
        Output = [string]::Join("`n", @($output))
    }
}

function Assert-Rejected {
    param([string]$Name, [string[]]$Overrides, [string]$Needle)
    $result = Invoke-Render -Overrides $Overrides
    Assert-True ($result.ExitCode -ne 0) "$Name unexpectedly rendered."
    Assert-Match $result.Output ([regex]::Escape($Needle)) "$Name failed for an unexpected reason: $($result.Output)"
}

$positive = Invoke-Render -Overrides $positiveOverrides
Assert-True ($positive.ExitCode -eq 0) "Guarded two-host demo render failed: $($positive.Output)"

$api = Get-RenderedDocument -Rendered $positive.Output -Kind Deployment -Name secure-transmission-api
$demoEnvironment = [ordered]@{
    DEMO_BOOTSTRAP_ENABLED = 'true'
    DEMO_CLIENT_DOWNLOAD_ROOT = '/run/client-release'
    DEMO_LAN_CIDR = '192.0.2.0/24'
    DEMO_OIDC_REDIRECT_URIS = 'http://127.0.0.1:48731/callback'
    DEVICE_CERTIFICATE_CA_ENABLED = 'true'
    DEVICE_CERTIFICATE_CA_CERTIFICATE_FILE = '/run/secrets/demo-device-ca.crt'
    DEVICE_CERTIFICATE_CA_PRIVATE_KEY_FILE = '/run/secrets/demo-device-ca.key'
    DEVICE_CERTIFICATE_CA_KEY_ID = 'two-host-demo-device-ca-2026-01'
    DEVICE_CERTIFICATE_BOOTSTRAP_HMAC_SECRET_FILE = '/run/secrets/demo-device-bootstrap-hmac-secret'
    DEVICE_CERTIFICATE_BOOTSTRAP_MAX_LIFETIME_SECONDS = '3600'
    DEVICE_CERTIFICATE_CA_LEAF_VALIDITY_DAYS = '90'
    DEVICE_CERTIFICATE_CA_CRL_VALIDITY_HOURS = '24'
    DEVICE_CERTIFICATE_ATTESTATION_VERIFIER = 'disabled'
    DEVICE_CERTIFICATE_CA_ALLOW_UNATTESTED_DEMO_ISSUANCE = 'true'
}
foreach ($entry in $demoEnvironment.GetEnumerator()) {
    Assert-Match $api "(?ms)name:\s+$([regex]::Escape($entry.Key))\s*\n\s+value:\s+`"$([regex]::Escape($entry.Value))`"" "API lost demo setting $($entry.Key)."
}
Assert-Match $api '(?ms)name:\s+DEVICE_POSTURE_MAX_AGE_SECONDS\s*\n\s+value:\s+"900"' 'API lost the commissioned posture freshness ceiling.'
Assert-Match $api '(?ms)name:\s+DATABASE_SSL\s*\n\s+value:\s+"verify-full"' 'API database TLS is not verify-full.'
Assert-Match $api '(?ms)name:\s+DATABASE_SSL_SERVER_NAME\s*\n\s+value:\s+"postgres-ha\.internal\.example"' 'API lost the pinned PostgreSQL certificate identity.'
foreach ($path in @('demo-device-ca.crt', 'demo-device-ca.key', 'demo-device-bootstrap-hmac-secret')) {
    Assert-Match $api "(?m)^\s*path:\s+$([regex]::Escape($path))\s*$" "API Secret volume lost $path."
}
Assert-Match $api '(?ms)name:\s+client-release\s+mountPath:\s+/run/client-release\s+readOnly:\s+true' 'API lost the read-only client release mount.'
Assert-Match $api '(?ms)name:\s+client-release\s+persistentVolumeClaim:\s+claimName:\s+st-windows-client-release\s+readOnly:\s+true' 'API lost the commissioned client release PVC.'

$access = Get-RenderedDocument -Rendered $positive.Output -Kind Service -Name secure-transmission-access
Assert-Match $access '(?m)^\s*externalTrafficPolicy:\s+Local\s*$' 'Access Service lost source-preserving Local traffic policy.'
Assert-Match $access '(?m)^\s*targetPort:\s+access-https\s*$' 'Access Service does not target access-https.'
Assert-Match $access '(?m)^\s*nodePort:\s+32445\s*$' 'Access Service lost NodePort 32445.'
Assert-NoMatch $access 'targetPort:\s+(?:admin-https|broker-https)' 'Access Service crossed an administrator/broker socket boundary.'

$admin = Get-RenderedDocument -Rendered $positive.Output -Kind Service -Name secure-transmission-web
$broker = Get-RenderedDocument -Rendered $positive.Output -Kind Service -Name secure-transmission-broker
Assert-Match $admin '(?m)^\s*nodePort:\s+32443\s*$' 'Admin NodePort isolation was lost.'
Assert-Match $admin '(?m)^\s*targetPort:\s+admin-https\s*$' 'Admin target isolation was lost.'
Assert-Match $broker '(?m)^\s*nodePort:\s+32444\s*$' 'Broker NodePort isolation was lost.'
Assert-Match $broker '(?m)^\s*targetPort:\s+broker-https\s*$' 'Broker target isolation was lost.'

$policy = Get-RenderedDocument -Rendered $positive.Output -Kind NetworkPolicy -Name allow-web-ingress
Assert-Match $policy '(?ms)cidr:\s+10\.20\.60\.10/32.*port:\s+8443\s+protocol:\s+TCP' 'Access ingress is not restricted to the exact immediate load-balancer CIDR.'
Assert-NoMatch $policy 'cidr:\s+(?:0\.0\.0\.0/0|10\.20\.40\.0/24)' 'Access ingress trusts a broad or end-client CIDR instead of the immediate load balancer.'

$integrationWorker = Get-RenderedDocument -Rendered $positive.Output -Kind Deployment -Name secure-transmission-integration-worker
Assert-Match $integrationWorker '(?ms)name:\s+DATABASE_SSL\s*\n\s+value:\s+"verify-full"' 'Integration worker database TLS is not verify-full.'
Assert-Match $integrationWorker '(?ms)name:\s+DATABASE_SSL_SERVER_NAME\s*\n\s+value:\s+"postgres-ha\.internal\.example"' 'Integration worker lost the pinned PostgreSQL certificate identity.'

Assert-Rejected -Name 'production demo bootstrap' -Overrides @(
    '--set', 'deploymentStage=production',
    '--set', 'acceptance.twoHostFunctionalDemo=false',
    '--set', 'acceptance.demoBootstrap.enabled=true',
    '--set', 'acceptance.demoBootstrap.deviceCertificateAuthority.enabled=true',
    '--set-string', 'acceptance.demoBootstrap.deviceCertificateAuthority.keyId=production-must-reject',
    '--set', 'acceptance.demoBootstrap.deviceCertificateAuthority.allowUnattestedDemoIssuance=true'
) -Needle 'acceptance.demoBootstrap is allowed only when deploymentStage=acceptance'

Assert-Rejected -Name 'demo bootstrap without two-host lane' -Overrides @(
    '--set', 'acceptance.demoBootstrap.enabled=true',
    '--set', 'acceptance.demoBootstrap.deviceCertificateAuthority.enabled=true',
    '--set-string', 'acceptance.demoBootstrap.deviceCertificateAuthority.keyId=orphan-demo-ca',
    '--set', 'acceptance.demoBootstrap.deviceCertificateAuthority.allowUnattestedDemoIssuance=true'
) -Needle 'acceptance.demoBootstrap requires acceptance.twoHostFunctionalDemo=true'

Assert-Rejected -Name 'partial demo CA enablement' -Overrides @(
    '--set', 'acceptance.twoHostFunctionalDemo=true',
    '--set', 'scheduling.minimumFailureDomains=2',
    '--set', 'acceptance.demoBootstrap.enabled=true',
    '--set-string', 'acceptance.demoBootstrap.deviceCertificateAuthority.keyId=partial-demo-ca',
    '--set', 'acceptance.demoBootstrap.deviceCertificateAuthority.allowUnattestedDemoIssuance=true'
) -Needle 'acceptance.demoBootstrap requires its deviceCertificateAuthority.enabled=true'

Assert-Rejected -Name 'latent unattested device CA' -Overrides @(
    '--set', 'acceptance.demoBootstrap.enabled=false',
    '--set', 'acceptance.demoBootstrap.deviceCertificateAuthority.enabled=true',
    '--set-string', 'acceptance.demoBootstrap.deviceCertificateAuthority.keyId=latent-demo-ca',
    '--set', 'acceptance.demoBootstrap.deviceCertificateAuthority.allowUnattestedDemoIssuance=true'
) -Needle 'demo device CA and unattested issuance must remain disabled'

Assert-Rejected -Name 'demo bootstrap without client release PVC' -Overrides @(
    '--set', 'acceptance.twoHostFunctionalDemo=true',
    '--set', 'scheduling.minimumFailureDomains=2',
    '--set', 'acceptance.demoBootstrap.enabled=true',
    '--set', 'acceptance.demoBootstrap.deviceCertificateAuthority.enabled=true',
    '--set-string', 'acceptance.demoBootstrap.deviceCertificateAuthority.keyId=missing-client-release',
    '--set', 'acceptance.demoBootstrap.deviceCertificateAuthority.allowUnattestedDemoIssuance=true'
) -Needle 'acceptance.demoBootstrap requires a pre-created read-only client release PVC'

Assert-Rejected -Name 'access/admin NodePort collision' -Overrides @(
    '--set', 'accessIngress.nodePort=32443'
) -Needle 'accessIngress.nodePort must be distinct from controlIngress.nodePort'

Assert-Rejected -Name 'access/broker NodePort collision' -Overrides @(
    '--set', 'accessIngress.nodePort=32444'
) -Needle 'accessIngress.nodePort must be distinct from tunnelBroker.ingress.nodePort'

Assert-Rejected -Name 'PostgreSQL TLS verification downgrade' -Overrides @(
    '--set-string', 'database.sslMode=verify-ca'
) -Needle '/database/sslMode'

Assert-Rejected -Name 'ambiguous PostgreSQL TLS server name' -Overrides @(
    '--set-string', 'database.sslServerName=postgres..internal'
) -Needle '/database/sslServerName'

[pscustomobject]@{
    kind = 'secure-transmission.acceptance-demo-render.validated.v1'
    positive_two_host_demo = $true
    demo_identity_env = 14
    conditional_demo_secret_items = 3
    client_release_claim = 'st-windows-client-release'
    admin_node_port = 32443
    broker_node_port = 32444
    access_node_port = 32445
    negative_cases = 9
    helm_network = $(if ($UseDockerHelm) { 'none' } else { 'operator-provided' })
} | ConvertTo-Json -Compress
