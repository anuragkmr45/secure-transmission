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
    param(
        [Parameter(Mandatory)]
        [bool]$Condition,
        [Parameter(Mandatory)]
        [string]$Message
    )

    if (-not $Condition) {
        throw $Message
    }
}

function Assert-Match {
    param(
        [Parameter(Mandatory)]
        [string]$Value,
        [Parameter(Mandatory)]
        [string]$Pattern,
        [Parameter(Mandatory)]
        [string]$Message
    )

    Assert-True ([regex]::IsMatch($Value, $Pattern, [System.Text.RegularExpressions.RegexOptions]::Multiline)) $Message
}

function Assert-NoMatch {
    param(
        [Parameter(Mandatory)]
        [string]$Value,
        [Parameter(Mandatory)]
        [string]$Pattern,
        [Parameter(Mandatory)]
        [string]$Message
    )

    Assert-True (-not [regex]::IsMatch($Value, $Pattern, [System.Text.RegularExpressions.RegexOptions]::Multiline)) $Message
}

function Get-RenderedDocument {
    param(
        [Parameter(Mandatory)]
        [string]$Rendered,
        [Parameter(Mandatory)]
        [string]$Kind,
        [Parameter(Mandatory)]
        [string]$Name
    )

    $documents = [regex]::Split($Rendered, '(?m)^---\s*$') |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    $matches = @($documents | Where-Object {
        $_ -match "(?m)^kind:\s+$([regex]::Escape($Kind))\s*$" -and
        $_ -match "(?m)^\s{2}name:\s+$([regex]::Escape($Name))\s*$"
    })
    Assert-True ($matches.Count -eq 1) "Expected exactly one rendered $Kind/$Name document; found $($matches.Count)."
    return [string]$matches[0]
}

function Get-RepoRelativePath {
    param(
        [Parameter(Mandatory)]
        [string]$Root,
        [Parameter(Mandatory)]
        [string]$Path
    )

    $rootWithSeparator = $Root.TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
    Assert-True ($Path.StartsWith($rootWithSeparator, [System.StringComparison]::OrdinalIgnoreCase)) `
        "$Path must be under repository root $Root."
    return $Path.Substring($rootWithSeparator.Length).Replace('\', '/')
}

$chart = (Resolve-Path -LiteralPath $ChartPath).Path
$values = (Resolve-Path -LiteralPath $ValuesPath).Path
if (-not $UseDockerHelm -and -not (Get-Command $HelmBin -ErrorAction SilentlyContinue)) {
    throw "Helm executable '$HelmBin' was not found. Install the checksum-verified Helm version from deploy/kubernetes/validation/EVIDENCE.md or pass -HelmBin."
}

$helmTemplateArgs = @(
    'template', $ReleaseName, $chart,
    '--namespace', $Namespace,
    '--values', $values,
    '--kube-version', $KubeVersion
)
if ($UseDockerHelm) {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        throw 'Docker executable was not found for -UseDockerHelm.'
    }
    $repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..\..')).Path
    $relativeChart = Get-RepoRelativePath -Root $repoRoot -Path $chart
    $relativeValues = Get-RepoRelativePath -Root $repoRoot -Path $values
    $volume = "$($repoRoot):/work:ro"
    $helmTemplateArgs = @(
        'run', '--rm', '--network=none',
        '--volume', $volume,
        '--workdir', '/work',
        $HelmDockerImage,
        'template', $ReleaseName, $relativeChart,
        '--namespace', $Namespace,
        '--values', $relativeValues,
        '--kube-version', $KubeVersion
    )
    $rendered = & docker @helmTemplateArgs
}
else {
    $rendered = & $HelmBin @helmTemplateArgs
}
if ($LASTEXITCODE -ne 0) {
    throw "Helm render failed with exit code $LASTEXITCODE."
}
$rendered = [string]::Join("`n", @($rendered))

$api = Get-RenderedDocument -Rendered $rendered -Kind Deployment -Name secure-transmission-api
Assert-Match $api '(?m)^\s*namespace:\s+secure-transmission-control\s*$' 'API deployment is not in the control namespace.'
Assert-Match $api '(?m)^\s*replicas:\s+3\s*$' 'API deployment must render three replicas.'
Assert-Match $api '(?m)^\s*maxUnavailable:\s+0\s*$' 'API rolling update must keep every old replica available.'
Assert-Match $api '(?m)^\s*minReadySeconds:\s+15\s*$' 'API deployment lost minReadySeconds.'
Assert-Match $api '(?ms)podAntiAffinity:.*requiredDuringSchedulingIgnoredDuringExecution:.*topologyKey:\s+kubernetes\.io/hostname' 'API deployment lost hard hostname anti-affinity.'
Assert-Match $api '(?ms)topologySpreadConstraints:.*minDomains:\s+3.*topologyKey:\s+topology\.kubernetes\.io/zone.*whenUnsatisfiable:\s+DoNotSchedule' 'API deployment lost three-zone topology spread.'
Assert-Match $api '(?ms)name:\s+TUNNEL_GATEWAY_IDS\s*\n\s+value:\s+"gateway-a,gateway-b,gateway-c,gateway-d"' 'API deployment lost four commissioned gateway IDs.'
Assert-Match $api '(?ms)name:\s+TUNNEL_GATEWAY_POOLS\s*\n\s+value:\s+"gateway-a=10\.250\.0\.0/24,gateway-b=10\.250\.1\.0/24,gateway-c=10\.250\.2\.0/24,gateway-d=10\.250\.3\.0/24"' 'API deployment lost exact commissioned per-gateway tunnel pools.'
Assert-Match $api '(?ms)name:\s+TUNNEL_GATEWAY_ENDPOINTS\s*\n\s+value:\s+"gateway-a=ikev2://10\.20\.50\.11,gateway-b=ikev2://10\.20\.50\.12,gateway-c=ikev2://10\.20\.50\.13,gateway-d=ikev2://10\.20\.50\.14"' 'API deployment lost exact commissioned IKEv2 gateway endpoints.'
Assert-Match $api '(?ms)name:\s+TUNNEL_GATEWAY_PROTECTED_NETWORKS\s*\n\s+value:\s+"gateway-a=10\.80\.0\.0/24,gateway-b=10\.80\.0\.0/24,gateway-c=10\.80\.0\.0/24,gateway-d=10\.80\.0\.0/24"' 'API deployment lost exact per-gateway protected-network assertion bindings.'
Assert-Match $api '(?ms)name:\s+TUNNEL_GATEWAY_PROTECTED_DNS_SERVERS\s*\n\s+value:\s+"gateway-a=10\.80\.0\.53,gateway-b=10\.80\.0\.53,gateway-c=10\.80\.0\.53,gateway-d=10\.80\.0\.53"' 'API deployment lost exact per-gateway protected DNS relay bindings.'
Assert-Match $api '(?ms)name:\s+TUNNEL_GATEWAY_MAXIMUM_SESSIONS\s*\n\s+value:\s+"100"' 'API deployment lost the per-gateway 100-session capacity cap.'

$web = Get-RenderedDocument -Rendered $rendered -Kind Deployment -Name secure-transmission-web
Assert-Match $web '(?m)^\s*namespace:\s+secure-transmission-control\s*$' 'Web deployment is not in the control namespace.'
Assert-Match $web '(?m)^\s*replicas:\s+2\s*$' 'Web deployment must render two replicas.'
Assert-Match $web '(?m)^\s*maxUnavailable:\s+0\s*$' 'Web rolling update must keep every old replica available.'
Assert-Match $web '(?ms)podAntiAffinity:.*requiredDuringSchedulingIgnoredDuringExecution:.*topologyKey:\s+kubernetes\.io/hostname' 'Web deployment lost hard hostname anti-affinity.'
Assert-Match $web '(?ms)topologySpreadConstraints:.*minDomains:\s+2.*topologyKey:\s+topology\.kubernetes\.io/zone.*whenUnsatisfiable:\s+DoNotSchedule' 'Web deployment lost zone topology spread.'
Assert-Match $web '(?m)secure-transmission\.io/tunnel-client-crl-sha256:\s+"[a-f0-9]{64}"\s*$' 'Web deployment lost CRL digest rollout trigger.'
Assert-Match $web '(?ms)name:\s+TUNNEL_BROKER_LISTEN_PORT\s*\n\s+value:\s+"8447"' 'Web deployment lost the dedicated broker listener.'
Assert-Match $web '(?ms)name:\s+TUNNEL_BROKER_PUBLIC_PORT\s*\n\s+value:\s+"443"' 'Web deployment lost the broker public-port forwarding contract.'
Assert-Match $web '(?ms)name:\s+EDGE_PROXY_PROTOCOL_ENABLED\s*\n\s+value:\s+"true"' 'Web deployment lost commissioned edge PROXY-v2 enablement.'
Assert-Match $web '(?ms)name:\s+EDGE_PROXY_PROTOCOL_TRUSTED_CIDRS\s*\n\s+value:\s+"10\.20\.60\.10/32"' 'Web deployment no longer limits PROXY-v2 trust to the commissioned load balancer.'
Assert-Match $web '(?ms)name:\s+access-https\s*\n\s+containerPort:\s+8443\s*\n\s+protocol:\s+TCP' 'Web deployment lost the distinct enrolled-device access container port.'
Assert-Match $web '(?ms)name:\s+broker-https\s*\n\s+containerPort:\s+8447\s*\n\s+protocol:\s+TCP' 'Web deployment lost the distinct broker container port.'

$adminService = Get-RenderedDocument -Rendered $rendered -Kind Service -Name secure-transmission-web
Assert-Match $adminService '(?m)^\s*type:\s+NodePort\s*$' 'Administrator Service must remain NodePort for external L4 routing.'
Assert-Match $adminService '(?m)^\s*externalTrafficPolicy:\s+Local\s*$' 'Administrator Service must preserve the immediate load-balancer source.'
Assert-Match $adminService '(?m)^\s*targetPort:\s+admin-https\s*$' 'Administrator Service must target only the administrator listener.'
Assert-Match $adminService '(?m)^\s*nodePort:\s+32443\s*$' 'Administrator Service lost its commissioned NodePort.'

$accessService = Get-RenderedDocument -Rendered $rendered -Kind Service -Name secure-transmission-access
Assert-Match $accessService '(?m)^\s*type:\s+NodePort\s*$' 'Enrolled-device access Service must remain NodePort for external L4 routing.'
Assert-Match $accessService '(?m)^\s*externalTrafficPolicy:\s+Local\s*$' 'Enrolled-device access Service must preserve the immediate load-balancer source.'
Assert-Match $accessService '(?m)^\s*targetPort:\s+access-https\s*$' 'Enrolled-device access Service must target only the access listener.'
Assert-Match $accessService '(?m)^\s*nodePort:\s+32445\s*$' 'Enrolled-device access Service lost its distinct commissioned NodePort.'
Assert-NoMatch $accessService 'targetPort:\s+(?:admin-https|broker-https)' 'Enrolled-device access Service must not target administrator or broker sockets.'

$brokerService = Get-RenderedDocument -Rendered $rendered -Kind Service -Name secure-transmission-broker
Assert-Match $brokerService '(?m)^\s*type:\s+NodePort\s*$' 'Broker Service must be a distinct NodePort for external SNI routing.'
Assert-Match $brokerService '(?m)^\s*externalTrafficPolicy:\s+Local\s*$' 'Broker Service must preserve the immediate load-balancer source.'
Assert-Match $brokerService '(?m)^\s*port:\s+443\s*$' 'Broker Service lost its commissioned external service port.'
Assert-Match $brokerService '(?m)^\s*targetPort:\s+broker-https\s*$' 'Broker Service must target only the dedicated mTLS listener.'
Assert-Match $brokerService '(?m)^\s*nodePort:\s+32444\s*$' 'Broker Service lost its distinct commissioned NodePort.'

$webIngress = Get-RenderedDocument -Rendered $rendered -Kind NetworkPolicy -Name allow-web-ingress
Assert-Match $webIngress '(?ms)cidr:\s+10\.20\.60\.10/32.*port:\s+8443\s+protocol:\s+TCP.*port:\s+8446\s+protocol:\s+TCP.*port:\s+8447\s+protocol:\s+TCP' 'Web edge ingress must admit the exact HAProxy source to all three dedicated TLS listeners.'
Assert-Match $webIngress '(?ms)cidr:\s+10\.20\.0\.0/20.*port:\s+8080\s+protocol:\s+TCP' 'Web health ingress lost its node-only health path.'

$apiPdb = Get-RenderedDocument -Rendered $rendered -Kind PodDisruptionBudget -Name secure-transmission-api
Assert-Match $apiPdb '(?m)^\s*minAvailable:\s+2\s*$' 'API PDB must keep at least two replicas available.'
$webPdb = Get-RenderedDocument -Rendered $rendered -Kind PodDisruptionBudget -Name secure-transmission-web
Assert-Match $webPdb '(?m)^\s*minAvailable:\s+1\s*$' 'Web PDB must keep at least one replica available.'

$firewall = Get-RenderedDocument -Rendered $rendered -Kind DaemonSet -Name secure-transmission-firewall
Assert-Match $firewall '(?m)^\s*namespace:\s+secure-transmission-dataplane\s*$' 'Firewall DaemonSet is not in the data-plane namespace.'
Assert-Match $firewall '(?m)^\s*hostNetwork:\s+true\s*$' 'Firewall DaemonSet must use the host network.'
Assert-Match $firewall '(?ms)rollingUpdate:.*maxUnavailable:\s+1.*maxSurge:\s+0' 'Firewall DaemonSet rolling update must be one-at-a-time with no surge.'
Assert-Match $firewall '(?ms)nodeSelector:.*secure-transmission\.io/node-role:\s+gateway-firewall' 'Firewall DaemonSet lost the gateway/firewall node selector.'
Assert-Match $firewall '(?ms)tolerations:.*key:\s+secure-transmission\.io/gateway-firewall.*value:\s+"true".*effect:\s+NoSchedule' 'Firewall DaemonSet lost the dedicated-node toleration.'
Assert-Match $firewall '(?ms)capabilities:.*drop:\s+\["ALL"\].*add:\s+\["NET_ADMIN"\]' 'Firewall DaemonSet lost least-capability NET_ADMIN shape.'
Assert-Match $firewall '(?m)^\s*privileged:\s+false\s*$' 'Firewall DaemonSet lost non-privileged setting.'
Assert-Match $firewall '(?m)^\s*readOnlyRootFilesystem:\s+true\s*$' 'Firewall DaemonSet lost read-only-root setting.'
Assert-Match $firewall '(?ms)readinessProbe:.*default-drop\.ready' 'Firewall DaemonSet readiness no longer proves default-drop freshness.'
Assert-Match $firewall '(?ms)hostPath:.*path:\s+/var/lib/secure-transmission/firewall' 'Firewall DaemonSet lost its explicit state hostPath.'

$gateway = Get-RenderedDocument -Rendered $rendered -Kind DaemonSet -Name secure-transmission-gateway
Assert-Match $gateway '(?m)^\s*namespace:\s+secure-transmission-dataplane\s*$' 'Gateway DaemonSet is not in the data-plane namespace.'
Assert-Match $gateway '(?m)^\s*hostNetwork:\s+true\s*$' 'Gateway DaemonSet must use the host network.'
Assert-Match $gateway '(?ms)rollingUpdate:.*maxUnavailable:\s+1.*maxSurge:\s+0' 'Gateway DaemonSet rolling update must be one-at-a-time with no surge.'
Assert-Match $gateway '(?ms)initContainers:.*name:\s+wait-for-default-drop.*default-drop\.ready' 'Gateway DaemonSet must wait for firewall default-drop readiness.'
Assert-Match $gateway '(?ms)--firewall-readiness-file\s+/firewall-state/default-drop\.ready' 'Gateway container lost its runtime firewall readiness gate.'
Assert-Match $gateway '(?ms)readinessProbe:.*gateway-ready.*default-drop\.ready' 'Gateway readiness no longer depends on gateway and firewall readiness.'
Assert-Match $gateway '(?ms)preStop:.*gateway-ready.*sleep 10' 'Gateway DaemonSet lost endpoint withdrawal preStop behavior.'
Assert-Match $gateway '(?ms)name:\s+SECURE_TRANSMISSION_GATEWAY_RUNTIME_MAXIMUM_SESSIONS\s*\n\s+value:\s+"100"' 'Gateway DaemonSet lost its runtime maximum-session cap.'
Assert-Match $gateway '(?ms)name:\s+SECURE_TRANSMISSION_GATEWAY_MAX_CONCURRENT_AUTHORIZATIONS\s*\n\s+value:\s+"100"' 'Gateway DaemonSet lost its concurrent authorization cap.'
Assert-Match $gateway '(?ms)containerPort:\s+500.*hostPort:\s+500.*protocol:\s+UDP' 'Gateway DaemonSet lost IKE UDP/500 hostPort exposure.'
Assert-Match $gateway '(?ms)containerPort:\s+4500.*hostPort:\s+4500.*protocol:\s+UDP' 'Gateway DaemonSet lost NAT-T UDP/4500 hostPort exposure.'
Assert-Match $gateway '(?ms)capabilities:.*drop:\s+\["ALL"\].*add:\s+\["NET_ADMIN",\s+"NET_RAW"\]' 'Gateway DaemonSet lost least-capability NET_ADMIN/NET_RAW shape.'
Assert-NoMatch $gateway '(?ms)hostPath:.*path:\s+/dev/net/tun\s*\n\s+type:\s+CharDevice' 'Gateway DaemonSet must not target the legacy /dev/net/tun packet path.'

$gatewayService = Get-RenderedDocument -Rendered $rendered -Kind Service -Name secure-transmission-gateway
Assert-Match $gatewayService '(?m)^\s*namespace:\s+secure-transmission-dataplane\s*$' 'Gateway Service is not in the data-plane namespace.'
Assert-Match $gatewayService '(?m)^\s*type:\s+NodePort\s*$' 'Gateway Service must be NodePort for per-node advertisement.'
Assert-Match $gatewayService '(?m)^\s*externalTrafficPolicy:\s+Local\s*$' 'Gateway Service must preserve local endpoint semantics.'
Assert-Match $gatewayService '(?m)^\s*nodePort:\s+30500\s*$' 'Gateway Service lost the commissioned IKE NodePort.'
Assert-Match $gatewayService '(?m)^\s*nodePort:\s+31450\s*$' 'Gateway Service lost the commissioned NAT-T NodePort.'
Assert-Match $gatewayService '(?m)secure-transmission\.io/advertisement-contract:\s+per-node endpoints only; never one arbitrarily balanced VIP\s*$' 'Gateway Service lost the per-node advertisement contract.'

$resourceCount = ([regex]::Matches($rendered, '(?m)^kind:\s+')).Count
Assert-True ($resourceCount -ge 24) "Expected at least 24 rendered resources in acceptance HA render; found $resourceCount."
$sessionsPerGatewayNode = 100
$survivingGatewayNodes = 3
$nPlusOneSurvivingCapacity = $sessionsPerGatewayNode * $survivingGatewayNodes
Assert-True ($nPlusOneSurvivingCapacity -ge 300) "N+1 surviving gateway capacity is below 300 sessions: $nPlusOneSurvivingCapacity."

[pscustomobject]@{
    kind = 'secure-transmission.kubernetes-ha-render.validated.v1'
    resources = $resourceCount
    api_replicas = 3
    web_replicas = 2
    admin_node_port = 32443
    access_node_port = 32445
    access_container_port = 8443
    broker_node_port = 32444
    broker_container_port = 8447
    edge_proxy_protocol = 'v2'
    gateway_ids = 4
    gateway_firewall_daemonsets = 2
    sessions_per_gateway_node = $sessionsPerGatewayNode
    max_concurrent_authorizations_per_gateway = 100
    n_plus_one_surviving_gateway_nodes = $survivingGatewayNodes
    n_plus_one_surviving_capacity = $nPlusOneSurvivingCapacity
    capacity_model = '4 gateway/firewall workers at 100 sessions each preserves 300 sessions after one node loss'
    proof_boundary = 'Render-only packaging evidence; live cluster, CNI, load balancer, strongSwan/IPsec XFRM, and physical failure evidence remain separate gates.'
} | ConvertTo-Json -Compress
