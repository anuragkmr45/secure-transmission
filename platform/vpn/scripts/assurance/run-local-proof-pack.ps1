[CmdletBinding()]
param(
    [string]$OutputDirectory,
    [switch]$RefreshDemoAcceptance,
    [string]$LanAddress,
    [switch]$UseDockerHelm,
    [switch]$SkipHaRender,
    [switch]$SkipApiImageRefresh,
    [switch]$IncludeTunnelLoginProof,
    [switch]$RequirePromptFreeDemoRoot,
    [string]$DeviceId,
    [string]$DeviceExternalId,
    [string]$IdentityId,
    [string]$LoginUsername,
    [string]$LoginPasswordFile,
    [string]$LoginMfaCode,
    [string]$LoginTotpSecretFile,
    [int]$GatewayRevocationSessions = 300,
    [int]$RevokeToFirewallSessions = 300
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)

if (-not $OutputDirectory) {
    $timestamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
    $OutputDirectory = Join-Path $root "deploy\runtime\tunnel\evidence\local-proof-pack-$timestamp"
}
New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$OutputDirectory = (Resolve-Path -LiteralPath $OutputDirectory).Path

$trustedPowerShell = [IO.Path]::GetFullPath(
    [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
)
$steps = [System.Collections.Generic.List[object]]::new()

function Resolve-RegularNonSymlinkFile {
    param(
        [Parameter(Mandatory)]
        [string]$Path,
        [Parameter(Mandatory)]
        [string]$Description
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Description was not found: $Path"
    }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.PSIsContainer -or (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq [IO.FileAttributes]::ReparsePoint)) {
        throw "$Description must identify a regular, non-symlink file: $Path"
    }
    return $item.FullName
}

if ($GatewayRevocationSessions -lt 1 -or $GatewayRevocationSessions -gt 1000) {
    throw 'GatewayRevocationSessions must be between 1 and 1000.'
}
if ($RevokeToFirewallSessions -lt 1 -or $RevokeToFirewallSessions -gt 2000) {
    throw 'RevokeToFirewallSessions must be between 1 and 2000.'
}
$tunnelLoginInputSupplied = [bool]($DeviceId -or $DeviceExternalId -or $IdentityId -or $LoginUsername -or $LoginPasswordFile -or $LoginMfaCode -or $LoginTotpSecretFile)
if ($tunnelLoginInputSupplied -and -not $IncludeTunnelLoginProof) {
    throw 'Tunnel-login inputs require -IncludeTunnelLoginProof.'
}
if ($RequirePromptFreeDemoRoot -and -not $RefreshDemoAcceptance) {
    throw '-RequirePromptFreeDemoRoot requires -RefreshDemoAcceptance.'
}
if ($IncludeTunnelLoginProof) {
    if (-not $RefreshDemoAcceptance) { throw '-IncludeTunnelLoginProof requires -RefreshDemoAcceptance.' }
    if (-not ($DeviceId -or $DeviceExternalId)) { throw '-IncludeTunnelLoginProof requires -DeviceId or -DeviceExternalId.' }
    if (-not $IdentityId) { throw '-IncludeTunnelLoginProof requires -IdentityId.' }
    if (-not $LoginUsername) { throw '-IncludeTunnelLoginProof requires -LoginUsername.' }
    if (-not $LoginPasswordFile) { throw '-IncludeTunnelLoginProof requires -LoginPasswordFile.' }
    $LoginPasswordFile = Resolve-RegularNonSymlinkFile -Path $LoginPasswordFile -Description 'Login password file'
    $loginMfaInputCount = 0
    if ($LoginMfaCode) { $loginMfaInputCount++ }
    if ($LoginTotpSecretFile) { $loginMfaInputCount++ }
    if ($loginMfaInputCount -ne 1) { throw '-IncludeTunnelLoginProof requires exactly one of -LoginMfaCode or -LoginTotpSecretFile.' }
    if ($LoginMfaCode -and $LoginMfaCode -notmatch '^\d{6}$') { throw '-IncludeTunnelLoginProof requires a six-digit -LoginMfaCode.' }
    if ($LoginTotpSecretFile) {
        $LoginTotpSecretFile = Resolve-RegularNonSymlinkFile -Path $LoginTotpSecretFile -Description 'Login TOTP secret file'
    }
}

function ConvertTo-CommandLineArgument {
    param(
        [Parameter(Mandatory)]
        [string]$Value
    )

    if ($Value -notmatch '[\s"]') {
        return $Value
    }
    return '"' + ($Value -replace '"', '\"') + '"'
}

function Invoke-ProofStep {
    param(
        [Parameter(Mandatory)]
        [string]$Name,
        [Parameter(Mandatory)]
        [string]$FilePath,
        [Parameter(Mandatory)]
        [string[]]$Arguments,
        [hashtable]$Environment = @{}
    )

    $safeName = $Name -replace '[^A-Za-z0-9._-]', '-'
    $logPath = Join-Path $OutputDirectory "$safeName.log"
    Write-Host "Running $Name..."
    $startedAt = (Get-Date).ToUniversalTime().ToString('o')
    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = New-Object System.Diagnostics.ProcessStartInfo
    $process.StartInfo.FileName = $FilePath
    $process.StartInfo.Arguments = (($Arguments | ForEach-Object { ConvertTo-CommandLineArgument -Value ([string]$_) }) -join ' ')
    $process.StartInfo.WorkingDirectory = $root
    $process.StartInfo.UseShellExecute = $false
    $process.StartInfo.RedirectStandardOutput = $true
    $process.StartInfo.RedirectStandardError = $true
    $process.StartInfo.CreateNoWindow = $true
    foreach ($key in $Environment.Keys) {
        $process.StartInfo.Environment[$key] = [string]$Environment[$key]
    }
    [void]$process.Start()
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    $process.WaitForExit()
    $stdout = [string]$stdoutTask.Result
    $stderr = [string]$stderrTask.Result
    $endedAt = (Get-Date).ToUniversalTime().ToString('o')

    $output = @()
    if ($stdout) { $output += @($stdout -split "`r?`n" | Where-Object { $_ -ne '' }) }
    if ($stderr) {
        $output += '--- stderr ---'
        $output += @($stderr -split "`r?`n" | Where-Object { $_ -ne '' })
    }
    [System.IO.File]::WriteAllLines($logPath, [string[]]$output, (New-Object System.Text.UTF8Encoding($false)))

    $jsonRecord = $null
    $stdoutLines = @()
    if ($stdout) { $stdoutLines = @($stdout -split "`r?`n" | Where-Object { $_ -ne '' }) }
    $jsonLine = @($stdoutLines | Where-Object { $_ -match '^\s*\{' } | Select-Object -Last 1)
    if ($jsonLine.Count -gt 0) {
        try {
            $jsonRecord = $jsonLine[-1] | ConvertFrom-Json
        }
        catch {
            $jsonRecord = $null
        }
    }

    $record = [pscustomobject]@{
        name = $Name
        started_at_utc = $startedAt
        ended_at_utc = $endedAt
        exit_code = $process.ExitCode
        log = $logPath
        parsed_json = $jsonRecord
    }
    $steps.Add($record)
    if ($process.ExitCode -ne 0) {
        throw "Step '$Name' failed with exit code $($process.ExitCode). Evidence retained at $logPath"
    }
    return $jsonRecord
    }

function Get-OptionalProperty {
    param(
        [AllowNull()]
        [object]$Object,
        [Parameter(Mandatory)]
        [string]$Name,
        [object]$Default = $null
    )

    if ($null -eq $Object) {
        return $Default
    }
    $property = $Object.PSObject.Properties[$Name]
    if ($null -eq $property) {
        return $Default
    }
    return $property.Value
}

function New-ExternalAccessProofInputs {
    $contractPath = Join-Path $OutputDirectory 'external-access-commissioning.proof.json'
    $siteValuesPath = Join-Path $OutputDirectory 'external-access-site-values.proof.yaml'
    $adminSourceCidr = '10.20.10.0/24'
    $contract = Get-Content -Raw -LiteralPath (Join-Path $root 'deploy\kubernetes\external-access\external-access-commissioning.example.json') | ConvertFrom-Json

    $contract.site = 'proof-pack-onprem-site'
    $contract.apiLoadBalancer.fqdn = 'api.proof-pack.example.test'
    $contract.apiLoadBalancer.controlPlaneBackends[0].address = '192.0.2.11'
    $contract.apiLoadBalancer.controlPlaneBackends[1].address = '192.0.2.12'
    $contract.apiLoadBalancer.controlPlaneBackends[2].address = '192.0.2.13'
    $contract.portalBrokerLoadBalancer.allowedSourceCidrs = @($adminSourceCidr)
    $contract.gatewayAdvertisement.endpoints[0].address = '198.51.100.21'
    $contract.gatewayAdvertisement.endpoints[1].address = '198.51.100.22'
    $contract.gatewayAdvertisement.endpoints[2].address = '198.51.100.23'
    $contract.gatewayAdvertisement.endpoints[3].address = '198.51.100.24'

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($contractPath, (($contract | ConvertTo-Json -Depth 32) + "`n"), $utf8NoBom)
    $siteValues = @(
        'public:'
        '  adminPortalAllowedCidrs:'
        "    - $adminSourceCidr"
        ''
    ) -join "`n"
    [System.IO.File]::WriteAllText($siteValuesPath, $siteValues, $utf8NoBom)

    [pscustomobject]@{
        contract_path = $contractPath
        site_values_path = $siteValuesPath
        admin_source_cidr = $adminSourceCidr
    }
}

function New-ProductionPromotionSitePreflightInputs {
    param(
        [Parameter(Mandatory)]
        [string]$ManifestPath,
        [Parameter(Mandatory)]
        [string]$ExternalAccessContractPath
    )

    $siteValuesPath = Join-Path $OutputDirectory 'production-promotion-site-values.proof.yaml'
    $siteWorkbookPath = Join-Path $OutputDirectory 'production-site-workbook.proof.yaml'
    $dossierPath = Join-Path $OutputDirectory 'production-acceptance-dossier.proof.json'
    $offlineLockPath = Join-Path $OutputDirectory 'production-artifacts.lock.proof.tsv'
    $promotionManifestPath = Join-Path $OutputDirectory 'production-promotion-manifest.proof.json'
    $acceptanceEvidenceId = 'ACCEPTANCE-PROOF-PACK-2026-07-24'
    $adminSourceCidr = '10.20.10.0/24'
    $hexA = ('a' * 64) -join ''
    $hexB = ('b' * 64) -join ''
    $hexC = ('c' * 64) -join ''
    $hexD = ('d' * 64) -join ''
    $hex1 = ('1' * 64) -join ''
    $hex2 = ('2' * 64) -join ''
    $hex3 = ('3' * 64) -join ''
    $hex4 = ('4' * 64) -join ''
    $imageDigests = @{
        api = "sha256:$hex1"
        web = "sha256:$hex2"
        firewall = "sha256:$hex3"
        gateway = "sha256:$hex4"
    }
    $imageReferences = @{
        api = "registry.internal.example/secure-transmission/api@$($imageDigests.api)"
        web = "registry.internal.example/secure-transmission/web@$($imageDigests.web)"
        firewall = "registry.internal.example/secure-transmission/firewall@$($imageDigests.firewall)"
        gateway = "registry.internal.example/secure-transmission/gateway@$($imageDigests.gateway)"
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)

    $promotionManifestSource = Get-Content -Raw -LiteralPath $ManifestPath
    if ($promotionManifestSource.Length -gt 0 -and [int][char]$promotionManifestSource[0] -eq 0xfeff) {
        $promotionManifestSource = $promotionManifestSource.Substring(1)
    }
    $promotionManifestSource = $promotionManifestSource `
        -replace 'CHANGE_ME[A-Z0-9_]*', 'ACCEPTED_PROOF_VALUE' `
        -replace 'PENDING_ACCEPTANCE', 'ACCEPTED_PROOF_VALUE' `
        -replace 'REPLACE_WITH_[A-Z0-9_]*', 'ACCEPTED_PROOF_VALUE'
    [System.IO.File]::WriteAllText($promotionManifestPath, $promotionManifestSource, $utf8NoBom)
    $promotionManifestSha256 = ((Get-FileHash -Algorithm SHA256 -LiteralPath $promotionManifestPath).Hash).ToLowerInvariant()

    $siteValues = @(
        'deploymentStage: production'
        "acceptanceEvidenceId: $acceptanceEvidenceId"
        "acceptanceEvidenceManifestSha256: $promotionManifestSha256"
        'images:'
        "  api: $($imageReferences.api)"
        "  web: $($imageReferences.web)"
        "  firewall: $($imageReferences.firewall)"
        "  gateway: $($imageReferences.gateway)"
        'sitePrerequisites:'
        '  externalApiLoadBalancerReady: true'
        '  cniNetworkPolicyEnforcementValidated: true'
        '  postgresHAReady: true'
        '  caHAReady: true'
        '  idpMfaHAReady: true'
        '  dnsNtpHAReady: true'
        '  offlineRegistryReady: true'
        '  noBypassRoutingValidated: true'
        'public:'
        '  adminPortalAllowedCidrs:'
        "    - $adminSourceCidr"
        'tunnelBroker:'
        '  gatewayIds:'
        '    - gateway-a'
        '    - gateway-b'
        '    - gateway-c'
        '    - gateway-d'
        '  gatewayPools:'
        '    - gateway-a=10.250.0.0/24'
        '    - gateway-b=10.250.1.0/24'
        '    - gateway-c=10.250.2.0/24'
        '    - gateway-d=10.250.3.0/24'
        '  gatewayEndpoints:'
        '    - gateway-a=ikev2://198.51.100.21:500'
        '    - gateway-b=ikev2://198.51.100.22:500'
        '    - gateway-c=ikev2://198.51.100.23:500'
        '    - gateway-d=ikev2://198.51.100.24:500'
        'capacity:'
        '  minimumGatewayNodes: 4'
        '  sessionsPerGatewayNode: 100'
        '  maxConcurrentAuthorizationsPerGateway: 100'
        '  acceptanceConcurrentSessions: 300'
        '  requireNPlusOne: true'
        'dataPlane:'
        '  kubernetesManaged: false'
        '  nodeResidentSystemdFirewallInstalled: true'
        ''
    ) -join "`n"
    [System.IO.File]::WriteAllText($siteValuesPath, $siteValues, $utf8NoBom)

    $siteWorkbook = [ordered]@{
        schema_version = 1
        site = [ordered]@{
            id = 'proof-pack-onprem-site'
            environment = 'production'
            maintenance_window = 'Sun 02:00-04:00Z'
            air_gap_import_process = 'offline-media-chain-proof'
        }
        network = [ordered]@{
            management_cidrs = @($adminSourceCidr)
        }
        availability = [ordered]@{
            mode = 'external_failure_domains'
            failure_domains = @('zone-a', 'zone-b', 'zone-c')
        }
        database = [ordered]@{
            mode = 'external_ha_postgresql'
            tls_mode = 'verify-full'
            tls_server_name = 'postgres-ha.internal.example'
        }
        trust_services = [ordered]@{
            vpn_gateway = [ordered]@{
                sessions_per_instance = 100
                instances = @(
                    [ordered]@{ id = 'gateway-a'; endpoint = 'ikev2://198.51.100.21:500'; failure_domain = 'zone-a' },
                    [ordered]@{ id = 'gateway-b'; endpoint = 'ikev2://198.51.100.22:500'; failure_domain = 'zone-b' },
                    [ordered]@{ id = 'gateway-c'; endpoint = 'ikev2://198.51.100.23:500'; failure_domain = 'zone-c' },
                    [ordered]@{ id = 'gateway-d'; endpoint = 'ikev2://198.51.100.24:500'; failure_domain = 'zone-a' }
                )
            }
        }
        integrations = [ordered]@{
            firewall = [ordered]@{
                instances = @(
                    [ordered]@{ id = 'firewall-a'; paired_gateway_id = 'gateway-a'; endpoint = 'firewall-a.proof-pack.example.test'; failure_domain = 'zone-a' },
                    [ordered]@{ id = 'firewall-b'; paired_gateway_id = 'gateway-b'; endpoint = 'firewall-b.proof-pack.example.test'; failure_domain = 'zone-b' },
                    [ordered]@{ id = 'firewall-c'; paired_gateway_id = 'gateway-c'; endpoint = 'firewall-c.proof-pack.example.test'; failure_domain = 'zone-c' },
                    [ordered]@{ id = 'firewall-d'; paired_gateway_id = 'gateway-d'; endpoint = 'firewall-d.proof-pack.example.test'; failure_domain = 'zone-a' }
                )
            }
        }
    }
    [System.IO.File]::WriteAllText($siteWorkbookPath, (($siteWorkbook | ConvertTo-Json -Depth 16) + "`n"), $utf8NoBom)

    $dossier = [pscustomobject]@{
        kind = 'secure-transmission.production-acceptance-dossier.v1'
        site = [pscustomobject]@{
            siteId = 'proof-pack-onprem-site'
            deploymentStage = 'production'
            acceptanceEvidenceId = $acceptanceEvidenceId
            acceptanceEvidenceManifestSha256 = $promotionManifestSha256
            customerChangeRecordId = 'CHG-PROOF-PACK-2026-07-24'
            acceptedAtUtc = '2026-07-24T00:00:00Z'
        }
        releaseCandidate = [pscustomobject]@{
            releaseVersion = 'proof-pack-2026.07.24'
            sourceRevision = 'local-proof-pack'
            chartPackageSha256 = $hexA
            offlineBundleId = 'offline-proof-pack-2026-07-24'
            offlineBundleSha256 = $hexB
            demoEvidenceManifestSha256 = $promotionManifestSha256
        }
        productionPromotionInvariantsRequired = [pscustomobject]@{
            helmDeploymentStageProduction = $true
            helmAcceptanceEvidenceIdMatchesDossier = $true
            helmAcceptanceEvidenceManifestSha256MatchesDossier = $true
            noPendingAcceptanceSentinel = $true
            nodeResidentSystemdFirewallOnly = $true
            kubernetesManagedDataplaneRejectedInProduction = $true
            adminPortalRestrictedToAdminCidrs = $true
            protectedApplicationsHaveNoDirectBypass = $true
            gatewayEndpointsAreUniqueAndGatewayIdBound = $true
            signedWindowsClientPackageApproved = $true
            csrOnlyNoPfxClientEnrollment = $true
            rollbackAndBreakGlassRunbooksApproved = $true
            monitoringAlertsAndAuditRetentionEnabled = $true
        }
        retainedProductionDossierArtifacts = @(
            'approved-site-values.yaml',
            'production-render-output.yaml',
            'demo-evidence-manifest.json',
            'external-access-commissioning.site.json',
            'production-promotion-preflight-guard.json'
        )
    }
    [System.IO.File]::WriteAllText($dossierPath, (($dossier | ConvertTo-Json -Depth 16) + "`n"), $utf8NoBom)

    $offlineLock = @(
        '# kind	name	relative-path	sha256	runtime-reference	canonical-digest'
        "image	secure-transmission-api	images/secure-transmission-api.oci.tar	$hexA	$($imageReferences.api)	$($imageDigests.api)"
        "image	secure-transmission-web	images/secure-transmission-web.oci.tar	$hexB	$($imageReferences.web)	$($imageDigests.web)"
        "image	secure-transmission-firewall	images/secure-transmission-firewall.oci.tar	$hexC	$($imageReferences.firewall)	$($imageDigests.firewall)"
        "image	secure-transmission-gateway	images/secure-transmission-gateway.oci.tar	$hexD	$($imageReferences.gateway)	$($imageDigests.gateway)"
        ''
    ) -join "`n"
    [System.IO.File]::WriteAllText($offlineLockPath, $offlineLock, $utf8NoBom)

    [pscustomobject]@{
        site_values_path = $siteValuesPath
        site_workbook_path = $siteWorkbookPath
        dossier_path = $dossierPath
        external_access_contract_path = $ExternalAccessContractPath
        offline_lock_path = $offlineLockPath
        manifest_path = $promotionManifestPath
        manifest_sha256 = $promotionManifestSha256
        source_manifest_path = $ManifestPath
    }
}

try {
    $demoAcceptance = $null
    $serverGatewayPolicyMaterialization = Invoke-ProofStep `
        -Name 'server-gateway-policy-materialization' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot 'run-server-gateway-policy-materialization-gate.mjs'))

    if ($RefreshDemoAcceptance) {
        $demoArgs = @(
            '-NoProfile',
            '-ExecutionPolicy', 'Bypass',
            '-File', (Join-Path $PSScriptRoot '..\demo\run-secure-app-demo-acceptance.ps1')
        )
        if ($LanAddress) { $demoArgs += @('-LanAddress', $LanAddress) }
        if ($SkipApiImageRefresh) { $demoArgs += '-SkipApiImageRefresh' }
        if ($RequirePromptFreeDemoRoot) { $demoArgs += '-RequirePromptFreeDemoRoot' }
        if ($IncludeTunnelLoginProof) {
            $demoArgs += '-IncludeTunnelLoginProof'
            if ($DeviceId) { $demoArgs += @('-DeviceId', $DeviceId) }
            if ($DeviceExternalId) { $demoArgs += @('-DeviceExternalId', $DeviceExternalId) }
            $demoArgs += @(
                '-IdentityId', $IdentityId,
                '-LoginUsername', $LoginUsername,
                '-LoginPasswordFile', $LoginPasswordFile
            )
            if ($LoginMfaCode) { $demoArgs += @('-LoginMfaCode', $LoginMfaCode) }
            if ($LoginTotpSecretFile) { $demoArgs += @('-LoginTotpSecretFile', $LoginTotpSecretFile) }
        }
        $demoAcceptance = Invoke-ProofStep `
            -Name 'demo-acceptance' `
            -FilePath $trustedPowerShell `
            -Arguments $demoArgs
    }

    $gatewayRevocation = Invoke-ProofStep `
        -Name 'gateway-revocation-latency' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot 'run-gateway-revocation-latency-gate.mjs')) `
        -Environment @{
            GATEWAY_REVOCATION_LATENCY_SESSIONS = $GatewayRevocationSessions
        }
    $firewallTupleRemoval = Invoke-ProofStep `
        -Name 'firewall-tuple-removal' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot 'run-firewall-tuple-removal-gate.mjs'))
    $revokeToFirewallPolicy = Invoke-ProofStep `
        -Name 'revoke-to-firewall-policy' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot 'run-revoke-to-firewall-policy-gate.mjs')) `
        -Environment @{
            REVOKE_TO_FIREWALL_SESSIONS = $RevokeToFirewallSessions
        }
    $firewallProductionConfigGuard = Invoke-ProofStep `
        -Name 'firewall-production-config-guard' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot 'run-firewall-production-config-guard.mjs'))
    $gatewayProductionConfigGuard = Invoke-ProofStep `
        -Name 'gateway-production-config-guard' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot 'run-gateway-production-config-guard.mjs'))
    $gatewayAckRotation = Invoke-ProofStep `
        -Name 'gateway-ack-rotation' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot 'run-gateway-ack-rotation-gate.mjs'))
    $firewallGatewayAckRotation = Invoke-ProofStep `
        -Name 'firewall-gateway-ack-rotation' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot 'run-firewall-gateway-ack-rotation-gate.mjs'))
    $systemdDacGuard = Invoke-ProofStep `
        -Name 'systemd-dac-guard' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot 'run-systemd-dac-guard.mjs'))
    $linuxDataplaneCommissioningGuard = Invoke-ProofStep `
        -Name 'linux-dataplane-commissioning-guard' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot 'run-linux-dataplane-commissioning-guard.mjs'))
    $targetPacketPathAcceptanceGuard = Invoke-ProofStep `
        -Name 'target-packet-path-acceptance-guard' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot 'run-target-packet-path-acceptance-guard.mjs'))
    $packetPathBundleUtf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $targetPacketPathBundleDirectory = Join-Path $OutputDirectory 'target-packet-path-evidence-bundle.proof'
    $resolvedOutputDirectory = (Resolve-Path -LiteralPath $OutputDirectory).Path.TrimEnd('\', '/')
    $resolvedTargetPacketPathBundleDirectory = [IO.Path]::GetFullPath($targetPacketPathBundleDirectory).TrimEnd('\', '/')
    if (-not $resolvedTargetPacketPathBundleDirectory.StartsWith($resolvedOutputDirectory, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to clean packet-path proof bundle outside output directory: $resolvedTargetPacketPathBundleDirectory"
    }
    if (Test-Path -LiteralPath $targetPacketPathBundleDirectory) {
        Remove-Item -LiteralPath $targetPacketPathBundleDirectory -Recurse -Force
    }
    New-Item -ItemType Directory -Force -Path $targetPacketPathBundleDirectory | Out-Null
    $targetPacketPathContract = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..\..\deploy\kubernetes\commissioning\target-packet-path-acceptance.example.json') | ConvertFrom-Json
    foreach ($entry in $targetPacketPathContract.retainedEvidence.PSObject.Properties) {
        $artifactPath = Join-Path $targetPacketPathBundleDirectory ([string]$entry.Value)
        $payload = "synthetic proof-pack retained packet-path artifact for $($entry.Name)`n"
        $payloadBytes = $null
        switch ([string]$entry.Value) {
            'target-host-inventory.json' {
                $payload = (@{
                    kind = 'secure-transmission.linux-target-host-inventory.v1'
                    result = 'pass'
                    hostname = 'vpn-gw-01'
                    kernel = 'Linux 6.8.0 secure-transmission x86_64'
                    os_release_sha256 = ('a' * 64)
                    interface_inventory_sha256 = ('b' * 64)
                    route_inventory_sha256 = ('c' * 64)
                    failed_required_commands = @()
                    hostInventoryCommands = @{
                        hostname = @{ command = 'hostname'; args = @(); exitCode = 0; timedOut = $false; stdoutSha256 = ('1' * 64); stderrSha256 = ('0' * 64); stdoutBytes = 32; stderrBytes = 0; passed = $true }
                        ipAddr = @{ command = 'ip'; args = @('-j', 'addr'); exitCode = 0; timedOut = $false; stdoutSha256 = ('2' * 64); stderrSha256 = ('0' * 64); stdoutBytes = 32; stderrBytes = 0; passed = $true }
                        ipRoute = @{ command = 'ip'; args = @('-j', 'route'); exitCode = 0; timedOut = $false; stdoutSha256 = ('3' * 64); stderrSha256 = ('0' * 64); stdoutBytes = 32; stderrBytes = 0; passed = $true }
                        uname = @{ command = 'uname'; args = @('-srvm'); exitCode = 0; timedOut = $false; stdoutSha256 = ('4' * 64); stderrSha256 = ('0' * 64); stdoutBytes = 32; stderrBytes = 0; passed = $true }
                    }
                } | ConvertTo-Json -Depth 8) + "`n"
            }
            'gateway-strongswan-ipsec-version-report.json' {
                $payload = (@{
                    kind = 'secure-transmission.gateway-strongswan-ipsec-version-report.v1'
                    result = 'pass'
                    xfrm = @{
                        required = $true
                        ready = $true
                        interfaceIsXfrm = $true
                    }
                    ikev2_only = $true
                    target_packet_path = 'linux-xfrm-ipsec-stxfrm0'
                } | ConvertTo-Json -Depth 8) + "`n"
            }
            'nftables-conntrack-apply-report.json' {
                $payload = (@{
                    kind = 'secure-transmission.nftables-conntrack-apply-report.v1'
                    result = 'pass'
                    systemd = @{
                        firewall = @{
                            active = $true
                            enabled = $true
                            rawActive = 'active'
                            rawEnabled = 'enabled'
                        }
                        gatewayAgent = @{
                            active = $true
                            enabled = $true
                            rawActive = 'active'
                            rawEnabled = 'enabled'
                        }
                        strongSwan = @{
                            active = $true
                            enabled = $true
                            rawActive = 'active'
                            rawEnabled = 'enabled'
                        }
                    }
                } | ConvertTo-Json -Depth 8) + "`n"
            }
            'windows-target-host-inventory.json' {
                $payload = (@{
                    kind = 'secure-transmission.windows-target-host-inventory.v1'
                    result = 'pass'
                    computerInfoSha256 = ('1' * 64)
                    tpmSha256 = ('2' * 64)
                    secureBootSha256 = ('3' * 64)
                    servicesSha256 = ('4' * 64)
                    targetHostFacts = @{
                        computerInfoRecorded = $true
                        tpm = @{
                            present = $true
                            ready = $true
                            enabled = $true
                            activated = $true
                        }
                        secureBoot = @{
                            enabled = $true
                        }
                        servicesRecorded = $true
                        bfeServiceReady = $true
                        bfeService = @{
                            name = 'BFE'
                            status = 'Running'
                            startType = 'Automatic'
                            running = $true
                            automatic = $true
                        }
                        secureTransmissionClientServiceReady = $true
                        secureTransmissionServices = @(
                            @{
                                name = 'SecureTransmission.VpnClient'
                                status = 'Running'
                                startType = 'Automatic'
                                running = $true
                                automatic = $true
                            }
                        )
                    }
                    failed_required_commands = @()
                    inventoryCommands = @{
                        computerInfo = @{ command = 'powershell.exe'; args = @(); exitCode = 0; timedOut = $false; stdoutSha256 = ('1' * 64); stderrSha256 = ('0' * 64); stdoutBytes = 32; stderrBytes = 0; passed = $true }
                        secureBoot = @{ command = 'powershell.exe'; args = @(); exitCode = 0; timedOut = $false; stdoutSha256 = ('2' * 64); stderrSha256 = ('0' * 64); stdoutBytes = 32; stderrBytes = 0; passed = $true }
                        services = @{ command = 'powershell.exe'; args = @(); exitCode = 0; timedOut = $false; stdoutSha256 = ('3' * 64); stderrSha256 = ('0' * 64); stdoutBytes = 32; stderrBytes = 0; passed = $true }
                        tpm = @{ command = 'powershell.exe'; args = @(); exitCode = 0; timedOut = $false; stdoutSha256 = ('4' * 64); stderrSha256 = ('0' * 64); stdoutBytes = 32; stderrBytes = 0; passed = $true }
                    }
                } | ConvertTo-Json -Depth 8) + "`n"
            }
            'windows-client-self-check-report.json' {
                $payload = (@{
                    kind = 'secure-transmission.windows-client-self-check-report.v1'
                    result = 'pass'
                    required = $true
                    selfChecks = @(
                        @{ name = 'configuration'; passed = $true; stdoutSha256 = ('1' * 64); stderrSha256 = ('0' * 64); stdoutBytes = 36; stderrBytes = 0 }
                        @{ name = 'wfp'; passed = $true; stdoutSha256 = ('2' * 64); stderrSha256 = ('0' * 64); stdoutBytes = 26; stderrBytes = 0 }
                        @{ name = 'executable-inventory'; passed = $true; stdoutSha256 = ('3' * 64); stderrSha256 = ('0' * 64); stdoutBytes = 44; stderrBytes = 0 }
                        @{ name = 'service-context'; passed = $true; stdoutSha256 = ('4' * 64); stderrSha256 = ('0' * 64); stdoutBytes = 38; stderrBytes = 0 }
                        @{ name = 'wts-session'; passed = $true; stdoutSha256 = ('5' * 64); stderrSha256 = ('0' * 64); stdoutBytes = 34; stderrBytes = 0 }
                        @{ name = 'tpm-key-lifecycle'; passed = $true; stdoutSha256 = ('6' * 64); stderrSha256 = ('0' * 64); stdoutBytes = 42; stderrBytes = 0 }
                        @{ name = 'installer-manifest'; passed = $true; stdoutSha256 = ('7' * 64); stderrSha256 = ('0' * 64); stdoutBytes = 42; stderrBytes = 0 }
                    )
                    failedSelfChecks = @()
                } | ConvertTo-Json -Depth 8) + "`n"
            }
            'windows-network-wfp-dns-report.json' {
                $payload = (@{
                    kind = 'secure-transmission.windows-network-wfp-dns-report.v1'
                    result = 'pass'
                    networkAdaptersSha256 = ('a' * 64)
                    routesSha256 = ('b' * 64)
                    dnsServersSha256 = ('c' * 64)
                    wfpPolicySha256 = ('d' * 64)
                    networkWfpDnsFacts = @{
                        networkAdaptersRecorded = $true
                        routesRecorded = $true
                        dnsServersRecorded = $true
                        wfpPolicyRecorded = $true
                        secureTransmissionWfpRuleCount = 8
                        protectedDnsInterfacesRecorded = $true
                    }
                    networkCommands = @{
                        dnsServers = @{ command = 'powershell.exe'; args = @(); exitCode = 0; timedOut = $false; stdoutSha256 = ('1' * 64); stderrSha256 = ('0' * 64); stdoutBytes = 32; stderrBytes = 0; passed = $true }
                        networkAdapters = @{ command = 'powershell.exe'; args = @(); exitCode = 0; timedOut = $false; stdoutSha256 = ('2' * 64); stderrSha256 = ('0' * 64); stdoutBytes = 32; stderrBytes = 0; passed = $true }
                        routes = @{ command = 'powershell.exe'; args = @(); exitCode = 0; timedOut = $false; stdoutSha256 = ('3' * 64); stderrSha256 = ('0' * 64); stdoutBytes = 32; stderrBytes = 0; passed = $true }
                        wfpPolicy = @{ command = 'powershell.exe'; args = @(); exitCode = 0; timedOut = $false; stdoutSha256 = ('4' * 64); stderrSha256 = ('0' * 64); stdoutBytes = 32; stderrBytes = 0; passed = $true }
                    }
                } | ConvertTo-Json -Depth 8) + "`n"
            }
            'windows-certificate-executable-report.json' {
                $payload = (@{
                    kind = 'secure-transmission.windows-certificate-executable-report.v1'
                    result = 'pass'
                    localMachineCertificatesSha256 = ('e' * 64)
                    executableEvidenceProvided = @('dnsResolverExecutable', 'serviceExecutable', 'tunnelTransportExecutable', 'uiExecutable')
                    requiredExecutableEvidence = @('dnsResolverExecutable', 'serviceExecutable', 'tunnelTransportExecutable', 'uiExecutable')
                    missingExecutableEvidence = @()
                    unsignedExecutableEvidence = @()
                    executableEvidence = @{
                        dnsResolverExecutable = @{ command = 'powershell.exe'; args = @(); exitCode = 0; timedOut = $false; stdoutSha256 = ('1' * 64); stderrSha256 = ('0' * 64); stdoutBytes = 32; stderrBytes = 0; passed = $true }
                        tunnelTransportExecutable = @{ command = 'powershell.exe'; args = @(); exitCode = 0; timedOut = $false; stdoutSha256 = ('2' * 64); stderrSha256 = ('0' * 64); stdoutBytes = 32; stderrBytes = 0; passed = $true }
                        serviceExecutable = @{ command = 'powershell.exe'; args = @(); exitCode = 0; timedOut = $false; stdoutSha256 = ('3' * 64); stderrSha256 = ('0' * 64); stdoutBytes = 32; stderrBytes = 0; passed = $true }
                        uiExecutable = @{ command = 'powershell.exe'; args = @(); exitCode = 0; timedOut = $false; stdoutSha256 = ('4' * 64); stderrSha256 = ('0' * 64); stdoutBytes = 32; stderrBytes = 0; passed = $true }
                    }
                    certificateExecutableFacts = @{
                        localMachineCertificateInventoryRecorded = $true
                        localMachineCertificatesWithPrivateKeyCount = 1
                        localMachineValidPrivateKeyCertificateCount = 1
                        localMachineClientAuthenticationCertificateCount = 1
                        localMachineDeviceBoundCertificateCount = 1
                        localMachineValidClientAuthenticationDeviceCertificateCount = 1
                        localMachineDigitalSignatureCertificateCount = 1
                        localMachineEndEntityCertificateCount = 1
                        localMachineValidDeviceCertificateProfileCount = 1
                        localMachineTrustedDeviceCertificateProfileCount = 1
                        requiredExecutableEvidence = @('dnsResolverExecutable', 'serviceExecutable', 'tunnelTransportExecutable', 'uiExecutable')
                        executableEvidenceComplete = $true
                        allRequiredExecutableEvidenceProvided = $true
                        missingExecutableEvidence = @()
                        signedExecutableEvidenceCount = 4
                        signedExecutableEvidenceComplete = $true
                        unsignedExecutableEvidence = @()
                        failedExecutableEvidence = @()
                    }
                } | ConvertTo-Json -Depth 8) + "`n"
            }
            'windows-client-ipsec-version-report.json' {
                $payload = (@{
                    kind = 'secure-transmission.windows-client-ipsec-version-report.v1'
                    result = 'pass'
                    ikev2IpsecDriver = @{
                        required = $true
                        commissioned = $true
                        versionRecorded = $true
                        udp500And4500Only = $true
                    }
                    gatewayProfileBound = $true
                } | ConvertTo-Json -Depth 8) + "`n"
            }
            'packet-capture-tunnel-only-report.tar.zst' {
                $payloadBytes = [byte[]](0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x01, 0x02, 0x03)
            }
            'direct-vip-backend-denial-matrix.csv' {
                $payload = @(
                    'source_class,destination_class,observed_result,exception_authorized'
                    'client_lan,protected_vip,denied,false'
                    'client_lan,protected_backend,denied,false'
                    'admin_network,protected_vip,denied,false'
                    'admin_network,protected_backend,denied,false'
                    ''
                ) -join "`n"
            }
            'performance-latency-loss-throughput-report.json' {
                $payload = (@{
                    kind = 'secure-transmission.performance-latency-loss-throughput-report.v1'
                    result = 'pass'
                    concurrentUsers = 300
                    protectedApplications = 2
                    trafficDurationMinutes = 60
                    measurements = @{
                        p95AddedLatencyMs = 8
                        packetLossPercent = 0.01
                        aggregateThroughputMbps = 1000
                        reconnectObjectiveSeconds = 15
                        rekeyTrafficInterruptionMs = 250
                        firewallApplyLatencyMs = 500
                        revocationLatencyMs = 750
                    }
                    thresholds = @{
                        maximumP95AddedLatencyMs = 10
                        maximumPacketLossPercent = 0.1
                        minimumAggregateThroughputMbps = 900
                        maximumReconnectObjectiveSeconds = 30
                        maximumRekeyTrafficInterruptionMs = 1000
                        maximumFirewallApplyLatencyMs = 5000
                        maximumRevocationLatencyMs = 5000
                    }
                } | ConvertTo-Json -Depth 8) + "`n"
            }
            'entitlement-user-device-denial-report.json' {
                $payload = (@{
                    kind = 'secure-transmission.entitlement-user-device-denial-report.v1'
                    result = 'pass'
                    nonEntitledUserDeniedThroughTunnel = $true
                    nonEntitledDeviceDeniedThroughTunnel = $true
                    deniedResponsesExposeNoBackendPool = $true
                } | ConvertTo-Json -Depth 8) + "`n"
            }
            'rekey-under-load-report.json' {
                $payload = (@{
                    kind = 'secure-transmission.rekey-under-load-report.v1'
                    result = 'pass'
                    timerRekeyTriggeredUnderLoad = $true
                    trafficSucceededBeforeRekey = $true
                    trafficSucceededAfterRekey = $true
                    noClassicalOnlyFallbackObserved = $true
                } | ConvertTo-Json -Depth 8) + "`n"
            }
            'gateway-restart-reconnect-report.json' {
                $payload = (@{
                    kind = 'secure-transmission.gateway-restart-reconnect-report.v1'
                    result = 'pass'
                    gatewayRestartObserved = $true
                    clientsReconnectedOrFailedClosed = $true
                    freshGatewayBoundAssertionsUsed = $true
                    noDirectBypassDuringRestart = $true
                } | ConvertTo-Json -Depth 8) + "`n"
            }
            'firewall-restart-fail-closed-report.json' {
                $payload = (@{
                    kind = 'secure-transmission.firewall-restart-fail-closed-report.v1'
                    result = 'pass'
                    firewallRestartObserved = $true
                    defaultDropDuringRestart = $true
                    recoveredOnlyAfterPolicyApply = $true
                    noBypassDuringRestart = $true
                } | ConvertTo-Json -Depth 8) + "`n"
            }
            'ipsec-xfrm-failure-withdrawal-report.json' {
                $payload = (@{
                    kind = 'secure-transmission.ipsec-xfrm-failure-withdrawal-report.v1'
                    result = 'pass'
                    xfrmFailureObserved = $true
                    gatewayEndpointWithdrawn = $true
                    newConnectionsDenied = $true
                    existingFlowsTerminatedOrFailedClosed = $true
                } | ConvertTo-Json -Depth 8) + "`n"
            }
            'node-loss-failover-report.json' {
                $payload = (@{
                    kind = 'secure-transmission.node-loss-failover-report.v1'
                    result = 'pass'
                    nodeLossObserved = $true
                    clientsReconnectedToDifferentGateway = $true
                    staleEndpointNotAdvertised = $true
                    noBypassDuringFailover = $true
                } | ConvertTo-Json -Depth 8) + "`n"
            }
            'policy-removal-established-flow-report.json' {
                $payload = (@{
                    kind = 'secure-transmission.policy-removal-established-flow-report.v1'
                    result = 'pass'
                    policyEpochAdvanced = $true
                    newDisallowedFlowsDenied = $true
                    establishedDisallowedFlowsTerminated = $true
                    conntrackEntriesRemoved = $true
                } | ConvertTo-Json -Depth 8) + "`n"
            }
            'certificate-revocation-flow-termination-report.json' {
                $payload = (@{
                    kind = 'secure-transmission.certificate-revocation-flow-termination-report.v1'
                    result = 'pass'
                    revokedCertificateThumbprintRecorded = $true
                    affectedFlowsTerminated = $true
                    newConnectionsDenied = $true
                    gatewayLeaseOrSessionInvalidated = $true
                } | ConvertTo-Json -Depth 8) + "`n"
            }
            'client-crash-sleep-resume-no-bypass-report.json' {
                $payload = (@{
                    kind = 'secure-transmission.client-crash-sleep-resume-no-bypass-report.v1'
                    result = 'pass'
                    serviceCrashMaintainedWfpDeny = $true
                    sleepResumeMaintainedWfpDeny = $true
                    adapterChangeMaintainedWfpDeny = $true
                    noDirectProtectedAccessObserved = $true
                } | ConvertTo-Json -Depth 8) + "`n"
            }
            'wfp-filter-dns-transition-report.json' {
                $payload = (@{
                    kind = 'secure-transmission.wfp-filter-dns-transition-report.v1'
                    result = 'pass'
                    finalWfpFiltersApplied = $true
                    allProcessProtectedEndpointBlockApplied = $true
                    protectedDnsResolversApplied = $true
                    rollbackOnPartialFailureVerified = $true
                    dnsLeakDeniedBeforeTunnelAndAfterDisconnect = $true
                    encryptedDnsAndQuicBypassDenied = $true
                } | ConvertTo-Json -Depth 8) + "`n"
            }
            'monitoring-audit-correlation-report.json' {
                $payload = (@{
                    kind = 'secure-transmission.monitoring-audit-correlation-report.v1'
                    result = 'pass'
                    packetTestsCorrelated = $true
                    policyEpochsCorrelated = $true
                    gatewayFirewallClientLogsCorrelated = $true
                    siemOrAuditExportRecorded = $true
                } | ConvertTo-Json -Depth 8) + "`n"
            }
            'signed-network-security-packet-path-acceptance.pdf' {
                $payloadBytes = [System.Text.Encoding]::ASCII.GetBytes("%PDF-1.7`n% signed acceptance fixture`n")
            }
        }
        if ($null -ne $payloadBytes) {
            [System.IO.File]::WriteAllBytes($artifactPath, $payloadBytes)
        } else {
            [System.IO.File]::WriteAllText($artifactPath, $payload, $packetPathBundleUtf8NoBom)
        }
    }
    $targetPacketPathEvidenceBundleVerification = Invoke-ProofStep `
        -Name 'target-packet-path-evidence-bundle-verification' `
        -FilePath 'node' `
        -Arguments @(
            (Join-Path $PSScriptRoot 'verify-target-packet-path-evidence-bundle.mjs'),
            '--contract', (Join-Path $PSScriptRoot '..\..\deploy\kubernetes\commissioning\target-packet-path-acceptance.example.json'),
            '--bundle-directory', $targetPacketPathBundleDirectory,
            '--output', (Join-Path $targetPacketPathBundleDirectory 'target-packet-path-evidence-bundle-verification.json')
        )
    $vpnHaTrafficAcceptanceGuard = Invoke-ProofStep `
        -Name 'vpn-ha-traffic-acceptance-guard' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot 'run-vpn-ha-traffic-acceptance-guard.mjs'))
    $gatewayFleetLifecycleAcceptanceGuard = Invoke-ProofStep `
        -Name 'gateway-fleet-lifecycle-acceptance-guard' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot 'run-gateway-fleet-lifecycle-acceptance-guard.mjs'))
    $gatewayProductionConfigGuard = Invoke-ProofStep `
        -Name 'gateway-production-config-guard' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot 'run-gateway-production-config-guard.mjs'))
    $kubeadmHaBootstrapGuard = Invoke-ProofStep `
        -Name 'kubeadm-ha-bootstrap-guard' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot 'run-kubeadm-ha-bootstrap-guard.mjs'))
    $onpremSiteWorkbookGuard = Invoke-ProofStep `
        -Name 'onprem-site-workbook-guard' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot 'run-onprem-site-workbook-guard.mjs'))
    $onpremDependenciesCommissioningGuard = Invoke-ProofStep `
        -Name 'onprem-dependencies-commissioning-guard' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot 'run-onprem-dependencies-commissioning-guard.mjs'))
    $externalHaServicesAcceptanceGuard = Invoke-ProofStep `
        -Name 'external-ha-services-acceptance-guard' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot 'run-external-ha-services-acceptance-guard.mjs'))
    $operationsResilienceAcceptanceGuard = Invoke-ProofStep `
        -Name 'operations-resilience-acceptance-guard' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot 'run-operations-resilience-acceptance-guard.mjs'))
    $entropyKeyRotationAcceptanceGuard = Invoke-ProofStep `
        -Name 'entropy-key-rotation-acceptance-guard' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot 'run-entropy-key-rotation-acceptance-guard.mjs'))
    $securityAssuranceAcceptanceGuard = Invoke-ProofStep `
        -Name 'security-assurance-acceptance-guard' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot 'run-security-assurance-acceptance-guard.mjs'))
    $productionIdentityPkiAcceptanceGuard = Invoke-ProofStep `
        -Name 'production-identity-pki-acceptance-guard' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot 'run-production-identity-pki-acceptance-guard.mjs'))
    $brokerEdgeMtlsCrlAcceptanceGuard = Invoke-ProofStep `
        -Name 'broker-edge-mtls-crl-acceptance-guard' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot 'run-broker-edge-mtls-crl-acceptance-guard.mjs'))
    $adminControlPlaneAcceptanceGuard = Invoke-ProofStep `
        -Name 'admin-control-plane-acceptance-guard' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot 'run-admin-control-plane-acceptance-guard.mjs'))
    $offlineSupplyChainAcceptanceGuard = Invoke-ProofStep `
        -Name 'offline-supply-chain-acceptance-guard' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot 'run-offline-supply-chain-acceptance-guard.mjs'))
    $externalAccessProofInputs = New-ExternalAccessProofInputs
    $externalAccessContractGuard = Invoke-ProofStep `
        -Name 'external-access-contract-guard' `
        -FilePath 'node' `
        -Arguments @(
            (Join-Path $PSScriptRoot 'run-external-access-contract-guard.mjs'),
            '--contract', [string]$externalAccessProofInputs.contract_path,
            '--site-values', [string]$externalAccessProofInputs.site_values_path,
            '--require-no-sentinels'
        )
    $kubernetesDataplaneAcceptanceGuard = Invoke-ProofStep `
        -Name 'kubernetes-dataplane-acceptance-guard' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot 'run-kubernetes-dataplane-acceptance-guard.mjs'))
    $windowsClientCommissioningGuard = Invoke-ProofStep `
        -Name 'windows-client-commissioning-guard' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot '..\windows\run-windows-client-commissioning-guard.mjs'))
    $windowsClientDotnetAcceptance = Invoke-ProofStep `
        -Name 'windows-client-dotnet-acceptance' `
        -FilePath $trustedPowerShell `
        -Arguments @(
            '-NoProfile',
            '-ExecutionPolicy', 'Bypass',
            '-File', (Join-Path $PSScriptRoot '..\windows\run-windows-client-dotnet-acceptance.ps1')
        )
    $windowsClientReleaseAcceptanceGuard = Invoke-ProofStep `
        -Name 'windows-client-release-acceptance-guard' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot '..\windows\run-windows-client-release-acceptance-guard.mjs'))
    $windowsClientInstallerEnrollmentAcceptanceGuard = Invoke-ProofStep `
        -Name 'windows-client-installer-enrollment-acceptance-guard' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot '..\windows\run-windows-client-installer-enrollment-acceptance-guard.mjs'))
    $windowsClientAppGuardDnsAcceptanceGuard = Invoke-ProofStep `
        -Name 'windows-client-app-guard-dns-acceptance-guard' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot '..\windows\run-windows-client-app-guard-dns-acceptance-guard.mjs'))
    $windowsClientBypassAcceptanceGuard = Invoke-ProofStep `
        -Name 'windows-client-bypass-acceptance-guard' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot '..\windows\run-windows-client-bypass-acceptance-guard.mjs'))
    $windowsClientProductionPromotionGuard = Invoke-ProofStep `
        -Name 'windows-client-production-promotion-guard' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot '..\windows\run-windows-client-production-promotion-guard.mjs'))
    $productionAcceptanceDossierGuard = Invoke-ProofStep `
        -Name 'production-acceptance-dossier-guard' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot 'run-production-acceptance-dossier-guard.mjs'))
    $productionPromotionPreflightGuard = Invoke-ProofStep `
        -Name 'production-promotion-preflight-guard' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot 'run-production-promotion-preflight-guard.mjs'))
    $productionDossierVerificationSuiteProof = Invoke-ProofStep `
        -Name 'production-dossier-verification-suite-proof' `
        -FilePath 'node' `
        -Arguments @((Join-Path $PSScriptRoot 'run-production-dossier-verification-suite-proof.mjs'))

    $manifestArgs = @(
        '-NoProfile',
        '-ExecutionPolicy', 'Bypass',
        '-File', (Join-Path $PSScriptRoot 'write-demo-evidence-manifest.ps1'),
        '-OutputDirectory', (Join-Path $OutputDirectory 'demo-evidence-manifest'),
        '-ServerGatewayPolicyMaterializationEvidenceFile', [string]$serverGatewayPolicyMaterialization.evidence_file,
        '-GatewayRevocationEvidenceFile', [string]$gatewayRevocation.evidence_file,
        '-FirewallTupleRemovalEvidenceFile', [string]$firewallTupleRemoval.evidence_file,
        '-RevokeToFirewallPolicyEvidenceFile', [string]$revokeToFirewallPolicy.evidence_file,
        '-FirewallProductionConfigGuardEvidenceFile', [string]$firewallProductionConfigGuard.evidence_file,
        '-GatewayProductionConfigGuardEvidenceFile', [string]$gatewayProductionConfigGuard.evidence_file,
        '-GatewayAckRotationEvidenceFile', [string]$gatewayAckRotation.evidence_file,
        '-FirewallGatewayAckRotationEvidenceFile', [string]$firewallGatewayAckRotation.evidence_file,
        '-SystemdDacGuardEvidenceFile', [string]$systemdDacGuard.evidence_file,
        '-LinuxDataplaneCommissioningGuardEvidenceFile', [string]$linuxDataplaneCommissioningGuard.evidence_file,
        '-TargetPacketPathAcceptanceGuardEvidenceFile', [string]$targetPacketPathAcceptanceGuard.evidence_file,
        '-VpnHaTrafficAcceptanceGuardEvidenceFile', [string]$vpnHaTrafficAcceptanceGuard.evidence_file,
        '-GatewayFleetLifecycleAcceptanceGuardEvidenceFile', [string]$gatewayFleetLifecycleAcceptanceGuard.evidence_file,
        '-KubeadmHaBootstrapGuardEvidenceFile', [string]$kubeadmHaBootstrapGuard.evidence_file,
        '-OnpremSiteWorkbookGuardEvidenceFile', [string]$onpremSiteWorkbookGuard.evidence_file,
        '-OnpremDependenciesCommissioningGuardEvidenceFile', [string]$onpremDependenciesCommissioningGuard.evidence_file,
        '-ExternalHaServicesAcceptanceGuardEvidenceFile', [string]$externalHaServicesAcceptanceGuard.evidence_file,
        '-OperationsResilienceAcceptanceGuardEvidenceFile', [string]$operationsResilienceAcceptanceGuard.evidence_file,
        '-EntropyKeyRotationAcceptanceGuardEvidenceFile', [string]$entropyKeyRotationAcceptanceGuard.evidence_file,
        '-SecurityAssuranceAcceptanceGuardEvidenceFile', [string]$securityAssuranceAcceptanceGuard.evidence_file,
        '-ProductionIdentityPkiAcceptanceGuardEvidenceFile', [string]$productionIdentityPkiAcceptanceGuard.evidence_file,
        '-BrokerEdgeMtlsCrlAcceptanceGuardEvidenceFile', [string]$brokerEdgeMtlsCrlAcceptanceGuard.evidence_file,
        '-AdminControlPlaneAcceptanceGuardEvidenceFile', [string]$adminControlPlaneAcceptanceGuard.evidence_file,
        '-OfflineSupplyChainAcceptanceGuardEvidenceFile', [string]$offlineSupplyChainAcceptanceGuard.evidence_file,
        '-ExternalAccessContractGuardEvidenceFile', [string]$externalAccessContractGuard.evidence_file,
        '-KubernetesDataplaneAcceptanceGuardEvidenceFile', [string]$kubernetesDataplaneAcceptanceGuard.evidence_file,
        '-WindowsClientCommissioningGuardEvidenceFile', [string]$windowsClientCommissioningGuard.evidence_file,
        '-WindowsClientDotnetAcceptanceEvidenceFile', [string]$windowsClientDotnetAcceptance.evidence_file,
        '-WindowsClientReleaseAcceptanceGuardEvidenceFile', [string]$windowsClientReleaseAcceptanceGuard.evidence_file,
        '-WindowsClientInstallerEnrollmentAcceptanceGuardEvidenceFile', [string]$windowsClientInstallerEnrollmentAcceptanceGuard.evidence_file,
        '-WindowsClientAppGuardDnsAcceptanceGuardEvidenceFile', [string]$windowsClientAppGuardDnsAcceptanceGuard.evidence_file,
        '-WindowsClientBypassAcceptanceGuardEvidenceFile', [string]$windowsClientBypassAcceptanceGuard.evidence_file,
        '-WindowsClientProductionPromotionGuardEvidenceFile', [string]$windowsClientProductionPromotionGuard.evidence_file,
        '-ProductionAcceptanceDossierGuardEvidenceFile', [string]$productionAcceptanceDossierGuard.evidence_file,
        '-ProductionPromotionPreflightGuardEvidenceFile', [string]$productionPromotionPreflightGuard.evidence_file,
        '-ProductionDossierVerificationSuiteProofEvidenceFile', [string]$productionDossierVerificationSuiteProof.evidence_file
    )
    if ($UseDockerHelm) { $manifestArgs += '-UseDockerHelm' }
    if ($SkipHaRender) { $manifestArgs += '-SkipHaRender' }
    $manifest = Invoke-ProofStep `
        -Name 'write-demo-evidence-manifest' `
        -FilePath $trustedPowerShell `
        -Arguments $manifestArgs
    if ($null -eq $manifest -or -not $manifest.output_directory) {
        throw 'Manifest step did not emit a parseable output_directory.'
    }
    $manifestPath = Join-Path ([string]$manifest.output_directory) 'manifest.json'

    $verification = Invoke-ProofStep `
        -Name 'verify-demo-evidence-manifest' `
        -FilePath $trustedPowerShell `
        -Arguments @(
            '-NoProfile',
            '-ExecutionPolicy', 'Bypass',
            '-File', (Join-Path $PSScriptRoot 'verify-demo-evidence-manifest.ps1'),
            '-ManifestPath', $manifestPath
        )
    if ($null -eq $verification -or [string]$verification.result -ne 'pass') {
        throw 'Manifest verification did not pass.'
    }
    $verifiedManifest = Get-Content -Raw -LiteralPath $manifestPath | ConvertFrom-Json

    $productionPromotionSitePreflightInputs = New-ProductionPromotionSitePreflightInputs `
        -ManifestPath $manifestPath `
        -ExternalAccessContractPath ([string]$externalAccessProofInputs.contract_path)
    $productionPromotionSitePreflightGuard = Invoke-ProofStep `
        -Name 'production-promotion-site-preflight-guard' `
        -FilePath 'node' `
        -Arguments @(
            (Join-Path $PSScriptRoot 'run-production-promotion-preflight-guard.mjs'),
            '--site-values', [string]$productionPromotionSitePreflightInputs.site_values_path,
            '--site-workbook', [string]$productionPromotionSitePreflightInputs.site_workbook_path,
            '--dossier', [string]$productionPromotionSitePreflightInputs.dossier_path,
            '--external-access-contract', [string]$productionPromotionSitePreflightInputs.external_access_contract_path,
            '--offline-lock', [string]$productionPromotionSitePreflightInputs.offline_lock_path,
            '--manifest', [string]$productionPromotionSitePreflightInputs.manifest_path,
            '--require-no-sentinels'
        )

    $verifiedManifestKubernetesHaRender = Get-OptionalProperty `
        -Object $verifiedManifest `
        -Name 'kubernetes_ha_render' `
        -Default ([pscustomobject]@{})
    $verifiedManifestKubernetesHaRenderResult = Get-OptionalProperty `
        -Object $verifiedManifestKubernetesHaRender `
        -Name 'result' `
        -Default ([pscustomobject]@{})
    $verifiedManifestKubernetesProductionGuard = Get-OptionalProperty `
        -Object $verifiedManifest `
        -Name 'kubernetes_production_guard' `
        -Default ([pscustomobject]@{})
    $verifiedManifestKubernetesProductionGuardResult = Get-OptionalProperty `
        -Object $verifiedManifestKubernetesProductionGuard `
        -Name 'result' `
        -Default ([pscustomobject]@{})
    $demoAcceptanceTunnelLoginSteps = @()
    $demoAcceptanceBundleDiagnosis = $null
    if ($null -ne $demoAcceptance) {
        $demoAcceptanceTunnelLoginSteps = @($demoAcceptance.steps | Where-Object {
            [string]$_.name -eq 'verify-tunnel-login' -and [int]$_.exit_code -eq 0
        })
        $demoAcceptanceBundleDiagnosis = @($demoAcceptance.steps | Where-Object {
            [string]$_.name -eq 'diagnose-client-bundles' -and [int]$_.exit_code -eq 0
        } | Select-Object -Last 1)
    }

    $summary = [pscustomobject]@{
        kind = 'secure-transmission.local-proof-pack.v1'
        generated_at_utc = (Get-Date).ToUniversalTime().ToString('o')
        output_directory = $OutputDirectory
        refreshed_demo_acceptance = [bool]$RefreshDemoAcceptance
        require_prompt_free_demo_root = [bool]$RequirePromptFreeDemoRoot
        demo_acceptance = [pscustomobject]@{
            refreshed = [bool]$RefreshDemoAcceptance
            require_prompt_free_demo_root = [bool]$RequirePromptFreeDemoRoot
            integrity_manifest_verified_all_bundles = if ($null -ne $demoAcceptanceBundleDiagnosis -and $demoAcceptanceBundleDiagnosis.Count -gt 0) { [bool]$demoAcceptanceBundleDiagnosis[0].parsed_json.integrity_manifest_verified_all_bundles } else { $false }
            required_demo_tcp_reachability_present_all_bundles = if ($null -ne $demoAcceptanceBundleDiagnosis -and $demoAcceptanceBundleDiagnosis.Count -gt 0) { [bool]$demoAcceptanceBundleDiagnosis[0].parsed_json.required_demo_tcp_reachability_present_all_bundles } else { $false }
            prompt_free_demo_root_ready_all_bundles = if ($null -ne $demoAcceptanceBundleDiagnosis -and $demoAcceptanceBundleDiagnosis.Count -gt 0) { [bool]$demoAcceptanceBundleDiagnosis[0].parsed_json.prompt_free_demo_root_ready_all_bundles } else { $false }
            ready_for_browser_demo_all_bundles = if ($null -ne $demoAcceptanceBundleDiagnosis -and $demoAcceptanceBundleDiagnosis.Count -gt 0) { [bool]$demoAcceptanceBundleDiagnosis[0].parsed_json.ready_for_browser_demo_all_bundles } else { $false }
            production_enrollment_guard_rejected_all_bundles = if ($null -ne $demoAcceptanceBundleDiagnosis -and $demoAcceptanceBundleDiagnosis.Count -gt 0) { [bool]$demoAcceptanceBundleDiagnosis[0].parsed_json.production_enrollment_guard_rejected_all_bundles } else { $false }
            tunnel_login_proof_requested = [bool](Get-OptionalProperty -Object $demoAcceptance -Name 'tunnel_login_proof_requested' -Default $IncludeTunnelLoginProof)
            tunnel_login_proof_retained = [bool]($demoAcceptanceTunnelLoginSteps.Count -gt 0)
        }
        server_gateway_policy_materialization = [pscustomobject]@{
            target_sessions = [int]$serverGatewayPolicyMaterialization.target_sessions
            expected_tuple_count = [int]$serverGatewayPolicyMaterialization.expected_tuple_count
            evidence_file = [string]$serverGatewayPolicyMaterialization.evidence_file
        }
        gateway_revocation_latency = [pscustomobject]@{
            target_sessions = [int]$gatewayRevocation.target_sessions
            duration_ms = [double]$gatewayRevocation.duration_ms
            threshold_ms = [int]$gatewayRevocation.threshold_ms
            evidence_file = [string]$gatewayRevocation.evidence_file
        }
        firewall_tuple_removal = [pscustomobject]@{
            target_sessions = [int]$firewallTupleRemoval.target_sessions
            duration_ms = [double]$firewallTupleRemoval.duration_ms
            threshold_ms = [int]$firewallTupleRemoval.threshold_ms
            evidence_file = [string]$firewallTupleRemoval.evidence_file
        }
        revoke_to_firewall_policy = [pscustomobject]@{
            target_sessions = [int]$revokeToFirewallPolicy.target_sessions
            duration_ms = [double]$revokeToFirewallPolicy.duration_ms
            threshold_ms = [int]$revokeToFirewallPolicy.threshold_ms
            evidence_file = [string]$revokeToFirewallPolicy.evidence_file
            stale_policy_replay_code = [string]$revokeToFirewallPolicy.stale_policy_replay_code
        }
        firewall_production_config_guard = [pscustomobject]@{
            mode = [string]$firewallProductionConfigGuard.mode
            evidence_file = [string]$firewallProductionConfigGuard.evidence_file
            acknowledgement_signature_algorithm = [string]$firewallProductionConfigGuard.accepted.acknowledgement_signature_algorithm
            acknowledgement_key_id = [string]$firewallProductionConfigGuard.accepted.acknowledgement_key_id
            acknowledgement_ml_dsa65_key_id = [string]$firewallProductionConfigGuard.accepted.acknowledgement_ml_dsa65_key_id
            rejected_checks = @($firewallProductionConfigGuard.rejected).Count
            source_checks = @($firewallProductionConfigGuard.source_checks).Count
        }
        gateway_production_config_guard = [pscustomobject]@{
            mode = [string]$gatewayProductionConfigGuard.mode
            evidence_file = [string]$gatewayProductionConfigGuard.evidence_file
            gateway_id = [string]$gatewayProductionConfigGuard.accepted.gateway_id
            firewall_ack_signature_algorithm = [string]$gatewayProductionConfigGuard.accepted.firewall_ack_signature_algorithm
            firewall_ack_signed_envelope_v2_mode = [string]$gatewayProductionConfigGuard.accepted.firewall_ack_signed_envelope_v2_mode
            runtime_heartbeat_maximum_sessions = [int]$gatewayProductionConfigGuard.accepted.runtime_heartbeat_maximum_sessions
            max_concurrent_authorizations = [int]$gatewayProductionConfigGuard.accepted.max_concurrent_authorizations
            rejected_checks = @($gatewayProductionConfigGuard.rejected).Count
            source_checks = @($gatewayProductionConfigGuard.source_checks).Count
        }
        gateway_ack_rotation = [pscustomobject]@{
            evidence_file = [string]$gatewayAckRotation.evidence_file
            old_key_id = [string]$gatewayAckRotation.old_key_id
            new_key_id = [string]$gatewayAckRotation.new_key_id
            retired_key_status = [string]$gatewayAckRotation.retired_key_status
            fail_closed_generation_coverage_status = [string]$gatewayAckRotation.fail_closed_generation_coverage_status
            fail_closed_generation_coverage_error = [string]$gatewayAckRotation.fail_closed_generation_coverage_error
            fail_closed_runtime_heartbeat_status = [string]$gatewayAckRotation.fail_closed_runtime_heartbeat_status
            fail_closed_runtime_firewall_generation = [int]$gatewayAckRotation.fail_closed_runtime_firewall_generation
            runtime_heartbeat_policy_epoch_status = [string]$gatewayAckRotation.runtime_heartbeat_policy_epoch_status
            misbound_acknowledgement_reader_status = [string]$gatewayAckRotation.misbound_acknowledgement_reader_status
            misbound_acknowledgement_reader_error = [string]$gatewayAckRotation.misbound_acknowledgement_reader_error
            fail_closed_runtime_admission_status = [string]$gatewayAckRotation.fail_closed_runtime_admission_status
            fail_closed_runtime_admission_reason = [string]$gatewayAckRotation.fail_closed_runtime_admission_reason
        }
        firewall_gateway_ack_rotation = [pscustomobject]@{
            evidence_file = [string]$firewallGatewayAckRotation.evidence_file
            old_key_id = [string]$firewallGatewayAckRotation.old_key_id
            new_key_id = [string]$firewallGatewayAckRotation.new_key_id
            policy_epoch = [int]$firewallGatewayAckRotation.policy_epoch
            retired_old_key_status = [string]$firewallGatewayAckRotation.retired_old_key_status
        }
        systemd_dac_guard = [pscustomobject]@{
            evidence_file = [string]$systemdDacGuard.evidence_file
            checks = @($systemdDacGuard.checks).Count
        }
        linux_dataplane_commissioning_guard = [pscustomobject]@{
            evidence_file = [string]$linuxDataplaneCommissioningGuard.evidence_file
            self_checks = [int]$linuxDataplaneCommissioningGuard.contract_summary.self_checks
            systemd_evidence_requirements = [int]$linuxDataplaneCommissioningGuard.contract_summary.systemd_evidence_requirements
            firewall_kernel_evidence_requirements = [int]$linuxDataplaneCommissioningGuard.contract_summary.firewall_kernel_evidence_requirements
            tunnel_gateway_evidence_requirements = [int]$linuxDataplaneCommissioningGuard.contract_summary.tunnel_gateway_evidence_requirements
            ha_no_bypass_evidence_requirements = [int]$linuxDataplaneCommissioningGuard.contract_summary.ha_no_bypass_evidence_requirements
            checks = @($linuxDataplaneCommissioningGuard.checks).Count
        }
        target_packet_path_acceptance_guard = [pscustomobject]@{
            evidence_file = [string]$targetPacketPathAcceptanceGuard.evidence_file
            gateway_firewall_target_requirements = [int]$targetPacketPathAcceptanceGuard.contract_summary.gateway_firewall_target_requirements
            windows_client_target_requirements = [int]$targetPacketPathAcceptanceGuard.contract_summary.windows_client_target_requirements
            traffic_matrix_requirements = [int]$targetPacketPathAcceptanceGuard.contract_summary.traffic_matrix_requirements
            resilience_matrix_requirements = [int]$targetPacketPathAcceptanceGuard.contract_summary.resilience_matrix_requirements
            minimum_concurrent_users = [int]$targetPacketPathAcceptanceGuard.contract_summary.minimum_concurrent_users
            retained_evidence_artifacts = [int]$targetPacketPathAcceptanceGuard.contract_summary.retained_evidence_artifacts
            checks = @($targetPacketPathAcceptanceGuard.checks).Count
        }
        target_packet_path_evidence_bundle_verification = [pscustomobject]@{
            evidence_file = [string]$targetPacketPathEvidenceBundleVerification.evidence_file
            bundle_artifact_count = [int]$targetPacketPathEvidenceBundleVerification.bundle.artifactCount
            expected_artifact_count = [int]$targetPacketPathEvidenceBundleVerification.bundle.expectedArtifactCount
            artifact_hashes = @($targetPacketPathEvidenceBundleVerification.artifactHashes).Count
            checks = @($targetPacketPathEvidenceBundleVerification.checks).Count
        }
        vpn_ha_traffic_acceptance_guard = [pscustomobject]@{
            evidence_file = [string]$vpnHaTrafficAcceptanceGuard.evidence_file
            gateway_firewall_workers = [int]$vpnHaTrafficAcceptanceGuard.contract_summary.gateway_firewall_workers
            required_sessions_after_failure = [int]$vpnHaTrafficAcceptanceGuard.contract_summary.required_sessions_after_failure
            acceptance_evidence_requirements = [int]$vpnHaTrafficAcceptanceGuard.contract_summary.acceptance_evidence_requirements
            retained_evidence_artifacts = [int]$vpnHaTrafficAcceptanceGuard.contract_summary.retained_evidence_artifacts
            checks = @($vpnHaTrafficAcceptanceGuard.checks).Count
        }
        gateway_fleet_lifecycle_acceptance_guard = [pscustomobject]@{
            evidence_file = [string]$gatewayFleetLifecycleAcceptanceGuard.evidence_file
            fleet_topology_requirements = [int]$gatewayFleetLifecycleAcceptanceGuard.contract_summary.fleet_topology_requirements
            admin_lifecycle_requirements = [int]$gatewayFleetLifecycleAcceptanceGuard.contract_summary.admin_lifecycle_requirements
            readiness_lease_capacity_requirements = [int]$gatewayFleetLifecycleAcceptanceGuard.contract_summary.readiness_lease_capacity_requirements
            failover_policy_requirements = [int]$gatewayFleetLifecycleAcceptanceGuard.contract_summary.failover_policy_requirements
            retained_evidence_artifacts = [int]$gatewayFleetLifecycleAcceptanceGuard.contract_summary.retained_evidence_artifacts
            checks = @($gatewayFleetLifecycleAcceptanceGuard.checks).Count
        }
        kubeadm_ha_bootstrap_guard = [pscustomobject]@{
            evidence_file = [string]$kubeadmHaBootstrapGuard.evidence_file
            control_planes = [int]$kubeadmHaBootstrapGuard.layout_counts.control_planes
            control_workers = [int]$kubeadmHaBootstrapGuard.layout_counts.control_workers
            gateway_workers = [int]$kubeadmHaBootstrapGuard.layout_counts.gateway_workers
            checks = @($kubeadmHaBootstrapGuard.checks).Count
        }
        onprem_site_workbook_guard = [pscustomobject]@{
            evidence_file = [string]$onpremSiteWorkbookGuard.evidence_file
            availability_mode = [string]$onpremSiteWorkbookGuard.contract_summary.availability_mode
            failure_domains = [int]$onpremSiteWorkbookGuard.contract_summary.failure_domains
            database_mode = [string]$onpremSiteWorkbookGuard.contract_summary.database_mode
            database_tls_mode = [string]$onpremSiteWorkbookGuard.contract_summary.database_tls_mode
            database_tls_server_name = [string]$onpremSiteWorkbookGuard.contract_summary.database_tls_server_name
            vpn_gateway_instances = [int]$onpremSiteWorkbookGuard.contract_summary.vpn_gateway_instances
            firewall_instances = [int]$onpremSiteWorkbookGuard.contract_summary.firewall_instances
            vpn_surviving_capacity_after_one_loss = [int]$onpremSiteWorkbookGuard.contract_summary.vpn_surviving_capacity_after_one_loss
            forbidden_secret_material_names = [int]$onpremSiteWorkbookGuard.contract_summary.forbidden_secret_material_names
            checks = @($onpremSiteWorkbookGuard.checks).Count
        }
        onprem_dependencies_commissioning_guard = [pscustomobject]@{
            evidence_file = [string]$onpremDependenciesCommissioningGuard.evidence_file
            site_prerequisites = [int]$onpremDependenciesCommissioningGuard.contract_summary.site_prerequisites
            postgres_ha_evidence_requirements = [int]$onpremDependenciesCommissioningGuard.contract_summary.postgres_ha_evidence_requirements
            ca_revocation_evidence_requirements = [int]$onpremDependenciesCommissioningGuard.contract_summary.ca_revocation_evidence_requirements
            idp_mfa_evidence_requirements = [int]$onpremDependenciesCommissioningGuard.contract_summary.idp_mfa_evidence_requirements
            dns_ntp_evidence_requirements = [int]$onpremDependenciesCommissioningGuard.contract_summary.dns_ntp_evidence_requirements
            checks = @($onpremDependenciesCommissioningGuard.checks).Count
        }
        external_ha_services_acceptance_guard = [pscustomobject]@{
            evidence_file = [string]$externalHaServicesAcceptanceGuard.evidence_file
            postgres_requirements = [int]$externalHaServicesAcceptanceGuard.contract_summary.postgres_requirements
            identity_pki_requirements = [int]$externalHaServicesAcceptanceGuard.contract_summary.identity_pki_requirements
            dns_ntp_requirements = [int]$externalHaServicesAcceptanceGuard.contract_summary.dns_ntp_requirements
            kubernetes_network_requirements = [int]$externalHaServicesAcceptanceGuard.contract_summary.kubernetes_network_requirements
            registry_monitoring_backup_requirements = [int]$externalHaServicesAcceptanceGuard.contract_summary.registry_monitoring_backup_requirements
            target_matrix_requirements = [int]$externalHaServicesAcceptanceGuard.contract_summary.target_matrix_requirements
            retained_evidence_artifacts = [int]$externalHaServicesAcceptanceGuard.contract_summary.retained_evidence_artifacts
            checks = @($externalHaServicesAcceptanceGuard.checks).Count
        }
        operations_resilience_acceptance_guard = [pscustomobject]@{
            evidence_file = [string]$operationsResilienceAcceptanceGuard.evidence_file
            observability_audit_requirements = [int]$operationsResilienceAcceptanceGuard.contract_summary.observability_audit_requirements
            backup_restore_requirements = [int]$operationsResilienceAcceptanceGuard.contract_summary.backup_restore_requirements
            rollback_break_glass_requirements = [int]$operationsResilienceAcceptanceGuard.contract_summary.rollback_break_glass_requirements
            support_incident_requirements = [int]$operationsResilienceAcceptanceGuard.contract_summary.support_incident_requirements
            retained_evidence_artifacts = [int]$operationsResilienceAcceptanceGuard.contract_summary.retained_evidence_artifacts
            checks = @($operationsResilienceAcceptanceGuard.checks).Count
        }
        entropy_key_rotation_acceptance_guard = [pscustomobject]@{
            evidence_file = [string]$entropyKeyRotationAcceptanceGuard.evidence_file
            crypto_claim_requirements = [int]$entropyKeyRotationAcceptanceGuard.contract_summary.crypto_claim_requirements
            entropy_source_requirements = [int]$entropyKeyRotationAcceptanceGuard.contract_summary.entropy_source_requirements
            rotation_rekey_requirements = [int]$entropyKeyRotationAcceptanceGuard.contract_summary.rotation_rekey_requirements
            retained_evidence_artifacts = [int]$entropyKeyRotationAcceptanceGuard.contract_summary.retained_evidence_artifacts
            checks = @($entropyKeyRotationAcceptanceGuard.checks).Count
        }
        security_assurance_acceptance_guard = [pscustomobject]@{
            evidence_file = [string]$securityAssuranceAcceptanceGuard.evidence_file
            assurance_review_requirements = [int]$securityAssuranceAcceptanceGuard.contract_summary.assurance_review_requirements
            penetration_testing_requirements = [int]$securityAssuranceAcceptanceGuard.contract_summary.penetration_testing_requirements
            key_ceremony_secret_requirements = [int]$securityAssuranceAcceptanceGuard.contract_summary.key_ceremony_secret_requirements
            failure_rollback_drill_requirements = [int]$securityAssuranceAcceptanceGuard.contract_summary.failure_rollback_drill_requirements
            risk_customer_acceptance_requirements = [int]$securityAssuranceAcceptanceGuard.contract_summary.risk_customer_acceptance_requirements
            retained_evidence_artifacts = [int]$securityAssuranceAcceptanceGuard.contract_summary.retained_evidence_artifacts
            checks = @($securityAssuranceAcceptanceGuard.checks).Count
        }
        production_identity_pki_acceptance_guard = [pscustomobject]@{
            evidence_file = [string]$productionIdentityPkiAcceptanceGuard.evidence_file
            identity_mfa_requirements = [int]$productionIdentityPkiAcceptanceGuard.contract_summary.identity_mfa_requirements
            device_certificate_requirements = [int]$productionIdentityPkiAcceptanceGuard.contract_summary.device_certificate_requirements
            admin_user_access_requirements = [int]$productionIdentityPkiAcceptanceGuard.contract_summary.admin_user_access_requirements
            pki_revocation_monitoring_requirements = [int]$productionIdentityPkiAcceptanceGuard.contract_summary.pki_revocation_monitoring_requirements
            retained_evidence_artifacts = [int]$productionIdentityPkiAcceptanceGuard.contract_summary.retained_evidence_artifacts
            checks = @($productionIdentityPkiAcceptanceGuard.checks).Count
        }
        broker_edge_mtls_crl_acceptance_guard = [pscustomobject]@{
            evidence_file = [string]$brokerEdgeMtlsCrlAcceptanceGuard.evidence_file
            sni_load_balancer_requirements = [int]$brokerEdgeMtlsCrlAcceptanceGuard.contract_summary.sni_load_balancer_requirements
            nginx_mtls_requirements = [int]$brokerEdgeMtlsCrlAcceptanceGuard.contract_summary.nginx_mtls_requirements
            revocation_rollover_requirements = [int]$brokerEdgeMtlsCrlAcceptanceGuard.contract_summary.revocation_rollover_requirements
            retained_evidence_artifacts = [int]$brokerEdgeMtlsCrlAcceptanceGuard.contract_summary.retained_evidence_artifacts
            checks = @($brokerEdgeMtlsCrlAcceptanceGuard.checks).Count
        }
        admin_control_plane_acceptance_guard = [pscustomobject]@{
            evidence_file = [string]$adminControlPlaneAcceptanceGuard.evidence_file
            administrator_access_requirements = [int]$adminControlPlaneAcceptanceGuard.contract_summary.administrator_access_requirements
            commissioned_admin_source_cidrs = [int]$adminControlPlaneAcceptanceGuard.contract_summary.commissioned_admin_source_cidrs
            commissioned_admin_source_cidr_values = @((Get-OptionalProperty -Object $adminControlPlaneAcceptanceGuard.contract_summary -Name 'commissioned_admin_source_cidr_values' -Default @()) | ForEach-Object { [string]$_ })
            commissioned_admin_jump_hosts = [int]$adminControlPlaneAcceptanceGuard.contract_summary.commissioned_admin_jump_hosts
            commissioned_admin_jump_host_ids = @((Get-OptionalProperty -Object $adminControlPlaneAcceptanceGuard.contract_summary -Name 'commissioned_admin_jump_host_ids' -Default @()) | ForEach-Object { [string]$_ })
            commissioned_administrator_devices = [int]$adminControlPlaneAcceptanceGuard.contract_summary.commissioned_administrator_devices
            commissioned_administrator_device_ids = @((Get-OptionalProperty -Object $adminControlPlaneAcceptanceGuard.contract_summary -Name 'commissioned_administrator_device_ids' -Default @()) | ForEach-Object { [string]$_ })
            kubernetes_ingress_requirements = [int]$adminControlPlaneAcceptanceGuard.contract_summary.kubernetes_ingress_requirements
            administrator_device_requirements = [int]$adminControlPlaneAcceptanceGuard.contract_summary.administrator_device_requirements
            retained_evidence_artifacts = [int]$adminControlPlaneAcceptanceGuard.contract_summary.retained_evidence_artifacts
            forbidden_secret_bundle_retained_artifacts = [int]$adminControlPlaneAcceptanceGuard.contract_summary.forbidden_secret_bundle_retained_artifacts
            checks = @($adminControlPlaneAcceptanceGuard.checks).Count
        }
        offline_supply_chain_acceptance_guard = [pscustomobject]@{
            evidence_file = [string]$offlineSupplyChainAcceptanceGuard.evidence_file
            workload_images = [int]$offlineSupplyChainAcceptanceGuard.contract_summary.workload_images
            offline_bundle_evidence_requirements = [int]$offlineSupplyChainAcceptanceGuard.contract_summary.offline_bundle_evidence_requirements
            signature_sbom_provenance_requirements = [int]$offlineSupplyChainAcceptanceGuard.contract_summary.signature_sbom_provenance_requirements
            node_runtime_baseline_requirements = [int]$offlineSupplyChainAcceptanceGuard.contract_summary.node_runtime_baseline_requirements
            install_runtime_evidence_requirements = [int]$offlineSupplyChainAcceptanceGuard.contract_summary.install_runtime_evidence_requirements
            retained_evidence_artifacts = [int]$offlineSupplyChainAcceptanceGuard.contract_summary.retained_evidence_artifacts
            checks = @($offlineSupplyChainAcceptanceGuard.checks).Count
        }
        external_access_contract_guard = [pscustomobject]@{
            evidence_file = [string]$externalAccessContractGuard.evidence_file
            gateway_endpoints = [int]$externalAccessContractGuard.contract_summary.gateway_endpoints
            gateway_zones = [int]$externalAccessContractGuard.contract_summary.gateway_zones
            allowed_source_cidrs = [int]$externalAccessContractGuard.contract_summary.allowed_source_cidrs
            site_values_admin_source_cidrs = [int]$externalAccessContractGuard.contract_summary.site_values_admin_source_cidrs
            denied_direct_network_classes = [int]$externalAccessContractGuard.contract_summary.denied_direct_network_classes
            direct_denial_matrix_entries = [int]$externalAccessContractGuard.contract_summary.direct_denial_matrix_entries
            retained_no_bypass_artifacts = [int]$externalAccessContractGuard.contract_summary.retained_no_bypass_artifacts
            checks = @($externalAccessContractGuard.checks).Count
        }
        kubernetes_dataplane_acceptance_guard = [pscustomobject]@{
            evidence_file = [string]$kubernetesDataplaneAcceptanceGuard.evidence_file
            daemonsets = [int]$kubernetesDataplaneAcceptanceGuard.contract_summary.daemonsets
            host_network_pods = [int]$kubernetesDataplaneAcceptanceGuard.contract_summary.host_network_pods
            maximum_unavailable_per_daemonset = [int]$kubernetesDataplaneAcceptanceGuard.contract_summary.maximum_unavailable_per_daemonset
            production_kubernetes_managed_dataplane = [string]$kubernetesDataplaneAcceptanceGuard.contract_summary.production_kubernetes_managed_dataplane
            checks = @($kubernetesDataplaneAcceptanceGuard.checks).Count
        }
        windows_client_commissioning_guard = [pscustomobject]@{
            evidence_file = [string]$windowsClientCommissioningGuard.evidence_file
            self_checks = [int]$windowsClientCommissioningGuard.contract_summary.self_checks
            wfp_evidence_requirements = [int]$windowsClientCommissioningGuard.contract_summary.wfp_evidence_requirements
            tunnel_evidence_requirements = [int]$windowsClientCommissioningGuard.contract_summary.tunnel_evidence_requirements
            installer_evidence_requirements = [int]$windowsClientCommissioningGuard.contract_summary.installer_evidence_requirements
            checks = @($windowsClientCommissioningGuard.checks).Count
        }
        windows_client_dotnet_acceptance = [pscustomobject]@{
            evidence_file = [string]$windowsClientDotnetAcceptance.evidence_file
            sdk_version = [string]$windowsClientDotnetAcceptance.dotnet.sdk_version
            total_tests = [int]$windowsClientDotnetAcceptance.test_summary.total
            passed_tests = [int]$windowsClientDotnetAcceptance.test_summary.passed
            failed_tests = [int]$windowsClientDotnetAcceptance.test_summary.failed
            checks = @($windowsClientDotnetAcceptance.checks).Count
            retained_trx = [string]$windowsClientDotnetAcceptance.retained_trx.path
        }
        windows_client_release_acceptance_guard = [pscustomobject]@{
            evidence_file = [string]$windowsClientReleaseAcceptanceGuard.evidence_file
            package_acceptance_requirements = [int]$windowsClientReleaseAcceptanceGuard.contract_summary.package_acceptance_requirements
            identity_certificate_acceptance_requirements = [int]$windowsClientReleaseAcceptanceGuard.contract_summary.identity_certificate_acceptance_requirements
            network_bypass_acceptance_requirements = [int]$windowsClientReleaseAcceptanceGuard.contract_summary.network_bypass_acceptance_requirements
            tunnel_acceptance_requirements = [int]$windowsClientReleaseAcceptanceGuard.contract_summary.tunnel_acceptance_requirements
            retained_evidence_artifacts = [int]$windowsClientReleaseAcceptanceGuard.contract_summary.retained_evidence_artifacts
            checks = @($windowsClientReleaseAcceptanceGuard.checks).Count
        }
        windows_client_installer_enrollment_acceptance_guard = [pscustomobject]@{
            evidence_file = [string]$windowsClientInstallerEnrollmentAcceptanceGuard.evidence_file
            installer_trust_anchor_requirements = [int]$windowsClientInstallerEnrollmentAcceptanceGuard.contract_summary.installer_trust_anchor_requirements
            tpm_enrollment_requirements = [int]$windowsClientInstallerEnrollmentAcceptanceGuard.contract_summary.tpm_enrollment_requirements
            certificate_lifecycle_requirements = [int]$windowsClientInstallerEnrollmentAcceptanceGuard.contract_summary.certificate_lifecycle_requirements
            package_lifecycle_requirements = [int]$windowsClientInstallerEnrollmentAcceptanceGuard.contract_summary.package_lifecycle_requirements
            target_matrix_requirements = [int]$windowsClientInstallerEnrollmentAcceptanceGuard.contract_summary.target_matrix_requirements
            retained_evidence_artifacts = [int]$windowsClientInstallerEnrollmentAcceptanceGuard.contract_summary.retained_evidence_artifacts
            checks = @($windowsClientInstallerEnrollmentAcceptanceGuard.checks).Count
        }
        windows_client_app_guard_dns_acceptance_guard = [pscustomobject]@{
            evidence_file = [string]$windowsClientAppGuardDnsAcceptanceGuard.evidence_file
            final_executable_inventory_requirements = [int]$windowsClientAppGuardDnsAcceptanceGuard.contract_summary.final_executable_inventory_requirements
            wfp_ale_application_guard_requirements = [int]$windowsClientAppGuardDnsAcceptanceGuard.contract_summary.wfp_ale_application_guard_requirements
            user_scope_session_requirements = [int]$windowsClientAppGuardDnsAcceptanceGuard.contract_summary.user_scope_session_requirements
            protected_dns_transition_requirements = [int]$windowsClientAppGuardDnsAcceptanceGuard.contract_summary.protected_dns_transition_requirements
            dns_abuse_negative_matrix_requirements = [int]$windowsClientAppGuardDnsAcceptanceGuard.contract_summary.dns_abuse_negative_matrix_requirements
            retained_evidence_artifacts = [int]$windowsClientAppGuardDnsAcceptanceGuard.contract_summary.retained_evidence_artifacts
            checks = @($windowsClientAppGuardDnsAcceptanceGuard.checks).Count
        }
        windows_client_bypass_acceptance_guard = [pscustomobject]@{
            evidence_file = [string]$windowsClientBypassAcceptanceGuard.evidence_file
            target_matrix_requirements = [int]$windowsClientBypassAcceptanceGuard.contract_summary.target_matrix_requirements
            wfp_network_bypass_requirements = [int]$windowsClientBypassAcceptanceGuard.contract_summary.wfp_network_bypass_requirements
            identity_certificate_tunnel_requirements = [int]$windowsClientBypassAcceptanceGuard.contract_summary.identity_certificate_tunnel_requirements
            installer_operations_requirements = [int]$windowsClientBypassAcceptanceGuard.contract_summary.installer_operations_requirements
            retained_evidence_artifacts = [int]$windowsClientBypassAcceptanceGuard.contract_summary.retained_evidence_artifacts
            checks = @($windowsClientBypassAcceptanceGuard.checks).Count
        }
        windows_client_production_promotion_guard = [pscustomobject]@{
            evidence_file = [string]$windowsClientProductionPromotionGuard.evidence_file
            identity_enrollment_requirements = [int]$windowsClientProductionPromotionGuard.contract_summary.identity_enrollment_requirements
            tunnel_ipsec_requirements = [int]$windowsClientProductionPromotionGuard.contract_summary.tunnel_ipsec_requirements
            wfp_dns_no_bypass_requirements = [int]$windowsClientProductionPromotionGuard.contract_summary.wfp_dns_no_bypass_requirements
            package_lifecycle_requirements = [int]$windowsClientProductionPromotionGuard.contract_summary.package_lifecycle_requirements
            operator_acceptance_requirements = [int]$windowsClientProductionPromotionGuard.contract_summary.operator_acceptance_requirements
            retained_evidence_artifacts = [int]$windowsClientProductionPromotionGuard.contract_summary.retained_evidence_artifacts
            forbidden_certificate_import_api_hits = [int]$windowsClientProductionPromotionGuard.contract_summary.forbidden_certificate_import_api_hits
            checks = @($windowsClientProductionPromotionGuard.checks).Count
        }
        production_acceptance_dossier_guard = [pscustomobject]@{
            evidence_file = [string]$productionAcceptanceDossierGuard.evidence_file
            owner_approvals = [int]$productionAcceptanceDossierGuard.contract_summary.owner_approvals
            static_guard_evidence_requirements = [int]$productionAcceptanceDossierGuard.contract_summary.static_guard_evidence_requirements
            live_acceptance_evidence_requirements = [int]$productionAcceptanceDossierGuard.contract_summary.live_acceptance_evidence_requirements
            production_invariants = [int]$productionAcceptanceDossierGuard.contract_summary.production_invariants
            production_stop_conditions = [int]$productionAcceptanceDossierGuard.contract_summary.production_stop_conditions
            unmapped_production_stop_conditions = [int]$productionAcceptanceDossierGuard.contract_summary.unmapped_production_stop_conditions
            duplicate_production_stop_condition_numbers = [int]$productionAcceptanceDossierGuard.contract_summary.duplicate_production_stop_condition_numbers
            stop_condition_live_evidence_links = [int]$productionAcceptanceDossierGuard.contract_summary.stop_condition_live_evidence_links
            stop_condition_static_guard_links = [int]$productionAcceptanceDossierGuard.contract_summary.stop_condition_static_guard_links
            stop_condition_invariant_links = [int]$productionAcceptanceDossierGuard.contract_summary.stop_condition_invariant_links
            stop_condition_retained_artifact_links = [int]$productionAcceptanceDossierGuard.contract_summary.stop_condition_retained_artifact_links
            product_requirements = [int]$productionAcceptanceDossierGuard.contract_summary.product_requirements
            product_requirement_stop_condition_links = [int]$productionAcceptanceDossierGuard.contract_summary.product_requirement_stop_condition_links
            product_requirement_static_guard_links = [int]$productionAcceptanceDossierGuard.contract_summary.product_requirement_static_guard_links
            product_requirement_live_evidence_links = [int]$productionAcceptanceDossierGuard.contract_summary.product_requirement_live_evidence_links
            product_requirement_invariant_links = [int]$productionAcceptanceDossierGuard.contract_summary.product_requirement_invariant_links
            product_requirement_retained_artifact_links = [int]$productionAcceptanceDossierGuard.contract_summary.product_requirement_retained_artifact_links
            retained_dossier_artifacts = [int]$productionAcceptanceDossierGuard.contract_summary.retained_dossier_artifacts
            checks = @($productionAcceptanceDossierGuard.checks).Count
        }
        production_promotion_preflight_guard = [pscustomobject]@{
            evidence_file = [string]$productionPromotionPreflightGuard.evidence_file
            source_requirements = [int]$productionPromotionPreflightGuard.contract_summary.source_requirements
            synthetic_binding_checks = [int]$productionPromotionPreflightGuard.contract_summary.synthetic_binding_checks
            synthetic_negative_cases = [int]$productionPromotionPreflightGuard.contract_summary.synthetic_negative_cases
            site_mode_enabled = [bool]$productionPromotionPreflightGuard.contract_summary.site_mode_enabled
            site_mode_checks = [int]$productionPromotionPreflightGuard.contract_summary.site_mode_checks
            checks = @($productionPromotionPreflightGuard.checks).Count
        }
        production_promotion_site_preflight_guard = [pscustomobject]@{
            evidence_file = [string]$productionPromotionSitePreflightGuard.evidence_file
            manifest_file = [string]$productionPromotionSitePreflightInputs.manifest_path
            manifest_sha256 = [string]$productionPromotionSitePreflightInputs.manifest_sha256
            site_workbook_file = [string]$productionPromotionSitePreflightInputs.site_workbook_path
            source_manifest_file = [string]$productionPromotionSitePreflightInputs.source_manifest_path
            source_requirements = [int]$productionPromotionSitePreflightGuard.contract_summary.source_requirements
            synthetic_binding_checks = [int]$productionPromotionSitePreflightGuard.contract_summary.synthetic_binding_checks
            synthetic_negative_cases = [int]$productionPromotionSitePreflightGuard.contract_summary.synthetic_negative_cases
            site_mode_enabled = [bool]$productionPromotionSitePreflightGuard.contract_summary.site_mode_enabled
            site_mode_checks = [int]$productionPromotionSitePreflightGuard.contract_summary.site_mode_checks
            checks = @($productionPromotionSitePreflightGuard.checks).Count
        }
        production_dossier_verification_suite_proof = [pscustomobject]@{
            evidence_file = [string]$productionDossierVerificationSuiteProof.evidence_file
            test_exit_code = [int]$productionDossierVerificationSuiteProof.test_exit_code
            source_checks = [int]$productionDossierVerificationSuiteProof.check_count
            stdout_line_count = [int]$productionDossierVerificationSuiteProof.stdout_line_count
        }
        kubernetes_ha_render = [pscustomobject]@{
            skipped = [bool](Get-OptionalProperty -Object $verifiedManifestKubernetesHaRender -Name 'skipped' -Default $false)
            reason = [string](Get-OptionalProperty -Object $verifiedManifestKubernetesHaRender -Name 'reason' -Default '')
            verifier_log = Get-OptionalProperty -Object $verifiedManifestKubernetesHaRender -Name 'verifier_log'
            resources = [int](Get-OptionalProperty -Object $verifiedManifestKubernetesHaRenderResult -Name 'resources' -Default 0)
            gateway_ids = [int](Get-OptionalProperty -Object $verifiedManifestKubernetesHaRenderResult -Name 'gateway_ids' -Default 0)
            sessions_per_gateway_node = [int](Get-OptionalProperty -Object $verifiedManifestKubernetesHaRenderResult -Name 'sessions_per_gateway_node' -Default 0)
            max_concurrent_authorizations_per_gateway = [int](Get-OptionalProperty -Object $verifiedManifestKubernetesHaRenderResult -Name 'max_concurrent_authorizations_per_gateway' -Default 0)
            n_plus_one_surviving_gateway_nodes = [int](Get-OptionalProperty -Object $verifiedManifestKubernetesHaRenderResult -Name 'n_plus_one_surviving_gateway_nodes' -Default 0)
            n_plus_one_surviving_capacity = [int](Get-OptionalProperty -Object $verifiedManifestKubernetesHaRenderResult -Name 'n_plus_one_surviving_capacity' -Default 0)
        }
        kubernetes_production_guard = [pscustomobject]@{
            skipped = [bool](Get-OptionalProperty -Object $verifiedManifestKubernetesProductionGuard -Name 'skipped' -Default $false)
            reason = [string](Get-OptionalProperty -Object $verifiedManifestKubernetesProductionGuard -Name 'reason' -Default '')
            verifier_log = Get-OptionalProperty -Object $verifiedManifestKubernetesProductionGuard -Name 'verifier_log'
            production_resource_count = [int](Get-OptionalProperty -Object $verifiedManifestKubernetesProductionGuardResult -Name 'production_resource_count' -Default 0)
            production_hostNetwork_count = [int](Get-OptionalProperty -Object $verifiedManifestKubernetesProductionGuardResult -Name 'production_hostNetwork_count' -Default 0)
            production_daemonset_count = [int](Get-OptionalProperty -Object $verifiedManifestKubernetesProductionGuardResult -Name 'production_daemonset_count' -Default 0)
            experimental_production_exit = [int](Get-OptionalProperty -Object $verifiedManifestKubernetesProductionGuardResult -Name 'experimental_production_exit' -Default 0)
            pending_evidence_exit = [int](Get-OptionalProperty -Object $verifiedManifestKubernetesProductionGuardResult -Name 'pending_evidence_exit' -Default 0)
            placeholder_manifest_hash_exit = [int](Get-OptionalProperty -Object $verifiedManifestKubernetesProductionGuardResult -Name 'placeholder_manifest_hash_exit' -Default 0)
            acceptance_evidence_manifest_sha256 = [string](Get-OptionalProperty -Object $verifiedManifestKubernetesProductionGuardResult -Name 'acceptance_evidence_manifest_sha256' -Default '')
        }
        manifest = $verification.manifest
        artifact_count = [int]$verification.artifact_count
        steps = @($steps)
        result = 'success'
        proof_boundary = 'Local proof-pack orchestration only. Production still requires commissioned on-prem target-host evidence.'
    }
    $summaryPath = Join-Path $OutputDirectory 'summary.json'
    $summaryVerificationPath = Join-Path $OutputDirectory 'summary-verification.json'
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($summaryPath, (($summary | ConvertTo-Json -Depth 12) + "`n"), $utf8NoBom)
    $summaryVerificationArgs = @(
        '-NoProfile',
        '-ExecutionPolicy', 'Bypass',
        '-File', (Join-Path $PSScriptRoot 'verify-local-proof-pack-summary.ps1'),
        '-SummaryPath', $summaryPath
    )
    if ($SkipHaRender) {
        $summaryVerificationArgs += '-AllowSkippedHaRender'
    }
    $summaryVerification = Invoke-ProofStep `
        -Name 'verify-local-proof-pack-summary' `
        -FilePath $trustedPowerShell `
        -Arguments $summaryVerificationArgs
    if ($null -eq $summaryVerification -or [string]$summaryVerification.result -ne 'pass') {
        throw 'Local proof-pack summary verification did not pass.'
    }
    [System.IO.File]::WriteAllText($summaryVerificationPath, (($summaryVerification | ConvertTo-Json -Depth 8) + "`n"), $utf8NoBom)
    Write-Host "Local proof pack written to $OutputDirectory"
    $summary | ConvertTo-Json -Compress -Depth 12
}
catch {
    $summary = [pscustomobject]@{
        kind = 'secure-transmission.local-proof-pack.v1'
        generated_at_utc = (Get-Date).ToUniversalTime().ToString('o')
        output_directory = $OutputDirectory
        steps = @($steps)
        result = 'failed'
        error = $_.Exception.Message
    }
    $summaryPath = Join-Path $OutputDirectory 'summary.json'
    $summary | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $summaryPath -Encoding UTF8
    Write-Error $_
    exit 1
}
