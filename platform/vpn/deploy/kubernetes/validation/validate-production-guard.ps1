[CmdletBinding()]
param(
    [string]$HelmBin = 'helm',
    [string]$ChartPath = '.\deploy\kubernetes\charts\secure-transmission',
    [string]$ValuesPath = '.\deploy\kubernetes\validation\ci-values.yaml',
    [string]$ReleaseName = 'secure-transmission',
    [string]$Namespace = 'secure-transmission-control',
    [string]$KubeVersion = '1.36.3',
    [string]$ExpectedAcceptanceEvidenceManifestSha256 = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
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

function New-HelmTemplateArgs {
    param(
        [Parameter(Mandatory)]
        [string[]]$SetArgs
    )

    $args = @(
        'template', $ReleaseName, $script:ChartForHelm,
        '--namespace', $Namespace,
        '--values', $script:ValuesForHelm,
        '--kube-version', $KubeVersion
    )
    foreach ($entry in $SetArgs) {
        if ($entry.StartsWith('acceptanceEvidenceManifestSha256=', [System.StringComparison]::Ordinal) -or
            $entry.Contains('ProviderCommandJson=')) {
            $args += @('--set-string', $entry)
        }
        else {
            $args += @('--set', $entry)
        }
    }
    return $args
}

function Invoke-HelmTemplate {
    param(
        [Parameter(Mandatory)]
        [string[]]$SetArgs
    )

    $templateArgs = New-HelmTemplateArgs -SetArgs $SetArgs
    $previousErrorActionPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        if ($UseDockerHelm) {
            $dockerArgs = @(
                'run', '--rm', '--network=none',
                '--volume', $script:DockerVolume,
                '--workdir', '/work',
                $HelmDockerImage
            ) + $templateArgs
            $output = & docker @dockerArgs 2>&1
        }
        else {
            $output = & $HelmBin @templateArgs 2>&1
        }
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }

    return [pscustomobject]@{
        exitCode = $exitCode
        text = [string]::Join("`n", @($output))
    }
}

function Assert-RenderFailedWith {
    param(
        [Parameter(Mandatory)]
        [string]$Scenario,
        [Parameter(Mandatory)]
        [string[]]$SetArgs,
        [Parameter(Mandatory)]
        [string]$ExpectedMessage
    )

    $result = Invoke-HelmTemplate -SetArgs $SetArgs
    Assert-True ($result.exitCode -ne 0) "$Scenario should have been rejected by Helm validation."
    Assert-True ($result.text.Contains($ExpectedMessage)) "$Scenario failed, but did not include expected message: $ExpectedMessage`nActual output:`n$($result.text)"
    return $result
}

$chart = (Resolve-Path -LiteralPath $ChartPath).Path
$values = (Resolve-Path -LiteralPath $ValuesPath).Path
if (-not $UseDockerHelm -and -not (Get-Command $HelmBin -ErrorAction SilentlyContinue)) {
    throw "Helm executable '$HelmBin' was not found. Install the checksum-verified Helm version from deploy/kubernetes/validation/EVIDENCE.md or pass -HelmBin."
}

$script:ChartForHelm = $chart
$script:ValuesForHelm = $values
$script:DockerVolume = $null

if ($UseDockerHelm) {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        throw 'Docker executable was not found for -UseDockerHelm.'
    }
    $repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..\..')).Path
    $script:ChartForHelm = Get-RepoRelativePath -Root $repoRoot -Path $chart
    $script:ValuesForHelm = Get-RepoRelativePath -Root $repoRoot -Path $values
    $script:DockerVolume = "$($repoRoot):/work:ro"
}

$productionCryptoOverrides = @(
    'deploymentStage=production',
    'api.runtimeEnvironment=production',
    'api.releaseArtifactSigning.format=v2',
    'api.releaseArtifactSigning.mlDsa65KeyId=ci-render-only-release-ml-dsa65',
    'api.releaseArtifactSigning.mlDsa65ProviderCommandJson=["/bin/false"]',
    'tunnelBroker.assertionSigning.format=v2',
    'tunnelBroker.assertionSigning.acceptanceMode=ga',
    'tunnelBroker.assertionSigning.mlDsa65KeyId=ci-render-only-tunnel-ml-dsa65',
    'tunnelBroker.assertionSigning.acceptedMlDsa65KeyIds[0]=ci-render-only-tunnel-ml-dsa65',
    'tunnelBroker.assertionSigning.mlDsa65ProviderCommandJson=["/bin/false"]',
    'supportAssistant.enabled=true',
    'supportAssistant.modelVersion=ci-render-only-commissioned-model'
)

# These commands are schema/render fixtures only. /bin/false deliberately
# cannot sign and must never be represented as a commissioned provider.
$productionSystemdOverrides = $productionCryptoOverrides + @(
    'dataPlane.kubernetesManaged=false',
    'dataPlane.allowExperimentalKubernetesManagedDataPlane=false',
    'dataPlane.nodeResidentSystemdFirewallInstalled=true',
    'dataPlane.firewall.enabled=false',
    'dataPlane.gateway.enabled=false'
)

$experimentalFailure = Assert-RenderFailedWith `
    -Scenario 'production with Kubernetes-managed experimental data plane' `
    -SetArgs ($productionCryptoOverrides + @(
        'acceptanceEvidenceId=commissioned-acceptance-20260723',
        'dataPlane.kubernetesManaged=true',
        'dataPlane.allowExperimentalKubernetesManagedDataPlane=true',
        'dataPlane.nodeResidentSystemdFirewallInstalled=false',
        'dataPlane.firewall.enabled=true',
        'dataPlane.gateway.enabled=true'
    )) `
    -ExpectedMessage 'production requires the node-resident systemd firewall ordering; the cross-DaemonSet ordering is acceptance-only'

$pendingEvidenceFailure = Assert-RenderFailedWith `
    -Scenario 'production without commissioned acceptance evidence' `
    -SetArgs ($productionSystemdOverrides + @('acceptanceEvidenceId=PENDING_ACCEPTANCE')) `
    -ExpectedMessage 'production requires a commissioned acceptance-evidence identifier'

$placeholderManifestHashFailure = Assert-RenderFailedWith `
    -Scenario 'production with placeholder acceptance evidence manifest hash' `
    -SetArgs ($productionSystemdOverrides + @(
        'acceptanceEvidenceId=commissioned-acceptance-20260723',
        'acceptanceEvidenceManifestSha256=0000000000000000000000000000000000000000000000000000000000000000'
    )) `
    -ExpectedMessage 'production requires a non-placeholder acceptance evidence manifest SHA-256'

$productionRender = Invoke-HelmTemplate -SetArgs ($productionSystemdOverrides + @(
    'acceptanceEvidenceId=commissioned-acceptance-20260723',
    "acceptanceEvidenceManifestSha256=$ExpectedAcceptanceEvidenceManifestSha256"
))
Assert-True ($productionRender.exitCode -eq 0) "Production systemd-managed render failed unexpectedly:`n$($productionRender.text)"

$resourceCount = ([regex]::Matches($productionRender.text, '(?m)^kind:\s+')).Count
$hostNetworkCount = ([regex]::Matches($productionRender.text, '(?m)^\s*hostNetwork:\s+true\s*$')).Count
$daemonSetCount = ([regex]::Matches($productionRender.text, '(?m)^kind:\s+DaemonSet\s*$')).Count
Assert-True ($resourceCount -ge 17) "Expected at least 17 resources in production control-plane render; found $resourceCount."
Assert-True ($hostNetworkCount -eq 0) "Production systemd-managed render must not contain hostNetwork pods; found $hostNetworkCount."
Assert-True ($daemonSetCount -eq 0) "Production systemd-managed render must not contain Kubernetes data-plane DaemonSets; found $daemonSetCount."
Assert-True ($productionRender.text.Contains("secure-transmission.io/acceptance-evidence-manifest-sha256: `"$ExpectedAcceptanceEvidenceManifestSha256`"")) `
    'Production render must carry the exact verified acceptance evidence manifest hash as a pod annotation.'

[pscustomobject]@{
    kind = 'secure-transmission.kubernetes-production-guard.validated.v1'
    production_resource_count = $resourceCount
    production_hostNetwork_count = $hostNetworkCount
    production_daemonset_count = $daemonSetCount
    experimental_production_exit = $experimentalFailure.exitCode
    pending_evidence_exit = $pendingEvidenceFailure.exitCode
    placeholder_manifest_hash_exit = $placeholderManifestHashFailure.exitCode
    acceptance_evidence_manifest_sha256 = $ExpectedAcceptanceEvidenceManifestSha256
    proof_boundary = 'Render-only production safety evidence; live cluster, node-resident systemd firewall, load balancer, no-bypass acceptance evidence, and signed manifest custody remain separate gates.'
} | ConvertTo-Json -Compress
