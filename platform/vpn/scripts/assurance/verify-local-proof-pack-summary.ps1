[CmdletBinding()]
param(
    [string]$SummaryPath,
    [switch]$AllowSkippedHaRender
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$requiredLocalProofPackSteps = @(
    'server-gateway-policy-materialization',
    'gateway-revocation-latency',
    'firewall-tuple-removal',
    'revoke-to-firewall-policy',
    'firewall-production-config-guard',
    'gateway-production-config-guard',
    'gateway-ack-rotation',
    'firewall-gateway-ack-rotation',
    'systemd-dac-guard',
    'linux-dataplane-commissioning-guard',
    'target-packet-path-acceptance-guard',
    'target-packet-path-evidence-bundle-verification',
    'vpn-ha-traffic-acceptance-guard',
    'gateway-fleet-lifecycle-acceptance-guard',
    'gateway-production-config-guard',
    'kubeadm-ha-bootstrap-guard',
    'onprem-site-workbook-guard',
    'onprem-dependencies-commissioning-guard',
    'external-ha-services-acceptance-guard',
    'operations-resilience-acceptance-guard',
    'entropy-key-rotation-acceptance-guard',
    'security-assurance-acceptance-guard',
    'production-identity-pki-acceptance-guard',
    'broker-edge-mtls-crl-acceptance-guard',
    'admin-control-plane-acceptance-guard',
    'offline-supply-chain-acceptance-guard',
    'external-access-contract-guard',
    'kubernetes-dataplane-acceptance-guard',
    'windows-client-commissioning-guard',
    'windows-client-dotnet-acceptance',
    'windows-client-release-acceptance-guard',
    'windows-client-installer-enrollment-acceptance-guard',
    'windows-client-app-guard-dns-acceptance-guard',
    'windows-client-bypass-acceptance-guard',
    'windows-client-production-promotion-guard',
    'production-acceptance-dossier-guard',
    'production-promotion-preflight-guard',
    'production-dossier-verification-suite-proof',
    'write-demo-evidence-manifest',
    'verify-demo-evidence-manifest',
    'production-promotion-site-preflight-guard'
)

function Resolve-LatestSummary {
    $parent = Join-Path $root 'deploy\runtime\tunnel\evidence'
    $candidate = Get-ChildItem -LiteralPath $parent -Directory -Filter 'local-proof-pack-*' -ErrorAction SilentlyContinue |
        ForEach-Object { Join-Path $_.FullName 'summary.json' } |
        Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } |
        ForEach-Object {
            $item = Get-Item -LiteralPath $_
            $summary = $null
            try {
                $summary = Read-JsonFile -Path $item.FullName
            }
            catch {
                $summary = $null
            }
            [pscustomobject]@{
                item = $item
                summary = $summary
            }
        } |
        Where-Object {
            $null -ne $_.summary -and
            [string]$_.summary.kind -eq 'secure-transmission.local-proof-pack.v1' -and
            [string]$_.summary.result -eq 'success'
        } |
        ForEach-Object { $_.item } |
        Sort-Object LastWriteTimeUtc -Descending |
        Select-Object -First 1

    if ($null -eq $candidate) {
        throw "No successful local proof-pack summary.json was found under $parent."
    }
    # Pick the newest successful proof-pack summary by default. Retained failed
    # proof-pack attempts remain available for explicit forensic verification,
    # but they must not shadow the latest usable handoff evidence.
    return [string]$candidate.FullName
}

function Read-JsonFile {
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    return Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json
}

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

function Assert-FileSha256 {
    param(
        [Parameter(Mandatory)]
        [string]$Path,
        [Parameter(Mandatory)]
        [string]$ExpectedSha256,
        [Parameter(Mandatory)]
        [string]$Label
    )

    Assert-True (Test-Path -LiteralPath $Path -PathType Leaf) "$Label file is missing."
    Assert-True ($ExpectedSha256 -match '^[a-f0-9]{64}$') "$Label expected SHA-256 is invalid."
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
    Assert-True ($actual -eq $ExpectedSha256) "$Label SHA-256 mismatch."
    return $actual
}

function Test-HasSentinel {
    param(
        [Parameter(Mandatory)]
        [string]$Source
    )

    return $Source -match 'CHANGE_ME|PENDING_ACCEPTANCE|REPLACE_WITH_'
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

function Assert-NamedCheckPassed {
    param(
        [Parameter(Mandatory)]
        [object[]]$Checks,
        [Parameter(Mandatory)]
        [string]$Name,
        [Parameter(Mandatory)]
        [string]$Label
    )

    $matchedCheck = @($Checks | Where-Object { [string]$_.name -eq $Name })
    Assert-True ($matchedCheck.Count -eq 1) "$Label evidence did not retain the $Name policy check."
    Assert-True ([bool]$matchedCheck[0].passed) "$Label $Name policy check did not pass."
}

function Assert-StringArray {
    param(
        [AllowNull()]
        [object]$Value,
        [Parameter(Mandatory)]
        [int]$ExpectedCount,
        [Parameter(Mandatory)]
        [string]$Label
    )

    Assert-True ($null -ne $Value) "$Label must be retained."
    $items = @($Value)
    Assert-True ($items.Count -eq $ExpectedCount) "$Label count mismatch."
    foreach ($item in $items) {
        Assert-True (-not [string]::IsNullOrWhiteSpace([string]$item)) "$Label must contain only non-empty strings."
    }
    Assert-True (@($items | Select-Object -Unique).Count -eq $items.Count) "$Label must contain unique strings."
    return $items
}

function Assert-StringArrayMatches {
    param(
        [AllowNull()]
        [object]$Actual,
        [AllowNull()]
        [object]$Expected,
        [Parameter(Mandatory)]
        [string]$Label
    )

    $expectedItems = @(Assert-StringArray -Value $Expected -ExpectedCount @($Expected).Count -Label "$Label summary values")
    $actualItems = @(Assert-StringArray -Value $Actual -ExpectedCount $expectedItems.Count -Label "$Label evidence values")
    for ($index = 0; $index -lt $actualItems.Count; $index += 1) {
        Assert-True ([string]$actualItems[$index] -eq [string]$expectedItems[$index]) "$Label value mismatch."
    }
}

function Assert-RejectedCheckPassed {
    param(
        [Parameter(Mandatory)]
        [object[]]$Rejected,
        [Parameter(Mandatory)]
        [string]$Name,
        [Parameter(Mandatory)]
        [string]$ExpectedCode,
        [Parameter(Mandatory)]
        [string]$Label
    )

    $matchedCheck = @($Rejected | Where-Object { [string]$_.name -eq $Name })
    Assert-True ($matchedCheck.Count -eq 1) "$Label evidence did not retain the $Name rejection case."
    Assert-True ([bool]$matchedCheck[0].passed) "$Label $Name rejection case did not pass."
    Assert-True ([string]$matchedCheck[0].expected_code -eq $ExpectedCode) "$Label $Name rejection case expected code drifted."
    Assert-True ([string]$matchedCheck[0].actual_code -eq $ExpectedCode) "$Label $Name rejection case actual code drifted."
}

function Resolve-ProofPackLocalPath {
    param(
        [Parameter(Mandatory)]
        [string]$ProofPackDirectory,
        [Parameter(Mandatory)]
        [string]$RecordedPath,
        [Parameter(Mandatory)]
        [string]$RelativePath,
        [Parameter(Mandatory)]
        [string]$Label
    )

    $localPath = Join-Path $ProofPackDirectory $RelativePath
    if (Test-Path -LiteralPath $localPath -PathType Leaf) {
        # Prefer the file embedded beside the supplied summary.json. A copied
        # proof pack may retain an absolute path from the original build
        # workstation; hash-binding the embedded file keeps verification
        # portable without trusting that workstation-specific path.
        return (Resolve-Path -LiteralPath $localPath).Path
    }

    Assert-True (Test-Path -LiteralPath $RecordedPath -PathType Leaf) "$Label file is missing."
    return (Resolve-Path -LiteralPath $RecordedPath).Path
}

if (-not $SummaryPath) {
    $SummaryPath = Resolve-LatestSummary
}
elseif (Test-Path -LiteralPath $SummaryPath -PathType Container) {
    $SummaryPath = Join-Path $SummaryPath 'summary.json'
}

$SummaryPath = (Resolve-Path -LiteralPath $SummaryPath).Path
$proofPackDirectory = Split-Path -Parent $SummaryPath
$summary = Read-JsonFile -Path $SummaryPath

Assert-True ([string]$summary.kind -eq 'secure-transmission.local-proof-pack.v1') 'Local proof-pack summary has an unexpected kind.'
Assert-True ([string]$summary.result -eq 'success') 'Local proof-pack summary did not report success.'
$summaryHaRenderMode = Get-OptionalProperty -Object $summary -Name 'kubernetes_ha_render'
$summaryProductionGuardMode = Get-OptionalProperty -Object $summary -Name 'kubernetes_production_guard'
$summaryHaRenderSkippedMode = [bool](Get-OptionalProperty -Object $summaryHaRenderMode -Name 'skipped' -Default $false)
$summaryProductionGuardSkippedMode = [bool](Get-OptionalProperty -Object $summaryProductionGuardMode -Name 'skipped' -Default $false)
if ($summaryHaRenderSkippedMode -and -not [bool]$AllowSkippedHaRender) {
    Assert-True $false 'Local proof-pack summary reports Kubernetes HA render as skipped.'
}
if ($summaryProductionGuardSkippedMode -and -not [bool]$AllowSkippedHaRender) {
    Assert-True $false 'Local proof-pack summary reports Kubernetes production guard as skipped.'
}
$minimumArtifactCount = if ($summaryHaRenderSkippedMode -or $summaryProductionGuardSkippedMode) { 41 } else { 43 }
$artifactCountMessage = if ($summaryHaRenderSkippedMode -or $summaryProductionGuardSkippedMode) {
    'Local proof-pack summary retained too few artifacts for a skipped Helm-render IPsec proof pack.'
}
else {
    'Local proof-pack summary retained too few artifacts for a full Helm-render IPsec proof pack.'
}
Assert-True ([int]$summary.artifact_count -ge $minimumArtifactCount) $artifactCountMessage

$recordedManifestPath = [string]$summary.manifest.path
$manifestSha256 = [string]$summary.manifest.sha256
$manifestPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath $recordedManifestPath -RelativePath 'demo-evidence-manifest\manifest.json' -Label 'local proof-pack manifest'
Assert-FileSha256 -Path $manifestPath -ExpectedSha256 $manifestSha256 -Label 'local proof-pack manifest' | Out-Null
$manifest = Read-JsonFile -Path $manifestPath
Assert-True ([string]$manifest.kind -eq 'secure-transmission.demo-evidence-manifest.v1') 'Local proof-pack manifest has an unexpected kind.'
Assert-True ([int]$manifest.artifact_count -eq [int]$summary.artifact_count) 'Local proof-pack summary artifact_count does not match the manifest.'
$summaryDemoAcceptance = Get-OptionalProperty -Object $summary -Name 'demo_acceptance' -Default ([pscustomobject]@{})
$manifestDemoAcceptance = Get-OptionalProperty -Object $manifest -Name 'demo_acceptance' -Default ([pscustomobject]@{})
if ([bool](Get-OptionalProperty -Object $summary -Name 'refreshed_demo_acceptance' -Default $false)) {
    Assert-True ([bool](Get-OptionalProperty -Object $summaryDemoAcceptance -Name 'refreshed' -Default $false)) 'Local proof-pack summary did not retain refreshed demo-acceptance status.'
    $summaryRequirePromptFreeDemoRoot = Get-OptionalProperty -Object $summary -Name 'require_prompt_free_demo_root' -Default $null
    $summaryDemoRequirePromptFreeDemoRoot = Get-OptionalProperty -Object $summaryDemoAcceptance -Name 'require_prompt_free_demo_root' -Default $null
    $manifestRequirePromptFreeDemoRoot = Get-OptionalProperty -Object $manifestDemoAcceptance -Name 'require_prompt_free_demo_root' -Default $null
    Assert-True ($null -ne $summaryRequirePromptFreeDemoRoot -and $summaryRequirePromptFreeDemoRoot -is [bool]) 'Local proof-pack summary did not retain the prompt-free demo root requirement flag.'
    Assert-True ($null -ne $summaryDemoRequirePromptFreeDemoRoot -and $summaryDemoRequirePromptFreeDemoRoot -is [bool]) 'Local proof-pack summary demo acceptance did not retain the prompt-free demo root requirement flag.'
    Assert-True ($null -ne $manifestRequirePromptFreeDemoRoot -and $manifestRequirePromptFreeDemoRoot -is [bool]) 'Local proof-pack manifest did not retain the prompt-free demo root requirement flag.'
    Assert-True ([bool]$summaryRequirePromptFreeDemoRoot -eq [bool]$summaryDemoRequirePromptFreeDemoRoot) 'Local proof-pack summary prompt-free demo root requirement flag drifted between top-level and demo acceptance.'
    Assert-True ([bool]$summaryRequirePromptFreeDemoRoot -eq [bool]$manifestRequirePromptFreeDemoRoot) 'Local proof-pack manifest prompt-free demo root requirement flag did not match the summary.'
    Assert-True ([bool](Get-OptionalProperty -Object $summaryDemoAcceptance -Name 'integrity_manifest_verified_all_bundles' -Default $false)) 'Local proof-pack summary did not retain integrity-verified demo client bundles.'
    Assert-True ([bool](Get-OptionalProperty -Object $manifestDemoAcceptance -Name 'integrity_manifest_verified_all_bundles' -Default $false)) 'Local proof-pack manifest did not retain integrity-verified demo client bundles.'
    Assert-True ([bool](Get-OptionalProperty -Object $summaryDemoAcceptance -Name 'required_demo_tcp_reachability_present_all_bundles' -Default $false)) 'Local proof-pack summary did not retain TCP 8443/9443 reachability for demo client bundles.'
    Assert-True ([bool](Get-OptionalProperty -Object $manifestDemoAcceptance -Name 'required_demo_tcp_reachability_present_all_bundles' -Default $false)) 'Local proof-pack manifest did not retain TCP 8443/9443 reachability for demo client bundles.'
    $summaryPromptFreeDemoRootReadyAllBundles = Get-OptionalProperty -Object $summaryDemoAcceptance -Name 'prompt_free_demo_root_ready_all_bundles' -Default $null
    $manifestPromptFreeDemoRootReadyAllBundles = Get-OptionalProperty -Object $manifestDemoAcceptance -Name 'prompt_free_demo_root_ready_all_bundles' -Default $null
    Assert-True ($null -ne $summaryPromptFreeDemoRootReadyAllBundles -and $summaryPromptFreeDemoRootReadyAllBundles -is [bool]) 'Local proof-pack summary did not retain prompt-free demo root trust readiness status for demo client bundles.'
    Assert-True ($null -ne $manifestPromptFreeDemoRootReadyAllBundles -and $manifestPromptFreeDemoRootReadyAllBundles -is [bool]) 'Local proof-pack manifest did not retain prompt-free demo root trust readiness status for demo client bundles.'
    if ([bool]$summaryRequirePromptFreeDemoRoot) {
        Assert-True ([bool]$summaryPromptFreeDemoRootReadyAllBundles) 'Local proof-pack summary required prompt-free demo root readiness but retained an unready client bundle.'
        Assert-True ([bool]$manifestPromptFreeDemoRootReadyAllBundles) 'Local proof-pack manifest required prompt-free demo root readiness but retained an unready client bundle.'
    }
    Assert-True ([bool](Get-OptionalProperty -Object $summaryDemoAcceptance -Name 'ready_for_browser_demo_all_bundles' -Default $false)) 'Local proof-pack summary did not retain browser-demo readiness for demo client bundles.'
    Assert-True ([bool](Get-OptionalProperty -Object $manifestDemoAcceptance -Name 'ready_for_browser_demo_all_bundles' -Default $false)) 'Local proof-pack manifest did not retain browser-demo readiness for demo client bundles.'
    Assert-True ([bool](Get-OptionalProperty -Object $summaryDemoAcceptance -Name 'production_enrollment_guard_rejected_all_bundles' -Default $false)) 'Local proof-pack summary did not retain production-enrollment guard rejection for demo PFX bundles.'
    Assert-True ([bool](Get-OptionalProperty -Object $manifestDemoAcceptance -Name 'production_enrollment_guard_rejected_all_bundles' -Default $false)) 'Local proof-pack manifest did not retain production-enrollment guard rejection for demo PFX bundles.'
}
if ([bool](Get-OptionalProperty -Object $summaryDemoAcceptance -Name 'tunnel_login_proof_requested' -Default $false)) {
    $manifestTunnelLoginProof = Get-OptionalProperty -Object $manifestDemoAcceptance -Name 'tunnel_login_proof' -Default ([pscustomobject]@{})
    Assert-True ([bool](Get-OptionalProperty -Object $manifestDemoAcceptance -Name 'tunnel_login_proof_requested' -Default $false)) 'Local proof-pack manifest did not retain requested tunnel-login proof status.'
    Assert-True ([bool](Get-OptionalProperty -Object $summaryDemoAcceptance -Name 'tunnel_login_proof_retained' -Default $false)) 'Local proof-pack summary says requested tunnel-login proof was not retained.'
    Assert-True ([bool](Get-OptionalProperty -Object $manifestTunnelLoginProof -Name 'retained' -Default $false)) 'Local proof-pack manifest did not retain requested tunnel-login proof.'
    Assert-True ([string](Get-OptionalProperty -Object $manifestTunnelLoginProof -Name 'identity_source') -eq 'demo-login') 'Local proof-pack manifest tunnel-login proof did not retain demo-login identity source.'
    Assert-True ([string](Get-OptionalProperty -Object $manifestTunnelLoginProof -Name 'tls_protocol') -eq 'TLSv1.3') 'Local proof-pack manifest tunnel-login proof did not retain client-to-gateway TLS 1.3.'
}
$productionDossierLiveEvidenceReadiness = Get-OptionalProperty -Object $manifest -Name 'production_dossier_live_evidence_readiness'
Assert-True ($null -ne $productionDossierLiveEvidenceReadiness) 'Local proof-pack manifest lacks production dossier live-evidence readiness source retention.'
Assert-True ([int]$productionDossierLiveEvidenceReadiness.product_requirements -eq 8) 'Local proof-pack manifest did not retain the eight production product-requirement readiness rows.'
$readinessWriterSourcePath = [string]$productionDossierLiveEvidenceReadiness.writer_source.path
$readinessWriterSourceSha256 = [string]$productionDossierLiveEvidenceReadiness.writer_source.sha256
Assert-True ($readinessWriterSourcePath.Length -gt 0) 'Local proof-pack manifest lacks the live-evidence readiness writer source path.'
Assert-True ($readinessWriterSourceSha256 -match '^[a-f0-9]{64}$') 'Local proof-pack manifest lacks a valid live-evidence readiness writer source SHA-256.'
Assert-FileSha256 -Path $readinessWriterSourcePath -ExpectedSha256 $readinessWriterSourceSha256 -Label 'production dossier live-evidence readiness writer source' | Out-Null
$readinessWriterSource = Get-Content -Raw -LiteralPath $readinessWriterSourcePath
$requiredProductionDossierLiveEvidenceReadinessSourceLocks = @(
    'productionProductRequirementTraceability',
    'product_requirement_live_evidence_readiness',
    'product_requirements_ready',
    'per-product-requirement live-evidence readiness',
    'semantic live-evidence artifact has evidenceArtifactSha256 map',
    'semantic evidence artifact ${evidenceArtifactName} has SHA-256 binding'
)
foreach ($requiredSourceLock in $requiredProductionDossierLiveEvidenceReadinessSourceLocks) {
    Assert-True (@($productionDossierLiveEvidenceReadiness.required_source_locks | Where-Object { [string]$_ -eq $requiredSourceLock }).Count -eq 1) "Local proof-pack manifest is missing live-evidence readiness source lock: $requiredSourceLock"
    Assert-True ($readinessWriterSource.Contains($requiredSourceLock)) "Production dossier live-evidence readiness writer source is missing source lock: $requiredSourceLock"
}
Assert-True ([string]$productionDossierLiveEvidenceReadiness.proof_boundary -match 'not itself completed live on-prem evidence') 'Local proof-pack manifest blurred live-evidence readiness source retention with completed live evidence.'

$proofPackSteps = @($summary.steps)
$expectedLocalProofPackSteps = @($requiredLocalProofPackSteps)
if ([bool](Get-OptionalProperty -Object $summary -Name 'refreshed_demo_acceptance' -Default $false)) {
    $expectedLocalProofPackSteps = @($requiredLocalProofPackSteps[0]) + @('demo-acceptance') + @($requiredLocalProofPackSteps[1..($requiredLocalProofPackSteps.Count - 1)])
}
Assert-True ($proofPackSteps.Count -eq $expectedLocalProofPackSteps.Count) 'Local proof-pack summary did not retain the exact required step orchestration.'
$proofPackStepRecords = @()
for ($index = 0; $index -lt $expectedLocalProofPackSteps.Count; $index++) {
    $expectedStepName = [string]$expectedLocalProofPackSteps[$index]
    $step = $proofPackSteps[$index]
    Assert-True ([string]$step.name -eq $expectedStepName) "Local proof-pack step $($index + 1) drifted from $expectedStepName."
    Assert-True ([int]$step.exit_code -eq 0) "Local proof-pack step $expectedStepName did not retain a zero exit code."
    $stepLogPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$step.log) -RelativePath "$expectedStepName.log" -Label "Local proof-pack $expectedStepName step log"
    $proofPackStepRecords += [pscustomobject]@{
        name = $expectedStepName
        log = $stepLogPath
    }
}

$summaryHaRender = Get-OptionalProperty -Object $summary -Name 'kubernetes_ha_render'
$manifestHaRender = Get-OptionalProperty -Object $manifest -Name 'kubernetes_ha_render'
Assert-True ($null -ne $summaryHaRender) 'Local proof-pack summary lacks Kubernetes HA render evidence.'
Assert-True ($null -ne $manifestHaRender) 'Local proof-pack manifest lacks Kubernetes HA render evidence.'
$summaryHaRenderSkipped = [bool](Get-OptionalProperty -Object $summaryHaRender -Name 'skipped' -Default $false)
$manifestHaRenderSkipped = [bool](Get-OptionalProperty -Object $manifestHaRender -Name 'skipped' -Default $false)
$haRenderLogPath = $null
if ($summaryHaRenderSkipped -or $manifestHaRenderSkipped) {
    Assert-True ([bool]$AllowSkippedHaRender) 'Local proof-pack summary reports Kubernetes HA render as skipped.'
    Assert-True ($summaryHaRenderSkipped -and $manifestHaRenderSkipped) 'Kubernetes HA render skipped status drifted between summary and manifest.'
    Assert-True ([string](Get-OptionalProperty -Object $summaryHaRender -Name 'reason' -Default '') -eq 'SkipHaRender was supplied') 'Local proof-pack summary did not retain the skipped HA render reason.'
    Assert-True ([string](Get-OptionalProperty -Object $manifestHaRender -Name 'reason' -Default '') -eq 'SkipHaRender was supplied') 'Local proof-pack manifest did not retain the skipped HA render reason.'
}
else {
    Assert-True ([string]$manifestHaRender.result.kind -eq 'secure-transmission.kubernetes-ha-render.validated.v1') 'Kubernetes HA render result kind mismatch.'
    $haRenderLogPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$summaryHaRender.verifier_log.path) -RelativePath 'demo-evidence-manifest\ha-render.log' -Label 'Kubernetes HA render verifier log'
    $haRenderLogSha256 = [string]$summaryHaRender.verifier_log.sha256
    Assert-True ([string]$manifestHaRender.verifier_log.path -eq [string]$summaryHaRender.verifier_log.path) 'Kubernetes HA render verifier log path drifted between summary and manifest.'
    Assert-True ([string]$manifestHaRender.verifier_log.sha256 -eq $haRenderLogSha256) 'Kubernetes HA render verifier log SHA drifted between summary and manifest.'
    Assert-FileSha256 -Path $haRenderLogPath -ExpectedSha256 $haRenderLogSha256 -Label 'Kubernetes HA render verifier log' | Out-Null
    Assert-True ([int]$summaryHaRender.resources -eq [int]$manifestHaRender.result.resources) 'Kubernetes HA render resource count drifted between summary and manifest.'
    Assert-True ([int]$summaryHaRender.resources -ge 23) 'Kubernetes HA render summary retained too few resources.'
    Assert-True ([int]$summaryHaRender.gateway_ids -eq [int]$manifestHaRender.result.gateway_ids) 'Kubernetes HA render gateway ID count drifted between summary and manifest.'
    Assert-True ([int]$summaryHaRender.gateway_ids -ge 4) 'Kubernetes HA render summary retained too few gateway IDs.'
    Assert-True ([int]$summaryHaRender.sessions_per_gateway_node -eq [int]$manifestHaRender.result.sessions_per_gateway_node) 'Kubernetes HA render sessions-per-gateway count drifted between summary and manifest.'
    Assert-True ([int]$summaryHaRender.sessions_per_gateway_node -eq 100) 'Kubernetes HA render summary did not retain the 100-session gateway cap.'
    Assert-True ([int]$summaryHaRender.max_concurrent_authorizations_per_gateway -eq [int]$manifestHaRender.result.max_concurrent_authorizations_per_gateway) 'Kubernetes HA render per-gateway CONNECT authorization cap drifted between summary and manifest.'
    Assert-True ([int]$summaryHaRender.max_concurrent_authorizations_per_gateway -ge 1) 'Kubernetes HA render summary did not retain a positive per-gateway CONNECT authorization cap.'
    Assert-True ([int]$summaryHaRender.max_concurrent_authorizations_per_gateway -le [int]$summaryHaRender.sessions_per_gateway_node) 'Kubernetes HA render summary allowed per-gateway CONNECT authorization overcommit.'
    Assert-True ([int]$summaryHaRender.n_plus_one_surviving_gateway_nodes -eq [int]$manifestHaRender.result.n_plus_one_surviving_gateway_nodes) 'Kubernetes HA render surviving-node count drifted between summary and manifest.'
    Assert-True ([int]$summaryHaRender.n_plus_one_surviving_gateway_nodes -eq 3) 'Kubernetes HA render summary did not retain three surviving gateway/firewall workers.'
    Assert-True ([int]$summaryHaRender.n_plus_one_surviving_capacity -eq [int]$manifestHaRender.result.n_plus_one_surviving_capacity) 'Kubernetes HA render surviving capacity drifted between summary and manifest.'
    Assert-True ([int]$summaryHaRender.n_plus_one_surviving_capacity -ge 300) 'Kubernetes HA render summary did not retain 300-session N+1 surviving capacity.'
}

$summaryProductionGuard = Get-OptionalProperty -Object $summary -Name 'kubernetes_production_guard'
$manifestProductionGuard = Get-OptionalProperty -Object $manifest -Name 'kubernetes_production_guard'
Assert-True ($null -ne $summaryProductionGuard) 'Local proof-pack summary lacks Kubernetes production guard evidence.'
Assert-True ($null -ne $manifestProductionGuard) 'Local proof-pack manifest lacks Kubernetes production guard evidence.'
$summaryProductionGuardSkipped = [bool](Get-OptionalProperty -Object $summaryProductionGuard -Name 'skipped' -Default $false)
$manifestProductionGuardSkipped = [bool](Get-OptionalProperty -Object $manifestProductionGuard -Name 'skipped' -Default $false)
$productionGuardLogPath = $null
if ($summaryProductionGuardSkipped -or $manifestProductionGuardSkipped) {
    Assert-True ([bool]$AllowSkippedHaRender) 'Local proof-pack summary reports Kubernetes production guard as skipped.'
    Assert-True ($summaryProductionGuardSkipped -and $manifestProductionGuardSkipped) 'Kubernetes production guard skipped status drifted between summary and manifest.'
    Assert-True ([string](Get-OptionalProperty -Object $summaryProductionGuard -Name 'reason' -Default '') -eq 'SkipHaRender was supplied') 'Local proof-pack summary did not retain the skipped production guard reason.'
    Assert-True ([string](Get-OptionalProperty -Object $manifestProductionGuard -Name 'reason' -Default '') -eq 'SkipHaRender was supplied') 'Local proof-pack manifest did not retain the skipped production guard reason.'
}
else {
    Assert-True ([string]$manifestProductionGuard.result.kind -eq 'secure-transmission.kubernetes-production-guard.validated.v1') 'Kubernetes production guard result kind mismatch.'
    $productionGuardLogPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$summaryProductionGuard.verifier_log.path) -RelativePath 'demo-evidence-manifest\production-guard.log' -Label 'Kubernetes production guard verifier log'
    $productionGuardLogSha256 = [string]$summaryProductionGuard.verifier_log.sha256
    Assert-True ([string]$manifestProductionGuard.verifier_log.path -eq [string]$summaryProductionGuard.verifier_log.path) 'Kubernetes production guard verifier log path drifted between summary and manifest.'
    Assert-True ([string]$manifestProductionGuard.verifier_log.sha256 -eq $productionGuardLogSha256) 'Kubernetes production guard verifier log SHA drifted between summary and manifest.'
    Assert-FileSha256 -Path $productionGuardLogPath -ExpectedSha256 $productionGuardLogSha256 -Label 'Kubernetes production guard verifier log' | Out-Null
    Assert-True ([int]$summaryProductionGuard.production_resource_count -eq [int]$manifestProductionGuard.result.production_resource_count) 'Kubernetes production guard resource count drifted between summary and manifest.'
    Assert-True ([int]$summaryProductionGuard.production_resource_count -ge 17) 'Kubernetes production guard summary retained too few production resources.'
    Assert-True ([int]$summaryProductionGuard.production_hostNetwork_count -eq [int]$manifestProductionGuard.result.production_hostNetwork_count) 'Kubernetes production guard hostNetwork count drifted between summary and manifest.'
    Assert-True ([int]$summaryProductionGuard.production_hostNetwork_count -eq 0) 'Kubernetes production guard summary retained production hostNetwork pods.'
    Assert-True ([int]$summaryProductionGuard.production_daemonset_count -eq [int]$manifestProductionGuard.result.production_daemonset_count) 'Kubernetes production guard DaemonSet count drifted between summary and manifest.'
    Assert-True ([int]$summaryProductionGuard.production_daemonset_count -eq 0) 'Kubernetes production guard summary retained production data-plane DaemonSets.'
    Assert-True ([int]$summaryProductionGuard.experimental_production_exit -ne 0) 'Kubernetes production guard summary did not retain experimental production rejection.'
    Assert-True ([int]$summaryProductionGuard.pending_evidence_exit -ne 0) 'Kubernetes production guard summary did not retain pending-evidence rejection.'
    Assert-True ([int]$summaryProductionGuard.placeholder_manifest_hash_exit -ne 0) 'Kubernetes production guard summary did not retain placeholder manifest-hash rejection.'
    Assert-True ([string]$summaryProductionGuard.acceptance_evidence_manifest_sha256 -eq [string]$manifestProductionGuard.result.acceptance_evidence_manifest_sha256) 'Kubernetes production guard acceptance manifest SHA drifted between summary and manifest.'
    Assert-True ([string]$summaryProductionGuard.acceptance_evidence_manifest_sha256 -match '^[a-f0-9]{64}$') 'Kubernetes production guard retained invalid acceptance manifest SHA.'
}

$serverGatewayPolicyMaterialization = Get-OptionalProperty -Object $summary -Name 'server_gateway_policy_materialization'
Assert-True ($null -ne $serverGatewayPolicyMaterialization) 'Local proof-pack summary lacks server gateway policy materialization evidence.'
Assert-True ([int]$serverGatewayPolicyMaterialization.target_sessions -ge 300) 'Server gateway policy materialization summary retained too few target sessions.'
Assert-True ([int]$serverGatewayPolicyMaterialization.expected_tuple_count -ge 300) 'Server gateway policy materialization summary retained too few expected firewall tuples.'
$serverGatewayPolicyMaterializationPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$serverGatewayPolicyMaterialization.evidence_file) -RelativePath 'server-gateway-policy-materialization.log' -Label 'Server gateway policy materialization evidence'
$serverGatewayPolicyMaterializationEvidence = Read-JsonFile -Path $serverGatewayPolicyMaterializationPath
Assert-True ([string]$serverGatewayPolicyMaterializationEvidence.kind -eq 'secure-transmission.server-gateway-policy-materialization-result.v1') 'Server gateway policy materialization evidence has an unexpected kind.'
Assert-True ([string]$serverGatewayPolicyMaterializationEvidence.result -eq 'pass') 'Server gateway policy materialization evidence did not pass.'
Assert-True ([int]$serverGatewayPolicyMaterializationEvidence.target_sessions -eq [int]$serverGatewayPolicyMaterialization.target_sessions) 'Server gateway policy materialization target session count mismatch.'
Assert-True ([int]$serverGatewayPolicyMaterializationEvidence.expected_tuple_count -eq [int]$serverGatewayPolicyMaterialization.expected_tuple_count) 'Server gateway policy materialization tuple count mismatch.'
Assert-True ([string]$serverGatewayPolicyMaterializationEvidence.expected_protocol -eq 'tcp') 'Server gateway policy materialization did not retain TCP tuple protocol.'
Assert-True ([int]$serverGatewayPolicyMaterializationEvidence.expected_destination_port -eq 8443) 'Server gateway policy materialization did not retain protected application destination port.'
Assert-True ([int]$serverGatewayPolicyMaterializationEvidence.test_exit -eq 0) 'Server gateway policy materialization route test failed.'
Assert-True ([int]$serverGatewayPolicyMaterializationEvidence.publication_safety_test_exit -eq 0) 'Server gateway policy materialization publication safety tests failed.'
Assert-True ([int]$serverGatewayPolicyMaterializationEvidence.policy_decision_safety_test_exit -eq 0) 'Server gateway policy materialization policy decision safety tests failed.'
Assert-True ([int]$serverGatewayPolicyMaterializationEvidence.artifact_safety_test_exit -eq 0) 'Server gateway policy materialization artifact safety tests failed.'
Assert-True ([int]$serverGatewayPolicyMaterializationEvidence.demo_device_access_test_exit -eq 0) 'Server gateway policy materialization demo device access tests failed.'
$serverGatewayMaterializationRequiredChecks = @(
    @{ Checks = @($serverGatewayPolicyMaterializationEvidence.source_checks); Name = '300 tuple count' },
    @{ Checks = @($serverGatewayPolicyMaterializationEvidence.source_checks); Name = '300 unique source IPs' },
    @{ Checks = @($serverGatewayPolicyMaterializationEvidence.source_checks); Name = 'signed firewall snapshot payload includes policy epoch' },
    @{ Checks = @($serverGatewayPolicyMaterializationEvidence.publication_safety_checks); Name = 'unsafe publication is rejected before audited write' },
    @{ Checks = @($serverGatewayPolicyMaterializationEvidence.policy_decision_safety_checks); Name = 'policy evaluation denies unsafe published manifests' },
    @{ Checks = @($serverGatewayPolicyMaterializationEvidence.artifact_safety_checks); Name = 'artifact verifier enforces signed gateway policy epoch freshness' },
    @{ Checks = @($serverGatewayPolicyMaterializationEvidence.artifact_safety_checks); Name = 'artifact verifier enforces exact firewall-rule to backend-pool tuples' },
    @{ Checks = @($serverGatewayPolicyMaterializationEvidence.gateway_policy_snapshot_safety_checks); Name = 'gateway policy route reads and signs current policy epoch' },
    @{ Checks = @($serverGatewayPolicyMaterializationEvidence.gateway_policy_snapshot_safety_checks); Name = 'gateway readiness requires positive signed policy epoch' },
    @{ Checks = @($serverGatewayPolicyMaterializationEvidence.gateway_policy_snapshot_safety_checks); Name = 'PostgreSQL policy materialization requires runtime-lease-bound gateway readiness' },
    @{ Checks = @($serverGatewayPolicyMaterializationEvidence.gateway_policy_snapshot_safety_checks); Name = 'policy cache deadline includes gateway runtime lease freshness' },
    @{ Checks = @($serverGatewayPolicyMaterializationEvidence.gateway_policy_snapshot_safety_checks); Name = 'PostgreSQL runtime test proves stale runtime lease drops policy material before heartbeat renewal' },
    @{ Checks = @($serverGatewayPolicyMaterializationEvidence.gateway_policy_snapshot_safety_checks); Name = 'revalidation tests cap cache deadline at runtime lease and reject stale runtime state' },
    @{ Checks = @($serverGatewayPolicyMaterializationEvidence.demo_device_access_checks); Name = 'demo domain applies grant and revoke idempotently to exact device IDs' },
    @{ Checks = @($serverGatewayPolicyMaterializationEvidence.demo_device_access_checks); Name = 'demo route returns the gateway policy epoch after list, grant, revoke, check, and user-scope operations' }
)
foreach ($required in $serverGatewayMaterializationRequiredChecks) {
    Assert-NamedCheckPassed -Checks $required.Checks -Name $required.Name -Label 'Server gateway policy materialization'
}

$gatewayRevocationLatency = Get-OptionalProperty -Object $summary -Name 'gateway_revocation_latency'
Assert-True ($null -ne $gatewayRevocationLatency) 'Local proof-pack summary lacks gateway revocation latency evidence.'
Assert-True ([int]$gatewayRevocationLatency.target_sessions -ge 300) 'Gateway revocation latency summary retained too few target sessions.'
Assert-True ([double]$gatewayRevocationLatency.duration_ms -le [double]$gatewayRevocationLatency.threshold_ms) 'Gateway revocation latency summary exceeded the threshold.'
Assert-True ([int]$gatewayRevocationLatency.threshold_ms -le 5000) 'Gateway revocation latency summary retained too-loose threshold.'
$gatewayRevocationLatencyPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$gatewayRevocationLatency.evidence_file) -RelativePath 'gateway-revocation-latency.log' -Label 'Gateway revocation latency evidence'
$gatewayRevocationLatencyEvidence = Read-JsonFile -Path $gatewayRevocationLatencyPath
Assert-True ([string]$gatewayRevocationLatencyEvidence.kind -eq 'secure-transmission.gateway-revocation-latency-result.v1') 'Gateway revocation latency evidence has an unexpected kind.'
Assert-True ([string]$gatewayRevocationLatencyEvidence.result -eq 'pass') 'Gateway revocation latency evidence did not pass.'
Assert-True ([int]$gatewayRevocationLatencyEvidence.target_sessions -eq [int]$gatewayRevocationLatency.target_sessions) 'Gateway revocation latency target session count mismatch.'
Assert-True ([int]$gatewayRevocationLatencyEvidence.killed_sessions -eq [int]$gatewayRevocationLatency.target_sessions) 'Gateway revocation latency did not kill every revoked session.'
Assert-True ([int]$gatewayRevocationLatencyEvidence.terminating_sessions -eq [int]$gatewayRevocationLatency.target_sessions) 'Gateway revocation latency did not mark every revoked session terminating.'
Assert-True ([int]$gatewayRevocationLatencyEvidence.pending_broker_termination_after_revocation -eq 0) 'Gateway revocation latency retained pending broker terminations.'
Assert-True ([int]$gatewayRevocationLatencyEvidence.policy_refreshes_after_revocation -ge 1) 'Gateway revocation latency did not retain a post-revocation policy refresh.'
Assert-True ([double]$gatewayRevocationLatencyEvidence.duration_ms -eq [double]$gatewayRevocationLatency.duration_ms) 'Gateway revocation latency duration mismatch.'

$firewallTupleRemoval = Get-OptionalProperty -Object $summary -Name 'firewall_tuple_removal'
Assert-True ($null -ne $firewallTupleRemoval) 'Local proof-pack summary lacks firewall tuple removal evidence.'
Assert-True ([int]$firewallTupleRemoval.target_sessions -ge 300) 'Firewall tuple removal summary retained too few target sessions.'
Assert-True ([double]$firewallTupleRemoval.duration_ms -le [double]$firewallTupleRemoval.threshold_ms) 'Firewall tuple removal summary exceeded the threshold.'
Assert-True ([int]$firewallTupleRemoval.threshold_ms -le 5000) 'Firewall tuple removal summary retained too-loose threshold.'
$firewallTupleRemovalPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$firewallTupleRemoval.evidence_file) -RelativePath 'firewall-tuple-removal.log' -Label 'Firewall tuple removal evidence'
$firewallTupleRemovalEvidence = Read-JsonFile -Path $firewallTupleRemovalPath
Assert-True ([string]$firewallTupleRemovalEvidence.kind -eq 'secure-transmission.firewall-tuple-removal-result.v1') 'Firewall tuple removal evidence has an unexpected kind.'
Assert-True ([string]$firewallTupleRemovalEvidence.result -eq 'pass') 'Firewall tuple removal evidence did not pass.'
Assert-True ([int]$firewallTupleRemovalEvidence.target_sessions -eq [int]$firewallTupleRemoval.target_sessions) 'Firewall tuple removal target session count mismatch.'
Assert-True ([int]$firewallTupleRemovalEvidence.removed_tuple_count -eq [int]$firewallTupleRemoval.target_sessions) 'Firewall tuple removal did not remove every revoked tuple.'
Assert-True ([int]$firewallTupleRemovalEvidence.conntrack_deletes -eq [int]$firewallTupleRemoval.target_sessions) 'Firewall tuple removal did not delete conntrack for every revoked tuple.'
Assert-True ([bool]$firewallTupleRemovalEvidence.deleted_only_removed_tuples -eq $true) 'Firewall tuple removal did not prove only revoked tuples were deleted.'
Assert-True ([int]$firewallTupleRemovalEvidence.pending_conntrack_deletes -eq 0) 'Firewall tuple removal retained pending conntrack deletes.'
Assert-True ([int]$firewallTupleRemovalEvidence.final_kernel_tuple_count -eq [int]$firewallTupleRemovalEvidence.retained_tuple_count) 'Firewall tuple removal kernel tuple count mismatch.'
Assert-True ([double]$firewallTupleRemovalEvidence.duration_ms -eq [double]$firewallTupleRemoval.duration_ms) 'Firewall tuple removal duration mismatch.'

$revokeToFirewallPolicy = Get-OptionalProperty -Object $summary -Name 'revoke_to_firewall_policy'
Assert-True ($null -ne $revokeToFirewallPolicy) 'Local proof-pack summary lacks revoke-to-firewall policy evidence.'
Assert-True ([int]$revokeToFirewallPolicy.target_sessions -ge 300) 'Revoke-to-firewall policy summary retained too few target sessions.'
Assert-True ([double]$revokeToFirewallPolicy.duration_ms -le [double]$revokeToFirewallPolicy.threshold_ms) 'Revoke-to-firewall policy summary exceeded the threshold.'
Assert-True ([int]$revokeToFirewallPolicy.threshold_ms -le 5000) 'Revoke-to-firewall policy summary retained too-loose threshold.'
Assert-True ([string]$revokeToFirewallPolicy.stale_policy_replay_code -eq 'REPLAY_ERROR') 'Revoke-to-firewall policy summary did not retain stale replay rejection.'
$revokeToFirewallPolicyPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$revokeToFirewallPolicy.evidence_file) -RelativePath 'revoke-to-firewall-policy.log' -Label 'Revoke-to-firewall policy evidence'
$revokeToFirewallPolicyEvidence = Read-JsonFile -Path $revokeToFirewallPolicyPath
Assert-True ([string]$revokeToFirewallPolicyEvidence.kind -eq 'secure-transmission.revoke-to-firewall-policy-result.v1') 'Revoke-to-firewall policy evidence has an unexpected kind.'
Assert-True ([string]$revokeToFirewallPolicyEvidence.result -eq 'pass') 'Revoke-to-firewall policy evidence did not pass.'
Assert-True ([string]$revokeToFirewallPolicyEvidence.admin_operation -eq 'application_policy_removed') 'Revoke-to-firewall policy did not retain policy-removal operation.'
Assert-True ([int]$revokeToFirewallPolicyEvidence.target_sessions -eq [int]$revokeToFirewallPolicy.target_sessions) 'Revoke-to-firewall policy target session count mismatch.'
Assert-True ([int]$revokeToFirewallPolicyEvidence.post_revoke_generation -gt [int]$revokeToFirewallPolicyEvidence.initial_generation) 'Revoke-to-firewall policy generation did not advance.'
Assert-True ([int]$revokeToFirewallPolicyEvidence.post_revoke_policy_epoch -gt [int]$revokeToFirewallPolicyEvidence.initial_policy_epoch) 'Revoke-to-firewall policy epoch did not advance.'
Assert-True ([string]$revokeToFirewallPolicyEvidence.applied_policy_payload_sha256 -eq [string]$revokeToFirewallPolicyEvidence.post_revoke_payload_sha256) 'Revoke-to-firewall policy did not apply the post-revoke payload.'
Assert-True ([int]$revokeToFirewallPolicyEvidence.removed_tuple_count -eq [int]$revokeToFirewallPolicy.target_sessions) 'Revoke-to-firewall policy did not remove every revoked tuple.'
Assert-True ([int]$revokeToFirewallPolicyEvidence.conntrack_deletes -eq [int]$revokeToFirewallPolicy.target_sessions) 'Revoke-to-firewall policy did not delete conntrack for every revoked tuple.'
Assert-True ([bool]$revokeToFirewallPolicyEvidence.deleted_only_revoked_tuples -eq $true) 'Revoke-to-firewall policy did not prove only revoked tuples were deleted.'
Assert-True ([string]$revokeToFirewallPolicyEvidence.stale_policy_replay_status -eq 'rejected') 'Revoke-to-firewall policy did not reject stale policy replay.'
Assert-True ([string]$revokeToFirewallPolicyEvidence.stale_policy_replay_code -eq [string]$revokeToFirewallPolicy.stale_policy_replay_code) 'Revoke-to-firewall policy stale replay code mismatch.'
Assert-True ([string]$revokeToFirewallPolicyEvidence.stale_policy_epoch_status -eq 'rejected') 'Revoke-to-firewall policy did not reject stale policy epoch.'
Assert-True ([string]$revokeToFirewallPolicyEvidence.stale_policy_epoch_code -eq 'VALIDATION_ERROR') 'Revoke-to-firewall policy stale epoch code mismatch.'
Assert-True ([int]$revokeToFirewallPolicyEvidence.pending_conntrack_deletes -eq 0) 'Revoke-to-firewall policy retained pending conntrack deletes.'

$gatewayAckRotation = Get-OptionalProperty -Object $summary -Name 'gateway_ack_rotation'
Assert-True ($null -ne $gatewayAckRotation) 'Local proof-pack summary lacks gateway ACK rotation evidence.'
Assert-True ([string]$gatewayAckRotation.old_key_id -ne [string]$gatewayAckRotation.new_key_id) 'Gateway ACK rotation summary reused the same old and new key IDs.'
Assert-True ([string]$gatewayAckRotation.retired_key_status -eq 'rejected') 'Gateway ACK rotation summary did not retain retired-key rejection.'
Assert-True ([string]$gatewayAckRotation.fail_closed_generation_coverage_status -eq 'rejected') 'Gateway ACK rotation summary did not retain fail-closed generation-coverage rejection.'
Assert-True ([string]$gatewayAckRotation.fail_closed_runtime_heartbeat_status -eq 'unavailable') 'Gateway ACK rotation summary did not retain unavailable fail-closed runtime heartbeat.'
Assert-True ([int]$gatewayAckRotation.fail_closed_runtime_firewall_generation -eq 0) 'Gateway ACK rotation summary did not retain fail-closed firewall generation zero.'
Assert-True ([string]$gatewayAckRotation.runtime_heartbeat_policy_epoch_status -eq 'reported') 'Gateway ACK rotation summary did not retain runtime policy epoch reporting.'
Assert-True ([string]$gatewayAckRotation.misbound_acknowledgement_reader_status -eq 'rejected') 'Gateway ACK rotation summary did not retain misbound acknowledgement reader rejection.'
Assert-True ([string]$gatewayAckRotation.misbound_acknowledgement_reader_error -eq 'FIREWALL_POLICY_ACKNOWLEDGEMENT_MISMATCH') 'Gateway ACK rotation summary did not retain misbound acknowledgement reader rejection reason.'
Assert-True ([string]$gatewayAckRotation.fail_closed_runtime_admission_status -eq 'denied') 'Gateway ACK rotation summary did not retain fail-closed admission denial.'
Assert-True ([string]$gatewayAckRotation.fail_closed_runtime_admission_reason -eq 'gateway_not_ready') 'Gateway ACK rotation summary did not retain fail-closed gateway_not_ready reason.'
$gatewayAckRotationPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$gatewayAckRotation.evidence_file) -RelativePath 'gateway-ack-rotation.log' -Label 'Gateway ACK rotation evidence'
$gatewayAckRotationEvidence = Read-JsonFile -Path $gatewayAckRotationPath
Assert-True ([string]$gatewayAckRotationEvidence.kind -eq 'secure-transmission.gateway-ack-rotation-result.v1') 'Gateway ACK rotation evidence has an unexpected kind.'
Assert-True ([string]$gatewayAckRotationEvidence.result -eq 'pass') 'Gateway ACK rotation evidence did not pass.'
Assert-True ([string]$gatewayAckRotationEvidence.old_key_id -eq [string]$gatewayAckRotation.old_key_id) 'Gateway ACK rotation old key ID mismatch.'
Assert-True ([string]$gatewayAckRotationEvidence.new_key_id -eq [string]$gatewayAckRotation.new_key_id) 'Gateway ACK rotation new key ID mismatch.'
Assert-True ([string]$gatewayAckRotationEvidence.retired_key_status -eq [string]$gatewayAckRotation.retired_key_status) 'Gateway ACK rotation retired key status mismatch.'
Assert-True ([string]$gatewayAckRotationEvidence.fail_closed_generation_coverage_status -eq [string]$gatewayAckRotation.fail_closed_generation_coverage_status) 'Gateway ACK rotation fail-closed generation coverage status mismatch.'
Assert-True ([string]$gatewayAckRotationEvidence.fail_closed_runtime_admission_reason -eq [string]$gatewayAckRotation.fail_closed_runtime_admission_reason) 'Gateway ACK rotation fail-closed admission reason mismatch.'
Assert-True ([string]$gatewayAckRotationEvidence.misbound_acknowledgement_reader_status -eq [string]$gatewayAckRotation.misbound_acknowledgement_reader_status) 'Gateway ACK rotation misbound acknowledgement reader status mismatch.'
Assert-True ([string]$gatewayAckRotationEvidence.misbound_acknowledgement_reader_error -eq [string]$gatewayAckRotation.misbound_acknowledgement_reader_error) 'Gateway ACK rotation misbound acknowledgement reader error mismatch.'
Assert-True ([int]$gatewayAckRotationEvidence.test_exit -eq 0) 'Gateway ACK rotation tests failed.'
$gatewayAckRotationRequiredChecks = @(
    'planned rotation overlap test',
    'retired key rejection',
    'fail-closed acknowledgement generation coverage rejection',
    'fail-closed runtime heartbeat unavailable',
    'fail-closed runtime denial reason',
    'runtime heartbeat publishes signed policy epoch'
)
foreach ($requiredCheckName in $gatewayAckRotationRequiredChecks) {
    Assert-NamedCheckPassed -Checks @($gatewayAckRotationEvidence.source_checks) -Name $requiredCheckName -Label 'Gateway ACK rotation'
}

$firewallGatewayAckRotation = Get-OptionalProperty -Object $summary -Name 'firewall_gateway_ack_rotation'
Assert-True ($null -ne $firewallGatewayAckRotation) 'Local proof-pack summary lacks firewall/gateway ACK rotation evidence.'
Assert-True ([string]$firewallGatewayAckRotation.old_key_id -ne [string]$firewallGatewayAckRotation.new_key_id) 'Firewall/gateway ACK rotation summary reused the same old and new key IDs.'
Assert-True ([int]$firewallGatewayAckRotation.policy_epoch -gt 0) 'Firewall/gateway ACK rotation summary did not retain a positive policy epoch.'
Assert-True ([string]$firewallGatewayAckRotation.retired_old_key_status -eq 'rejected') 'Firewall/gateway ACK rotation summary did not retain retired old-key rejection.'
$firewallGatewayAckRotationPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$firewallGatewayAckRotation.evidence_file) -RelativePath 'firewall-gateway-ack-rotation.log' -Label 'Firewall/gateway ACK rotation evidence'
$firewallGatewayAckRotationEvidence = Read-JsonFile -Path $firewallGatewayAckRotationPath
Assert-True ([string]$firewallGatewayAckRotationEvidence.kind -eq 'secure-transmission.firewall-gateway-ack-rotation-result.v1') 'Firewall/gateway ACK rotation evidence has an unexpected kind.'
Assert-True ([string]$firewallGatewayAckRotationEvidence.result -eq 'pass') 'Firewall/gateway ACK rotation evidence did not pass.'
Assert-True ([string]$firewallGatewayAckRotationEvidence.old_key_id -eq [string]$firewallGatewayAckRotation.old_key_id) 'Firewall/gateway ACK rotation old key ID mismatch.'
Assert-True ([string]$firewallGatewayAckRotationEvidence.new_key_id -eq [string]$firewallGatewayAckRotation.new_key_id) 'Firewall/gateway ACK rotation new key ID mismatch.'
Assert-True ([int]$firewallGatewayAckRotationEvidence.policy_epoch -eq [int]$firewallGatewayAckRotation.policy_epoch) 'Firewall/gateway ACK rotation policy epoch mismatch.'
Assert-True ([string]$firewallGatewayAckRotationEvidence.old_key_overlap_status -eq 'applied') 'Firewall/gateway ACK rotation did not apply old key during overlap.'
Assert-True ([string]$firewallGatewayAckRotationEvidence.new_key_overlap_status -eq 'applied') 'Firewall/gateway ACK rotation did not apply new key during overlap.'
Assert-True ([string]$firewallGatewayAckRotationEvidence.retired_old_key_status -eq [string]$firewallGatewayAckRotation.retired_old_key_status) 'Firewall/gateway ACK rotation retired old-key status mismatch.'
Assert-True ([string]$firewallGatewayAckRotationEvidence.retired_old_key_code -eq 'INVALID_FIREWALL_APPLY_ACKNOWLEDGEMENT') 'Firewall/gateway ACK rotation retired old-key code mismatch.'

$gatewayProductionConfigGuard = Get-OptionalProperty -Object $summary -Name 'gateway_production_config_guard'
Assert-True ($null -ne $gatewayProductionConfigGuard) 'Local proof-pack summary lacks gateway production config guard evidence.'
Assert-True ([string]$gatewayProductionConfigGuard.mode -eq 'self-contained-fixtures') 'Gateway production config guard summary did not retain fixture mode.'
Assert-True ([string]$gatewayProductionConfigGuard.gateway_id -ne '') 'Gateway production config guard summary lacks gateway ID.'
Assert-True ([int]$gatewayProductionConfigGuard.rejected_checks -ge 13) 'Gateway production config guard summary retained too few rejection checks.'
Assert-True ([int]$gatewayProductionConfigGuard.source_checks -ge 17) 'Gateway production config guard summary retained too few source checks.'
$gatewayProductionConfigGuardPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$gatewayProductionConfigGuard.evidence_file) -RelativePath 'gateway-production-config-guard.log' -Label 'Gateway production config guard evidence'
$gatewayProductionConfigEvidence = Read-JsonFile -Path $gatewayProductionConfigGuardPath
Assert-True ([string]$gatewayProductionConfigEvidence.kind -eq 'secure-transmission.gateway-production-config-guard-result.v1') 'Gateway production config guard evidence has an unexpected kind.'
Assert-True ([string]$gatewayProductionConfigEvidence.result -eq 'pass') 'Gateway production config guard evidence did not pass.'
Assert-True ([string]$gatewayProductionConfigEvidence.mode -eq [string]$gatewayProductionConfigGuard.mode) 'Gateway production config guard mode mismatch.'
Assert-True ([string]$gatewayProductionConfigEvidence.accepted.gateway_id -eq [string]$gatewayProductionConfigGuard.gateway_id) 'Gateway production config guard gateway ID mismatch.'
Assert-True ([int]$gatewayProductionConfigEvidence.accepted.policy_poll_interval_ms -le 3000) 'Gateway production config guard did not retain the three-second policy freshness ceiling.'
Assert-True ([string]$gatewayProductionConfigEvidence.accepted.firewall_ack_signature_algorithm -eq 'SignedEnvelopeV2') 'Gateway production config guard did not require SignedEnvelopeV2 firewall ACK verification.'
Assert-True ([string]$gatewayProductionConfigEvidence.accepted.firewall_ack_signed_envelope_v2_mode -eq 'ga') 'Gateway production config guard did not require SignedEnvelopeV2 firewall ACK GA mode.'
Assert-True (@($gatewayProductionConfigEvidence.accepted.firewall_ack_accepted_ml_dsa65_key_ids).Count -ge 1) 'Gateway production config guard did not retain accepted ML-DSA-65 acknowledgement key IDs.'
Assert-True ([string]$gatewayProductionConfigGuard.firewall_ack_signature_algorithm -eq [string]$gatewayProductionConfigEvidence.accepted.firewall_ack_signature_algorithm) 'Gateway production config guard summary ACK algorithm mismatch.'
Assert-True ([string]$gatewayProductionConfigGuard.firewall_ack_signed_envelope_v2_mode -eq [string]$gatewayProductionConfigEvidence.accepted.firewall_ack_signed_envelope_v2_mode) 'Gateway production config guard summary ACK mode mismatch.'
Assert-True ([int]$gatewayProductionConfigEvidence.accepted.firewall_ack_maximum_staleness_ms -le 5000) 'Gateway production config guard did not retain the five-second firewall ACK freshness ceiling.'
Assert-True ([int]$gatewayProductionConfigEvidence.accepted.runtime_heartbeat_interval_ms -le 5000) 'Gateway production config guard did not retain the five-second runtime heartbeat interval.'
Assert-True ([int]$gatewayProductionConfigEvidence.accepted.runtime_heartbeat_maximum_lease_ms -le 20000) 'Gateway production config guard did not retain the twenty-second runtime heartbeat lease ceiling.'
Assert-True ([int]$gatewayProductionConfigEvidence.accepted.runtime_heartbeat_maximum_sessions -eq 100) 'Gateway production config guard did not retain the 100-session per-gateway ceiling.'
Assert-True ([int]$gatewayProductionConfigGuard.runtime_heartbeat_maximum_sessions -eq [int]$gatewayProductionConfigEvidence.accepted.runtime_heartbeat_maximum_sessions) 'Gateway production config guard summary maximum sessions mismatch.'
Assert-True ([int]$gatewayProductionConfigGuard.max_concurrent_authorizations -eq [int]$gatewayProductionConfigEvidence.accepted.max_concurrent_authorizations) 'Gateway production config guard summary max concurrent authorizations mismatch.'
Assert-True ([int]$gatewayProductionConfigEvidence.accepted.max_concurrent_authorizations -le [int]$gatewayProductionConfigEvidence.accepted.runtime_heartbeat_maximum_sessions) 'Gateway production config guard accepted overcommitted concurrent authorizations.'
Assert-True ([int]$gatewayProductionConfigEvidence.accepted.revocation_poll_interval_ms -le 3000) 'Gateway production config guard did not retain the three-second revocation polling ceiling.'
Assert-True ([int]$gatewayProductionConfigEvidence.accepted.revocation_max_staleness_ms -le 30000) 'Gateway production config guard did not retain the thirty-second revocation staleness ceiling.'
Assert-True (@($gatewayProductionConfigEvidence.rejected).Count -eq [int]$gatewayProductionConfigGuard.rejected_checks) 'Gateway production config guard rejection count mismatch.'
Assert-True (@($gatewayProductionConfigEvidence.source_checks).Count -eq [int]$gatewayProductionConfigGuard.source_checks) 'Gateway production config guard source-check count mismatch.'
Assert-RejectedCheckPassed -Rejected @($gatewayProductionConfigEvidence.rejected) -Name 'legacy config omits runtime heartbeat and firewall acknowledgement' -ExpectedCode 'FIREWALL_ACKNOWLEDGEMENT_REQUIRED' -Label 'Gateway production config guard'
Assert-RejectedCheckPassed -Rejected @($gatewayProductionConfigEvidence.rejected) -Name 'runtime heartbeat omitted' -ExpectedCode 'RUNTIME_HEARTBEAT_REQUIRED' -Label 'Gateway production config guard'
Assert-RejectedCheckPassed -Rejected @($gatewayProductionConfigEvidence.rejected) -Name 'policy polling slower than three seconds' -ExpectedCode 'POLICY_POLL_TOO_SLOW' -Label 'Gateway production config guard'
Assert-RejectedCheckPassed -Rejected @($gatewayProductionConfigEvidence.rejected) -Name 'firewall acknowledgement staleness is too loose' -ExpectedCode 'FIREWALL_ACK_STALENESS_TOO_LOOSE' -Label 'Gateway production config guard'
Assert-RejectedCheckPassed -Rejected @($gatewayProductionConfigEvidence.rejected) -Name 'SignedEnvelopeV2 firewall acknowledgement profile is missing' -ExpectedCode 'FIREWALL_ACK_SIGNED_ENVELOPE_V2_REQUIRED' -Label 'Gateway production config guard'
Assert-RejectedCheckPassed -Rejected @($gatewayProductionConfigEvidence.rejected) -Name 'SignedEnvelopeV2 firewall acknowledgement is not GA' -ExpectedCode 'FIREWALL_ACK_SIGNED_ENVELOPE_V2_GA_REQUIRED' -Label 'Gateway production config guard'
Assert-RejectedCheckPassed -Rejected @($gatewayProductionConfigEvidence.rejected) -Name 'SignedEnvelopeV2 ML-DSA provider command is malformed' -ExpectedCode 'INVALID_CONFIG' -Label 'Gateway production config guard'
Assert-RejectedCheckPassed -Rejected @($gatewayProductionConfigEvidence.rejected) -Name 'runtime heartbeat lease is too slow' -ExpectedCode 'RUNTIME_HEARTBEAT_TOO_SLOW' -Label 'Gateway production config guard'
Assert-RejectedCheckPassed -Rejected @($gatewayProductionConfigEvidence.rejected) -Name 'revocation polling is too loose' -ExpectedCode 'REVOCATION_FRESHNESS_TOO_LOOSE' -Label 'Gateway production config guard'
Assert-RejectedCheckPassed -Rejected @($gatewayProductionConfigEvidence.rejected) -Name 'concurrent authorization limit exceeds runtime session capacity' -ExpectedCode 'GATEWAY_ADMISSION_OVERCOMMITTED' -Label 'Gateway production config guard'
Assert-RejectedCheckPassed -Rejected @($gatewayProductionConfigEvidence.rejected) -Name 'firewall acknowledgement keyring reuses broker token path' -ExpectedCode 'ACK_KEYRING_REUSES_BROKER_SECRET_PATH' -Label 'Gateway production config guard'
Assert-RejectedCheckPassed -Rejected @($gatewayProductionConfigEvidence.rejected) -Name 'broker URL host and TLS server name are split' -ExpectedCode 'BROKER_SERVER_NAME_MISMATCH' -Label 'Gateway production config guard'
Assert-RejectedCheckPassed -Rejected @($gatewayProductionConfigEvidence.rejected) -Name 'unknown production shortcut keys are rejected' -ExpectedCode 'PRODUCTION_CONFIG_KEYS_MISMATCH' -Label 'Gateway production config guard'
Assert-NamedCheckPassed -Checks @($gatewayProductionConfigEvidence.source_checks) -Name 'gateway state regression rejects off-pool and replayed local session bindings before runtime trust' -Label 'Gateway production config guard'
Assert-NamedCheckPassed -Checks @($gatewayProductionConfigEvidence.source_checks) -Name 'gateway durable state write queue recovers after a failed persistence attempt' -Label 'Gateway production config guard'
Assert-NamedCheckPassed -Checks @($gatewayProductionConfigEvidence.source_checks) -Name 'gateway strongSwan control terminates IKE SAs through swanctl without a shell' -Label 'Gateway production config guard'
Assert-NamedCheckPassed -Checks @($gatewayProductionConfigEvidence.source_checks) -Name 'gateway service-token emergency revocation terminates active sessions immediately' -Label 'Gateway production config guard'
Assert-NamedCheckPassed -Checks @($gatewayProductionConfigEvidence.source_checks) -Name 'gateway runtime admission reserves in-flight authorizations against maximum session capacity' -Label 'Gateway production config guard'
Assert-NamedCheckPassed -Checks @($gatewayProductionConfigEvidence.source_checks) -Name 'gateway configuration caps concurrent authorizations at runtime maximum sessions' -Label 'Gateway production config guard'
Assert-NamedCheckPassed -Checks @($gatewayProductionConfigEvidence.source_checks) -Name 'gateway broker URL and TLS server name are bound to one canonical host' -Label 'Gateway production config guard'
Assert-NamedCheckPassed -Checks @($gatewayProductionConfigEvidence.source_checks) -Name 'gateway service-token revocation withdraws runtime readiness immediately' -Label 'Gateway production config guard'
Assert-NamedCheckPassed -Checks @($gatewayProductionConfigEvidence.source_checks) -Name 'gateway assertion admission requires current runtime service-token binding' -Label 'Gateway production config guard'
Assert-NamedCheckPassed -Checks @($gatewayProductionConfigEvidence.source_checks) -Name 'gateway assertion redemption requires runtime token-bound readiness' -Label 'Gateway production config guard'
Assert-NamedCheckPassed -Checks @($gatewayProductionConfigEvidence.source_checks) -Name 'gateway session heartbeat renewal requires current runtime lease and firewall generation' -Label 'Gateway production config guard'

$firewallProductionConfigGuard = Get-OptionalProperty -Object $summary -Name 'firewall_production_config_guard'
Assert-True ($null -ne $firewallProductionConfigGuard) 'Local proof-pack summary lacks firewall production config guard evidence.'
Assert-True ([string]$firewallProductionConfigGuard.mode -eq 'self-contained-fixtures') 'Firewall production config guard summary did not retain fixture mode.'
Assert-True ([string]$firewallProductionConfigGuard.acknowledgement_key_id -ne '') 'Firewall production config guard summary lacks acknowledgement key ID.'
Assert-True ([int]$firewallProductionConfigGuard.rejected_checks -ge 9) 'Firewall production config guard summary retained too few rejection checks.'
Assert-True ([int]$firewallProductionConfigGuard.source_checks -ge 7) 'Firewall production config guard summary retained too few source checks.'
$firewallProductionConfigGuardPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$firewallProductionConfigGuard.evidence_file) -RelativePath 'firewall-production-config-guard.log' -Label 'Firewall production config guard evidence'
$firewallProductionConfigEvidence = Read-JsonFile -Path $firewallProductionConfigGuardPath
Assert-True ([string]$firewallProductionConfigEvidence.kind -eq 'secure-transmission.firewall-production-config-guard-result.v1') 'Firewall production config guard evidence has an unexpected kind.'
Assert-True ([string]$firewallProductionConfigEvidence.result -eq 'pass') 'Firewall production config guard evidence did not pass.'
Assert-True ([string]$firewallProductionConfigEvidence.mode -eq [string]$firewallProductionConfigGuard.mode) 'Firewall production config guard mode mismatch.'
Assert-True ([string]$firewallProductionConfigEvidence.accepted.acknowledgement_key_id -eq [string]$firewallProductionConfigGuard.acknowledgement_key_id) 'Firewall production config guard acknowledgement key ID mismatch.'
Assert-True ([string]$firewallProductionConfigEvidence.accepted.acknowledgement_signature_algorithm -eq 'SignedEnvelopeV2') 'Firewall production config guard did not require SignedEnvelopeV2 ACK publication.'
Assert-True ([string]$firewallProductionConfigEvidence.accepted.acknowledgement_ml_dsa65_key_id -ne '') 'Firewall production config guard did not retain an ML-DSA-65 acknowledgement key ID.'
Assert-True ([string]$firewallProductionConfigGuard.acknowledgement_signature_algorithm -eq [string]$firewallProductionConfigEvidence.accepted.acknowledgement_signature_algorithm) 'Firewall production config guard summary ACK algorithm mismatch.'
Assert-True ([string]$firewallProductionConfigGuard.acknowledgement_ml_dsa65_key_id -eq [string]$firewallProductionConfigEvidence.accepted.acknowledgement_ml_dsa65_key_id) 'Firewall production config guard summary ML-DSA-65 key ID mismatch.'
Assert-True ([int]$firewallProductionConfigEvidence.accepted.watchdog_interval_ms -le 1000) 'Firewall production config guard did not retain the one-second watchdog ceiling.'
Assert-True ([int]$firewallProductionConfigEvidence.accepted.minimum_policy_epoch -ge 1) 'Firewall production config guard did not retain a pinned policy epoch floor.'
Assert-True ([bool]$firewallProductionConfigEvidence.accepted.allow_ipv6_tuples -eq $false) 'Firewall production config guard did not retain disabled IPv6 tuple application.'
Assert-True ([int]$firewallProductionConfigEvidence.accepted.policy_key_count -ge 1) 'Firewall production config guard did not retain a policy verification key.'
Assert-True (@($firewallProductionConfigEvidence.rejected).Count -eq [int]$firewallProductionConfigGuard.rejected_checks) 'Firewall production config guard rejection count mismatch.'
Assert-True (@($firewallProductionConfigEvidence.source_checks).Count -eq [int]$firewallProductionConfigGuard.source_checks) 'Firewall production config guard source-check count mismatch.'
Assert-RejectedCheckPassed -Rejected @($firewallProductionConfigEvidence.rejected) -Name 'missing acknowledgement block' -ExpectedCode 'ACKNOWLEDGEMENT_REQUIRED' -Label 'Firewall production config guard'
Assert-RejectedCheckPassed -Rejected @($firewallProductionConfigEvidence.rejected) -Name 'acknowledgement key ID overlaps policy keyring' -ExpectedCode 'ACK_KEY_ID_OVERLAPS_POLICY_KEYRING' -Label 'Firewall production config guard'
Assert-RejectedCheckPassed -Rejected @($firewallProductionConfigEvidence.rejected) -Name 'SignedEnvelopeV2 acknowledgement profile is missing' -ExpectedCode 'ACK_SIGNED_ENVELOPE_V2_REQUIRED' -Label 'Firewall production config guard'
Assert-RejectedCheckPassed -Rejected @($firewallProductionConfigEvidence.rejected) -Name 'SignedEnvelopeV2 ML-DSA provider command is malformed' -ExpectedCode 'VALIDATION_ERROR' -Label 'Firewall production config guard'
Assert-RejectedCheckPassed -Rejected @($firewallProductionConfigEvidence.rejected) -Name 'acknowledgement private key path reuses policy keyring' -ExpectedCode 'ACK_PRIVATE_KEY_PATH_REUSED' -Label 'Firewall production config guard'
Assert-RejectedCheckPassed -Rejected @($firewallProductionConfigEvidence.rejected) -Name 'watchdog interval is too slow for production' -ExpectedCode 'WATCHDOG_TOO_SLOW' -Label 'Firewall production config guard'
Assert-RejectedCheckPassed -Rejected @($firewallProductionConfigEvidence.rejected) -Name 'minimum signed policy epoch is not pinned for production' -ExpectedCode 'POLICY_EPOCH_FLOOR_REQUIRED' -Label 'Firewall production config guard'
Assert-RejectedCheckPassed -Rejected @($firewallProductionConfigEvidence.rejected) -Name 'IPv6 tuple application is enabled without commissioned evidence' -ExpectedCode 'IPV6_TUPLES_NOT_COMMISSIONED' -Label 'Firewall production config guard'
Assert-RejectedCheckPassed -Rejected @($firewallProductionConfigEvidence.rejected) -Name 'unknown production shortcut keys are rejected' -ExpectedCode 'PRODUCTION_FIREWALL_CONFIG_KEYS_MISMATCH' -Label 'Firewall production config guard'
Assert-NamedCheckPassed -Checks @($firewallProductionConfigEvidence.source_checks) -Name 'firewall lock regression rejects malformed live-PID locks before trusting ownership' -Label 'Firewall production config guard'
Assert-NamedCheckPassed -Checks @($firewallProductionConfigEvidence.source_checks) -Name 'firewall acknowledgement publisher queue recovers after failed publication' -Label 'Firewall production config guard'
Assert-NamedCheckPassed -Checks @($firewallProductionConfigEvidence.source_checks) -Name 'firewall conntrack cleanup drops re-authorized tuples from stale retry state' -Label 'Firewall production config guard'
Assert-NamedCheckPassed -Checks @($firewallProductionConfigEvidence.source_checks) -Name 'firewall reserved state rejects unbound retained policy material before acknowledgement' -Label 'Firewall production config guard'

$systemdDacGuard = Get-OptionalProperty -Object $summary -Name 'systemd_dac_guard'
Assert-True ($null -ne $systemdDacGuard) 'Local proof-pack summary lacks systemd DAC guard evidence.'
Assert-True ([int]$systemdDacGuard.checks -ge 22) 'Systemd DAC guard summary retained too few checks.'
$systemdDacGuardPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$systemdDacGuard.evidence_file) -RelativePath 'systemd-dac-guard.log' -Label 'Systemd DAC guard evidence'
$systemdDacEvidence = Read-JsonFile -Path $systemdDacGuardPath
Assert-True ([string]$systemdDacEvidence.kind -eq 'secure-transmission.systemd-dac-guard-result.v1') 'Systemd DAC guard evidence has an unexpected kind.'
Assert-True ([string]$systemdDacEvidence.result -eq 'pass') 'Systemd DAC guard evidence did not pass.'
Assert-True (@($systemdDacEvidence.checks).Count -eq [int]$systemdDacGuard.checks) 'Systemd DAC guard summary check count mismatch.'
$systemdDacRequiredChecks = @(
    'gateway agent runs unprivileged',
    'gateway agent has no Linux capabilities',
    'gateway agent loads ACK keyring through systemd credentials',
    'strongSwan drop-in cannot outlive authorization agent or firewall',
    'firewall unit starts before strongSwan and gateway agent',
    'firewall unit enforces fail-closed baseline before watch',
    'firewall unit has only CAP_NET_ADMIN',
    'firewall unit exposes ACK private key through systemd credentials',
    'firewall drop-in grants read-only inbox group'
)
foreach ($requiredCheckName in $systemdDacRequiredChecks) {
    Assert-NamedCheckPassed -Checks @($systemdDacEvidence.checks) -Name $requiredCheckName -Label 'Systemd DAC guard'
}

$linuxDataplaneCommissioningGuard = Get-OptionalProperty -Object $summary -Name 'linux_dataplane_commissioning_guard'
Assert-True ($null -ne $linuxDataplaneCommissioningGuard) 'Local proof-pack summary lacks Linux dataplane commissioning guard evidence.'
Assert-True ([int]$linuxDataplaneCommissioningGuard.self_checks -ge 8) 'Linux dataplane commissioning guard summary retained too few self-check requirements.'
Assert-True ([int]$linuxDataplaneCommissioningGuard.systemd_evidence_requirements -ge 8) 'Linux dataplane commissioning guard summary retained too few systemd requirements.'
Assert-True ([int]$linuxDataplaneCommissioningGuard.firewall_kernel_evidence_requirements -ge 9) 'Linux dataplane commissioning guard summary retained too few firewall/kernel requirements.'
Assert-True ([int]$linuxDataplaneCommissioningGuard.tunnel_gateway_evidence_requirements -ge 8) 'Linux dataplane commissioning guard summary retained too few tunnel/gateway requirements.'
Assert-True ([int]$linuxDataplaneCommissioningGuard.ha_no_bypass_evidence_requirements -ge 9) 'Linux dataplane commissioning guard summary retained too few HA/no-bypass requirements.'
Assert-True ([int]$linuxDataplaneCommissioningGuard.checks -ge 42) 'Linux dataplane commissioning guard summary retained too few checks.'
$linuxDataplaneCommissioningGuardPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$linuxDataplaneCommissioningGuard.evidence_file) -RelativePath 'linux-dataplane-commissioning-guard.log' -Label 'Linux dataplane commissioning guard evidence'
$linuxDataplaneCommissioningEvidence = Read-JsonFile -Path $linuxDataplaneCommissioningGuardPath
Assert-True ([string]$linuxDataplaneCommissioningEvidence.kind -eq 'secure-transmission.linux-dataplane-commissioning-guard-result.v1') 'Linux dataplane commissioning guard evidence has an unexpected kind.'
Assert-True ([string]$linuxDataplaneCommissioningEvidence.result -eq 'pass') 'Linux dataplane commissioning guard evidence did not pass.'
Assert-True ([int]$linuxDataplaneCommissioningEvidence.contract_summary.self_checks -eq [int]$linuxDataplaneCommissioningGuard.self_checks) 'Linux dataplane commissioning guard self-check count mismatch.'
Assert-True ([int]$linuxDataplaneCommissioningEvidence.contract_summary.systemd_evidence_requirements -eq [int]$linuxDataplaneCommissioningGuard.systemd_evidence_requirements) 'Linux dataplane commissioning guard systemd requirement count mismatch.'
Assert-True ([int]$linuxDataplaneCommissioningEvidence.contract_summary.firewall_kernel_evidence_requirements -eq [int]$linuxDataplaneCommissioningGuard.firewall_kernel_evidence_requirements) 'Linux dataplane commissioning guard firewall/kernel requirement count mismatch.'
Assert-True ([int]$linuxDataplaneCommissioningEvidence.contract_summary.tunnel_gateway_evidence_requirements -eq [int]$linuxDataplaneCommissioningGuard.tunnel_gateway_evidence_requirements) 'Linux dataplane commissioning guard tunnel/gateway requirement count mismatch.'
Assert-True ([int]$linuxDataplaneCommissioningEvidence.contract_summary.ha_no_bypass_evidence_requirements -eq [int]$linuxDataplaneCommissioningGuard.ha_no_bypass_evidence_requirements) 'Linux dataplane commissioning guard HA/no-bypass requirement count mismatch.'
Assert-True (@($linuxDataplaneCommissioningEvidence.checks).Count -eq [int]$linuxDataplaneCommissioningGuard.checks) 'Linux dataplane commissioning guard summary check count mismatch.'
$linuxDataplaneRequiredChecks = @(
    'contract requires fail-closed systemd ordering and gateway withdrawal evidence',
    'contract requires nftables default-drop, tuple, conntrack, expiry, replay, crash, and tamper evidence',
    'contract requires reviewed strongSwan/IKEv2, XFRM, PQ/rekey, CRL, broker-address, assertion, and revocation evidence',
    'contract requires HA, local-health withdrawal, and no-bypass evidence',
    'contract requires pinned package, permissions, unique ACK key, rollback, rotation, and monitoring evidence',
    'retained target-host evidence artifact names do not imply retained secret material, ACK keys, tunnel profiles, or client bundles',
    'firewall operations require deny-all before VPN accepts clients',
    'firewall operations require unique per-gateway ACK private key',
    'firewall operations require 300-tunnel N-1 workload and soak evidence',
    'firewall operations require CNI, kube-proxy, load-balancer/BGP, and physical no-bypass composition'
)
foreach ($requiredCheckName in $linuxDataplaneRequiredChecks) {
    Assert-NamedCheckPassed -Checks @($linuxDataplaneCommissioningEvidence.checks) -Name $requiredCheckName -Label 'Linux dataplane commissioning guard'
}

$kubernetesDataplaneAcceptanceGuard = Get-OptionalProperty -Object $summary -Name 'kubernetes_dataplane_acceptance_guard'
Assert-True ($null -ne $kubernetesDataplaneAcceptanceGuard) 'Local proof-pack summary lacks Kubernetes dataplane acceptance guard evidence.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuard.daemonsets -eq 2) 'Kubernetes dataplane acceptance guard summary did not retain two dataplane DaemonSets.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuard.host_network_pods -eq 2) 'Kubernetes dataplane acceptance guard summary did not retain two host-network pods.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuard.maximum_unavailable_per_daemonset -eq 1) 'Kubernetes dataplane acceptance guard summary did not retain maxUnavailable one.'
Assert-True ([string]$kubernetesDataplaneAcceptanceGuard.production_kubernetes_managed_dataplane -eq 'rejected') 'Kubernetes dataplane acceptance guard summary did not retain production rejection.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuard.checks -ge 29) 'Kubernetes dataplane acceptance guard summary retained too few checks.'
$kubernetesDataplaneAcceptanceGuardPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$kubernetesDataplaneAcceptanceGuard.evidence_file) -RelativePath 'kubernetes-dataplane-acceptance-guard.log' -Label 'Kubernetes dataplane acceptance guard evidence'
$kubernetesDataplaneAcceptanceEvidence = Read-JsonFile -Path $kubernetesDataplaneAcceptanceGuardPath
Assert-True ([string]$kubernetesDataplaneAcceptanceEvidence.kind -eq 'secure-transmission.kubernetes-dataplane-acceptance-guard-result.v1') 'Kubernetes dataplane acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$kubernetesDataplaneAcceptanceEvidence.result -eq 'pass') 'Kubernetes dataplane acceptance guard evidence did not pass.'
Assert-True ([int]$kubernetesDataplaneAcceptanceEvidence.contract_summary.daemonsets -eq [int]$kubernetesDataplaneAcceptanceGuard.daemonsets) 'Kubernetes dataplane acceptance guard DaemonSet count mismatch.'
Assert-True ([int]$kubernetesDataplaneAcceptanceEvidence.contract_summary.host_network_pods -eq [int]$kubernetesDataplaneAcceptanceGuard.host_network_pods) 'Kubernetes dataplane acceptance guard host-network pod count mismatch.'
Assert-True ([int]$kubernetesDataplaneAcceptanceEvidence.contract_summary.maximum_unavailable_per_daemonset -eq [int]$kubernetesDataplaneAcceptanceGuard.maximum_unavailable_per_daemonset) 'Kubernetes dataplane acceptance guard maxUnavailable mismatch.'
Assert-True ([string]$kubernetesDataplaneAcceptanceEvidence.contract_summary.production_kubernetes_managed_dataplane -eq [string]$kubernetesDataplaneAcceptanceGuard.production_kubernetes_managed_dataplane) 'Kubernetes dataplane acceptance guard production rejection mismatch.'
Assert-True (@($kubernetesDataplaneAcceptanceEvidence.checks).Count -eq [int]$kubernetesDataplaneAcceptanceGuard.checks) 'Kubernetes dataplane acceptance guard summary check count mismatch.'
$kubernetesDataplaneRequiredChecks = @(
    'firewall and gateway DaemonSets are hostNetwork-only data-plane pods',
    'both data-plane pods refuse service-account token automount',
    'firewall writes a default-drop readiness marker only after enforce and watch are running',
    'gateway init container waits for the firewall default-drop marker',
    'gateway init container rejects stale firewall readiness markers',
    'gateway readiness checks require both gateway-ready and fresh firewall readiness',
    'gateway preStop withdraws readiness before termination',
    'schema caps firewall and gateway maxUnavailable to exactly one',
    'production guard rejects Kubernetes-managed data plane in production'
)
foreach ($requiredCheckName in $kubernetesDataplaneRequiredChecks) {
    Assert-NamedCheckPassed -Checks @($kubernetesDataplaneAcceptanceEvidence.checks) -Name $requiredCheckName -Label 'Kubernetes dataplane acceptance guard'
}

$kubeadmHaBootstrapGuard = Get-OptionalProperty -Object $summary -Name 'kubeadm_ha_bootstrap_guard'
Assert-True ($null -ne $kubeadmHaBootstrapGuard) 'Local proof-pack summary lacks kubeadm HA bootstrap guard evidence.'
Assert-True ([int]$kubeadmHaBootstrapGuard.control_planes -eq 3) 'Kubeadm HA bootstrap guard summary did not retain three control planes.'
Assert-True ([int]$kubeadmHaBootstrapGuard.control_workers -eq 3) 'Kubeadm HA bootstrap guard summary did not retain three control workers.'
Assert-True ([int]$kubeadmHaBootstrapGuard.gateway_workers -ge 4) 'Kubeadm HA bootstrap guard summary retained too few gateway/firewall workers.'
Assert-True ([int]$kubeadmHaBootstrapGuard.checks -ge 40) 'Kubeadm HA bootstrap guard summary retained too few checks.'
$kubeadmHaBootstrapGuardPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$kubeadmHaBootstrapGuard.evidence_file) -RelativePath 'kubeadm-ha-bootstrap-guard.log' -Label 'Kubeadm HA bootstrap guard evidence'
$kubeadmHaBootstrapEvidence = Read-JsonFile -Path $kubeadmHaBootstrapGuardPath
Assert-True ([string]$kubeadmHaBootstrapEvidence.kind -eq 'secure-transmission.kubeadm-ha-bootstrap-guard-result.v1') 'Kubeadm HA bootstrap guard evidence has an unexpected kind.'
Assert-True ([string]$kubeadmHaBootstrapEvidence.result -eq 'pass') 'Kubeadm HA bootstrap guard evidence did not pass.'
Assert-True (@($kubeadmHaBootstrapEvidence.checks).Count -eq [int]$kubeadmHaBootstrapGuard.checks) 'Kubeadm HA bootstrap guard summary check count mismatch.'
$kubeadmRequiredChecks = @(
    'cluster template uses external API load-balancer endpoint',
    'API server disables anonymous auth',
    'kubelet protects kernel defaults and uses seccomp default',
    'node layout has three control planes',
    'node layout has three control workers',
    'node layout has four gateway/firewall workers',
    'node layout spans three topology zones',
    'cluster validator verifies gateway/firewall capacity after largest zone loss',
    'cluster validator requires default-deny namespaces',
    'gateway/firewall workers retain at least two nodes after the largest single-zone loss'
)
foreach ($requiredCheckName in $kubeadmRequiredChecks) {
    Assert-NamedCheckPassed -Checks @($kubeadmHaBootstrapEvidence.checks) -Name $requiredCheckName -Label 'Kubeadm HA bootstrap guard'
}

$onpremDependenciesCommissioningGuard = Get-OptionalProperty -Object $summary -Name 'onprem_dependencies_commissioning_guard'
Assert-True ($null -ne $onpremDependenciesCommissioningGuard) 'Local proof-pack summary lacks on-prem dependencies commissioning guard evidence.'
Assert-True ([int]$onpremDependenciesCommissioningGuard.site_prerequisites -ge 8) 'On-prem dependencies guard summary retained too few site prerequisites.'
Assert-True ([int]$onpremDependenciesCommissioningGuard.postgres_ha_evidence_requirements -ge 7) 'On-prem dependencies guard summary retained too few PostgreSQL HA requirements.'
Assert-True ([int]$onpremDependenciesCommissioningGuard.ca_revocation_evidence_requirements -ge 7) 'On-prem dependencies guard summary retained too few CA/revocation requirements.'
Assert-True ([int]$onpremDependenciesCommissioningGuard.idp_mfa_evidence_requirements -ge 7) 'On-prem dependencies guard summary retained too few IdP/MFA requirements.'
Assert-True ([int]$onpremDependenciesCommissioningGuard.dns_ntp_evidence_requirements -ge 7) 'On-prem dependencies guard summary retained too few DNS/NTP requirements.'
Assert-True ([int]$onpremDependenciesCommissioningGuard.checks -ge 32) 'On-prem dependencies guard summary retained too few checks.'
$onpremDependenciesCommissioningGuardPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$onpremDependenciesCommissioningGuard.evidence_file) -RelativePath 'onprem-dependencies-commissioning-guard.log' -Label 'On-prem dependencies commissioning guard evidence'
$onpremDependenciesCommissioningEvidence = Read-JsonFile -Path $onpremDependenciesCommissioningGuardPath
Assert-True ([string]$onpremDependenciesCommissioningEvidence.kind -eq 'secure-transmission.onprem-dependencies-commissioning-guard-result.v1') 'On-prem dependencies commissioning guard evidence has an unexpected kind.'
Assert-True ([string]$onpremDependenciesCommissioningEvidence.result -eq 'pass') 'On-prem dependencies commissioning guard evidence did not pass.'
Assert-True ([int]$onpremDependenciesCommissioningEvidence.contract_summary.site_prerequisites -eq [int]$onpremDependenciesCommissioningGuard.site_prerequisites) 'On-prem dependencies guard site prerequisite count mismatch.'
Assert-True ([int]$onpremDependenciesCommissioningEvidence.contract_summary.postgres_ha_evidence_requirements -eq [int]$onpremDependenciesCommissioningGuard.postgres_ha_evidence_requirements) 'On-prem dependencies guard PostgreSQL HA count mismatch.'
Assert-True ([int]$onpremDependenciesCommissioningEvidence.contract_summary.ca_revocation_evidence_requirements -eq [int]$onpremDependenciesCommissioningGuard.ca_revocation_evidence_requirements) 'On-prem dependencies guard CA/revocation count mismatch.'
Assert-True ([int]$onpremDependenciesCommissioningEvidence.contract_summary.idp_mfa_evidence_requirements -eq [int]$onpremDependenciesCommissioningGuard.idp_mfa_evidence_requirements) 'On-prem dependencies guard IdP/MFA count mismatch.'
Assert-True ([int]$onpremDependenciesCommissioningEvidence.contract_summary.dns_ntp_evidence_requirements -eq [int]$onpremDependenciesCommissioningGuard.dns_ntp_evidence_requirements) 'On-prem dependencies guard DNS/NTP count mismatch.'
Assert-True ([int]$onpremDependenciesCommissioningEvidence.contract_summary.forbidden_secret_material_retained_artifacts -eq 0) 'On-prem dependencies guard evidence retained secret-material-looking artifacts.'
Assert-True (@($onpremDependenciesCommissioningEvidence.checks).Count -eq [int]$onpremDependenciesCommissioningGuard.checks) 'On-prem dependencies guard summary check count mismatch.'
$onpremDependenciesRequiredChecks = @(
    'contract requires every chart site prerequisite',
    'PostgreSQL HA evidence covers TLS, migrations through 015, failover, restore, capacity, and RPO/RTO',
    'CA/revocation evidence covers offline root, issuing HA, lifecycle CA, CRL, monitoring, key protection, and compromise runbook',
    'IdP/MFA evidence covers production IdP, token contract, MFA freshness, admin MFA, mappings, fail-closed, and break-glass',
    'DNS/NTP evidence covers redundancy, controlled VIP names, AXFR/recursion denial, NTP redundancy, and clock skew',
    'network no-bypass evidence covers API LB, TLS pass-through, per-gateway endpoints, VIP/backend denies, ACLs, and CNI default deny',
    'retained on-prem dependency evidence does not name PFX, password, private-key, raw-secret, database-dump, CA private-key, IdP secret, or registry credential artifacts',
    'chart helper fails render on any unmet prerequisite'
)
foreach ($requiredCheckName in $onpremDependenciesRequiredChecks) {
    Assert-NamedCheckPassed -Checks @($onpremDependenciesCommissioningEvidence.checks) -Name $requiredCheckName -Label 'On-prem dependencies guard'
}

$externalHaServicesAcceptanceGuard = Get-OptionalProperty -Object $summary -Name 'external_ha_services_acceptance_guard'
Assert-True ($null -ne $externalHaServicesAcceptanceGuard) 'Local proof-pack summary lacks external HA services acceptance guard evidence.'
Assert-True ([int]$externalHaServicesAcceptanceGuard.postgres_requirements -ge 8) 'External HA services guard summary retained too few PostgreSQL requirements.'
Assert-True ([int]$externalHaServicesAcceptanceGuard.identity_pki_requirements -ge 8) 'External HA services guard summary retained too few identity/PKI requirements.'
Assert-True ([int]$externalHaServicesAcceptanceGuard.dns_ntp_requirements -ge 6) 'External HA services guard summary retained too few DNS/NTP requirements.'
Assert-True ([int]$externalHaServicesAcceptanceGuard.kubernetes_network_requirements -ge 8) 'External HA services guard summary retained too few Kubernetes/network requirements.'
Assert-True ([int]$externalHaServicesAcceptanceGuard.registry_monitoring_backup_requirements -ge 8) 'External HA services guard summary retained too few registry/monitoring/backup requirements.'
Assert-True ([int]$externalHaServicesAcceptanceGuard.target_matrix_requirements -ge 5) 'External HA services guard summary retained too few target matrix requirements.'
Assert-True ([int]$externalHaServicesAcceptanceGuard.retained_evidence_artifacts -ge 14) 'External HA services guard summary retained too few evidence artifacts.'
Assert-True ([int]$externalHaServicesAcceptanceGuard.checks -ge 27) 'External HA services guard summary retained too few checks.'
$externalHaServicesAcceptanceGuardPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$externalHaServicesAcceptanceGuard.evidence_file) -RelativePath 'external-ha-services-acceptance-guard.log' -Label 'External HA services acceptance guard evidence'
$externalHaServicesAcceptanceEvidence = Read-JsonFile -Path $externalHaServicesAcceptanceGuardPath
Assert-True ([string]$externalHaServicesAcceptanceEvidence.kind -eq 'secure-transmission.external-ha-services-acceptance-guard-result.v1') 'External HA services acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$externalHaServicesAcceptanceEvidence.result -eq 'pass') 'External HA services acceptance guard evidence did not pass.'
Assert-True ([int]$externalHaServicesAcceptanceEvidence.contract_summary.postgres_requirements -eq [int]$externalHaServicesAcceptanceGuard.postgres_requirements) 'External HA services guard PostgreSQL count mismatch.'
Assert-True ([int]$externalHaServicesAcceptanceEvidence.contract_summary.identity_pki_requirements -eq [int]$externalHaServicesAcceptanceGuard.identity_pki_requirements) 'External HA services guard identity/PKI count mismatch.'
Assert-True ([int]$externalHaServicesAcceptanceEvidence.contract_summary.dns_ntp_requirements -eq [int]$externalHaServicesAcceptanceGuard.dns_ntp_requirements) 'External HA services guard DNS/NTP count mismatch.'
Assert-True ([int]$externalHaServicesAcceptanceEvidence.contract_summary.kubernetes_network_requirements -eq [int]$externalHaServicesAcceptanceGuard.kubernetes_network_requirements) 'External HA services guard Kubernetes/network count mismatch.'
Assert-True ([int]$externalHaServicesAcceptanceEvidence.contract_summary.registry_monitoring_backup_requirements -eq [int]$externalHaServicesAcceptanceGuard.registry_monitoring_backup_requirements) 'External HA services guard registry/monitoring/backup count mismatch.'
Assert-True ([int]$externalHaServicesAcceptanceEvidence.contract_summary.target_matrix_requirements -eq [int]$externalHaServicesAcceptanceGuard.target_matrix_requirements) 'External HA services guard target matrix count mismatch.'
Assert-True ([int]$externalHaServicesAcceptanceEvidence.contract_summary.retained_evidence_artifacts -eq [int]$externalHaServicesAcceptanceGuard.retained_evidence_artifacts) 'External HA services guard retained artifact count mismatch.'
Assert-True ([int]$externalHaServicesAcceptanceEvidence.contract_summary.forbidden_secret_bundle_retained_artifacts -eq 0) 'External HA services guard evidence retained PFX/password/private-key artifacts.'
Assert-True (@($externalHaServicesAcceptanceEvidence.checks).Count -eq [int]$externalHaServicesAcceptanceGuard.checks) 'External HA services guard summary check count mismatch.'
$externalHaServicesRequiredChecks = @(
    'PostgreSQL external HA acceptance retains topology, TLS, failover, readiness withdrawal, restore, PITR, capacity, and RPO/RTO requirements',
    'identity/PKI acceptance retains production IdP/MFA, OIDC/JWKS claim behavior, MFA/admin freshness, fail-closed outage, CA key protection, TPM/RA, CRL/OCSP, and broker denial requirements',
    'DNS/NTP acceptance retains authoritative and resolver failover, controlled VIP answers, AXFR/recursion denial, NTP failover, and clock-skew requirements',
    'Kubernetes/network acceptance retains API/etcd, CNI, load-balancer SNI/client IP, broker mTLS passthrough, per-gateway endpoint health, admin CIDR, no-bypass, and physical ACL requirements',
    'offline registry/monitoring/backup acceptance retains registry HA, chain of custody, dashboards, SIEM/WORM, support bundle, backup/rollback/break-glass, alert firing, and signed acceptance requirements',
    'retained external HA services evidence does not name PFX, password, or private-key bundle artifacts',
    'site values keeps production prerequisites false until evidence is attached'
)
foreach ($requiredCheckName in $externalHaServicesRequiredChecks) {
    Assert-NamedCheckPassed -Checks @($externalHaServicesAcceptanceEvidence.checks) -Name $requiredCheckName -Label 'External HA services guard'
}

$operationsResilienceAcceptanceGuard = Get-OptionalProperty -Object $summary -Name 'operations_resilience_acceptance_guard'
Assert-True ($null -ne $operationsResilienceAcceptanceGuard) 'Local proof-pack summary lacks operations resilience acceptance guard evidence.'
Assert-True ([int]$operationsResilienceAcceptanceGuard.observability_audit_requirements -ge 8) 'Operations resilience guard summary retained too few observability/audit requirements.'
Assert-True ([int]$operationsResilienceAcceptanceGuard.backup_restore_requirements -ge 8) 'Operations resilience guard summary retained too few backup/restore requirements.'
Assert-True ([int]$operationsResilienceAcceptanceGuard.rollback_break_glass_requirements -ge 8) 'Operations resilience guard summary retained too few rollback/break-glass requirements.'
Assert-True ([int]$operationsResilienceAcceptanceGuard.support_incident_requirements -ge 6) 'Operations resilience guard summary retained too few support/incident requirements.'
Assert-True ([int]$operationsResilienceAcceptanceGuard.retained_evidence_artifacts -ge 11) 'Operations resilience guard summary retained too few evidence artifacts.'
Assert-True ([int]$operationsResilienceAcceptanceGuard.checks -ge 27) 'Operations resilience guard summary retained too few checks.'
$operationsResilienceAcceptanceGuardPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$operationsResilienceAcceptanceGuard.evidence_file) -RelativePath 'operations-resilience-acceptance-guard.log' -Label 'Operations resilience acceptance guard evidence'
$operationsResilienceAcceptanceEvidence = Read-JsonFile -Path $operationsResilienceAcceptanceGuardPath
Assert-True ([string]$operationsResilienceAcceptanceEvidence.kind -eq 'secure-transmission.operations-resilience-acceptance-guard-result.v1') 'Operations resilience acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$operationsResilienceAcceptanceEvidence.result -eq 'pass') 'Operations resilience acceptance guard evidence did not pass.'
Assert-True ([int]$operationsResilienceAcceptanceEvidence.contract_summary.observability_audit_requirements -eq [int]$operationsResilienceAcceptanceGuard.observability_audit_requirements) 'Operations resilience guard observability/audit count mismatch.'
Assert-True ([int]$operationsResilienceAcceptanceEvidence.contract_summary.backup_restore_requirements -eq [int]$operationsResilienceAcceptanceGuard.backup_restore_requirements) 'Operations resilience guard backup/restore count mismatch.'
Assert-True ([int]$operationsResilienceAcceptanceEvidence.contract_summary.rollback_break_glass_requirements -eq [int]$operationsResilienceAcceptanceGuard.rollback_break_glass_requirements) 'Operations resilience guard rollback/break-glass count mismatch.'
Assert-True ([int]$operationsResilienceAcceptanceEvidence.contract_summary.support_incident_requirements -eq [int]$operationsResilienceAcceptanceGuard.support_incident_requirements) 'Operations resilience guard support/incident count mismatch.'
Assert-True ([int]$operationsResilienceAcceptanceEvidence.contract_summary.retained_evidence_artifacts -eq [int]$operationsResilienceAcceptanceGuard.retained_evidence_artifacts) 'Operations resilience guard retained artifact count mismatch.'
Assert-True ([int]$operationsResilienceAcceptanceEvidence.contract_summary.forbidden_secret_bundle_retained_artifacts -eq 0) 'Operations resilience guard evidence retained PFX/password/private-key artifacts.'
Assert-True (@($operationsResilienceAcceptanceEvidence.checks).Count -eq [int]$operationsResilienceAcceptanceGuard.checks) 'Operations resilience guard summary check count mismatch.'
$operationsResilienceRequiredChecks = @(
    'observability/audit acceptance retains dashboard, alert, audit-chain, SIEM/WORM, dropped-event, time-sync, certificate, CRL, and OCSP requirements',
    'backup/restore acceptance retains PostgreSQL, isolated restore, etcd, release media, CA/HSM, DNS, RPO/RTO, and audit continuity requirements',
    'rollback/break-glass acceptance retains offline bundle, Helm values, database restore, high-water, retired key, dual-control, cleanup, and handover requirements',
    'support/incident acceptance retains encrypted bundle, secret exclusion, redaction, incident identifiers, approved channel, and post-incident retention requirements',
    'retained operations evidence does not name PFX, password, or private-key bundle artifacts',
    'support bundle script encrypts to age recipient, writes manifest, redacts sensitive headers/fields, and excludes secret/private-key/database material',
    'production dossier requires operations resilience static guard and existing live SIEM/backup/security drill reports'
)
foreach ($requiredCheckName in $operationsResilienceRequiredChecks) {
    Assert-NamedCheckPassed -Checks @($operationsResilienceAcceptanceEvidence.checks) -Name $requiredCheckName -Label 'Operations resilience acceptance guard'
}

$entropyKeyRotationAcceptanceGuard = Get-OptionalProperty -Object $summary -Name 'entropy_key_rotation_acceptance_guard'
Assert-True ($null -ne $entropyKeyRotationAcceptanceGuard) 'Local proof-pack summary lacks entropy/key-rotation acceptance guard evidence.'
Assert-True ([int]$entropyKeyRotationAcceptanceGuard.crypto_claim_requirements -ge 8) 'Entropy/key-rotation guard summary retained too few crypto-claim requirements.'
Assert-True ([int]$entropyKeyRotationAcceptanceGuard.entropy_source_requirements -ge 9) 'Entropy/key-rotation guard summary retained too few entropy-source requirements.'
Assert-True ([int]$entropyKeyRotationAcceptanceGuard.rotation_rekey_requirements -ge 10) 'Entropy/key-rotation guard summary retained too few rotation/rekey requirements.'
Assert-True ([int]$entropyKeyRotationAcceptanceGuard.retained_evidence_artifacts -ge 18) 'Entropy/key-rotation guard summary retained too few evidence artifacts.'
Assert-True ([int]$entropyKeyRotationAcceptanceGuard.checks -ge 25) 'Entropy/key-rotation guard summary retained too few checks.'
$entropyKeyRotationAcceptanceGuardPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$entropyKeyRotationAcceptanceGuard.evidence_file) -RelativePath 'entropy-key-rotation-acceptance-guard.log' -Label 'Entropy/key-rotation acceptance guard evidence'
$entropyKeyRotationAcceptanceEvidence = Read-JsonFile -Path $entropyKeyRotationAcceptanceGuardPath
Assert-True ([string]$entropyKeyRotationAcceptanceEvidence.kind -eq 'secure-transmission.entropy-key-rotation-acceptance-guard-result.v1') 'Entropy/key-rotation acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$entropyKeyRotationAcceptanceEvidence.result -eq 'pass') 'Entropy/key-rotation acceptance guard evidence did not pass.'
Assert-True ([int]$entropyKeyRotationAcceptanceEvidence.contract_summary.crypto_claim_requirements -eq [int]$entropyKeyRotationAcceptanceGuard.crypto_claim_requirements) 'Entropy/key-rotation guard crypto-claim count mismatch.'
Assert-True ([int]$entropyKeyRotationAcceptanceEvidence.contract_summary.entropy_source_requirements -eq [int]$entropyKeyRotationAcceptanceGuard.entropy_source_requirements) 'Entropy/key-rotation guard entropy-source count mismatch.'
Assert-True ([int]$entropyKeyRotationAcceptanceEvidence.contract_summary.rotation_rekey_requirements -eq [int]$entropyKeyRotationAcceptanceGuard.rotation_rekey_requirements) 'Entropy/key-rotation guard rotation/rekey count mismatch.'
Assert-True ([int]$entropyKeyRotationAcceptanceEvidence.contract_summary.retained_evidence_artifacts -eq [int]$entropyKeyRotationAcceptanceGuard.retained_evidence_artifacts) 'Entropy/key-rotation guard retained artifact count mismatch.'
Assert-True ([int]$entropyKeyRotationAcceptanceEvidence.contract_summary.forbidden_key_material_retained_artifacts -eq 0) 'Entropy/key-rotation guard evidence retained key-material-looking artifacts.'
Assert-True (@($entropyKeyRotationAcceptanceEvidence.checks).Count -eq [int]$entropyKeyRotationAcceptanceGuard.checks) 'Entropy/key-rotation guard summary check count mismatch.'
$entropyKeyRotationRequiredChecks = @(
    'all crypto claim requirements are retained',
    'all entropy source requirements are retained',
    'all rotation and rekey requirements are retained',
    'retained entropy/key-rotation evidence does not name raw QRNG key/seed, dummy-seed use, PFX, password, or private-key bundle artifacts',
    'product charter forbids quantum-encrypted marketing and defines the approved claim',
    'strongSwan architecture retains IKEv2, ML-KEM/RFC 9370, AES-256-GCM, bounded rekey, and no silent PQ fallback',
    'ACK rotation gates prove overlap and retired-key rejection'
)
foreach ($requiredCheckName in $entropyKeyRotationRequiredChecks) {
    Assert-NamedCheckPassed -Checks @($entropyKeyRotationAcceptanceEvidence.checks) -Name $requiredCheckName -Label 'Entropy/key-rotation acceptance guard'
}

$securityAssuranceAcceptanceGuard = Get-OptionalProperty -Object $summary -Name 'security_assurance_acceptance_guard'
Assert-True ($null -ne $securityAssuranceAcceptanceGuard) 'Local proof-pack summary lacks security assurance acceptance guard evidence.'
Assert-True ([int]$securityAssuranceAcceptanceGuard.assurance_review_requirements -ge 8) 'Security assurance guard summary retained too few assurance-review requirements.'
Assert-True ([int]$securityAssuranceAcceptanceGuard.penetration_testing_requirements -ge 7) 'Security assurance guard summary retained too few penetration-testing requirements.'
Assert-True ([int]$securityAssuranceAcceptanceGuard.key_ceremony_secret_requirements -ge 7) 'Security assurance guard summary retained too few key-ceremony/secret requirements.'
Assert-True ([int]$securityAssuranceAcceptanceGuard.failure_rollback_drill_requirements -ge 8) 'Security assurance guard summary retained too few failure/rollback drill requirements.'
Assert-True ([int]$securityAssuranceAcceptanceGuard.risk_customer_acceptance_requirements -ge 6) 'Security assurance guard summary retained too few risk/customer acceptance requirements.'
Assert-True ([int]$securityAssuranceAcceptanceGuard.retained_evidence_artifacts -ge 20) 'Security assurance guard summary retained too few evidence artifacts.'
Assert-True ([int]$securityAssuranceAcceptanceGuard.checks -ge 27) 'Security assurance guard summary retained too few checks.'
$securityAssuranceAcceptanceGuardPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$securityAssuranceAcceptanceGuard.evidence_file) -RelativePath 'security-assurance-acceptance-guard.log' -Label 'Security assurance acceptance guard evidence'
$securityAssuranceAcceptanceEvidence = Read-JsonFile -Path $securityAssuranceAcceptanceGuardPath
Assert-True ([string]$securityAssuranceAcceptanceEvidence.kind -eq 'secure-transmission.security-assurance-acceptance-guard-result.v1') 'Security assurance acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$securityAssuranceAcceptanceEvidence.result -eq 'pass') 'Security assurance acceptance guard evidence did not pass.'
Assert-True ([int]$securityAssuranceAcceptanceEvidence.contract_summary.assurance_review_requirements -eq [int]$securityAssuranceAcceptanceGuard.assurance_review_requirements) 'Security assurance guard assurance-review count mismatch.'
Assert-True ([int]$securityAssuranceAcceptanceEvidence.contract_summary.penetration_testing_requirements -eq [int]$securityAssuranceAcceptanceGuard.penetration_testing_requirements) 'Security assurance guard penetration-testing count mismatch.'
Assert-True ([int]$securityAssuranceAcceptanceEvidence.contract_summary.key_ceremony_secret_requirements -eq [int]$securityAssuranceAcceptanceGuard.key_ceremony_secret_requirements) 'Security assurance guard key-ceremony/secret count mismatch.'
Assert-True ([int]$securityAssuranceAcceptanceEvidence.contract_summary.failure_rollback_drill_requirements -eq [int]$securityAssuranceAcceptanceGuard.failure_rollback_drill_requirements) 'Security assurance guard failure/rollback drill count mismatch.'
Assert-True ([int]$securityAssuranceAcceptanceEvidence.contract_summary.risk_customer_acceptance_requirements -eq [int]$securityAssuranceAcceptanceGuard.risk_customer_acceptance_requirements) 'Security assurance guard risk/customer acceptance count mismatch.'
Assert-True ([int]$securityAssuranceAcceptanceEvidence.contract_summary.retained_evidence_artifacts -eq [int]$securityAssuranceAcceptanceGuard.retained_evidence_artifacts) 'Security assurance guard retained artifact count mismatch.'
Assert-True ([int]$securityAssuranceAcceptanceEvidence.contract_summary.forbidden_secret_material_retained_artifacts -eq 0) 'Security assurance guard evidence retained secret-material-looking artifacts.'
Assert-True (@($securityAssuranceAcceptanceEvidence.checks).Count -eq [int]$securityAssuranceAcceptanceGuard.checks) 'Security assurance guard summary check count mismatch.'
$securityAssuranceRequiredChecks = @(
    'all assurance review requirements are retained',
    'all penetration-test requirements are retained',
    'all key-ceremony and secrets requirements are retained',
    'all failure and rollback drill requirements are retained',
    'retained security-assurance evidence does not name PFX, password, private-key, raw-secret, database-dump, or unencrypted-key artifacts',
    'production dossier requires signed security assurance live evidence',
    'status page keeps final assurance stop condition explicit'
)
foreach ($requiredCheckName in $securityAssuranceRequiredChecks) {
    Assert-NamedCheckPassed -Checks @($securityAssuranceAcceptanceEvidence.checks) -Name $requiredCheckName -Label 'Security assurance acceptance guard'
}

$offlineSupplyChainAcceptanceGuard = Get-OptionalProperty -Object $summary -Name 'offline_supply_chain_acceptance_guard'
Assert-True ($null -ne $offlineSupplyChainAcceptanceGuard) 'Local proof-pack summary lacks offline supply-chain acceptance guard evidence.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuard.workload_images -eq 4) 'Offline supply-chain guard summary did not retain the four workload images.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuard.offline_bundle_evidence_requirements -ge 12) 'Offline supply-chain guard summary retained too few offline-bundle requirements.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuard.signature_sbom_provenance_requirements -ge 10) 'Offline supply-chain guard summary retained too few signature/SBOM/provenance requirements.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuard.node_runtime_baseline_requirements -ge 8) 'Offline supply-chain guard summary retained too few Node runtime baseline requirements.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuard.install_runtime_evidence_requirements -ge 8) 'Offline supply-chain guard summary retained too few install/runtime evidence requirements.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuard.retained_evidence_artifacts -ge 16) 'Offline supply-chain guard summary retained too few evidence artifacts.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuard.checks -ge 35) 'Offline supply-chain guard summary retained too few checks.'
$offlineSupplyChainAcceptanceGuardPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$offlineSupplyChainAcceptanceGuard.evidence_file) -RelativePath 'offline-supply-chain-acceptance-guard.log' -Label 'Offline supply-chain acceptance guard evidence'
$offlineSupplyChainAcceptanceEvidence = Read-JsonFile -Path $offlineSupplyChainAcceptanceGuardPath
Assert-True ([string]$offlineSupplyChainAcceptanceEvidence.kind -eq 'secure-transmission.offline-supply-chain-acceptance-guard-result.v1') 'Offline supply-chain acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$offlineSupplyChainAcceptanceEvidence.result -eq 'pass') 'Offline supply-chain acceptance guard evidence did not pass.'
Assert-True ([int]$offlineSupplyChainAcceptanceEvidence.contract_summary.workload_images -eq [int]$offlineSupplyChainAcceptanceGuard.workload_images) 'Offline supply-chain guard workload image count mismatch.'
Assert-True ([int]$offlineSupplyChainAcceptanceEvidence.contract_summary.offline_bundle_evidence_requirements -eq [int]$offlineSupplyChainAcceptanceGuard.offline_bundle_evidence_requirements) 'Offline supply-chain guard offline-bundle count mismatch.'
Assert-True ([int]$offlineSupplyChainAcceptanceEvidence.contract_summary.signature_sbom_provenance_requirements -eq [int]$offlineSupplyChainAcceptanceGuard.signature_sbom_provenance_requirements) 'Offline supply-chain guard signature/SBOM/provenance count mismatch.'
Assert-True ([int]$offlineSupplyChainAcceptanceEvidence.contract_summary.node_runtime_baseline_requirements -eq [int]$offlineSupplyChainAcceptanceGuard.node_runtime_baseline_requirements) 'Offline supply-chain guard Node runtime baseline count mismatch.'
Assert-True ([int]$offlineSupplyChainAcceptanceEvidence.contract_summary.install_runtime_evidence_requirements -eq [int]$offlineSupplyChainAcceptanceGuard.install_runtime_evidence_requirements) 'Offline supply-chain guard install/runtime evidence count mismatch.'
Assert-True ([int]$offlineSupplyChainAcceptanceEvidence.contract_summary.retained_evidence_artifacts -eq [int]$offlineSupplyChainAcceptanceGuard.retained_evidence_artifacts) 'Offline supply-chain guard retained artifact count mismatch.'
Assert-True ([int]$offlineSupplyChainAcceptanceEvidence.contract_summary.forbidden_secret_material_retained_artifacts -eq 0) 'Offline supply-chain guard evidence retained secret-material-looking artifacts.'
Assert-True (@($offlineSupplyChainAcceptanceEvidence.checks).Count -eq [int]$offlineSupplyChainAcceptanceGuard.checks) 'Offline supply-chain guard summary check count mismatch.'
$offlineSupplyChainRequiredChecks = @(
    'workload image names exactly match the four project workloads',
    'offline bundle evidence requires locked artifacts, local import/install, no Internet pulls, and chain of custody',
    'signature, SBOM, provenance, vulnerability, and release-approval evidence are required',
    'retained offline supply-chain evidence does not name PFX, password, private-key, raw-secret, signing-key, registry credential, Docker password, or npm token artifacts',
    'offline verifier rejects sentinels, unsafe paths, duplicate/missing required rows, symlink payloads, malformed SHA-256, missing artifacts, and checksum mismatch',
    'chart values default to imagePullPolicy Never and digest placeholders',
    'version pins forbid stable/latest substitution and require new reviewed lock manifest for patches'
)
foreach ($requiredCheckName in $offlineSupplyChainRequiredChecks) {
    Assert-NamedCheckPassed -Checks @($offlineSupplyChainAcceptanceEvidence.checks) -Name $requiredCheckName -Label 'Offline supply-chain acceptance guard'
}

$windowsClientCommissioningGuard = Get-OptionalProperty -Object $summary -Name 'windows_client_commissioning_guard'
Assert-True ($null -ne $windowsClientCommissioningGuard) 'Local proof-pack summary lacks Windows client commissioning guard evidence.'
Assert-True ([int]$windowsClientCommissioningGuard.self_checks -ge 7) 'Windows client commissioning guard summary retained too few self-check requirements.'
Assert-True ([int]$windowsClientCommissioningGuard.wfp_evidence_requirements -ge 9) 'Windows client commissioning guard summary retained too few WFP evidence requirements.'
Assert-True ([int]$windowsClientCommissioningGuard.tunnel_evidence_requirements -ge 6) 'Windows client commissioning guard summary retained too few tunnel evidence requirements.'
Assert-True ([int]$windowsClientCommissioningGuard.installer_evidence_requirements -ge 7) 'Windows client commissioning guard summary retained too few installer evidence requirements.'
Assert-True ([int]$windowsClientCommissioningGuard.checks -ge 51) 'Windows client commissioning guard summary did not retain the 51-check exact production commissioning policy.'
$windowsClientCommissioningGuardEvidencePath = [string]$windowsClientCommissioningGuard.evidence_file
Assert-True (Test-Path -LiteralPath $windowsClientCommissioningGuardEvidencePath -PathType Leaf) 'Windows client commissioning guard evidence file is missing.'
$windowsClientCommissioningGuardEvidence = Read-JsonFile -Path $windowsClientCommissioningGuardEvidencePath
Assert-True ([string]$windowsClientCommissioningGuardEvidence.kind -eq 'secure-transmission.windows-client-commissioning-guard-result.v1') 'Windows client commissioning guard evidence has an unexpected kind.'
Assert-True ([string]$windowsClientCommissioningGuardEvidence.result -eq 'pass') 'Windows client commissioning guard evidence did not pass.'
Assert-True ([int]$windowsClientCommissioningGuardEvidence.contract_summary.self_checks -eq [int]$windowsClientCommissioningGuard.self_checks) 'Windows client commissioning guard self-check count mismatch.'
Assert-True ([int]$windowsClientCommissioningGuardEvidence.contract_summary.wfp_evidence_requirements -eq [int]$windowsClientCommissioningGuard.wfp_evidence_requirements) 'Windows client commissioning guard WFP evidence requirement count mismatch.'
Assert-True ([int]$windowsClientCommissioningGuardEvidence.contract_summary.tunnel_evidence_requirements -eq [int]$windowsClientCommissioningGuard.tunnel_evidence_requirements) 'Windows client commissioning guard tunnel evidence requirement count mismatch.'
Assert-True ([int]$windowsClientCommissioningGuardEvidence.contract_summary.installer_evidence_requirements -eq [int]$windowsClientCommissioningGuard.installer_evidence_requirements) 'Windows client commissioning guard installer evidence requirement count mismatch.'
Assert-True (@($windowsClientCommissioningGuardEvidence.checks).Count -eq [int]$windowsClientCommissioningGuard.checks) 'Windows client commissioning guard summary check count mismatch.'
$windowsExecutableInventoryPathPolicyCheck = @($windowsClientCommissioningGuardEvidence.checks | Where-Object {
        [string]$_.name -eq 'service configuration rejects unsafe executable inventory paths before runtime digest or WFP application-ID use'
    })
Assert-True ($windowsExecutableInventoryPathPolicyCheck.Count -eq 1) 'Windows client commissioning guard evidence did not retain the executable inventory path-safety policy check.'
Assert-True ([bool]$windowsExecutableInventoryPathPolicyCheck[0].passed) 'Windows client commissioning guard executable inventory path-safety policy check did not pass.'
$windowsClientExactContractChecks = @(
    'checked file keys exactly match the Windows client commissioning source contract',
    'contract top-level keys exactly match the Windows client commissioning contract',
    'self-check names exactly match the required Windows client self-check set',
    'WFP evidence keys exactly match the Windows no-bypass evidence contract',
    'certificate and identity evidence keys exactly match the no-PFX TPM identity contract',
    'tunnel evidence keys exactly match the IKEv2/IPsec and protected-DNS contract',
    'installer evidence keys exactly match the signed fail-closed package contract'
)
foreach ($requiredCheckName in $windowsClientExactContractChecks) {
    $matchedCheck = @($windowsClientCommissioningGuardEvidence.checks | Where-Object { [string]$_.name -eq $requiredCheckName })
    Assert-True ($matchedCheck.Count -eq 1) "Windows client commissioning guard evidence did not retain exact contract check: $requiredCheckName"
    Assert-True ([bool]$matchedCheck[0].passed) "Windows client commissioning guard exact contract check did not pass: $requiredCheckName"
}

$windowsClientDotnetAcceptance = Get-OptionalProperty -Object $summary -Name 'windows_client_dotnet_acceptance'
Assert-True ($null -ne $windowsClientDotnetAcceptance) 'Local proof-pack summary lacks Windows client dotnet acceptance evidence.'
Assert-True ([string]$windowsClientDotnetAcceptance.sdk_version -eq '10.0.302') 'Windows client dotnet acceptance summary did not retain the pinned SDK version.'
Assert-True ([int]$windowsClientDotnetAcceptance.total_tests -ge 204) 'Windows client dotnet acceptance summary retained too few tests.'
Assert-True ([int]$windowsClientDotnetAcceptance.passed_tests -eq [int]$windowsClientDotnetAcceptance.total_tests) 'Windows client dotnet acceptance summary did not pass all tests.'
Assert-True ([int]$windowsClientDotnetAcceptance.failed_tests -eq 0) 'Windows client dotnet acceptance summary retained failed tests.'
Assert-True ([int]$windowsClientDotnetAcceptance.checks -ge 7) 'Windows client dotnet acceptance summary retained too few checks.'
$windowsClientDotnetAcceptanceEvidencePath = [string]$windowsClientDotnetAcceptance.evidence_file
Assert-True (Test-Path -LiteralPath $windowsClientDotnetAcceptanceEvidencePath -PathType Leaf) 'Windows client dotnet acceptance evidence file is missing.'
$windowsClientDotnetAcceptanceEvidence = Read-JsonFile -Path $windowsClientDotnetAcceptanceEvidencePath
Assert-True ([string]$windowsClientDotnetAcceptanceEvidence.kind -eq 'secure-transmission.windows-client-dotnet-acceptance-result.v1') 'Windows client dotnet acceptance evidence has an unexpected kind.'
Assert-True ([string]$windowsClientDotnetAcceptanceEvidence.result -eq 'pass') 'Windows client dotnet acceptance evidence did not pass.'
Assert-True ([string]$windowsClientDotnetAcceptanceEvidence.dotnet.sdk_version -eq [string]$windowsClientDotnetAcceptance.sdk_version) 'Windows client dotnet acceptance SDK version mismatch.'
Assert-True ([int]$windowsClientDotnetAcceptanceEvidence.test_summary.total -eq [int]$windowsClientDotnetAcceptance.total_tests) 'Windows client dotnet acceptance total test count mismatch.'
Assert-True ([int]$windowsClientDotnetAcceptanceEvidence.test_summary.passed -eq [int]$windowsClientDotnetAcceptance.passed_tests) 'Windows client dotnet acceptance passed test count mismatch.'
Assert-True ([int]$windowsClientDotnetAcceptanceEvidence.test_summary.failed -eq [int]$windowsClientDotnetAcceptance.failed_tests) 'Windows client dotnet acceptance failed test count mismatch.'
Assert-True (@($windowsClientDotnetAcceptanceEvidence.checks).Count -eq [int]$windowsClientDotnetAcceptance.checks) 'Windows client dotnet acceptance check count mismatch.'
$windowsClientDotnetAllTestsPolicyCheck = @($windowsClientDotnetAcceptanceEvidence.checks | Where-Object {
        [string]$_.name -eq 'Release test TRX retained and all tests pass'
    })
Assert-True ($windowsClientDotnetAllTestsPolicyCheck.Count -eq 1) 'Windows client dotnet acceptance evidence did not retain the all-tests-pass TRX policy check.'
Assert-True ([bool]$windowsClientDotnetAllTestsPolicyCheck[0].passed) 'Windows client dotnet acceptance all-tests-pass TRX policy check did not pass.'
Assert-True (Test-Path -LiteralPath ([string]$windowsClientDotnetAcceptance.retained_trx) -PathType Leaf) 'Windows client dotnet acceptance retained TRX is missing.'
Assert-True ([string]$windowsClientDotnetAcceptance.retained_trx -eq [string]$windowsClientDotnetAcceptanceEvidence.retained_trx.path) 'Windows client dotnet acceptance retained TRX path mismatch.'

$onpremSiteWorkbookGuard = Get-OptionalProperty -Object $summary -Name 'onprem_site_workbook_guard'
Assert-True ($null -ne $onpremSiteWorkbookGuard) 'Local proof-pack summary lacks on-prem site workbook guard evidence.'
Assert-True ([string]$onpremSiteWorkbookGuard.availability_mode -eq 'external_failure_domains') 'On-prem site workbook guard summary did not retain external failure domains.'
Assert-True ([int]$onpremSiteWorkbookGuard.failure_domains -ge 3) 'On-prem site workbook guard summary retained too few failure domains.'
Assert-True ([string]$onpremSiteWorkbookGuard.database_mode -eq 'external_ha_postgresql') 'On-prem site workbook guard summary did not retain external HA PostgreSQL.'
Assert-True ([string]$onpremSiteWorkbookGuard.database_tls_mode -eq 'verify-full') 'On-prem site workbook guard summary did not retain verify-full database TLS identity validation.'
Assert-True (-not [string]::IsNullOrWhiteSpace([string]$onpremSiteWorkbookGuard.database_tls_server_name)) 'On-prem site workbook guard summary lost the pinned database TLS server name.'
Assert-True ([int]$onpremSiteWorkbookGuard.vpn_gateway_instances -ge 4) 'On-prem site workbook guard summary retained too few VPN gateway instances.'
Assert-True ([int]$onpremSiteWorkbookGuard.firewall_instances -ge 4) 'On-prem site workbook guard summary retained too few firewall instances.'
Assert-True ([int]$onpremSiteWorkbookGuard.vpn_surviving_capacity_after_one_loss -ge 300) 'On-prem site workbook guard summary did not retain N+1 300-session surviving capacity.'
Assert-True ([int]$onpremSiteWorkbookGuard.forbidden_secret_material_names -eq 0) 'On-prem site workbook guard summary retained secret-material-looking names.'
Assert-True ([int]$onpremSiteWorkbookGuard.checks -ge 39) 'On-prem site workbook guard summary retained too few checks.'
$onpremSiteWorkbookGuardEvidencePath = [string]$onpremSiteWorkbookGuard.evidence_file
Assert-True (Test-Path -LiteralPath $onpremSiteWorkbookGuardEvidencePath -PathType Leaf) 'On-prem site workbook guard evidence file is missing.'
$onpremSiteWorkbookGuardEvidence = Read-JsonFile -Path $onpremSiteWorkbookGuardEvidencePath
Assert-True ([string]$onpremSiteWorkbookGuardEvidence.kind -eq 'secure-transmission.onprem-site-workbook-guard-result.v1') 'On-prem site workbook guard evidence has an unexpected kind.'
Assert-True ([string]$onpremSiteWorkbookGuardEvidence.result -eq 'pass') 'On-prem site workbook guard evidence did not pass.'
Assert-True ([string]$onpremSiteWorkbookGuardEvidence.contract_summary.availability_mode -eq [string]$onpremSiteWorkbookGuard.availability_mode) 'On-prem site workbook guard availability mode mismatch.'
Assert-True ([int]$onpremSiteWorkbookGuardEvidence.contract_summary.failure_domains -eq [int]$onpremSiteWorkbookGuard.failure_domains) 'On-prem site workbook guard failure-domain count mismatch.'
Assert-True ([string]$onpremSiteWorkbookGuardEvidence.contract_summary.database_mode -eq [string]$onpremSiteWorkbookGuard.database_mode) 'On-prem site workbook guard database mode mismatch.'
Assert-True ([string]$onpremSiteWorkbookGuardEvidence.contract_summary.database_tls_mode -eq [string]$onpremSiteWorkbookGuard.database_tls_mode) 'On-prem site workbook guard database TLS mode mismatch.'
Assert-True ([string]$onpremSiteWorkbookGuardEvidence.contract_summary.database_tls_server_name -eq [string]$onpremSiteWorkbookGuard.database_tls_server_name) 'On-prem site workbook guard database TLS server-name mismatch.'
Assert-True ([int]$onpremSiteWorkbookGuardEvidence.contract_summary.vpn_gateway_instances -eq [int]$onpremSiteWorkbookGuard.vpn_gateway_instances) 'On-prem site workbook guard VPN gateway count mismatch.'
Assert-True ([int]$onpremSiteWorkbookGuardEvidence.contract_summary.firewall_instances -eq [int]$onpremSiteWorkbookGuard.firewall_instances) 'On-prem site workbook guard firewall count mismatch.'
Assert-True ([int]$onpremSiteWorkbookGuardEvidence.contract_summary.vpn_surviving_capacity_after_one_loss -eq [int]$onpremSiteWorkbookGuard.vpn_surviving_capacity_after_one_loss) 'On-prem site workbook guard surviving capacity mismatch.'
Assert-True ([int]$onpremSiteWorkbookGuardEvidence.contract_summary.forbidden_secret_material_names -eq [int]$onpremSiteWorkbookGuard.forbidden_secret_material_names) 'On-prem site workbook guard forbidden name count mismatch.'
Assert-True (@($onpremSiteWorkbookGuardEvidence.checks).Count -eq [int]$onpremSiteWorkbookGuard.checks) 'On-prem site workbook guard summary check count mismatch.'

$productionAcceptanceDossierGuard = Get-OptionalProperty -Object $summary -Name 'production_acceptance_dossier_guard'
Assert-True ($null -ne $productionAcceptanceDossierGuard) 'Local proof-pack summary lacks production acceptance dossier guard evidence.'
$productionAcceptanceDossierGuardEvidencePath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$productionAcceptanceDossierGuard.evidence_file) -RelativePath 'production-acceptance-dossier-guard.log' -Label 'Production acceptance dossier guard evidence'
$productionAcceptanceDossierGuardEvidence = Read-JsonFile -Path $productionAcceptanceDossierGuardEvidencePath
Assert-True ([string]$productionAcceptanceDossierGuardEvidence.kind -eq 'secure-transmission.production-acceptance-dossier-guard-result.v1') 'Production acceptance dossier guard evidence has an unexpected kind.'
Assert-True ([string]$productionAcceptanceDossierGuardEvidence.result -eq 'pass') 'Production acceptance dossier guard evidence did not pass.'
$productionStopConditions = Get-OptionalProperty -Object $productionAcceptanceDossierGuard -Name 'production_stop_conditions'
if ($null -eq $productionStopConditions) { $productionStopConditions = Get-OptionalProperty -Object $productionAcceptanceDossierGuardEvidence.contract_summary -Name 'production_stop_conditions' }
$unmappedProductionStopConditions = Get-OptionalProperty -Object $productionAcceptanceDossierGuard -Name 'unmapped_production_stop_conditions'
if ($null -eq $unmappedProductionStopConditions) { $unmappedProductionStopConditions = Get-OptionalProperty -Object $productionAcceptanceDossierGuardEvidence.contract_summary -Name 'unmapped_production_stop_conditions' }
$duplicateProductionStopConditionNumbers = Get-OptionalProperty -Object $productionAcceptanceDossierGuard -Name 'duplicate_production_stop_condition_numbers'
if ($null -eq $duplicateProductionStopConditionNumbers) { $duplicateProductionStopConditionNumbers = Get-OptionalProperty -Object $productionAcceptanceDossierGuardEvidence.contract_summary -Name 'duplicate_production_stop_condition_numbers' }
$stopConditionLiveEvidenceLinks = Get-OptionalProperty -Object $productionAcceptanceDossierGuard -Name 'stop_condition_live_evidence_links'
if ($null -eq $stopConditionLiveEvidenceLinks) { $stopConditionLiveEvidenceLinks = Get-OptionalProperty -Object $productionAcceptanceDossierGuardEvidence.contract_summary -Name 'stop_condition_live_evidence_links' }
$stopConditionStaticGuardLinks = Get-OptionalProperty -Object $productionAcceptanceDossierGuard -Name 'stop_condition_static_guard_links'
if ($null -eq $stopConditionStaticGuardLinks) { $stopConditionStaticGuardLinks = Get-OptionalProperty -Object $productionAcceptanceDossierGuardEvidence.contract_summary -Name 'stop_condition_static_guard_links' }
$stopConditionInvariantLinks = Get-OptionalProperty -Object $productionAcceptanceDossierGuard -Name 'stop_condition_invariant_links'
if ($null -eq $stopConditionInvariantLinks) { $stopConditionInvariantLinks = Get-OptionalProperty -Object $productionAcceptanceDossierGuardEvidence.contract_summary -Name 'stop_condition_invariant_links' }
$stopConditionRetainedArtifactLinks = Get-OptionalProperty -Object $productionAcceptanceDossierGuard -Name 'stop_condition_retained_artifact_links'
if ($null -eq $stopConditionRetainedArtifactLinks) { $stopConditionRetainedArtifactLinks = Get-OptionalProperty -Object $productionAcceptanceDossierGuardEvidence.contract_summary -Name 'stop_condition_retained_artifact_links' }
$productRequirements = Get-OptionalProperty -Object $productionAcceptanceDossierGuard -Name 'product_requirements'
$productRequirementStopConditionLinks = Get-OptionalProperty -Object $productionAcceptanceDossierGuard -Name 'product_requirement_stop_condition_links'
$productRequirementStaticGuardLinks = Get-OptionalProperty -Object $productionAcceptanceDossierGuard -Name 'product_requirement_static_guard_links'
$productRequirementLiveEvidenceLinks = Get-OptionalProperty -Object $productionAcceptanceDossierGuard -Name 'product_requirement_live_evidence_links'
$productRequirementInvariantLinks = Get-OptionalProperty -Object $productionAcceptanceDossierGuard -Name 'product_requirement_invariant_links'
$productRequirementRetainedArtifactLinks = Get-OptionalProperty -Object $productionAcceptanceDossierGuard -Name 'product_requirement_retained_artifact_links'
Assert-True ([int]$productionStopConditions -eq 10) 'Production acceptance dossier guard summary did not retain all ten stop conditions.'
Assert-True ([int]$unmappedProductionStopConditions -eq 0) 'Production acceptance dossier guard summary retained unmapped stop conditions.'
Assert-True ([int]$duplicateProductionStopConditionNumbers -eq 0) 'Production acceptance dossier guard summary retained duplicate stop-condition numbers.'
Assert-True ([int]$stopConditionLiveEvidenceLinks -ge 36) 'Production acceptance dossier guard summary retained too few stop-condition live-evidence links.'
Assert-True ([int]$stopConditionStaticGuardLinks -ge 31) 'Production acceptance dossier guard summary retained too few stop-condition static-guard links.'
Assert-True ([int]$stopConditionInvariantLinks -ge 19) 'Production acceptance dossier guard summary retained too few stop-condition invariant links.'
Assert-True ([int]$stopConditionRetainedArtifactLinks -ge 26) 'Production acceptance dossier guard summary retained too few stop-condition retained-artifact links.'
Assert-True ([int]$productRequirements -eq 8) 'Production acceptance dossier guard summary did not retain the eight product-requirement traceability rows.'
Assert-True ([int]$productRequirementStopConditionLinks -ge 30) 'Production acceptance dossier guard summary retained too few product-requirement stop-condition links.'
Assert-True ([int]$productRequirementStaticGuardLinks -ge 40) 'Production acceptance dossier guard summary retained too few product-requirement static-guard links.'
Assert-True ([int]$productRequirementLiveEvidenceLinks -ge 33) 'Production acceptance dossier guard summary retained too few product-requirement live-evidence links.'
Assert-True ([int]$productRequirementInvariantLinks -ge 21) 'Production acceptance dossier guard summary retained too few product-requirement invariant links.'
Assert-True ([int]$productRequirementRetainedArtifactLinks -ge 27) 'Production acceptance dossier guard summary retained too few product-requirement retained-artifact links.'
Assert-True ([int]$productionAcceptanceDossierGuardEvidence.contract_summary.production_stop_conditions -eq [int]$productionStopConditions) 'Production acceptance dossier guard stop-condition count mismatch.'
Assert-True ([int]$productionAcceptanceDossierGuardEvidence.contract_summary.unmapped_production_stop_conditions -eq [int]$unmappedProductionStopConditions) 'Production acceptance dossier guard unmapped stop-condition count mismatch.'
Assert-True ([int]$productionAcceptanceDossierGuardEvidence.contract_summary.duplicate_production_stop_condition_numbers -eq [int]$duplicateProductionStopConditionNumbers) 'Production acceptance dossier guard duplicate stop-condition count mismatch.'
Assert-True ([int]$productionAcceptanceDossierGuardEvidence.contract_summary.stop_condition_live_evidence_links -eq [int]$stopConditionLiveEvidenceLinks) 'Production acceptance dossier guard live-evidence link count mismatch.'
Assert-True ([int]$productionAcceptanceDossierGuardEvidence.contract_summary.stop_condition_static_guard_links -eq [int]$stopConditionStaticGuardLinks) 'Production acceptance dossier guard static-guard link count mismatch.'
Assert-True ([int]$productionAcceptanceDossierGuardEvidence.contract_summary.stop_condition_invariant_links -eq [int]$stopConditionInvariantLinks) 'Production acceptance dossier guard invariant link count mismatch.'
Assert-True ([int]$productionAcceptanceDossierGuardEvidence.contract_summary.stop_condition_retained_artifact_links -eq [int]$stopConditionRetainedArtifactLinks) 'Production acceptance dossier guard retained-artifact link count mismatch.'
Assert-True ([int]$productionAcceptanceDossierGuardEvidence.contract_summary.product_requirements -eq [int]$productRequirements) 'Production acceptance dossier guard product-requirement count mismatch.'
Assert-True ([int]$productionAcceptanceDossierGuardEvidence.contract_summary.product_requirement_stop_condition_links -eq [int]$productRequirementStopConditionLinks) 'Production acceptance dossier guard product-requirement stop-condition link count mismatch.'
Assert-True ([int]$productionAcceptanceDossierGuardEvidence.contract_summary.product_requirement_static_guard_links -eq [int]$productRequirementStaticGuardLinks) 'Production acceptance dossier guard product-requirement static-guard link count mismatch.'
Assert-True ([int]$productionAcceptanceDossierGuardEvidence.contract_summary.product_requirement_live_evidence_links -eq [int]$productRequirementLiveEvidenceLinks) 'Production acceptance dossier guard product-requirement live-evidence link count mismatch.'
Assert-True ([int]$productionAcceptanceDossierGuardEvidence.contract_summary.product_requirement_invariant_links -eq [int]$productRequirementInvariantLinks) 'Production acceptance dossier guard product-requirement invariant link count mismatch.'
Assert-True ([int]$productionAcceptanceDossierGuardEvidence.contract_summary.product_requirement_retained_artifact_links -eq [int]$productRequirementRetainedArtifactLinks) 'Production acceptance dossier guard product-requirement retained-artifact link count mismatch.'
Assert-True (@($productionAcceptanceDossierGuardEvidence.production_stop_condition_coverage).Count -eq 10) 'Production acceptance dossier guard evidence did not retain the ten-entry stop-condition coverage map.'
$productRequirementIds = @(
    'admin-controlled-devices-users-applications',
    'no-direct-protected-application-access',
    'no-pfx-passwordless-tpm-enrollment',
    'mfa-user-identity-session-binding',
    'secure-encrypted-tunnel-key-rotation',
    'high-availability-300-users',
    'onprem-kubernetes-ha-and-external-services',
    'offline-production-promotion-custody'
)
$productRequirementTraceability = @($productionAcceptanceDossierGuardEvidence.product_requirement_traceability)
Assert-True ($productRequirementTraceability.Count -eq $productRequirementIds.Count) 'Production acceptance dossier guard evidence did not retain the eight product-requirement traceability rows.'
Assert-True ((@($productRequirementTraceability | ForEach-Object { [string]$_.id }) -join '|') -eq ($productRequirementIds -join '|')) 'Production acceptance dossier guard product-requirement traceability IDs drifted.'
$productionStopConditionCoverageCheck = @($productionAcceptanceDossierGuardEvidence.checks | Where-Object {
        [string]$_.name -eq 'production stop-condition coverage maps exactly the ten status blockers with no duplicate or unmapped blocker numbers'
    })
Assert-True ($productionStopConditionCoverageCheck.Count -eq 1) 'Production acceptance dossier guard evidence did not retain the stop-condition coverage source check.'
Assert-True ([bool]$productionStopConditionCoverageCheck[0].passed) 'Production acceptance dossier guard stop-condition coverage source check did not pass.'
$productionProductTraceabilityCheck = @($productionAcceptanceDossierGuardEvidence.checks | Where-Object {
        [string]$_.name -eq 'product requirement traceability maps admin/device/user/application control, no-direct-access, no-PFX enrollment, MFA, encrypted tunnel rotation, 300-user HA, on-prem HA, and offline custody promises'
    })
Assert-True ($productionProductTraceabilityCheck.Count -eq 1) 'Production acceptance dossier guard evidence did not retain the product-requirement traceability source check.'
Assert-True ([bool]$productionProductTraceabilityCheck[0].passed) 'Production acceptance dossier guard product-requirement traceability source check did not pass.'
$productionProductTraceabilityReferenceCheck = @($productionAcceptanceDossierGuardEvidence.checks | Where-Object {
        [string]$_.name -eq 'product requirement traceability references only known stop conditions, static guards, live evidence, approvals, invariants, and retained artifacts'
    })
Assert-True ($productionProductTraceabilityReferenceCheck.Count -eq 1) 'Production acceptance dossier guard evidence did not retain the product-requirement reference source check.'
Assert-True ([bool]$productionProductTraceabilityReferenceCheck[0].passed) 'Production acceptance dossier guard product-requirement reference source check did not pass.'

$productionDossierVerificationSuiteProof = Get-OptionalProperty -Object $summary -Name 'production_dossier_verification_suite_proof'
Assert-True ($null -ne $productionDossierVerificationSuiteProof) 'Local proof-pack summary lacks production dossier verification-suite proof evidence.'
Assert-True ([int]$productionDossierVerificationSuiteProof.test_exit_code -eq 0) 'Production dossier verification-suite proof summary did not retain a passing test exit code.'
Assert-True ([int]$productionDossierVerificationSuiteProof.source_checks -ge 23) 'Production dossier verification-suite proof summary retained too few source checks.'
$productionDossierVerificationSuiteProofEvidencePath = [string]$productionDossierVerificationSuiteProof.evidence_file
Assert-True (Test-Path -LiteralPath $productionDossierVerificationSuiteProofEvidencePath -PathType Leaf) 'Production dossier verification-suite proof evidence file is missing.'
$productionDossierVerificationSuiteProofEvidence = Read-JsonFile -Path $productionDossierVerificationSuiteProofEvidencePath
Assert-True ([string]$productionDossierVerificationSuiteProofEvidence.kind -eq 'secure-transmission.production-dossier-verification-suite-proof.v1') 'Production dossier verification-suite proof evidence has an unexpected kind.'
Assert-True ([string]$productionDossierVerificationSuiteProofEvidence.result -eq 'pass') 'Production dossier verification-suite proof evidence did not pass.'
Assert-True ([int]$productionDossierVerificationSuiteProofEvidence.test_exit_code -eq [int]$productionDossierVerificationSuiteProof.test_exit_code) 'Production dossier verification-suite proof test exit-code mismatch.'
Assert-True ([int]$productionDossierVerificationSuiteProofEvidence.check_count -eq [int]$productionDossierVerificationSuiteProof.source_checks) 'Production dossier verification-suite proof source-check count mismatch.'
$requiredProductionDossierVerificationSuiteProofCheckedFiles = @(
    'productionDossierVerificationSuite',
    'productionDossierVerificationSuiteTest',
    'localProofPack',
    'localProofPackSummaryVerifier',
    'manifestWriter',
    'manifestVerifier',
    'artifactSetAssembler',
    'staticGuardEvidenceVerifier',
    'signatureReportSetWriter',
    'liveEvidenceReadinessWriter',
    'artifactCustodyVerifier',
    'signerPolicyVerifier',
    'signatureReportsVerifier'
)
foreach ($checkedFileName in $requiredProductionDossierVerificationSuiteProofCheckedFiles) {
    Assert-True ($null -ne $productionDossierVerificationSuiteProofEvidence.checked_files.PSObject.Properties[$checkedFileName]) "Production dossier verification-suite proof did not retain the $checkedFileName checked file."
}
$hardenedVerifierSourceLockCheck = @($productionDossierVerificationSuiteProofEvidence.source_checks | Where-Object { [string]$_.name -eq 'suite invokes hardened exact-contract dossier verifiers and retains their source locks' })
Assert-True ($hardenedVerifierSourceLockCheck.Count -eq 1) 'Production dossier verification-suite proof did not retain the hardened exact-contract verifier source-lock check.'
Assert-True ([bool]$hardenedVerifierSourceLockCheck[0].passed) 'Production dossier verification-suite proof hardened exact-contract verifier source-lock check did not pass.'
$firewallSummaryVerifierSourceLockCheck = @($productionDossierVerificationSuiteProofEvidence.source_checks | Where-Object { [string]$_.name -eq 'suite proof binds proof-pack summary verifier to firewall reserved-state retained-policy source check' })
Assert-True ($firewallSummaryVerifierSourceLockCheck.Count -eq 1) 'Production dossier verification-suite proof did not retain the firewall reserved-state summary-verifier source-lock check.'
Assert-True ([bool]$firewallSummaryVerifierSourceLockCheck[0].passed) 'Production dossier verification-suite proof firewall reserved-state summary-verifier source-lock check did not pass.'
$haAdmissionCapSummaryVerifierSourceLockCheck = @($productionDossierVerificationSuiteProofEvidence.source_checks | Where-Object { [string]$_.name -eq 'suite proof binds proof-pack summary verifier to HA CONNECT admission-cap overcommit source check' })
Assert-True ($haAdmissionCapSummaryVerifierSourceLockCheck.Count -eq 1) 'Production dossier verification-suite proof did not retain the HA CONNECT admission-cap summary-verifier source-lock check.'
Assert-True ([bool]$haAdmissionCapSummaryVerifierSourceLockCheck[0].passed) 'Production dossier verification-suite proof HA CONNECT admission-cap summary-verifier source-lock check did not pass.'
$failedProductionDossierVerificationSuiteProofChecks = @($productionDossierVerificationSuiteProofEvidence.source_checks | Where-Object { -not [bool]$_.passed })
Assert-True ($failedProductionDossierVerificationSuiteProofChecks.Count -eq 0) 'Production dossier verification-suite proof retained failing source checks.'

$targetPacketPathAcceptanceGuard = Get-OptionalProperty -Object $summary -Name 'target_packet_path_acceptance_guard'
Assert-True ($null -ne $targetPacketPathAcceptanceGuard) 'Local proof-pack summary lacks target packet-path acceptance guard evidence.'
Assert-True ([int]$targetPacketPathAcceptanceGuard.gateway_firewall_target_requirements -ge 8) 'Target packet-path acceptance guard summary retained too few gateway/firewall target requirements.'
Assert-True ([int]$targetPacketPathAcceptanceGuard.windows_client_target_requirements -ge 8) 'Target packet-path acceptance guard summary retained too few Windows client target requirements.'
Assert-True ([int]$targetPacketPathAcceptanceGuard.traffic_matrix_requirements -ge 10) 'Target packet-path acceptance guard summary retained too few traffic-matrix requirements.'
Assert-True ([int]$targetPacketPathAcceptanceGuard.resilience_matrix_requirements -ge 10) 'Target packet-path acceptance guard summary retained too few resilience-matrix requirements.'
Assert-True ([int]$targetPacketPathAcceptanceGuard.minimum_concurrent_users -ge 300) 'Target packet-path acceptance guard summary did not retain 300 concurrent-user target evidence.'
Assert-True ([int]$targetPacketPathAcceptanceGuard.retained_evidence_artifacts -ge 23) 'Target packet-path acceptance guard summary retained too few packet-path artifacts.'
Assert-True ([int]$targetPacketPathAcceptanceGuard.checks -ge 31) 'Target packet-path acceptance guard summary retained too few checks.'
$targetPacketPathAcceptanceGuardPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$targetPacketPathAcceptanceGuard.evidence_file) -RelativePath 'target-packet-path-acceptance-guard.log' -Label 'Target packet-path acceptance guard evidence'
$targetPacketPathAcceptanceGuardEvidence = Read-JsonFile -Path $targetPacketPathAcceptanceGuardPath
Assert-True ([string]$targetPacketPathAcceptanceGuardEvidence.kind -eq 'secure-transmission.target-packet-path-acceptance-guard-result.v1') 'Target packet-path acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$targetPacketPathAcceptanceGuardEvidence.result -eq 'pass') 'Target packet-path acceptance guard evidence did not pass.'
Assert-True ([int]$targetPacketPathAcceptanceGuardEvidence.contract_summary.gateway_firewall_target_requirements -eq [int]$targetPacketPathAcceptanceGuard.gateway_firewall_target_requirements) 'Target packet-path acceptance guard gateway/firewall target count mismatch.'
Assert-True ([int]$targetPacketPathAcceptanceGuardEvidence.contract_summary.windows_client_target_requirements -eq [int]$targetPacketPathAcceptanceGuard.windows_client_target_requirements) 'Target packet-path acceptance guard Windows client target count mismatch.'
Assert-True ([int]$targetPacketPathAcceptanceGuardEvidence.contract_summary.traffic_matrix_requirements -eq [int]$targetPacketPathAcceptanceGuard.traffic_matrix_requirements) 'Target packet-path acceptance guard traffic-matrix count mismatch.'
Assert-True ([int]$targetPacketPathAcceptanceGuardEvidence.contract_summary.resilience_matrix_requirements -eq [int]$targetPacketPathAcceptanceGuard.resilience_matrix_requirements) 'Target packet-path acceptance guard resilience-matrix count mismatch.'
Assert-True ([int]$targetPacketPathAcceptanceGuardEvidence.contract_summary.minimum_concurrent_users -eq [int]$targetPacketPathAcceptanceGuard.minimum_concurrent_users) 'Target packet-path acceptance guard minimum concurrent-user count mismatch.'
Assert-True ([int]$targetPacketPathAcceptanceGuardEvidence.contract_summary.retained_evidence_artifacts -eq [int]$targetPacketPathAcceptanceGuard.retained_evidence_artifacts) 'Target packet-path acceptance guard retained artifact count mismatch.'
Assert-True ([int]$targetPacketPathAcceptanceGuardEvidence.contract_summary.forbidden_secret_material_evidence_artifacts -eq 0) 'Target packet-path acceptance guard evidence retained secret-material-looking artifacts.'
Assert-True (@($targetPacketPathAcceptanceGuardEvidence.checks).Count -eq [int]$targetPacketPathAcceptanceGuard.checks) 'Target packet-path acceptance guard summary check count mismatch.'
foreach ($requiredCheckName in @(
    'traffic matrix proves protected apps are reachable only through tunnel and direct VIP/backend paths are denied',
    'resilience matrix covers rekey, gateway restart, firewall restart, IPsec/XFRM failure, node loss, policy removal, revocation, client crash, sleep/resume, and load-balancer withdrawal',
    'performance thresholds retain 300 users, two protected apps, sixty-minute traffic, and numeric latency/loss/throughput/reconnect/rekey/firewall/revocation objectives in completed site contracts',
    'target packet-path evidence bundle verifier requires exact retained artifacts, hashes every file, validates collector report kinds, Windows IKEv2/IPsec/WFP/DNS/capture/acceptance shape, direct VIP/backend denial rows, entitlement/revocation/resilience behavior, and 300-user performance evidence, and rejects secret-bearing names'
)) {
    $matchedCheck = @($targetPacketPathAcceptanceGuardEvidence.checks | Where-Object { [string]$_.name -eq $requiredCheckName })
    Assert-True ($matchedCheck.Count -eq 1) "Target packet-path acceptance guard did not retain required check: $requiredCheckName"
    Assert-True ([bool]$matchedCheck[0].passed) "Target packet-path acceptance guard required check did not pass: $requiredCheckName"
}

$vpnHaTrafficAcceptanceGuard = Get-OptionalProperty -Object $summary -Name 'vpn_ha_traffic_acceptance_guard'
Assert-True ($null -ne $vpnHaTrafficAcceptanceGuard) 'Local proof-pack summary lacks VPN HA traffic acceptance guard evidence.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuard.gateway_firewall_workers -ge 4) 'VPN HA traffic acceptance guard summary retained too few gateway/firewall workers.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuard.required_sessions_after_failure -ge 300) 'VPN HA traffic acceptance guard summary did not retain 300 sessions after one gateway failure.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuard.acceptance_evidence_requirements -ge 13) 'VPN HA traffic acceptance guard summary retained too few acceptance evidence requirements.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuard.retained_evidence_artifacts -ge 15) 'VPN HA traffic acceptance guard summary retained too few artifacts.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuard.checks -ge 27) 'VPN HA traffic acceptance guard summary retained too few checks.'
$vpnHaTrafficAcceptanceGuardPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$vpnHaTrafficAcceptanceGuard.evidence_file) -RelativePath 'vpn-ha-traffic-acceptance-guard.log' -Label 'VPN HA traffic acceptance guard evidence'
$vpnHaTrafficAcceptanceGuardEvidence = Read-JsonFile -Path $vpnHaTrafficAcceptanceGuardPath
Assert-True ([string]$vpnHaTrafficAcceptanceGuardEvidence.kind -eq 'secure-transmission.vpn-ha-traffic-acceptance-guard-result.v1') 'VPN HA traffic acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$vpnHaTrafficAcceptanceGuardEvidence.result -eq 'pass') 'VPN HA traffic acceptance guard evidence did not pass.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuardEvidence.contract_summary.gateway_firewall_workers -eq [int]$vpnHaTrafficAcceptanceGuard.gateway_firewall_workers) 'VPN HA traffic acceptance guard gateway worker count mismatch.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuardEvidence.contract_summary.required_sessions_after_failure -eq [int]$vpnHaTrafficAcceptanceGuard.required_sessions_after_failure) 'VPN HA traffic acceptance guard after-failure session count mismatch.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuardEvidence.contract_summary.acceptance_evidence_requirements -eq [int]$vpnHaTrafficAcceptanceGuard.acceptance_evidence_requirements) 'VPN HA traffic acceptance guard acceptance-evidence count mismatch.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuardEvidence.contract_summary.retained_evidence_artifacts -eq [int]$vpnHaTrafficAcceptanceGuard.retained_evidence_artifacts) 'VPN HA traffic acceptance guard retained artifact count mismatch.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuardEvidence.contract_summary.forbidden_secret_material_evidence_artifacts -eq 0) 'VPN HA traffic acceptance guard evidence retained secret-material-looking artifacts.'
Assert-True (@($vpnHaTrafficAcceptanceGuardEvidence.checks).Count -eq [int]$vpnHaTrafficAcceptanceGuard.checks) 'VPN HA traffic acceptance guard summary check count mismatch.'
foreach ($requiredCheckName in @(
    'topology requires 300 sessions before and after one gateway loss',
    'workload profile requires rekey, reconnect storm, policy removal, and revocation under load',
    'firewall apply and revocation targets remain bounded to five seconds',
    'Kubernetes runbook requires 300 sessions, loss of one gateway, and 24-72 hour soak before production'
)) {
    $matchedCheck = @($vpnHaTrafficAcceptanceGuardEvidence.checks | Where-Object { [string]$_.name -eq $requiredCheckName })
    Assert-True ($matchedCheck.Count -eq 1) "VPN HA traffic acceptance guard did not retain required check: $requiredCheckName"
    Assert-True ([bool]$matchedCheck[0].passed) "VPN HA traffic acceptance guard required check did not pass: $requiredCheckName"
}

$gatewayFleetLifecycleAcceptanceGuard = Get-OptionalProperty -Object $summary -Name 'gateway_fleet_lifecycle_acceptance_guard'
Assert-True ($null -ne $gatewayFleetLifecycleAcceptanceGuard) 'Local proof-pack summary lacks gateway fleet lifecycle acceptance guard evidence.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuard.fleet_topology_requirements -ge 5) 'Gateway fleet lifecycle acceptance guard summary retained too few fleet topology requirements.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuard.admin_lifecycle_requirements -ge 8) 'Gateway fleet lifecycle acceptance guard summary retained too few admin lifecycle requirements.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuard.readiness_lease_capacity_requirements -ge 6) 'Gateway fleet lifecycle acceptance guard summary retained too few readiness/lease/capacity requirements.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuard.failover_policy_requirements -ge 7) 'Gateway fleet lifecycle acceptance guard summary retained too few failover policy requirements.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuard.retained_evidence_artifacts -ge 14) 'Gateway fleet lifecycle acceptance guard summary retained too few artifacts.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuard.checks -ge 29) 'Gateway fleet lifecycle acceptance guard summary retained too few checks.'
$gatewayFleetLifecycleAcceptanceGuardPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$gatewayFleetLifecycleAcceptanceGuard.evidence_file) -RelativePath 'gateway-fleet-lifecycle-acceptance-guard.log' -Label 'Gateway fleet lifecycle acceptance guard evidence'
$gatewayFleetLifecycleAcceptanceGuardEvidence = Read-JsonFile -Path $gatewayFleetLifecycleAcceptanceGuardPath
Assert-True ([string]$gatewayFleetLifecycleAcceptanceGuardEvidence.kind -eq 'secure-transmission.gateway-fleet-lifecycle-acceptance-guard-result.v1') 'Gateway fleet lifecycle acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$gatewayFleetLifecycleAcceptanceGuardEvidence.result -eq 'pass') 'Gateway fleet lifecycle acceptance guard evidence did not pass.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuardEvidence.contract_summary.fleet_topology_requirements -eq [int]$gatewayFleetLifecycleAcceptanceGuard.fleet_topology_requirements) 'Gateway fleet lifecycle acceptance guard fleet topology count mismatch.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuardEvidence.contract_summary.admin_lifecycle_requirements -eq [int]$gatewayFleetLifecycleAcceptanceGuard.admin_lifecycle_requirements) 'Gateway fleet lifecycle acceptance guard admin lifecycle count mismatch.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuardEvidence.contract_summary.readiness_lease_capacity_requirements -eq [int]$gatewayFleetLifecycleAcceptanceGuard.readiness_lease_capacity_requirements) 'Gateway fleet lifecycle acceptance guard readiness/lease/capacity count mismatch.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuardEvidence.contract_summary.failover_policy_requirements -eq [int]$gatewayFleetLifecycleAcceptanceGuard.failover_policy_requirements) 'Gateway fleet lifecycle acceptance guard failover policy count mismatch.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuardEvidence.contract_summary.retained_evidence_artifacts -eq [int]$gatewayFleetLifecycleAcceptanceGuard.retained_evidence_artifacts) 'Gateway fleet lifecycle acceptance guard retained artifact count mismatch.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuardEvidence.contract_summary.forbidden_secret_material_evidence_artifacts -eq 0) 'Gateway fleet lifecycle acceptance guard evidence retained secret-material-looking artifacts.'
Assert-True (@($gatewayFleetLifecycleAcceptanceGuardEvidence.checks).Count -eq [int]$gatewayFleetLifecycleAcceptanceGuard.checks) 'Gateway fleet lifecycle acceptance guard summary check count mismatch.'
foreach ($requiredCheckName in @(
    'admin lifecycle requires disabled-by-default gateways, activate/drain/disable, MFA admin, audit, optimistic conflict, and disabled redemption rejection',
    'readiness, lease, capacity, and ACK requirements have positive finite heartbeat/lease bounds and fail closed',
    'failover policy requires fresh gateway assertions, no arbitrary selection, token revocation, endpoint withdrawal, 300 surviving sessions, no bypass, and audit export',
    'server route code gates admission on active ready lease-current ACK-fresh below-capacity gateway state',
    'server route code requires current MFA administrator evidence before gateway lifecycle mutation'
)) {
    $matchedCheck = @($gatewayFleetLifecycleAcceptanceGuardEvidence.checks | Where-Object { [string]$_.name -eq $requiredCheckName })
    Assert-True ($matchedCheck.Count -eq 1) "Gateway fleet lifecycle acceptance guard did not retain required check: $requiredCheckName"
    Assert-True ([bool]$matchedCheck[0].passed) "Gateway fleet lifecycle acceptance guard required check did not pass: $requiredCheckName"
}

$adminControlPlaneAcceptanceGuard = Get-OptionalProperty -Object $summary -Name 'admin_control_plane_acceptance_guard'
Assert-True ($null -ne $adminControlPlaneAcceptanceGuard) 'Local proof-pack summary lacks admin control-plane acceptance guard evidence.'
Assert-True ([int]$adminControlPlaneAcceptanceGuard.administrator_access_requirements -ge 12) 'Admin control-plane acceptance guard summary retained too few administrator access requirements.'
Assert-True ([int]$adminControlPlaneAcceptanceGuard.commissioned_admin_source_cidrs -ge 1) 'Admin control-plane acceptance guard summary retained no commissioned admin source CIDRs.'
Assert-True ([int]$adminControlPlaneAcceptanceGuard.commissioned_admin_jump_hosts -ge 1) 'Admin control-plane acceptance guard summary retained no commissioned admin jump hosts.'
Assert-True ([int]$adminControlPlaneAcceptanceGuard.commissioned_administrator_devices -ge 2) 'Admin control-plane acceptance guard summary retained too few commissioned administrator devices.'
$commissionedAdminSourceCidrValues = @(Assert-StringArray -Value (Get-OptionalProperty -Object $adminControlPlaneAcceptanceGuard -Name 'commissioned_admin_source_cidr_values') -ExpectedCount ([int]$adminControlPlaneAcceptanceGuard.commissioned_admin_source_cidrs) -Label 'Admin control-plane acceptance guard summary commissioned admin source CIDR values')
$commissionedAdminJumpHostIds = @(Assert-StringArray -Value (Get-OptionalProperty -Object $adminControlPlaneAcceptanceGuard -Name 'commissioned_admin_jump_host_ids') -ExpectedCount ([int]$adminControlPlaneAcceptanceGuard.commissioned_admin_jump_hosts) -Label 'Admin control-plane acceptance guard summary commissioned admin jump-host IDs')
$commissionedAdministratorDeviceIds = @(Assert-StringArray -Value (Get-OptionalProperty -Object $adminControlPlaneAcceptanceGuard -Name 'commissioned_administrator_device_ids') -ExpectedCount ([int]$adminControlPlaneAcceptanceGuard.commissioned_administrator_devices) -Label 'Admin control-plane acceptance guard summary commissioned administrator-device IDs')
Assert-True ([int]$adminControlPlaneAcceptanceGuard.kubernetes_ingress_requirements -ge 10) 'Admin control-plane acceptance guard summary retained too few Kubernetes ingress requirements.'
Assert-True ([int]$adminControlPlaneAcceptanceGuard.administrator_device_requirements -ge 8) 'Admin control-plane acceptance guard summary retained too few administrator-device requirements.'
Assert-True ([int]$adminControlPlaneAcceptanceGuard.retained_evidence_artifacts -ge 16) 'Admin control-plane acceptance guard summary retained too few evidence artifacts.'
Assert-True ([int]$adminControlPlaneAcceptanceGuard.forbidden_secret_bundle_retained_artifacts -eq 0) 'Admin control-plane acceptance guard summary retained secret-bundle-looking artifacts.'
Assert-True ([int]$adminControlPlaneAcceptanceGuard.checks -ge 37) 'Admin control-plane acceptance guard summary retained too few checks.'
$adminControlPlaneAcceptanceGuardPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$adminControlPlaneAcceptanceGuard.evidence_file) -RelativePath 'admin-control-plane-acceptance-guard.log' -Label 'Admin control-plane acceptance guard evidence'
$adminControlPlaneAcceptanceGuardEvidence = Read-JsonFile -Path $adminControlPlaneAcceptanceGuardPath
Assert-True ([string]$adminControlPlaneAcceptanceGuardEvidence.kind -eq 'secure-transmission.admin-control-plane-acceptance-guard-result.v1') 'Admin control-plane acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$adminControlPlaneAcceptanceGuardEvidence.result -eq 'pass') 'Admin control-plane acceptance guard evidence did not pass.'
Assert-True ([int]$adminControlPlaneAcceptanceGuardEvidence.contract_summary.administrator_access_requirements -eq [int]$adminControlPlaneAcceptanceGuard.administrator_access_requirements) 'Admin control-plane acceptance guard administrator access count mismatch.'
Assert-True ([int]$adminControlPlaneAcceptanceGuardEvidence.contract_summary.commissioned_admin_source_cidrs -eq [int]$adminControlPlaneAcceptanceGuard.commissioned_admin_source_cidrs) 'Admin control-plane acceptance guard source CIDR count mismatch.'
Assert-True ([int]$adminControlPlaneAcceptanceGuardEvidence.contract_summary.commissioned_admin_jump_hosts -eq [int]$adminControlPlaneAcceptanceGuard.commissioned_admin_jump_hosts) 'Admin control-plane acceptance guard jump-host count mismatch.'
Assert-True ([int]$adminControlPlaneAcceptanceGuardEvidence.contract_summary.commissioned_administrator_devices -eq [int]$adminControlPlaneAcceptanceGuard.commissioned_administrator_devices) 'Admin control-plane acceptance guard administrator-device count mismatch.'
Assert-StringArrayMatches -Actual (Get-OptionalProperty -Object $adminControlPlaneAcceptanceGuardEvidence.contract_summary -Name 'commissioned_admin_source_cidr_values') -Expected $commissionedAdminSourceCidrValues -Label 'Admin control-plane acceptance guard commissioned admin source CIDRs'
Assert-StringArrayMatches -Actual (Get-OptionalProperty -Object $adminControlPlaneAcceptanceGuardEvidence.contract_summary -Name 'commissioned_admin_jump_host_ids') -Expected $commissionedAdminJumpHostIds -Label 'Admin control-plane acceptance guard commissioned admin jump-host IDs'
Assert-StringArrayMatches -Actual (Get-OptionalProperty -Object $adminControlPlaneAcceptanceGuardEvidence.contract_summary -Name 'commissioned_administrator_device_ids') -Expected $commissionedAdministratorDeviceIds -Label 'Admin control-plane acceptance guard commissioned administrator-device IDs'
Assert-True ([int]$adminControlPlaneAcceptanceGuardEvidence.contract_summary.kubernetes_ingress_requirements -eq [int]$adminControlPlaneAcceptanceGuard.kubernetes_ingress_requirements) 'Admin control-plane acceptance guard Kubernetes ingress count mismatch.'
Assert-True ([int]$adminControlPlaneAcceptanceGuardEvidence.contract_summary.administrator_device_requirements -eq [int]$adminControlPlaneAcceptanceGuard.administrator_device_requirements) 'Admin control-plane acceptance guard administrator-device requirement count mismatch.'
Assert-True ([int]$adminControlPlaneAcceptanceGuardEvidence.contract_summary.retained_evidence_artifacts -eq [int]$adminControlPlaneAcceptanceGuard.retained_evidence_artifacts) 'Admin control-plane acceptance guard retained artifact count mismatch.'
Assert-True ([int]$adminControlPlaneAcceptanceGuardEvidence.contract_summary.forbidden_secret_bundle_retained_artifacts -eq [int]$adminControlPlaneAcceptanceGuard.forbidden_secret_bundle_retained_artifacts) 'Admin control-plane acceptance guard forbidden secret-bundle artifact count mismatch.'
Assert-True (@($adminControlPlaneAcceptanceGuardEvidence.checks).Count -eq [int]$adminControlPlaneAcceptanceGuard.checks) 'Admin control-plane acceptance guard summary check count mismatch.'
foreach ($requiredCheckName in @(
    'contract top-level keys exactly match the admin control-plane contract',
    'site acceptance keys exactly match the admin control-plane contract',
    'administrator access acceptance requires jump host, CIDR, negative tests, MFA, reauth, CSRF, and audit evidence',
    'contract forbids loopback, link-local, multicast, reserved, or unspecified admin source CIDRs',
    'Kubernetes ingress acceptance requires Helm, NGINX, NetworkPolicy, and no broad admin CIDR evidence',
    'administrator device acceptance requires inventory, posture, trust, break-glass, loss, and positive/negative tests',
    'server binds production OIDC administrator sessions to commissioned administrator-device IDs and rejects password-admin bypass',
    'product charter requires approved admin devices, named MFA administrators, management-network access, audit, second approval, and no single admin-PC dependency'
)) {
    $matchedCheck = @($adminControlPlaneAcceptanceGuardEvidence.checks | Where-Object { [string]$_.name -eq $requiredCheckName })
    Assert-True ($matchedCheck.Count -eq 1) "Admin control-plane acceptance guard did not retain required check: $requiredCheckName"
    Assert-True ([bool]$matchedCheck[0].passed) "Admin control-plane acceptance guard required check did not pass: $requiredCheckName"
}

$externalAccessContractGuard = Get-OptionalProperty -Object $summary -Name 'external_access_contract_guard'
Assert-True ($null -ne $externalAccessContractGuard) 'Local proof-pack summary lacks external access contract guard evidence.'
Assert-True ([int]$externalAccessContractGuard.gateway_endpoints -ge 4) 'External access contract guard summary retained too few gateway endpoints.'
Assert-True ([int]$externalAccessContractGuard.gateway_zones -ge 3) 'External access contract guard summary retained too few gateway zones.'
Assert-True ([int]$externalAccessContractGuard.allowed_source_cidrs -ge 1) 'External access contract guard summary retained no portal/broker source CIDRs.'
Assert-True ([int]$externalAccessContractGuard.site_values_admin_source_cidrs -ge 1) 'External access contract guard summary retained no site-values admin source CIDRs.'
Assert-True ([int]$externalAccessContractGuard.denied_direct_network_classes -ge 7) 'External access contract guard summary retained too few denied direct network classes.'
Assert-True ([int]$externalAccessContractGuard.direct_denial_matrix_entries -ge 14) 'External access contract guard summary retained too few direct-denial matrix entries.'
Assert-True ([int]$externalAccessContractGuard.retained_no_bypass_artifacts -ge 10) 'External access contract guard summary retained too few no-bypass artifacts.'
Assert-True ([int]$externalAccessContractGuard.checks -ge 57) 'External access contract guard summary retained too few checks.'
$externalAccessContractGuardPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$externalAccessContractGuard.evidence_file) -RelativePath 'external-access-contract-guard.log' -Label 'External access contract guard evidence'
$externalAccessContractGuardEvidence = Read-JsonFile -Path $externalAccessContractGuardPath
Assert-True ([string]$externalAccessContractGuardEvidence.kind -eq 'secure-transmission.external-access-contract-guard-result.v1') 'External access contract guard evidence has an unexpected kind.'
Assert-True ([string]$externalAccessContractGuardEvidence.result -eq 'pass') 'External access contract guard evidence did not pass.'
Assert-True ([int]$externalAccessContractGuardEvidence.contract_summary.gateway_endpoints -eq [int]$externalAccessContractGuard.gateway_endpoints) 'External access contract guard gateway endpoint count mismatch.'
Assert-True ([int]$externalAccessContractGuardEvidence.contract_summary.gateway_zones -eq [int]$externalAccessContractGuard.gateway_zones) 'External access contract guard gateway zone count mismatch.'
Assert-True ([int]$externalAccessContractGuardEvidence.contract_summary.allowed_source_cidrs -eq [int]$externalAccessContractGuard.allowed_source_cidrs) 'External access contract guard source CIDR count mismatch.'
Assert-True ([int]$externalAccessContractGuardEvidence.contract_summary.site_values_admin_source_cidrs -eq [int]$externalAccessContractGuard.site_values_admin_source_cidrs) 'External access contract guard site-values source CIDR count mismatch.'
Assert-True ([int]$externalAccessContractGuardEvidence.contract_summary.denied_direct_network_classes -eq [int]$externalAccessContractGuard.denied_direct_network_classes) 'External access contract guard denied direct class count mismatch.'
Assert-True ([int]$externalAccessContractGuardEvidence.contract_summary.direct_denial_matrix_entries -eq [int]$externalAccessContractGuard.direct_denial_matrix_entries) 'External access contract guard direct-denial matrix entry count mismatch.'
Assert-True ([int]$externalAccessContractGuardEvidence.contract_summary.retained_no_bypass_artifacts -eq [int]$externalAccessContractGuard.retained_no_bypass_artifacts) 'External access contract guard retained no-bypass artifact count mismatch.'
Assert-True (@($externalAccessContractGuardEvidence.checks).Count -eq [int]$externalAccessContractGuard.checks) 'External access contract guard summary check count mismatch.'
foreach ($requiredCheckName in @(
    'portal/broker rejects wrong SNI and unapproved source CIDRs',
    'completed site contract forbids all-sources portal/broker allowed source CIDRs',
    'protected application VIPs route only behind gateway/firewall',
    'direct access is denied from all non-tunnel and infrastructure network classes',
    'direct-denial test matrix covers every source class against VIP and backend destinations',
    'backend default drop, route, source-IP preservation, physical ACL, packet capture, and firewall-log evidence are required',
    'product charter requires protected applications only through tunnel/firewall and forbids routed or firewall-allowed direct paths'
)) {
    $matchedCheck = @($externalAccessContractGuardEvidence.checks | Where-Object { [string]$_.name -eq $requiredCheckName })
    Assert-True ($matchedCheck.Count -eq 1) "External access contract guard did not retain required check: $requiredCheckName"
    Assert-True ([bool]$matchedCheck[0].passed) "External access contract guard required check did not pass: $requiredCheckName"
}

$productionIdentityPkiAcceptanceGuard = Get-OptionalProperty -Object $summary -Name 'production_identity_pki_acceptance_guard'
Assert-True ($null -ne $productionIdentityPkiAcceptanceGuard) 'Local proof-pack summary lacks production identity/PKI acceptance guard evidence.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuard.identity_mfa_requirements -ge 12) 'Production identity/PKI acceptance guard summary retained too few identity/MFA requirements.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuard.device_certificate_requirements -ge 14) 'Production identity/PKI acceptance guard summary retained too few device certificate requirements.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuard.admin_user_access_requirements -ge 10) 'Production identity/PKI acceptance guard summary retained too few admin/user access requirements.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuard.pki_revocation_monitoring_requirements -ge 8) 'Production identity/PKI acceptance guard summary retained too few PKI revocation monitoring requirements.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuard.retained_evidence_artifacts -ge 18) 'Production identity/PKI acceptance guard summary retained too few evidence artifacts.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuard.checks -ge 45) 'Production identity/PKI acceptance guard summary retained too few checks.'
$productionIdentityPkiAcceptanceGuardPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$productionIdentityPkiAcceptanceGuard.evidence_file) -RelativePath 'production-identity-pki-acceptance-guard.log' -Label 'Production identity/PKI acceptance guard evidence'
$productionIdentityPkiAcceptanceGuardEvidence = Read-JsonFile -Path $productionIdentityPkiAcceptanceGuardPath
Assert-True ([string]$productionIdentityPkiAcceptanceGuardEvidence.kind -eq 'secure-transmission.production-identity-pki-acceptance-guard-result.v1') 'Production identity/PKI acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$productionIdentityPkiAcceptanceGuardEvidence.result -eq 'pass') 'Production identity/PKI acceptance guard evidence did not pass.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuardEvidence.contract_summary.identity_mfa_requirements -eq [int]$productionIdentityPkiAcceptanceGuard.identity_mfa_requirements) 'Production identity/PKI acceptance guard identity/MFA count mismatch.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuardEvidence.contract_summary.device_certificate_requirements -eq [int]$productionIdentityPkiAcceptanceGuard.device_certificate_requirements) 'Production identity/PKI acceptance guard device certificate count mismatch.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuardEvidence.contract_summary.admin_user_access_requirements -eq [int]$productionIdentityPkiAcceptanceGuard.admin_user_access_requirements) 'Production identity/PKI acceptance guard admin/user access count mismatch.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuardEvidence.contract_summary.pki_revocation_monitoring_requirements -eq [int]$productionIdentityPkiAcceptanceGuard.pki_revocation_monitoring_requirements) 'Production identity/PKI acceptance guard revocation monitoring count mismatch.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuardEvidence.contract_summary.retained_evidence_artifacts -eq [int]$productionIdentityPkiAcceptanceGuard.retained_evidence_artifacts) 'Production identity/PKI acceptance guard retained artifact count mismatch.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuardEvidence.contract_summary.forbidden_secret_bundle_retained_artifacts -eq 0) 'Production identity/PKI acceptance guard evidence retained PFX/password/private-key artifacts.'
Assert-True (@($productionIdentityPkiAcceptanceGuardEvidence.checks).Count -eq [int]$productionIdentityPkiAcceptanceGuard.checks) 'Production identity/PKI acceptance guard summary check count mismatch.'
foreach ($requiredCheckName in @(
    'identity/MFA acceptance requires production IdP, OIDC claims, MFA freshness, admin session, and session invalidation evidence',
    'device certificate acceptance requires no-PFX CSR lifecycle, RA attestation, mTLS renewal/revocation, CRL, and revocation evidence',
    'certificate renewal requires RA-attested rotated CSR keys before CA issuance',
    'device tunnel credential mutation requires current MFA administrator evidence before audited write',
    'admin tunnel session termination requires current MFA administrator evidence before audited revocation',
    'certificate schemas/source reject lifecycle PFX/private-key material and accept CSR/attestation only',
    'tests cover one-time MFA QR provisioning and service-identity rejection',
    'tests cover device quarantine, posture, and certificate-revocation route updates reaching database revocation triggers',
    'root README says production distributes no PFX and uses TPM-generated non-exportable keys plus OIDC MFA'
)) {
    $matchedCheck = @($productionIdentityPkiAcceptanceGuardEvidence.checks | Where-Object { [string]$_.name -eq $requiredCheckName })
    Assert-True ($matchedCheck.Count -eq 1) "Production identity/PKI acceptance guard did not retain required check: $requiredCheckName"
    Assert-True ([bool]$matchedCheck[0].passed) "Production identity/PKI acceptance guard required check did not pass: $requiredCheckName"
}

$brokerEdgeMtlsCrlAcceptanceGuard = Get-OptionalProperty -Object $summary -Name 'broker_edge_mtls_crl_acceptance_guard'
Assert-True ($null -ne $brokerEdgeMtlsCrlAcceptanceGuard) 'Local proof-pack summary lacks broker edge mTLS/CRL acceptance guard evidence.'
Assert-True ([int]$brokerEdgeMtlsCrlAcceptanceGuard.sni_load_balancer_requirements -ge 8) 'Broker edge mTLS/CRL acceptance guard summary retained too few SNI/load-balancer requirements.'
Assert-True ([int]$brokerEdgeMtlsCrlAcceptanceGuard.nginx_mtls_requirements -ge 9) 'Broker edge mTLS/CRL acceptance guard summary retained too few NGINX mTLS requirements.'
Assert-True ([int]$brokerEdgeMtlsCrlAcceptanceGuard.revocation_rollover_requirements -ge 8) 'Broker edge mTLS/CRL acceptance guard summary retained too few revocation rollover requirements.'
Assert-True ([int]$brokerEdgeMtlsCrlAcceptanceGuard.retained_evidence_artifacts -ge 16) 'Broker edge mTLS/CRL acceptance guard summary retained too few evidence artifacts.'
Assert-True ([int]$brokerEdgeMtlsCrlAcceptanceGuard.checks -ge 31) 'Broker edge mTLS/CRL acceptance guard summary retained too few checks.'
$brokerEdgeMtlsCrlAcceptanceGuardPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$brokerEdgeMtlsCrlAcceptanceGuard.evidence_file) -RelativePath 'broker-edge-mtls-crl-acceptance-guard.log' -Label 'Broker edge mTLS/CRL acceptance guard evidence'
$brokerEdgeMtlsCrlAcceptanceGuardEvidence = Read-JsonFile -Path $brokerEdgeMtlsCrlAcceptanceGuardPath
Assert-True ([string]$brokerEdgeMtlsCrlAcceptanceGuardEvidence.kind -eq 'secure-transmission.broker-edge-mtls-crl-acceptance-guard-result.v1') 'Broker edge mTLS/CRL acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$brokerEdgeMtlsCrlAcceptanceGuardEvidence.result -eq 'pass') 'Broker edge mTLS/CRL acceptance guard evidence did not pass.'
Assert-True ([int]$brokerEdgeMtlsCrlAcceptanceGuardEvidence.contract_summary.sni_load_balancer_requirements -eq [int]$brokerEdgeMtlsCrlAcceptanceGuard.sni_load_balancer_requirements) 'Broker edge mTLS/CRL acceptance guard SNI/load-balancer count mismatch.'
Assert-True ([int]$brokerEdgeMtlsCrlAcceptanceGuardEvidence.contract_summary.nginx_mtls_requirements -eq [int]$brokerEdgeMtlsCrlAcceptanceGuard.nginx_mtls_requirements) 'Broker edge mTLS/CRL acceptance guard NGINX mTLS count mismatch.'
Assert-True ([int]$brokerEdgeMtlsCrlAcceptanceGuardEvidence.contract_summary.revocation_rollover_requirements -eq [int]$brokerEdgeMtlsCrlAcceptanceGuard.revocation_rollover_requirements) 'Broker edge mTLS/CRL acceptance guard revocation rollover count mismatch.'
Assert-True ([int]$brokerEdgeMtlsCrlAcceptanceGuardEvidence.contract_summary.retained_evidence_artifacts -eq [int]$brokerEdgeMtlsCrlAcceptanceGuard.retained_evidence_artifacts) 'Broker edge mTLS/CRL acceptance guard retained artifact count mismatch.'
Assert-True ([int]$brokerEdgeMtlsCrlAcceptanceGuardEvidence.contract_summary.forbidden_secret_bundle_retained_artifacts -eq 0) 'Broker edge mTLS/CRL acceptance guard evidence retained PFX/password/private-key artifacts.'
Assert-True (@($brokerEdgeMtlsCrlAcceptanceGuardEvidence.checks).Count -eq [int]$brokerEdgeMtlsCrlAcceptanceGuard.checks) 'Broker edge mTLS/CRL acceptance guard summary check count mismatch.'
foreach ($requiredCheckName in @(
    'SNI/load-balancer acceptance requires dedicated broker SNI, L4 TLS pass-through, source IP preservation, SNI rejection, and two Ready replicas',
    'NGINX mTLS acceptance requires client CA/CRL, broker-only verification, disabled session resumption, recomputed forwarded leaf, exact proxy CIDRs, and hostile-header rejection',
    'revocation rollout acceptance requires current/no/revoked/expired certificate tests, CRL digest rollout, maxUnavailable=0, CRL freshness alerting, and fail-closed behavior',
    'NGINX broker requires client CA, client CRL, and verify_client when enabled and fails closed when disabled',
    'tunnel tests cover device certificate requirement and hostile forwarded certificate header rejection'
)) {
    $matchedCheck = @($brokerEdgeMtlsCrlAcceptanceGuardEvidence.checks | Where-Object { [string]$_.name -eq $requiredCheckName })
    Assert-True ($matchedCheck.Count -eq 1) "Broker edge mTLS/CRL acceptance guard did not retain required check: $requiredCheckName"
    Assert-True ([bool]$matchedCheck[0].passed) "Broker edge mTLS/CRL acceptance guard required check did not pass: $requiredCheckName"
}

$windowsClientInstallerEnrollmentAcceptanceGuard = Get-OptionalProperty -Object $summary -Name 'windows_client_installer_enrollment_acceptance_guard'
Assert-True ($null -ne $windowsClientInstallerEnrollmentAcceptanceGuard) 'Local proof-pack summary lacks Windows client installer/enrollment acceptance guard evidence.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuard.installer_trust_anchor_requirements -ge 8) 'Windows client installer/enrollment guard summary retained too few installer trust-anchor requirements.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuard.tpm_enrollment_requirements -ge 8) 'Windows client installer/enrollment guard summary retained too few TPM enrollment requirements.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuard.certificate_lifecycle_requirements -ge 8) 'Windows client installer/enrollment guard summary retained too few certificate lifecycle requirements.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuard.package_lifecycle_requirements -ge 8) 'Windows client installer/enrollment guard summary retained too few package lifecycle requirements.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuard.target_matrix_requirements -ge 6) 'Windows client installer/enrollment guard summary retained too few target matrix requirements.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuard.retained_evidence_artifacts -ge 14) 'Windows client installer/enrollment guard summary retained too few evidence artifacts.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuard.checks -ge 32) 'Windows client installer/enrollment guard summary retained too few checks.'
$windowsClientInstallerEnrollmentAcceptanceGuardPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$windowsClientInstallerEnrollmentAcceptanceGuard.evidence_file) -RelativePath 'windows-client-installer-enrollment-acceptance-guard.log' -Label 'Windows client installer/enrollment acceptance guard evidence'
$windowsClientInstallerEnrollmentAcceptanceGuardEvidence = Read-JsonFile -Path $windowsClientInstallerEnrollmentAcceptanceGuardPath
Assert-True ([string]$windowsClientInstallerEnrollmentAcceptanceGuardEvidence.kind -eq 'secure-transmission.windows-client-installer-enrollment-acceptance-guard-result.v1') 'Windows client installer/enrollment acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$windowsClientInstallerEnrollmentAcceptanceGuardEvidence.result -eq 'pass') 'Windows client installer/enrollment acceptance guard evidence did not pass.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuardEvidence.contract_summary.installer_trust_anchor_requirements -eq [int]$windowsClientInstallerEnrollmentAcceptanceGuard.installer_trust_anchor_requirements) 'Windows client installer/enrollment trust-anchor count mismatch.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuardEvidence.contract_summary.tpm_enrollment_requirements -eq [int]$windowsClientInstallerEnrollmentAcceptanceGuard.tpm_enrollment_requirements) 'Windows client installer/enrollment TPM enrollment count mismatch.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuardEvidence.contract_summary.certificate_lifecycle_requirements -eq [int]$windowsClientInstallerEnrollmentAcceptanceGuard.certificate_lifecycle_requirements) 'Windows client installer/enrollment certificate lifecycle count mismatch.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuardEvidence.contract_summary.package_lifecycle_requirements -eq [int]$windowsClientInstallerEnrollmentAcceptanceGuard.package_lifecycle_requirements) 'Windows client installer/enrollment package lifecycle count mismatch.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuardEvidence.contract_summary.target_matrix_requirements -eq [int]$windowsClientInstallerEnrollmentAcceptanceGuard.target_matrix_requirements) 'Windows client installer/enrollment target matrix count mismatch.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuardEvidence.contract_summary.retained_evidence_artifacts -eq [int]$windowsClientInstallerEnrollmentAcceptanceGuard.retained_evidence_artifacts) 'Windows client installer/enrollment retained artifact count mismatch.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuardEvidence.contract_summary.forbidden_secret_bundle_retained_artifacts -eq 0) 'Windows client installer/enrollment guard evidence retained PFX/password/private-key artifacts.'
Assert-True (@($windowsClientInstallerEnrollmentAcceptanceGuardEvidence.checks).Count -eq [int]$windowsClientInstallerEnrollmentAcceptanceGuard.checks) 'Windows client installer/enrollment guard summary check count mismatch.'
foreach ($requiredCheckName in @(
    'installer trust-anchor requirements forbid PFX/password bundles and require prompt-free public trust anchors, ACL evidence, manifest validation, and audit',
    'TPM enrollment requirements retain Microsoft Platform Crypto Provider, non-exportable LocalMachine key, public CSR, RA attestation, cleanup, exact selector, and no prompt evidence',
    'certificate lifecycle requirements retain pinned endpoints, returned-chain validation, client-auth profile, mTLS renewal, 204 revocation, broker denial, CRL/OCSP, and SIEM evidence',
    'installer manifest source enforces signature, protected ACL, rollback fail-closed, signed elevated uninstall, and no partial-failure success',
    'TPM key store validates issued LocalMachine leaf certificate profile before install',
    'Windows client UI tells users passwords and authenticator codes stay in the system browser and no certificate bundle password is requested'
)) {
    $matchedCheck = @($windowsClientInstallerEnrollmentAcceptanceGuardEvidence.checks | Where-Object { [string]$_.name -eq $requiredCheckName })
    Assert-True ($matchedCheck.Count -eq 1) "Windows client installer/enrollment acceptance guard did not retain required check: $requiredCheckName"
    Assert-True ([bool]$matchedCheck[0].passed) "Windows client installer/enrollment acceptance guard required check did not pass: $requiredCheckName"
}

$windowsClientBypassAcceptanceGuard = Get-OptionalProperty -Object $summary -Name 'windows_client_bypass_acceptance_guard'
Assert-True ($null -ne $windowsClientBypassAcceptanceGuard) 'Local proof-pack summary lacks Windows client bypass acceptance guard evidence.'
Assert-True ([int]$windowsClientBypassAcceptanceGuard.target_matrix_requirements -ge 6) 'Windows client bypass guard summary retained too few target matrix requirements.'
Assert-True ([int]$windowsClientBypassAcceptanceGuard.wfp_network_bypass_requirements -ge 12) 'Windows client bypass guard summary retained too few WFP/network bypass requirements.'
Assert-True ([int]$windowsClientBypassAcceptanceGuard.identity_certificate_tunnel_requirements -ge 6) 'Windows client bypass guard summary retained too few identity/certificate/tunnel requirements.'
Assert-True ([int]$windowsClientBypassAcceptanceGuard.installer_operations_requirements -ge 6) 'Windows client bypass guard summary retained too few installer/operations requirements.'
Assert-True ([int]$windowsClientBypassAcceptanceGuard.retained_evidence_artifacts -ge 18) 'Windows client bypass guard summary retained too few evidence artifacts.'
Assert-True ([int]$windowsClientBypassAcceptanceGuard.checks -ge 22) 'Windows client bypass guard summary retained too few checks.'
$windowsClientBypassAcceptanceGuardPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$windowsClientBypassAcceptanceGuard.evidence_file) -RelativePath 'windows-client-bypass-acceptance-guard.log' -Label 'Windows client bypass acceptance guard evidence'
$windowsClientBypassAcceptanceGuardEvidence = Read-JsonFile -Path $windowsClientBypassAcceptanceGuardPath
Assert-True ([string]$windowsClientBypassAcceptanceGuardEvidence.kind -eq 'secure-transmission.windows-client-bypass-acceptance-guard-result.v1') 'Windows client bypass acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$windowsClientBypassAcceptanceGuardEvidence.result -eq 'pass') 'Windows client bypass acceptance guard evidence did not pass.'
Assert-True ([int]$windowsClientBypassAcceptanceGuardEvidence.contract_summary.target_matrix_requirements -eq [int]$windowsClientBypassAcceptanceGuard.target_matrix_requirements) 'Windows client bypass target matrix count mismatch.'
Assert-True ([int]$windowsClientBypassAcceptanceGuardEvidence.contract_summary.wfp_network_bypass_requirements -eq [int]$windowsClientBypassAcceptanceGuard.wfp_network_bypass_requirements) 'Windows client bypass WFP/network bypass count mismatch.'
Assert-True ([int]$windowsClientBypassAcceptanceGuardEvidence.contract_summary.identity_certificate_tunnel_requirements -eq [int]$windowsClientBypassAcceptanceGuard.identity_certificate_tunnel_requirements) 'Windows client bypass identity/certificate/tunnel count mismatch.'
Assert-True ([int]$windowsClientBypassAcceptanceGuardEvidence.contract_summary.installer_operations_requirements -eq [int]$windowsClientBypassAcceptanceGuard.installer_operations_requirements) 'Windows client bypass installer/operations count mismatch.'
Assert-True ([int]$windowsClientBypassAcceptanceGuardEvidence.contract_summary.retained_evidence_artifacts -eq [int]$windowsClientBypassAcceptanceGuard.retained_evidence_artifacts) 'Windows client bypass retained artifact count mismatch.'
Assert-True ([int]$windowsClientBypassAcceptanceGuardEvidence.contract_summary.forbidden_secret_bundle_retained_artifacts -eq 0) 'Windows client bypass guard evidence retained PFX/password/private-key artifacts.'
Assert-True (@($windowsClientBypassAcceptanceGuardEvidence.checks).Count -eq [int]$windowsClientBypassAcceptanceGuard.checks) 'Windows client bypass guard summary check count mismatch.'
foreach ($requiredCheckName in @(
    'WFP and network bypass matrix covers early boot, IPv4, IPv6, route, adapter, DNS transition, encrypted DNS/QUIC, sleep, process kill, local admin, hostile driver, and failover',
    'identity, certificate, and tunnel matrix forbids PFX/password enrollment and requires TPM, MFA, IKEv2/IPsec binding, revocation, and protected DNS evidence',
    'installer and operations matrix requires signed package, executable inventory/WFP parity, rollback/uninstall, SIEM/WORM, health containment, and signed customer acceptance',
    'strongSwan architecture keeps no-bypass, WFP, IPsec gateway binding, TPM, and target packet path explicit'
)) {
    $matchedCheck = @($windowsClientBypassAcceptanceGuardEvidence.checks | Where-Object { [string]$_.name -eq $requiredCheckName })
    Assert-True ($matchedCheck.Count -eq 1) "Windows client bypass acceptance guard did not retain required check: $requiredCheckName"
    Assert-True ([bool]$matchedCheck[0].passed) "Windows client bypass acceptance guard required check did not pass: $requiredCheckName"
}

$windowsClientReleaseAcceptanceGuard = Get-OptionalProperty -Object $summary -Name 'windows_client_release_acceptance_guard'
Assert-True ($null -ne $windowsClientReleaseAcceptanceGuard) 'Local proof-pack summary lacks Windows client release acceptance guard evidence.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuard.package_acceptance_requirements -ge 10) 'Windows client release guard summary retained too few package acceptance requirements.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuard.identity_certificate_acceptance_requirements -ge 8) 'Windows client release guard summary retained too few identity/certificate requirements.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuard.network_bypass_acceptance_requirements -ge 8) 'Windows client release guard summary retained too few network bypass requirements.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuard.tunnel_acceptance_requirements -ge 8) 'Windows client release guard summary retained too few tunnel acceptance requirements.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuard.retained_evidence_artifacts -ge 12) 'Windows client release guard summary retained too few evidence artifacts.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuard.checks -ge 24) 'Windows client release guard summary retained too few checks.'
$windowsClientReleaseAcceptanceGuardPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$windowsClientReleaseAcceptanceGuard.evidence_file) -RelativePath 'windows-client-release-acceptance-guard.log' -Label 'Windows client release acceptance guard evidence'
$windowsClientReleaseAcceptanceGuardEvidence = Read-JsonFile -Path $windowsClientReleaseAcceptanceGuardPath
Assert-True ([string]$windowsClientReleaseAcceptanceGuardEvidence.kind -eq 'secure-transmission.windows-client-release-acceptance-guard-result.v1') 'Windows client release acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$windowsClientReleaseAcceptanceGuardEvidence.result -eq 'pass') 'Windows client release acceptance guard evidence did not pass.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuardEvidence.contract_summary.package_acceptance_requirements -eq [int]$windowsClientReleaseAcceptanceGuard.package_acceptance_requirements) 'Windows client release package acceptance count mismatch.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuardEvidence.contract_summary.identity_certificate_acceptance_requirements -eq [int]$windowsClientReleaseAcceptanceGuard.identity_certificate_acceptance_requirements) 'Windows client release identity/certificate count mismatch.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuardEvidence.contract_summary.network_bypass_acceptance_requirements -eq [int]$windowsClientReleaseAcceptanceGuard.network_bypass_acceptance_requirements) 'Windows client release network bypass count mismatch.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuardEvidence.contract_summary.tunnel_acceptance_requirements -eq [int]$windowsClientReleaseAcceptanceGuard.tunnel_acceptance_requirements) 'Windows client release tunnel acceptance count mismatch.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuardEvidence.contract_summary.retained_evidence_artifacts -eq [int]$windowsClientReleaseAcceptanceGuard.retained_evidence_artifacts) 'Windows client release retained artifact count mismatch.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuardEvidence.contract_summary.forbidden_secret_bundle_retained_artifacts -eq 0) 'Windows client release guard evidence retained PFX/password/private-key artifacts.'
Assert-True (@($windowsClientReleaseAcceptanceGuardEvidence.checks).Count -eq [int]$windowsClientReleaseAcceptanceGuard.checks) 'Windows client release guard summary check count mismatch.'
foreach ($requiredCheckName in @(
    'identity acceptance forbids PFX/password prompts and requires TPM/RA, lifecycle, CRL/OCSP, OIDC/MFA, and broker bridge evidence',
    'network bypass acceptance requires WFP pre-readiness, early boot, ACL, leak, churn, local-admin, protected DNS, and disconnect evidence',
    'tunnel acceptance requires reviewed IKEv2/IPsec, exact gateway binding, failover assertion, packet path, XFRM/rekey/reconnect/revocation evidence',
    'client README states no PFX importer or bundle password exists',
    'status page records no Windows MSI is approved for deployment'
)) {
    $matchedCheck = @($windowsClientReleaseAcceptanceGuardEvidence.checks | Where-Object { [string]$_.name -eq $requiredCheckName })
    Assert-True ($matchedCheck.Count -eq 1) "Windows client release acceptance guard did not retain required check: $requiredCheckName"
    Assert-True ([bool]$matchedCheck[0].passed) "Windows client release acceptance guard required check did not pass: $requiredCheckName"
}

$windowsClientAppGuardDnsAcceptanceGuard = Get-OptionalProperty -Object $summary -Name 'windows_client_app_guard_dns_acceptance_guard'
Assert-True ($null -ne $windowsClientAppGuardDnsAcceptanceGuard) 'Local proof-pack summary lacks Windows client app-guard/DNS acceptance guard evidence.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuard.final_executable_inventory_requirements -ge 8) 'Windows client app-guard/DNS guard summary retained too few executable inventory requirements.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuard.wfp_ale_application_guard_requirements -ge 8) 'Windows client app-guard/DNS guard summary retained too few WFP ALE requirements.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuard.user_scope_session_requirements -ge 8) 'Windows client app-guard/DNS guard summary retained too few user-scope session requirements.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuard.protected_dns_transition_requirements -ge 8) 'Windows client app-guard/DNS guard summary retained too few protected DNS transition requirements.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuard.dns_abuse_negative_matrix_requirements -ge 8) 'Windows client app-guard/DNS guard summary retained too few DNS abuse negative matrix requirements.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuard.retained_evidence_artifacts -ge 16) 'Windows client app-guard/DNS guard summary retained too few evidence artifacts.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuard.checks -ge 27) 'Windows client app-guard/DNS guard summary retained too few checks.'
$windowsClientAppGuardDnsAcceptanceGuardPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$windowsClientAppGuardDnsAcceptanceGuard.evidence_file) -RelativePath 'windows-client-app-guard-dns-acceptance-guard.log' -Label 'Windows client app-guard/DNS acceptance guard evidence'
$windowsClientAppGuardDnsAcceptanceGuardEvidence = Read-JsonFile -Path $windowsClientAppGuardDnsAcceptanceGuardPath
Assert-True ([string]$windowsClientAppGuardDnsAcceptanceGuardEvidence.kind -eq 'secure-transmission.windows-client-app-guard-dns-acceptance-guard-result.v1') 'Windows client app-guard/DNS acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$windowsClientAppGuardDnsAcceptanceGuardEvidence.result -eq 'pass') 'Windows client app-guard/DNS acceptance guard evidence did not pass.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuardEvidence.contract_summary.final_executable_inventory_requirements -eq [int]$windowsClientAppGuardDnsAcceptanceGuard.final_executable_inventory_requirements) 'Windows client app-guard/DNS executable inventory count mismatch.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuardEvidence.contract_summary.wfp_ale_application_guard_requirements -eq [int]$windowsClientAppGuardDnsAcceptanceGuard.wfp_ale_application_guard_requirements) 'Windows client app-guard/DNS WFP ALE count mismatch.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuardEvidence.contract_summary.user_scope_session_requirements -eq [int]$windowsClientAppGuardDnsAcceptanceGuard.user_scope_session_requirements) 'Windows client app-guard/DNS user-scope count mismatch.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuardEvidence.contract_summary.protected_dns_transition_requirements -eq [int]$windowsClientAppGuardDnsAcceptanceGuard.protected_dns_transition_requirements) 'Windows client app-guard/DNS protected DNS count mismatch.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuardEvidence.contract_summary.dns_abuse_negative_matrix_requirements -eq [int]$windowsClientAppGuardDnsAcceptanceGuard.dns_abuse_negative_matrix_requirements) 'Windows client app-guard/DNS negative DNS count mismatch.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuardEvidence.contract_summary.retained_evidence_artifacts -eq [int]$windowsClientAppGuardDnsAcceptanceGuard.retained_evidence_artifacts) 'Windows client app-guard/DNS retained artifact count mismatch.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuardEvidence.contract_summary.forbidden_secret_bundle_retained_artifacts -eq 0) 'Windows client app-guard/DNS guard evidence retained PFX/password/private-key artifacts.'
Assert-True (@($windowsClientAppGuardDnsAcceptanceGuardEvidence.checks).Count -eq [int]$windowsClientAppGuardDnsAcceptanceGuard.checks) 'Windows client app-guard/DNS guard summary check count mismatch.'
foreach ($requiredCheckName in @(
    'final executable inventory requires signed installer-maintained inventory, roles, SHA-256, Authenticode publisher approval, runtime recheck, fail-closed inventory change, manifest parity, and WFP parity evidence',
    'WFP ALE application guard requires ALE_AUTH_CONNECT v4/v6, exact native application IDs, fingerprints, endpoint-bound permits, all-process block, shape readback, DACL repair/readback, and rollback rejection',
    'protected DNS transition requires exact signed bootstrap resolvers, only port 53, tunnel/gateway proof before protected DNS, bootstrap permit removal, signed protected resolver IPs, commissioned interface alias, rollback, and fail-closed disable behavior',
    'DNS abuse negative matrix covers spoofing, resolver exfiltration, DoH/DoT/DoQ/QUIC, resolver failover, IPv4/IPv6 DNS leaks, route/adapter tamper, executable swap, and local-admin bypass attempts',
    'runtime source applies WFP before readiness, requires healthy endpoint matching WFP policy, uses commissioned protected DNS, validates DNS interface/server inputs, and leaves WFP active on cleanup failure'
)) {
    $matchedCheck = @($windowsClientAppGuardDnsAcceptanceGuardEvidence.checks | Where-Object { [string]$_.name -eq $requiredCheckName })
    Assert-True ($matchedCheck.Count -eq 1) "Windows client app-guard/DNS acceptance guard did not retain required check: $requiredCheckName"
    Assert-True ([bool]$matchedCheck[0].passed) "Windows client app-guard/DNS acceptance guard required check did not pass: $requiredCheckName"
}

$windowsClientProductionPromotionGuard = Get-OptionalProperty -Object $summary -Name 'windows_client_production_promotion_guard'
Assert-True ($null -ne $windowsClientProductionPromotionGuard) 'Local proof-pack summary lacks Windows client production promotion guard evidence.'
Assert-True ([int]$windowsClientProductionPromotionGuard.identity_enrollment_requirements -ge 8) 'Windows client production promotion guard summary retained too few identity/enrollment requirements.'
Assert-True ([int]$windowsClientProductionPromotionGuard.tunnel_ipsec_requirements -ge 8) 'Windows client production promotion guard summary retained too few tunnel/IPsec requirements.'
Assert-True ([int]$windowsClientProductionPromotionGuard.wfp_dns_no_bypass_requirements -ge 9) 'Windows client production promotion guard summary retained too few WFP/DNS/no-bypass requirements.'
Assert-True ([int]$windowsClientProductionPromotionGuard.package_lifecycle_requirements -ge 8) 'Windows client production promotion guard summary retained too few package lifecycle requirements.'
Assert-True ([int]$windowsClientProductionPromotionGuard.operator_acceptance_requirements -ge 6) 'Windows client production promotion guard summary retained too few operator acceptance requirements.'
Assert-True ([int]$windowsClientProductionPromotionGuard.retained_evidence_artifacts -ge 12) 'Windows client production promotion guard summary retained too few evidence artifacts.'
Assert-True ([int]$windowsClientProductionPromotionGuard.forbidden_certificate_import_api_hits -eq 0) 'Windows client production promotion guard summary retained forbidden certificate-import API hits.'
Assert-True ([int]$windowsClientProductionPromotionGuard.checks -ge 36) 'Windows client production promotion guard summary retained too few checks.'
$windowsClientProductionPromotionGuardPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$windowsClientProductionPromotionGuard.evidence_file) -RelativePath 'windows-client-production-promotion-guard.log' -Label 'Windows client production promotion guard evidence'
$windowsClientProductionPromotionGuardEvidence = Read-JsonFile -Path $windowsClientProductionPromotionGuardPath
Assert-True ([string]$windowsClientProductionPromotionGuardEvidence.kind -eq 'secure-transmission.windows-client-production-promotion-guard-result.v1') 'Windows client production promotion guard evidence has an unexpected kind.'
Assert-True ([string]$windowsClientProductionPromotionGuardEvidence.result -eq 'pass') 'Windows client production promotion guard evidence did not pass.'
Assert-True ([int]$windowsClientProductionPromotionGuardEvidence.contract_summary.identity_enrollment_requirements -eq [int]$windowsClientProductionPromotionGuard.identity_enrollment_requirements) 'Windows client production promotion identity/enrollment count mismatch.'
Assert-True ([int]$windowsClientProductionPromotionGuardEvidence.contract_summary.tunnel_ipsec_requirements -eq [int]$windowsClientProductionPromotionGuard.tunnel_ipsec_requirements) 'Windows client production promotion tunnel/IPsec count mismatch.'
Assert-True ([int]$windowsClientProductionPromotionGuardEvidence.contract_summary.wfp_dns_no_bypass_requirements -eq [int]$windowsClientProductionPromotionGuard.wfp_dns_no_bypass_requirements) 'Windows client production promotion WFP/DNS/no-bypass count mismatch.'
Assert-True ([int]$windowsClientProductionPromotionGuardEvidence.contract_summary.package_lifecycle_requirements -eq [int]$windowsClientProductionPromotionGuard.package_lifecycle_requirements) 'Windows client production promotion package lifecycle count mismatch.'
Assert-True ([int]$windowsClientProductionPromotionGuardEvidence.contract_summary.operator_acceptance_requirements -eq [int]$windowsClientProductionPromotionGuard.operator_acceptance_requirements) 'Windows client production promotion operator acceptance count mismatch.'
Assert-True ([int]$windowsClientProductionPromotionGuardEvidence.contract_summary.retained_evidence_artifacts -eq [int]$windowsClientProductionPromotionGuard.retained_evidence_artifacts) 'Windows client production promotion retained artifact count mismatch.'
Assert-True ([int]$windowsClientProductionPromotionGuardEvidence.contract_summary.forbidden_secret_bundle_retained_artifacts -eq 0) 'Windows client production promotion guard evidence retained PFX/password/private-key artifacts.'
Assert-True ([int]$windowsClientProductionPromotionGuardEvidence.contract_summary.forbidden_certificate_import_api_hits -eq [int]$windowsClientProductionPromotionGuard.forbidden_certificate_import_api_hits) 'Windows client production promotion forbidden certificate-import API count mismatch.'
Assert-True ([int]$windowsClientProductionPromotionGuardEvidence.contract_summary.forbidden_certificate_import_api_hits -eq 0) 'Windows client production promotion guard evidence found forbidden PFX/PKCS#12 certificate import APIs.'
Assert-True (@($windowsClientProductionPromotionGuardEvidence.checks).Count -eq [int]$windowsClientProductionPromotionGuard.checks) 'Windows client production promotion guard summary check count mismatch.'
foreach ($requiredCheckName in @(
    'identity and enrollment promotion requires IdP/MFA, signed claims, TPM RA, no PFX/password distribution, non-exportable key, renewal/revocation, and CRL/OCSP denial evidence',
    'tunnel and IPsec promotion requires approved IKEv2/IPsec, negotiated IKE profile, target packet path, no non-IPsec fallback, gateway binding, rekey, failover, and capacity evidence',
    'WFP, DNS, and no-bypass promotion requires early boot fail-closed, persistent WFP, exact app permits, DACL readback, retained native-operation fault injection, protected DNS transition, leak denial, tamper denial, and local-admin/driver assessment evidence',
    'client service runtime configuration exposes only public trust anchors, CSR enrollment endpoints, exact machine-certificate selector, protected DNS, exact IKEv2 transport binding, forbidden secret field/value rejection, and no PFX/password schema fields',
    'Windows production client source contains no PFX/PKCS#12 import APIs, password-bearing certificate constructors, SecureString certificate-password plumbing, or X509KeyStorageFlags import policy',
    'tunnel coordinator verifies the applied fail-closed WFP inventory before tunnel startup and refuses inactive or wrong-generation protection health',
    'tunnel coordinator tests assert inactive WFP health stops before tunnel startup and successful startup orders apply, inspect, tunnel, then DNS',
    'production dossier requires Windows client production promotion static guard, live report, and retained evidence bundle'
)) {
    $matchedCheck = @($windowsClientProductionPromotionGuardEvidence.checks | Where-Object { [string]$_.name -eq $requiredCheckName })
    Assert-True ($matchedCheck.Count -eq 1) "Windows client production promotion guard did not retain required check: $requiredCheckName"
    Assert-True ([bool]$matchedCheck[0].passed) "Windows client production promotion guard required check did not pass: $requiredCheckName"
}

$targetPacketPathEvidenceBundleVerification = Get-OptionalProperty -Object $summary -Name 'target_packet_path_evidence_bundle_verification'
Assert-True ($null -ne $targetPacketPathEvidenceBundleVerification) 'Local proof-pack summary lacks target packet-path evidence bundle verification.'
Assert-True ([int]$targetPacketPathEvidenceBundleVerification.bundle_artifact_count -eq 23) 'Target packet-path evidence bundle verification summary did not retain 23 bundle artifacts.'
Assert-True ([int]$targetPacketPathEvidenceBundleVerification.expected_artifact_count -eq 23) 'Target packet-path evidence bundle verification summary did not retain 23 expected artifacts.'
Assert-True ([int]$targetPacketPathEvidenceBundleVerification.artifact_hashes -eq 23) 'Target packet-path evidence bundle verification summary did not hash-bind 23 artifacts.'
Assert-True ([int]$targetPacketPathEvidenceBundleVerification.checks -ge 85) 'Target packet-path evidence bundle verification retained too few checks.'
$targetPacketPathEvidenceBundleVerificationPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$targetPacketPathEvidenceBundleVerification.evidence_file) -RelativePath 'target-packet-path-evidence-bundle.proof\target-packet-path-evidence-bundle-verification.json' -Label 'Target packet-path evidence bundle verification'
$targetPacketPathEvidenceBundleVerificationEvidence = Read-JsonFile -Path $targetPacketPathEvidenceBundleVerificationPath
Assert-True ([string]$targetPacketPathEvidenceBundleVerificationEvidence.kind -eq 'secure-transmission.target-packet-path-evidence-bundle-verification.v1') 'Target packet-path evidence bundle verification evidence has an unexpected kind.'
Assert-True ([string]$targetPacketPathEvidenceBundleVerificationEvidence.result -eq 'pass') 'Target packet-path evidence bundle verification evidence did not pass.'
Assert-True ([int]$targetPacketPathEvidenceBundleVerificationEvidence.bundle.artifactCount -eq [int]$targetPacketPathEvidenceBundleVerification.bundle_artifact_count) 'Target packet-path evidence bundle artifact count mismatch.'
Assert-True ([int]$targetPacketPathEvidenceBundleVerificationEvidence.bundle.expectedArtifactCount -eq [int]$targetPacketPathEvidenceBundleVerification.expected_artifact_count) 'Target packet-path evidence bundle expected artifact count mismatch.'
Assert-True (@($targetPacketPathEvidenceBundleVerificationEvidence.artifactHashes).Count -eq [int]$targetPacketPathEvidenceBundleVerification.artifact_hashes) 'Target packet-path evidence bundle artifact hash count mismatch.'
Assert-True (@($targetPacketPathEvidenceBundleVerificationEvidence.checks).Count -eq [int]$targetPacketPathEvidenceBundleVerification.checks) 'Target packet-path evidence bundle verification check count mismatch.'
$targetPacketPathEvidenceBundleExactChecks = @(
    'contract top-level keys exactly match the target packet-path acceptance contract',
    'gateway/firewall target keys exactly match the target packet-path acceptance contract',
    'gateway/firewall target requirements are all explicitly true',
    'Windows client target keys exactly match the target packet-path acceptance contract',
    'Windows client target requirements are all explicitly true',
    'traffic-matrix keys exactly match the target packet-path acceptance contract',
    'traffic-matrix requirements are all explicitly true',
    'resilience-matrix keys exactly match the target packet-path acceptance contract',
    'resilience-matrix requirements are all explicitly true',
    'performance-threshold keys exactly match the target packet-path acceptance contract',
    'retained-evidence keys exactly match the target packet-path evidence bundle contract',
    'targetHostInventory requires Linux hostname, kernel, OS/interface/route hashes, hash-bound host command evidence, and no failed inventory commands',
    'nftablesConntrackApplyReport requires firewall, gateway-agent, and strongSwan units active and enabled for boot-persistent target evidence',
    'windowsTargetHostInventory requires recorded OS, ready TPM, Secure Boot, running automatic BFE and SecureTransmission.VpnClient services, hash-bound host command evidence, and no failed inventory commands',
    'windowsClientSelfCheckReport requires every named Windows client self-check to pass with hash-bound redacted command evidence and no failed self-check list',
    'windowsNetworkWfpDnsReport requires adapter, route, protected DNS, and Secure Transmission WFP rule hash-bound command evidence',
    'windowsCertificateExecutableReport requires LocalMachine certificate inventory, trusted currently valid device-bound client-auth end-entity Digital Signature private-key certificate, and fully signed service/UI/IKEv2 transport/protected-DNS hash-bound executable command evidence'
)
foreach ($requiredCheckName in $targetPacketPathEvidenceBundleExactChecks) {
    $matchedCheck = @($targetPacketPathEvidenceBundleVerificationEvidence.checks | Where-Object { [string]$_.name -eq $requiredCheckName })
    Assert-True ($matchedCheck.Count -eq 1) "Target packet-path evidence bundle verification did not retain exact contract check: $requiredCheckName"
    Assert-True ([bool]$matchedCheck[0].passed) "Target packet-path evidence bundle exact contract check did not pass: $requiredCheckName"
}

$sourcePreflight = Get-OptionalProperty -Object $summary -Name 'production_promotion_preflight_guard'
Assert-True ($null -ne $sourcePreflight) 'Local proof-pack summary lacks source-mode production preflight evidence.'
Assert-True ([bool]$sourcePreflight.site_mode_enabled -eq $false) 'Source-mode production preflight unexpectedly ran in site mode.'
Assert-True ([int]$sourcePreflight.site_mode_checks -eq 0) 'Source-mode production preflight unexpectedly retained site-mode checks.'
Assert-True ([int]$sourcePreflight.source_requirements -ge 21) 'Source-mode production preflight retained too few source requirements.'
Assert-True ([int]$sourcePreflight.synthetic_binding_checks -ge 28) 'Source-mode production preflight retained too few synthetic binding checks.'
Assert-True ([int]$sourcePreflight.synthetic_negative_cases -ge 10) 'Source-mode production preflight retained too few synthetic negative cases.'
Assert-True ([int]$sourcePreflight.checks -ge 30) 'Source-mode production preflight retained too few checks.'

$sourcePreflightEvidencePath = [string]$sourcePreflight.evidence_file
Assert-True (Test-Path -LiteralPath $sourcePreflightEvidencePath -PathType Leaf) 'Source-mode production preflight evidence file is missing.'
$sourcePreflightEvidence = Read-JsonFile -Path $sourcePreflightEvidencePath
Assert-True ([string]$sourcePreflightEvidence.kind -eq 'secure-transmission.production-promotion-preflight-guard-result.v1') 'Source-mode production preflight evidence has an unexpected kind.'
Assert-True ([string]$sourcePreflightEvidence.result -eq 'pass') 'Source-mode production preflight evidence did not pass.'
Assert-True ([bool]$sourcePreflightEvidence.contract_summary.site_mode_enabled -eq $false) 'Source-mode production preflight evidence unexpectedly ran in site mode.'
Assert-True ([int]$sourcePreflightEvidence.contract_summary.site_mode_checks -eq [int]$sourcePreflight.site_mode_checks) 'Source-mode production preflight site-mode check count mismatch.'
Assert-True ([int]$sourcePreflightEvidence.contract_summary.source_requirements -eq [int]$sourcePreflight.source_requirements) 'Source-mode production preflight source requirement count mismatch.'
Assert-True ([int]$sourcePreflightEvidence.contract_summary.synthetic_binding_checks -eq [int]$sourcePreflight.synthetic_binding_checks) 'Source-mode production preflight synthetic binding check count mismatch.'
Assert-True ([int]$sourcePreflightEvidence.contract_summary.synthetic_negative_cases -eq [int]$sourcePreflight.synthetic_negative_cases) 'Source-mode production preflight synthetic negative case count mismatch.'
Assert-True (@($sourcePreflightEvidence.checks).Count -eq [int]$sourcePreflight.checks) 'Source-mode production preflight check count mismatch.'

$sitePreflight = Get-OptionalProperty -Object $summary -Name 'production_promotion_site_preflight_guard'
Assert-True ($null -ne $sitePreflight) 'Local proof-pack summary lacks post-manifest production site preflight evidence.'
Assert-True ([bool]$sitePreflight.site_mode_enabled -eq $true) 'Post-manifest production site preflight did not run in site mode.'
Assert-True ([int]$sitePreflight.site_mode_checks -ge 23) 'Post-manifest production site preflight retained too few site-mode checks.'
Assert-True ([int]$sitePreflight.checks -ge 49) 'Post-manifest production site preflight retained too few checks.'
Assert-True ([int]$sitePreflight.source_requirements -ge 21) 'Post-manifest production site preflight retained too few source requirements.'
Assert-True ([int]$sitePreflight.synthetic_binding_checks -ge 28) 'Post-manifest production site preflight retained too few synthetic binding checks.'
Assert-True ([int]$sitePreflight.synthetic_negative_cases -ge 10) 'Post-manifest production site preflight retained too few synthetic negative cases.'
$sitePreflightSourceManifestFile = [string]$sitePreflight.source_manifest_file
Assert-True (-not [string]::IsNullOrWhiteSpace($sitePreflightSourceManifestFile)) 'Post-manifest production site preflight did not record its source manifest path.'
if (Test-Path -LiteralPath $sitePreflightSourceManifestFile -PathType Leaf) {
    Assert-FileSha256 -Path $sitePreflightSourceManifestFile -ExpectedSha256 $manifestSha256 -Label 'post-manifest production site preflight source manifest' | Out-Null
}

$promotionManifestPath = Resolve-ProofPackLocalPath -ProofPackDirectory $proofPackDirectory -RecordedPath ([string]$sitePreflight.manifest_file) -RelativePath 'production-promotion-manifest.proof.json' -Label 'post-manifest production promotion manifest fixture'
$promotionManifestSha256 = [string]$sitePreflight.manifest_sha256
Assert-FileSha256 -Path $promotionManifestPath -ExpectedSha256 $promotionManifestSha256 -Label 'post-manifest production promotion manifest fixture' | Out-Null
$promotionManifestSource = Get-Content -Raw -LiteralPath $promotionManifestPath
Assert-True (-not (Test-HasSentinel -Source $promotionManifestSource)) 'Post-manifest production promotion manifest fixture contains a sentinel.'
$promotionManifest = $promotionManifestSource | ConvertFrom-Json
Assert-True ([string]$promotionManifest.kind -eq 'secure-transmission.demo-evidence-manifest.v1') 'Post-manifest production promotion manifest fixture has an unexpected kind.'
Assert-True ([int]$promotionManifest.artifact_count -eq [int]$manifest.artifact_count) 'Post-manifest production promotion manifest fixture artifact_count drifted from the verified local manifest.'

$sitePreflightEvidencePath = [string]$sitePreflight.evidence_file
Assert-True (Test-Path -LiteralPath $sitePreflightEvidencePath -PathType Leaf) 'Post-manifest production site preflight evidence file is missing.'
$sitePreflightEvidence = Read-JsonFile -Path $sitePreflightEvidencePath
Assert-True ([string]$sitePreflightEvidence.kind -eq 'secure-transmission.production-promotion-preflight-guard-result.v1') 'Post-manifest production site preflight evidence has an unexpected kind.'
Assert-True ([string]$sitePreflightEvidence.result -eq 'pass') 'Post-manifest production site preflight evidence did not pass.'
Assert-True ([bool]$sitePreflightEvidence.contract_summary.site_mode_enabled -eq $true) 'Post-manifest production site preflight evidence did not retain site-mode enabled.'
Assert-True ([int]$sitePreflightEvidence.contract_summary.site_mode_checks -eq [int]$sitePreflight.site_mode_checks) 'Post-manifest production site preflight site-mode check count mismatch.'
Assert-True (([string]$sitePreflightEvidence.site_mode.manifest -eq $promotionManifestPath) -or ([string]$sitePreflightEvidence.site_mode.manifest -eq [string]$sitePreflight.manifest_file)) 'Post-manifest production site preflight evidence did not validate the retained promotion manifest fixture.'
Assert-True ([string]$sitePreflightEvidence.site_mode.manifest_sha256 -eq $promotionManifestSha256) 'Post-manifest production site preflight evidence manifest SHA mismatch.'
Assert-True ([bool]$sitePreflightEvidence.site_mode.require_no_sentinels -eq $true) 'Post-manifest production site preflight evidence did not require no sentinels.'

foreach ($siteModeFile in @(
    [string]$sitePreflightEvidence.site_mode.site_values,
    [string]$sitePreflightEvidence.site_mode.site_workbook,
    [string]$sitePreflightEvidence.site_mode.dossier,
    [string]$sitePreflightEvidence.site_mode.external_access_contract,
    [string]$sitePreflightEvidence.site_mode.offline_lock,
    [string]$sitePreflightEvidence.site_mode.manifest
)) {
    Assert-True (Test-Path -LiteralPath $siteModeFile -PathType Leaf) "Post-manifest production site preflight input is missing: $siteModeFile"
    $source = Get-Content -Raw -LiteralPath $siteModeFile
    Assert-True (-not (Test-HasSentinel -Source $source)) "Post-manifest production site preflight input contains a sentinel: $siteModeFile"
}

$output = [pscustomobject]@{
    kind = 'secure-transmission.local-proof-pack-summary.verified.v1'
    verified_at_utc = (Get-Date).ToUniversalTime().ToString('o')
    summary = [pscustomobject]@{
        path = $SummaryPath
        sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $SummaryPath).Hash.ToLowerInvariant()
    }
    manifest = [pscustomobject]@{
        path = $manifestPath
        recorded_path = $recordedManifestPath
        sha256 = $manifestSha256
        artifact_count = [int]$manifest.artifact_count
    }
    proof_pack_steps = [pscustomobject]@{
        count = [int]$proofPackStepRecords.Count
        first_step = [string]$proofPackStepRecords[0].name
        last_step = [string]$proofPackStepRecords[$proofPackStepRecords.Count - 1].name
        logs = @($proofPackStepRecords)
    }
    windows_client_commissioning_guard = [pscustomobject]@{
        evidence_file = $windowsClientCommissioningGuardEvidencePath
        self_checks = [int]$windowsClientCommissioningGuard.self_checks
        wfp_evidence_requirements = [int]$windowsClientCommissioningGuard.wfp_evidence_requirements
        tunnel_evidence_requirements = [int]$windowsClientCommissioningGuard.tunnel_evidence_requirements
        installer_evidence_requirements = [int]$windowsClientCommissioningGuard.installer_evidence_requirements
        checks = [int]$windowsClientCommissioningGuard.checks
    }
    windows_client_dotnet_acceptance = [pscustomobject]@{
        evidence_file = $windowsClientDotnetAcceptanceEvidencePath
        sdk_version = [string]$windowsClientDotnetAcceptance.sdk_version
        total_tests = [int]$windowsClientDotnetAcceptance.total_tests
        passed_tests = [int]$windowsClientDotnetAcceptance.passed_tests
        failed_tests = [int]$windowsClientDotnetAcceptance.failed_tests
        checks = [int]$windowsClientDotnetAcceptance.checks
        retained_trx = [string]$windowsClientDotnetAcceptance.retained_trx
    }
    onprem_site_workbook_guard = [pscustomobject]@{
        evidence_file = $onpremSiteWorkbookGuardEvidencePath
        availability_mode = [string]$onpremSiteWorkbookGuard.availability_mode
        failure_domains = [int]$onpremSiteWorkbookGuard.failure_domains
        database_mode = [string]$onpremSiteWorkbookGuard.database_mode
        database_tls_mode = [string]$onpremSiteWorkbookGuard.database_tls_mode
        database_tls_server_name = [string]$onpremSiteWorkbookGuard.database_tls_server_name
        vpn_gateway_instances = [int]$onpremSiteWorkbookGuard.vpn_gateway_instances
        firewall_instances = [int]$onpremSiteWorkbookGuard.firewall_instances
        vpn_surviving_capacity_after_one_loss = [int]$onpremSiteWorkbookGuard.vpn_surviving_capacity_after_one_loss
        forbidden_secret_material_names = [int]$onpremSiteWorkbookGuard.forbidden_secret_material_names
        checks = [int]$onpremSiteWorkbookGuard.checks
    }
    production_acceptance_dossier_guard = [pscustomobject]@{
        evidence_file = $productionAcceptanceDossierGuardEvidencePath
        production_stop_conditions = [int]$productionStopConditions
        unmapped_production_stop_conditions = [int]$unmappedProductionStopConditions
        duplicate_production_stop_condition_numbers = [int]$duplicateProductionStopConditionNumbers
        stop_condition_live_evidence_links = [int]$stopConditionLiveEvidenceLinks
        stop_condition_static_guard_links = [int]$stopConditionStaticGuardLinks
        stop_condition_invariant_links = [int]$stopConditionInvariantLinks
        stop_condition_retained_artifact_links = [int]$stopConditionRetainedArtifactLinks
        product_requirements = [int]$productRequirements
        product_requirement_stop_condition_links = [int]$productRequirementStopConditionLinks
        product_requirement_static_guard_links = [int]$productRequirementStaticGuardLinks
        product_requirement_live_evidence_links = [int]$productRequirementLiveEvidenceLinks
        product_requirement_invariant_links = [int]$productRequirementInvariantLinks
        product_requirement_retained_artifact_links = [int]$productRequirementRetainedArtifactLinks
        checks = [int]$productionAcceptanceDossierGuard.checks
    }
    production_dossier_verification_suite_proof = [pscustomobject]@{
        evidence_file = $productionDossierVerificationSuiteProofEvidencePath
        test_exit_code = [int]$productionDossierVerificationSuiteProof.test_exit_code
        source_checks = [int]$productionDossierVerificationSuiteProof.source_checks
        stdout_line_count = [int]$productionDossierVerificationSuiteProof.stdout_line_count
    }
    target_packet_path_acceptance_guard = [pscustomobject]@{
        evidence_file = $targetPacketPathAcceptanceGuardPath
        gateway_firewall_target_requirements = [int]$targetPacketPathAcceptanceGuard.gateway_firewall_target_requirements
        windows_client_target_requirements = [int]$targetPacketPathAcceptanceGuard.windows_client_target_requirements
        traffic_matrix_requirements = [int]$targetPacketPathAcceptanceGuard.traffic_matrix_requirements
        resilience_matrix_requirements = [int]$targetPacketPathAcceptanceGuard.resilience_matrix_requirements
        minimum_concurrent_users = [int]$targetPacketPathAcceptanceGuard.minimum_concurrent_users
        retained_evidence_artifacts = [int]$targetPacketPathAcceptanceGuard.retained_evidence_artifacts
        checks = [int]$targetPacketPathAcceptanceGuard.checks
    }
    vpn_ha_traffic_acceptance_guard = [pscustomobject]@{
        evidence_file = $vpnHaTrafficAcceptanceGuardPath
        gateway_firewall_workers = [int]$vpnHaTrafficAcceptanceGuard.gateway_firewall_workers
        required_sessions_after_failure = [int]$vpnHaTrafficAcceptanceGuard.required_sessions_after_failure
        acceptance_evidence_requirements = [int]$vpnHaTrafficAcceptanceGuard.acceptance_evidence_requirements
        retained_evidence_artifacts = [int]$vpnHaTrafficAcceptanceGuard.retained_evidence_artifacts
        checks = [int]$vpnHaTrafficAcceptanceGuard.checks
    }
    gateway_fleet_lifecycle_acceptance_guard = [pscustomobject]@{
        evidence_file = $gatewayFleetLifecycleAcceptanceGuardPath
        fleet_topology_requirements = [int]$gatewayFleetLifecycleAcceptanceGuard.fleet_topology_requirements
        admin_lifecycle_requirements = [int]$gatewayFleetLifecycleAcceptanceGuard.admin_lifecycle_requirements
        readiness_lease_capacity_requirements = [int]$gatewayFleetLifecycleAcceptanceGuard.readiness_lease_capacity_requirements
        failover_policy_requirements = [int]$gatewayFleetLifecycleAcceptanceGuard.failover_policy_requirements
        retained_evidence_artifacts = [int]$gatewayFleetLifecycleAcceptanceGuard.retained_evidence_artifacts
        checks = [int]$gatewayFleetLifecycleAcceptanceGuard.checks
    }
    admin_control_plane_acceptance_guard = [pscustomobject]@{
        evidence_file = $adminControlPlaneAcceptanceGuardPath
        administrator_access_requirements = [int]$adminControlPlaneAcceptanceGuard.administrator_access_requirements
        commissioned_admin_source_cidrs = [int]$adminControlPlaneAcceptanceGuard.commissioned_admin_source_cidrs
        commissioned_admin_source_cidr_values = @($commissionedAdminSourceCidrValues | ForEach-Object { [string]$_ })
        commissioned_admin_jump_hosts = [int]$adminControlPlaneAcceptanceGuard.commissioned_admin_jump_hosts
        commissioned_admin_jump_host_ids = @($commissionedAdminJumpHostIds | ForEach-Object { [string]$_ })
        commissioned_administrator_devices = [int]$adminControlPlaneAcceptanceGuard.commissioned_administrator_devices
        commissioned_administrator_device_ids = @($commissionedAdministratorDeviceIds | ForEach-Object { [string]$_ })
        kubernetes_ingress_requirements = [int]$adminControlPlaneAcceptanceGuard.kubernetes_ingress_requirements
        administrator_device_requirements = [int]$adminControlPlaneAcceptanceGuard.administrator_device_requirements
        retained_evidence_artifacts = [int]$adminControlPlaneAcceptanceGuard.retained_evidence_artifacts
        forbidden_secret_bundle_retained_artifacts = [int]$adminControlPlaneAcceptanceGuard.forbidden_secret_bundle_retained_artifacts
        checks = [int]$adminControlPlaneAcceptanceGuard.checks
    }
    external_access_contract_guard = [pscustomobject]@{
        evidence_file = $externalAccessContractGuardPath
        gateway_endpoints = [int]$externalAccessContractGuard.gateway_endpoints
        gateway_zones = [int]$externalAccessContractGuard.gateway_zones
        allowed_source_cidrs = [int]$externalAccessContractGuard.allowed_source_cidrs
        site_values_admin_source_cidrs = [int]$externalAccessContractGuard.site_values_admin_source_cidrs
        denied_direct_network_classes = [int]$externalAccessContractGuard.denied_direct_network_classes
        direct_denial_matrix_entries = [int]$externalAccessContractGuard.direct_denial_matrix_entries
        retained_no_bypass_artifacts = [int]$externalAccessContractGuard.retained_no_bypass_artifacts
        checks = [int]$externalAccessContractGuard.checks
    }
    production_identity_pki_acceptance_guard = [pscustomobject]@{
        evidence_file = $productionIdentityPkiAcceptanceGuardPath
        identity_mfa_requirements = [int]$productionIdentityPkiAcceptanceGuard.identity_mfa_requirements
        device_certificate_requirements = [int]$productionIdentityPkiAcceptanceGuard.device_certificate_requirements
        admin_user_access_requirements = [int]$productionIdentityPkiAcceptanceGuard.admin_user_access_requirements
        pki_revocation_monitoring_requirements = [int]$productionIdentityPkiAcceptanceGuard.pki_revocation_monitoring_requirements
        retained_evidence_artifacts = [int]$productionIdentityPkiAcceptanceGuard.retained_evidence_artifacts
        checks = [int]$productionIdentityPkiAcceptanceGuard.checks
    }
    broker_edge_mtls_crl_acceptance_guard = [pscustomobject]@{
        evidence_file = $brokerEdgeMtlsCrlAcceptanceGuardPath
        sni_load_balancer_requirements = [int]$brokerEdgeMtlsCrlAcceptanceGuard.sni_load_balancer_requirements
        nginx_mtls_requirements = [int]$brokerEdgeMtlsCrlAcceptanceGuard.nginx_mtls_requirements
        revocation_rollover_requirements = [int]$brokerEdgeMtlsCrlAcceptanceGuard.revocation_rollover_requirements
        retained_evidence_artifacts = [int]$brokerEdgeMtlsCrlAcceptanceGuard.retained_evidence_artifacts
        checks = [int]$brokerEdgeMtlsCrlAcceptanceGuard.checks
    }
    windows_client_installer_enrollment_acceptance_guard = [pscustomobject]@{
        evidence_file = $windowsClientInstallerEnrollmentAcceptanceGuardPath
        installer_trust_anchor_requirements = [int]$windowsClientInstallerEnrollmentAcceptanceGuard.installer_trust_anchor_requirements
        tpm_enrollment_requirements = [int]$windowsClientInstallerEnrollmentAcceptanceGuard.tpm_enrollment_requirements
        certificate_lifecycle_requirements = [int]$windowsClientInstallerEnrollmentAcceptanceGuard.certificate_lifecycle_requirements
        package_lifecycle_requirements = [int]$windowsClientInstallerEnrollmentAcceptanceGuard.package_lifecycle_requirements
        target_matrix_requirements = [int]$windowsClientInstallerEnrollmentAcceptanceGuard.target_matrix_requirements
        retained_evidence_artifacts = [int]$windowsClientInstallerEnrollmentAcceptanceGuard.retained_evidence_artifacts
        checks = [int]$windowsClientInstallerEnrollmentAcceptanceGuard.checks
    }
    windows_client_bypass_acceptance_guard = [pscustomobject]@{
        evidence_file = $windowsClientBypassAcceptanceGuardPath
        target_matrix_requirements = [int]$windowsClientBypassAcceptanceGuard.target_matrix_requirements
        wfp_network_bypass_requirements = [int]$windowsClientBypassAcceptanceGuard.wfp_network_bypass_requirements
        identity_certificate_tunnel_requirements = [int]$windowsClientBypassAcceptanceGuard.identity_certificate_tunnel_requirements
        installer_operations_requirements = [int]$windowsClientBypassAcceptanceGuard.installer_operations_requirements
        retained_evidence_artifacts = [int]$windowsClientBypassAcceptanceGuard.retained_evidence_artifacts
        checks = [int]$windowsClientBypassAcceptanceGuard.checks
    }
    windows_client_release_acceptance_guard = [pscustomobject]@{
        evidence_file = $windowsClientReleaseAcceptanceGuardPath
        package_acceptance_requirements = [int]$windowsClientReleaseAcceptanceGuard.package_acceptance_requirements
        identity_certificate_acceptance_requirements = [int]$windowsClientReleaseAcceptanceGuard.identity_certificate_acceptance_requirements
        network_bypass_acceptance_requirements = [int]$windowsClientReleaseAcceptanceGuard.network_bypass_acceptance_requirements
        tunnel_acceptance_requirements = [int]$windowsClientReleaseAcceptanceGuard.tunnel_acceptance_requirements
        retained_evidence_artifacts = [int]$windowsClientReleaseAcceptanceGuard.retained_evidence_artifacts
        checks = [int]$windowsClientReleaseAcceptanceGuard.checks
    }
    windows_client_app_guard_dns_acceptance_guard = [pscustomobject]@{
        evidence_file = $windowsClientAppGuardDnsAcceptanceGuardPath
        final_executable_inventory_requirements = [int]$windowsClientAppGuardDnsAcceptanceGuard.final_executable_inventory_requirements
        wfp_ale_application_guard_requirements = [int]$windowsClientAppGuardDnsAcceptanceGuard.wfp_ale_application_guard_requirements
        user_scope_session_requirements = [int]$windowsClientAppGuardDnsAcceptanceGuard.user_scope_session_requirements
        protected_dns_transition_requirements = [int]$windowsClientAppGuardDnsAcceptanceGuard.protected_dns_transition_requirements
        dns_abuse_negative_matrix_requirements = [int]$windowsClientAppGuardDnsAcceptanceGuard.dns_abuse_negative_matrix_requirements
        retained_evidence_artifacts = [int]$windowsClientAppGuardDnsAcceptanceGuard.retained_evidence_artifacts
        checks = [int]$windowsClientAppGuardDnsAcceptanceGuard.checks
    }
    windows_client_production_promotion_guard = [pscustomobject]@{
        evidence_file = $windowsClientProductionPromotionGuardPath
        identity_enrollment_requirements = [int]$windowsClientProductionPromotionGuard.identity_enrollment_requirements
        tunnel_ipsec_requirements = [int]$windowsClientProductionPromotionGuard.tunnel_ipsec_requirements
        wfp_dns_no_bypass_requirements = [int]$windowsClientProductionPromotionGuard.wfp_dns_no_bypass_requirements
        package_lifecycle_requirements = [int]$windowsClientProductionPromotionGuard.package_lifecycle_requirements
        operator_acceptance_requirements = [int]$windowsClientProductionPromotionGuard.operator_acceptance_requirements
        retained_evidence_artifacts = [int]$windowsClientProductionPromotionGuard.retained_evidence_artifacts
        forbidden_certificate_import_api_hits = [int]$windowsClientProductionPromotionGuard.forbidden_certificate_import_api_hits
        checks = [int]$windowsClientProductionPromotionGuard.checks
    }
    target_packet_path_evidence_bundle_verification = [pscustomobject]@{
        evidence_file = $targetPacketPathEvidenceBundleVerificationPath
        bundle_artifact_count = [int]$targetPacketPathEvidenceBundleVerification.bundle_artifact_count
        expected_artifact_count = [int]$targetPacketPathEvidenceBundleVerification.expected_artifact_count
        artifact_hashes = [int]$targetPacketPathEvidenceBundleVerification.artifact_hashes
        checks = [int]$targetPacketPathEvidenceBundleVerification.checks
    }
    production_promotion_source_preflight = [pscustomobject]@{
        evidence_file = $sourcePreflightEvidencePath
        source_requirements = [int]$sourcePreflight.source_requirements
        synthetic_binding_checks = [int]$sourcePreflight.synthetic_binding_checks
        synthetic_negative_cases = [int]$sourcePreflight.synthetic_negative_cases
        checks = [int]$sourcePreflight.checks
    }
    production_promotion_site_preflight = [pscustomobject]@{
        evidence_file = $sitePreflightEvidencePath
        manifest_file = $promotionManifestPath
        manifest_sha256 = $promotionManifestSha256
        site_mode_checks = [int]$sitePreflight.site_mode_checks
        checks = [int]$sitePreflight.checks
    }
    production_promotion_preflight_guard = [pscustomobject]@{
        evidence_file = $sourcePreflightEvidencePath
        source_requirements = [int]$sourcePreflight.source_requirements
        synthetic_binding_checks = [int]$sourcePreflight.synthetic_binding_checks
        synthetic_negative_cases = [int]$sourcePreflight.synthetic_negative_cases
        checks = [int]$sourcePreflight.checks
    }
    production_promotion_site_preflight_guard = [pscustomobject]@{
        evidence_file = $sitePreflightEvidencePath
        manifest_file = $promotionManifestPath
        manifest_sha256 = $promotionManifestSha256
        site_mode_checks = [int]$sitePreflight.site_mode_checks
        checks = [int]$sitePreflight.checks
    }
    kubernetes_ha_render = if ($summaryHaRenderSkipped) {
        [pscustomobject]@{
            skipped = $true
            reason = [string](Get-OptionalProperty -Object $summaryHaRender -Name 'reason' -Default '')
        }
    }
    else {
        [pscustomobject]@{
            skipped = $false
            verifier_log = $haRenderLogPath
            resources = [int]$summaryHaRender.resources
            gateway_ids = [int]$summaryHaRender.gateway_ids
            sessions_per_gateway_node = [int]$summaryHaRender.sessions_per_gateway_node
            max_concurrent_authorizations_per_gateway = [int]$summaryHaRender.max_concurrent_authorizations_per_gateway
            n_plus_one_surviving_gateway_nodes = [int]$summaryHaRender.n_plus_one_surviving_gateway_nodes
            n_plus_one_surviving_capacity = [int]$summaryHaRender.n_plus_one_surviving_capacity
        }
    }
    kubernetes_production_guard = if ($summaryProductionGuardSkipped) {
        [pscustomobject]@{
            skipped = $true
            reason = [string](Get-OptionalProperty -Object $summaryProductionGuard -Name 'reason' -Default '')
        }
    }
    else {
        [pscustomobject]@{
            skipped = $false
            verifier_log = $productionGuardLogPath
            production_resource_count = [int]$summaryProductionGuard.production_resource_count
            production_hostNetwork_count = [int]$summaryProductionGuard.production_hostNetwork_count
            production_daemonset_count = [int]$summaryProductionGuard.production_daemonset_count
            experimental_production_exit = [int]$summaryProductionGuard.experimental_production_exit
            pending_evidence_exit = [int]$summaryProductionGuard.pending_evidence_exit
            placeholder_manifest_hash_exit = [int]$summaryProductionGuard.placeholder_manifest_hash_exit
            acceptance_evidence_manifest_sha256 = [string]$summaryProductionGuard.acceptance_evidence_manifest_sha256
        }
    }
    server_gateway_policy_materialization = [pscustomobject]@{
        evidence_file = $serverGatewayPolicyMaterializationPath
        target_sessions = [int]$serverGatewayPolicyMaterialization.target_sessions
        expected_tuple_count = [int]$serverGatewayPolicyMaterialization.expected_tuple_count
        expected_destination_port = [int]$serverGatewayPolicyMaterializationEvidence.expected_destination_port
        test_exit = [int]$serverGatewayPolicyMaterializationEvidence.test_exit
        publication_safety_test_exit = [int]$serverGatewayPolicyMaterializationEvidence.publication_safety_test_exit
        policy_decision_safety_test_exit = [int]$serverGatewayPolicyMaterializationEvidence.policy_decision_safety_test_exit
        artifact_safety_test_exit = [int]$serverGatewayPolicyMaterializationEvidence.artifact_safety_test_exit
        demo_device_access_test_exit = [int]$serverGatewayPolicyMaterializationEvidence.demo_device_access_test_exit
    }
    gateway_revocation_latency = [pscustomobject]@{
        evidence_file = $gatewayRevocationLatencyPath
        target_sessions = [int]$gatewayRevocationLatency.target_sessions
        duration_ms = [double]$gatewayRevocationLatency.duration_ms
        threshold_ms = [int]$gatewayRevocationLatency.threshold_ms
        killed_sessions = [int]$gatewayRevocationLatencyEvidence.killed_sessions
        terminating_sessions = [int]$gatewayRevocationLatencyEvidence.terminating_sessions
        pending_broker_termination_after_revocation = [int]$gatewayRevocationLatencyEvidence.pending_broker_termination_after_revocation
        policy_refreshes_after_revocation = [int]$gatewayRevocationLatencyEvidence.policy_refreshes_after_revocation
    }
    firewall_tuple_removal = [pscustomobject]@{
        evidence_file = $firewallTupleRemovalPath
        target_sessions = [int]$firewallTupleRemoval.target_sessions
        duration_ms = [double]$firewallTupleRemoval.duration_ms
        threshold_ms = [int]$firewallTupleRemoval.threshold_ms
        removed_tuple_count = [int]$firewallTupleRemovalEvidence.removed_tuple_count
        conntrack_deletes = [int]$firewallTupleRemovalEvidence.conntrack_deletes
        pending_conntrack_deletes = [int]$firewallTupleRemovalEvidence.pending_conntrack_deletes
        final_kernel_tuple_count = [int]$firewallTupleRemovalEvidence.final_kernel_tuple_count
    }
    revoke_to_firewall_policy = [pscustomobject]@{
        evidence_file = $revokeToFirewallPolicyPath
        target_sessions = [int]$revokeToFirewallPolicy.target_sessions
        duration_ms = [double]$revokeToFirewallPolicy.duration_ms
        threshold_ms = [int]$revokeToFirewallPolicy.threshold_ms
        initial_generation = [int]$revokeToFirewallPolicyEvidence.initial_generation
        post_revoke_generation = [int]$revokeToFirewallPolicyEvidence.post_revoke_generation
        initial_policy_epoch = [int]$revokeToFirewallPolicyEvidence.initial_policy_epoch
        post_revoke_policy_epoch = [int]$revokeToFirewallPolicyEvidence.post_revoke_policy_epoch
        removed_tuple_count = [int]$revokeToFirewallPolicyEvidence.removed_tuple_count
        conntrack_deletes = [int]$revokeToFirewallPolicyEvidence.conntrack_deletes
        stale_policy_replay_code = [string]$revokeToFirewallPolicy.stale_policy_replay_code
        stale_policy_epoch_code = [string]$revokeToFirewallPolicyEvidence.stale_policy_epoch_code
    }
    gateway_ack_rotation = [pscustomobject]@{
        evidence_file = $gatewayAckRotationPath
        old_key_id = [string]$gatewayAckRotation.old_key_id
        new_key_id = [string]$gatewayAckRotation.new_key_id
        retired_key_status = [string]$gatewayAckRotation.retired_key_status
        fail_closed_generation_coverage_status = [string]$gatewayAckRotation.fail_closed_generation_coverage_status
        fail_closed_runtime_heartbeat_status = [string]$gatewayAckRotation.fail_closed_runtime_heartbeat_status
        runtime_heartbeat_policy_epoch_status = [string]$gatewayAckRotation.runtime_heartbeat_policy_epoch_status
        misbound_acknowledgement_reader_status = [string]$gatewayAckRotation.misbound_acknowledgement_reader_status
        misbound_acknowledgement_reader_error = [string]$gatewayAckRotation.misbound_acknowledgement_reader_error
        fail_closed_runtime_admission_status = [string]$gatewayAckRotation.fail_closed_runtime_admission_status
        fail_closed_runtime_admission_reason = [string]$gatewayAckRotation.fail_closed_runtime_admission_reason
        test_exit = [int]$gatewayAckRotationEvidence.test_exit
    }
    firewall_gateway_ack_rotation = [pscustomobject]@{
        evidence_file = $firewallGatewayAckRotationPath
        old_key_id = [string]$firewallGatewayAckRotation.old_key_id
        new_key_id = [string]$firewallGatewayAckRotation.new_key_id
        policy_epoch = [int]$firewallGatewayAckRotation.policy_epoch
        old_key_overlap_status = [string]$firewallGatewayAckRotationEvidence.old_key_overlap_status
        new_key_overlap_status = [string]$firewallGatewayAckRotationEvidence.new_key_overlap_status
        retired_old_key_status = [string]$firewallGatewayAckRotation.retired_old_key_status
        retired_old_key_code = [string]$firewallGatewayAckRotationEvidence.retired_old_key_code
    }
    gateway_production_config_guard = [pscustomobject]@{
        evidence_file = $gatewayProductionConfigGuardPath
        mode = [string]$gatewayProductionConfigGuard.mode
        gateway_id = [string]$gatewayProductionConfigGuard.gateway_id
        policy_poll_interval_ms = [int]$gatewayProductionConfigEvidence.accepted.policy_poll_interval_ms
        firewall_ack_signature_algorithm = [string]$gatewayProductionConfigEvidence.accepted.firewall_ack_signature_algorithm
        firewall_ack_signed_envelope_v2_mode = [string]$gatewayProductionConfigEvidence.accepted.firewall_ack_signed_envelope_v2_mode
        firewall_ack_accepted_ml_dsa65_key_ids = @($gatewayProductionConfigEvidence.accepted.firewall_ack_accepted_ml_dsa65_key_ids)
        firewall_ack_minimum_generation_exclusive = [int]$gatewayProductionConfigEvidence.accepted.firewall_ack_minimum_generation_exclusive
        firewall_ack_maximum_staleness_ms = [int]$gatewayProductionConfigEvidence.accepted.firewall_ack_maximum_staleness_ms
        runtime_heartbeat_interval_ms = [int]$gatewayProductionConfigEvidence.accepted.runtime_heartbeat_interval_ms
        runtime_heartbeat_maximum_lease_ms = [int]$gatewayProductionConfigEvidence.accepted.runtime_heartbeat_maximum_lease_ms
        runtime_heartbeat_maximum_sessions = [int]$gatewayProductionConfigEvidence.accepted.runtime_heartbeat_maximum_sessions
        max_concurrent_authorizations = [int]$gatewayProductionConfigEvidence.accepted.max_concurrent_authorizations
        revocation_poll_interval_ms = [int]$gatewayProductionConfigEvidence.accepted.revocation_poll_interval_ms
        revocation_max_staleness_ms = [int]$gatewayProductionConfigEvidence.accepted.revocation_max_staleness_ms
        rejected_checks = [int]$gatewayProductionConfigGuard.rejected_checks
        source_checks = [int]$gatewayProductionConfigGuard.source_checks
    }
    firewall_production_config_guard = [pscustomobject]@{
        evidence_file = $firewallProductionConfigGuardPath
        mode = [string]$firewallProductionConfigGuard.mode
        acknowledgement_signature_algorithm = [string]$firewallProductionConfigEvidence.accepted.acknowledgement_signature_algorithm
        acknowledgement_key_id = [string]$firewallProductionConfigGuard.acknowledgement_key_id
        acknowledgement_ml_dsa65_key_id = [string]$firewallProductionConfigEvidence.accepted.acknowledgement_ml_dsa65_key_id
        acknowledgement_previous_generation = $firewallProductionConfigEvidence.accepted.acknowledgement_previous_generation
        watchdog_interval_ms = [int]$firewallProductionConfigEvidence.accepted.watchdog_interval_ms
        minimum_policy_epoch = [int]$firewallProductionConfigEvidence.accepted.minimum_policy_epoch
        allow_ipv6_tuples = [bool]$firewallProductionConfigEvidence.accepted.allow_ipv6_tuples
        policy_key_count = [int]$firewallProductionConfigEvidence.accepted.policy_key_count
        rejected_checks = [int]$firewallProductionConfigGuard.rejected_checks
        source_checks = [int]$firewallProductionConfigGuard.source_checks
    }
    systemd_dac_guard = [pscustomobject]@{
        evidence_file = $systemdDacGuardPath
        checks = [int]$systemdDacGuard.checks
    }
    linux_dataplane_commissioning_guard = [pscustomobject]@{
        evidence_file = $linuxDataplaneCommissioningGuardPath
        self_checks = [int]$linuxDataplaneCommissioningGuard.self_checks
        systemd_evidence_requirements = [int]$linuxDataplaneCommissioningGuard.systemd_evidence_requirements
        firewall_kernel_evidence_requirements = [int]$linuxDataplaneCommissioningGuard.firewall_kernel_evidence_requirements
        tunnel_gateway_evidence_requirements = [int]$linuxDataplaneCommissioningGuard.tunnel_gateway_evidence_requirements
        ha_no_bypass_evidence_requirements = [int]$linuxDataplaneCommissioningGuard.ha_no_bypass_evidence_requirements
        checks = [int]$linuxDataplaneCommissioningGuard.checks
    }
    kubernetes_dataplane_acceptance_guard = [pscustomobject]@{
        evidence_file = $kubernetesDataplaneAcceptanceGuardPath
        daemonsets = [int]$kubernetesDataplaneAcceptanceGuard.daemonsets
        host_network_pods = [int]$kubernetesDataplaneAcceptanceGuard.host_network_pods
        maximum_unavailable_per_daemonset = [int]$kubernetesDataplaneAcceptanceGuard.maximum_unavailable_per_daemonset
        production_kubernetes_managed_dataplane = [string]$kubernetesDataplaneAcceptanceGuard.production_kubernetes_managed_dataplane
        checks = [int]$kubernetesDataplaneAcceptanceGuard.checks
    }
    kubeadm_ha_bootstrap_guard = [pscustomobject]@{
        evidence_file = $kubeadmHaBootstrapGuardPath
        control_planes = [int]$kubeadmHaBootstrapGuard.control_planes
        control_workers = [int]$kubeadmHaBootstrapGuard.control_workers
        gateway_workers = [int]$kubeadmHaBootstrapGuard.gateway_workers
        checks = [int]$kubeadmHaBootstrapGuard.checks
    }
    onprem_dependencies_commissioning_guard = [pscustomobject]@{
        evidence_file = $onpremDependenciesCommissioningGuardPath
        site_prerequisites = [int]$onpremDependenciesCommissioningGuard.site_prerequisites
        postgres_ha_evidence_requirements = [int]$onpremDependenciesCommissioningGuard.postgres_ha_evidence_requirements
        ca_revocation_evidence_requirements = [int]$onpremDependenciesCommissioningGuard.ca_revocation_evidence_requirements
        idp_mfa_evidence_requirements = [int]$onpremDependenciesCommissioningGuard.idp_mfa_evidence_requirements
        dns_ntp_evidence_requirements = [int]$onpremDependenciesCommissioningGuard.dns_ntp_evidence_requirements
        checks = [int]$onpremDependenciesCommissioningGuard.checks
    }
    external_ha_services_acceptance_guard = [pscustomobject]@{
        evidence_file = $externalHaServicesAcceptanceGuardPath
        postgres_requirements = [int]$externalHaServicesAcceptanceGuard.postgres_requirements
        identity_pki_requirements = [int]$externalHaServicesAcceptanceGuard.identity_pki_requirements
        dns_ntp_requirements = [int]$externalHaServicesAcceptanceGuard.dns_ntp_requirements
        kubernetes_network_requirements = [int]$externalHaServicesAcceptanceGuard.kubernetes_network_requirements
        registry_monitoring_backup_requirements = [int]$externalHaServicesAcceptanceGuard.registry_monitoring_backup_requirements
        target_matrix_requirements = [int]$externalHaServicesAcceptanceGuard.target_matrix_requirements
        retained_evidence_artifacts = [int]$externalHaServicesAcceptanceGuard.retained_evidence_artifacts
        checks = [int]$externalHaServicesAcceptanceGuard.checks
    }
    operations_resilience_acceptance_guard = [pscustomobject]@{
        evidence_file = $operationsResilienceAcceptanceGuardPath
        observability_audit_requirements = [int]$operationsResilienceAcceptanceGuard.observability_audit_requirements
        backup_restore_requirements = [int]$operationsResilienceAcceptanceGuard.backup_restore_requirements
        rollback_break_glass_requirements = [int]$operationsResilienceAcceptanceGuard.rollback_break_glass_requirements
        support_incident_requirements = [int]$operationsResilienceAcceptanceGuard.support_incident_requirements
        retained_evidence_artifacts = [int]$operationsResilienceAcceptanceGuard.retained_evidence_artifacts
        checks = [int]$operationsResilienceAcceptanceGuard.checks
    }
    entropy_key_rotation_acceptance_guard = [pscustomobject]@{
        evidence_file = $entropyKeyRotationAcceptanceGuardPath
        crypto_claim_requirements = [int]$entropyKeyRotationAcceptanceGuard.crypto_claim_requirements
        entropy_source_requirements = [int]$entropyKeyRotationAcceptanceGuard.entropy_source_requirements
        rotation_rekey_requirements = [int]$entropyKeyRotationAcceptanceGuard.rotation_rekey_requirements
        retained_evidence_artifacts = [int]$entropyKeyRotationAcceptanceGuard.retained_evidence_artifacts
        checks = [int]$entropyKeyRotationAcceptanceGuard.checks
    }
    security_assurance_acceptance_guard = [pscustomobject]@{
        evidence_file = $securityAssuranceAcceptanceGuardPath
        assurance_review_requirements = [int]$securityAssuranceAcceptanceGuard.assurance_review_requirements
        penetration_testing_requirements = [int]$securityAssuranceAcceptanceGuard.penetration_testing_requirements
        key_ceremony_secret_requirements = [int]$securityAssuranceAcceptanceGuard.key_ceremony_secret_requirements
        failure_rollback_drill_requirements = [int]$securityAssuranceAcceptanceGuard.failure_rollback_drill_requirements
        risk_customer_acceptance_requirements = [int]$securityAssuranceAcceptanceGuard.risk_customer_acceptance_requirements
        retained_evidence_artifacts = [int]$securityAssuranceAcceptanceGuard.retained_evidence_artifacts
        checks = [int]$securityAssuranceAcceptanceGuard.checks
    }
    offline_supply_chain_acceptance_guard = [pscustomobject]@{
        evidence_file = $offlineSupplyChainAcceptanceGuardPath
        workload_images = [int]$offlineSupplyChainAcceptanceGuard.workload_images
        offline_bundle_evidence_requirements = [int]$offlineSupplyChainAcceptanceGuard.offline_bundle_evidence_requirements
        signature_sbom_provenance_requirements = [int]$offlineSupplyChainAcceptanceGuard.signature_sbom_provenance_requirements
        node_runtime_baseline_requirements = [int]$offlineSupplyChainAcceptanceGuard.node_runtime_baseline_requirements
        install_runtime_evidence_requirements = [int]$offlineSupplyChainAcceptanceGuard.install_runtime_evidence_requirements
        retained_evidence_artifacts = [int]$offlineSupplyChainAcceptanceGuard.retained_evidence_artifacts
        checks = [int]$offlineSupplyChainAcceptanceGuard.checks
    }
    result = 'pass'
    proof_boundary = 'Local proof-pack summary integrity verification only. Production still requires signed on-prem owner acceptance and live target evidence.'
}

$output | ConvertTo-Json -Compress -Depth 8
