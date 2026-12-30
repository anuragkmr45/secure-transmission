[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$DossierPath,
    [Parameter(Mandatory)]
    [string]$ArtifactRoot,
    [Parameter(Mandatory)]
    [string]$SignerPolicyPath,
    [Parameter(Mandatory)]
    [string]$SignatureReportPolicyPath,
    [string[]]$ArtifactSourceDirectory,
    [string]$SignatureReportGenerationManifestPath,
    [string]$SiteValuesPath,
    [string]$ExternalAccessContractPath,
    [string]$OfflineLockPath,
    [string]$EvidenceManifestPath,
    [string]$SiteWorkbookPath,
    [string]$OutputDirectory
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

function ConvertTo-CommandLineArgument {
    param(
        [AllowNull()]
        [string]$Value
    )

    if ($null -eq $Value) {
        return '""'
    }
    if ($Value.Length -eq 0) {
        return '""'
    }
    if ($Value -notmatch '[\s"]') {
        return $Value
    }

    $builder = [System.Text.StringBuilder]::new()
    [void]$builder.Append('"')
    $backslashes = 0
    foreach ($char in $Value.ToCharArray()) {
        if ($char -eq '\') {
            $backslashes += 1
        } elseif ($char -eq '"') {
            [void]$builder.Append(('\' * (($backslashes * 2) + 1)))
            [void]$builder.Append('"')
            $backslashes = 0
        } else {
            if ($backslashes -gt 0) {
                [void]$builder.Append(('\' * $backslashes))
                $backslashes = 0
            }
            [void]$builder.Append($char)
        }
    }
    if ($backslashes -gt 0) {
        [void]$builder.Append(('\' * ($backslashes * 2)))
    }
    [void]$builder.Append('"')
    return $builder.ToString()
}

function Invoke-ProcessChecked {
    param(
        [Parameter(Mandatory)]
        [string]$FileName,
        [Parameter(Mandatory)]
        [string[]]$Arguments,
        [Parameter(Mandatory)]
        [string]$Name,
        [int]$TimeoutSeconds = 3600
    )

    $processInfo = [System.Diagnostics.ProcessStartInfo]::new()
    $processInfo.FileName = $FileName
    $processInfo.Arguments = ($Arguments | ForEach-Object { ConvertTo-CommandLineArgument -Value $_ }) -join ' '
    $processInfo.RedirectStandardOutput = $true
    $processInfo.RedirectStandardError = $true
    $processInfo.UseShellExecute = $false
    $processInfo.CreateNoWindow = $true
    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $processInfo
    [void]$process.Start()
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    $completed = $process.WaitForExit($TimeoutSeconds * 1000)
    if (-not $completed) {
        try {
            $process.Kill()
        } catch {
            # Best effort: the child command is already considered failed.
        }
        throw "$Name timed out after $TimeoutSeconds seconds."
    }
    $process.WaitForExit()
    $stdout = [string]$stdoutTask.Result
    $stderr = [string]$stderrTask.Result
    if ($process.ExitCode -ne 0) {
        throw "$Name failed with exit code $($process.ExitCode). stdout: $stdout stderr: $stderr"
    }
    return [pscustomobject]@{
        exit_code = $process.ExitCode
        stdout = $stdout
        stderr = $stderr
    }
}

function Get-FileRecord {
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    $resolved = (Resolve-Path -LiteralPath $Path).Path
    $hash = Get-FileHash -Algorithm SHA256 -LiteralPath $resolved
    return [pscustomobject]@{
        path = $resolved
        sha256 = $hash.Hash.ToLowerInvariant()
    }
}

function Add-StepRecord {
    param(
        [System.Collections.Generic.List[object]]$Steps,
        [Parameter(Mandatory)]
        [string]$Name,
        [Parameter(Mandatory)]
        [string]$OutputPath,
        [AllowNull()]
        [object]$ParsedJson
    )

    $Steps.Add([pscustomobject]@{
        name = $Name
        output = Get-FileRecord -Path $OutputPath
        result = if ($null -ne $ParsedJson -and $null -ne $ParsedJson.PSObject.Properties['result']) { [string]$ParsedJson.result } else { 'pass' }
        kind = if ($null -ne $ParsedJson -and $null -ne $ParsedJson.PSObject.Properties['kind']) { [string]$ParsedJson.kind } else { $null }
    })
}

function Read-JsonFile {
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    return Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json
}

function Resolve-EvidenceManifestPath {
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    $resolved = (Resolve-Path -LiteralPath $Path).Path
    if (Test-Path -LiteralPath $resolved -PathType Leaf) {
        return $resolved
    }
    $directManifestPath = Join-Path $resolved 'manifest.json'
    $proofPackManifestPath = Join-Path $resolved 'demo-evidence-manifest\manifest.json'
    if (Test-Path -LiteralPath $directManifestPath -PathType Leaf) {
        return (Resolve-Path -LiteralPath $directManifestPath).Path
    }
    if (Test-Path -LiteralPath $proofPackManifestPath -PathType Leaf) {
        $proofPackSummaryPath = Join-Path $resolved 'summary.json'
        Assert-True (Test-Path -LiteralPath $proofPackSummaryPath -PathType Leaf) "Proof-pack directory requires summary.json with result: success before using embedded evidence manifest: $resolved"
        $proofPackSummary = Read-JsonFile -Path $proofPackSummaryPath
        Assert-True ([string]$proofPackSummary.kind -eq 'secure-transmission.local-proof-pack.v1') "Proof-pack directory summary.json kind mismatch before using embedded evidence manifest: $resolved"
        Assert-True ([string]$proofPackSummary.result -eq 'success') "Proof-pack directory summary.json did not report success before using embedded evidence manifest: $resolved"
        $summaryVerifierScript = Join-Path $PSScriptRoot 'verify-local-proof-pack-summary.ps1'
        $summaryVerification = Invoke-ProcessChecked `
            -FileName (Get-Command -Name powershell.exe -ErrorAction Stop).Source `
            -Name 'local proof-pack summary verifier' `
            -Arguments @(
                '-NoProfile',
                '-ExecutionPolicy', 'Bypass',
                '-File', $summaryVerifierScript,
                '-SummaryPath', $proofPackSummaryPath
            )
        $summaryVerificationResult = $summaryVerification.stdout | ConvertFrom-Json
        Assert-True ([string]$summaryVerificationResult.kind -eq 'secure-transmission.local-proof-pack-summary.verified.v1') "Proof-pack directory summary verification kind mismatch before using embedded evidence manifest: $resolved"
        Assert-True ([string]$summaryVerificationResult.result -eq 'pass') "Proof-pack directory summary verification did not pass before using embedded evidence manifest: $resolved"
        Assert-True ([int]$summaryVerificationResult.manifest.artifact_count -ge 44) "Proof-pack directory summary verification retained too few artifacts before using embedded evidence manifest: $resolved"
        Assert-True ($null -ne $summaryVerificationResult.PSObject.Properties['kubernetes_ha_render']) "Proof-pack directory summary verification lacked Kubernetes HA render evidence before using embedded evidence manifest: $resolved"
        Assert-True ($null -ne $summaryVerificationResult.PSObject.Properties['kubernetes_production_guard']) "Proof-pack directory summary verification lacked Kubernetes production guard evidence before using embedded evidence manifest: $resolved"
        Assert-True ($null -ne $summaryVerificationResult.PSObject.Properties['production_acceptance_dossier_guard']) "Proof-pack directory summary verification lacked production acceptance dossier guard stop-condition evidence before using embedded evidence manifest: $resolved"
        Assert-True ([int]$summaryVerificationResult.production_acceptance_dossier_guard.production_stop_conditions -eq 10) "Proof-pack directory summary verification did not retain all ten production stop conditions before using embedded evidence manifest: $resolved"
        Assert-True ([int]$summaryVerificationResult.production_acceptance_dossier_guard.unmapped_production_stop_conditions -eq 0) "Proof-pack directory summary verification retained unmapped production stop conditions before using embedded evidence manifest: $resolved"
        return (Resolve-Path -LiteralPath $proofPackManifestPath).Path
    }
    return (Resolve-Path -LiteralPath $directManifestPath).Path
}

$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$dossierFile = (Resolve-Path -LiteralPath $DossierPath).Path
$artifactSourceDirectories = @($ArtifactSourceDirectory | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
$assemblyRequested = $artifactSourceDirectories.Count -gt 0
$artifactRootPath = [IO.Path]::GetFullPath($ArtifactRoot)
if (-not $assemblyRequested) {
    $artifactRootPath = (Resolve-Path -LiteralPath $ArtifactRoot).Path
}
$signerPolicyFile = (Resolve-Path -LiteralPath $SignerPolicyPath).Path
$signaturePolicyFile = (Resolve-Path -LiteralPath $SignatureReportPolicyPath).Path
$generationManifestFile = if ($SignatureReportGenerationManifestPath) { (Resolve-Path -LiteralPath $SignatureReportGenerationManifestPath).Path } else { $null }
$siteValuesFile = if ($SiteValuesPath) { (Resolve-Path -LiteralPath $SiteValuesPath).Path } else { $null }
$externalAccessContractFile = if ($ExternalAccessContractPath) { (Resolve-Path -LiteralPath $ExternalAccessContractPath).Path } else { $null }
$offlineLockFile = if ($OfflineLockPath) { (Resolve-Path -LiteralPath $OfflineLockPath).Path } else { $null }
$evidenceManifestFile = if ($EvidenceManifestPath) { Resolve-EvidenceManifestPath -Path $EvidenceManifestPath } else { $null }
$siteWorkbookFile = if ($SiteWorkbookPath) { (Resolve-Path -LiteralPath $SiteWorkbookPath).Path } else { $null }
Assert-True (($null -eq $siteValuesFile -and $null -eq $externalAccessContractFile -and $null -eq $offlineLockFile -and $null -eq $evidenceManifestFile -and $null -eq $siteWorkbookFile) -or ($null -ne $siteValuesFile -and $null -ne $externalAccessContractFile -and $null -ne $offlineLockFile -and $null -ne $evidenceManifestFile -and $null -ne $siteWorkbookFile)) 'SiteValuesPath, ExternalAccessContractPath, OfflineLockPath, EvidenceManifestPath, and SiteWorkbookPath must be supplied together for production-promotion preflight.'
Assert-True (-not ($assemblyRequested -and $null -ne $generationManifestFile)) 'ArtifactSourceDirectory assembly requires pre-generated signature reports; do not combine ArtifactSourceDirectory with SignatureReportGenerationManifestPath.'

if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
    $OutputDirectory = Join-Path $root "deploy\runtime\production-dossier-verification-$stamp"
}
$outputRoot = [IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Force -Path $outputRoot | Out-Null

$node = (Get-Command -Name node -ErrorAction Stop).Source
$powershell = (Get-Command -Name powershell.exe -ErrorAction Stop).Source
$steps = [System.Collections.Generic.List[object]]::new()
$resolvedArtifactSourceDirectories = @()
foreach ($sourceDirectory in $artifactSourceDirectories) {
    $resolvedArtifactSourceDirectories += (Resolve-Path -LiteralPath $sourceDirectory).Path
}

$staticGuardOutput = Join-Path $outputRoot 'production-acceptance-dossier-guard.json'
Invoke-ProcessChecked -FileName $node -Name 'production acceptance dossier guard' -Arguments @(
    (Join-Path $root 'scripts\assurance\run-production-acceptance-dossier-guard.mjs'),
    '--contract',
    $dossierFile,
    '--require-no-sentinels',
    '--output',
    $staticGuardOutput
) | Out-Null
$productionAcceptanceDossierGuardResult = Read-JsonFile -Path $staticGuardOutput
Assert-True ([string]$productionAcceptanceDossierGuardResult.result -eq 'pass') 'Production acceptance dossier guard did not pass.'
Assert-True (@($productionAcceptanceDossierGuardResult.checks).Count -ge 60) 'Production acceptance dossier guard retained fewer than 60 checks.'
Assert-True ([int]$productionAcceptanceDossierGuardResult.contract_summary.production_stop_conditions -eq 10) 'Production acceptance dossier guard retained fewer than ten production stop conditions.'
Assert-True ([int]$productionAcceptanceDossierGuardResult.contract_summary.unmapped_production_stop_conditions -eq 0) 'Production acceptance dossier guard retained unmapped production stop conditions.'
Assert-True ([int]$productionAcceptanceDossierGuardResult.contract_summary.duplicate_production_stop_condition_numbers -eq 0) 'Production acceptance dossier guard retained duplicate production stop-condition numbers.'
Assert-True ([int]$productionAcceptanceDossierGuardResult.contract_summary.stop_condition_live_evidence_links -ge 36) 'Production acceptance dossier guard retained too few stop-condition live-evidence links.'
Assert-True (@($productionAcceptanceDossierGuardResult.checks | Where-Object { [string]$_.name -eq 'production stop-condition coverage maps exactly the ten status blockers with no duplicate or unmapped blocker numbers' }).Count -eq 1) 'Production acceptance dossier guard did not retain the stop-condition coverage source check.'
Add-StepRecord -Steps $steps -Name 'production_acceptance_dossier_guard' -OutputPath $staticGuardOutput -ParsedJson $productionAcceptanceDossierGuardResult

if ($assemblyRequested) {
    New-Item -ItemType Directory -Force -Path $artifactRootPath | Out-Null
    $assemblyOutput = Join-Path $outputRoot 'artifact-set-assembly.json'
    $assemblyCustodyOutput = Join-Path $outputRoot 'artifact-set-assembly-custody.json'
    $assemblyArguments = @(
        (Join-Path $root 'scripts\assurance\assemble-production-dossier-artifact-set.mjs'),
        '--dossier',
        $dossierFile,
        '--output-directory',
        $artifactRootPath,
        '--custody-output',
        $assemblyCustodyOutput,
        '--assembly-output',
        $assemblyOutput,
        '--require-no-sentinels'
    )
    foreach ($sourceDirectory in $resolvedArtifactSourceDirectories) {
        $assemblyArguments += @('--source-directory', $sourceDirectory)
    }
    Invoke-ProcessChecked -FileName $node -Name 'production dossier artifact-set assembler' -Arguments $assemblyArguments | Out-Null
    $artifactSetAssemblyResult = Read-JsonFile -Path $assemblyOutput
    Assert-True ([string]$artifactSetAssemblyResult.result -eq 'pass') 'Production dossier artifact-set assembly did not pass.'
    Assert-True ([int]$artifactSetAssemblyResult.copied_artifact_count -eq [int]$artifactSetAssemblyResult.expected_artifact_count) 'Production dossier artifact-set assembly copied artifact count mismatch.'
    Add-StepRecord -Steps $steps -Name 'artifact_set_assembly' -OutputPath $assemblyOutput -ParsedJson $artifactSetAssemblyResult
}

$staticGuardEvidenceOutput = Join-Path $outputRoot 'static-guard-evidence.json'
Invoke-ProcessChecked -FileName $powershell -Name 'static guard evidence verifier' -Arguments @(
    '-NoProfile',
    '-ExecutionPolicy',
    'Bypass',
    '-File',
    (Join-Path $root 'scripts\assurance\verify-production-dossier-static-guard-evidence.ps1'),
    '-DossierPath',
    $dossierFile,
    '-ArtifactRoot',
    $artifactRootPath,
    '-OutputPath',
    $staticGuardEvidenceOutput
) | Out-Null
Add-StepRecord -Steps $steps -Name 'static_guard_evidence' -OutputPath $staticGuardEvidenceOutput -ParsedJson (Read-JsonFile -Path $staticGuardEvidenceOutput)

if ($generationManifestFile) {
    $generationOutput = Join-Path $outputRoot 'signature-report-generation.json'
    Invoke-ProcessChecked -FileName $powershell -Name 'signature report set writer' -Arguments @(
        '-NoProfile',
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        (Join-Path $root 'scripts\assurance\write-production-dossier-signature-report-set.ps1'),
        '-DossierPath',
        $dossierFile,
        '-GenerationManifestPath',
        $generationManifestFile,
        '-ArtifactRoot',
        $artifactRootPath,
        '-OutputPath',
        $generationOutput
    ) | Out-Null
    Add-StepRecord -Steps $steps -Name 'signature_report_generation' -OutputPath $generationOutput -ParsedJson (Read-JsonFile -Path $generationOutput)
}

$liveEvidenceReadinessOutput = Join-Path $outputRoot 'production-dossier-live-evidence-readiness.json'
$liveEvidenceReadinessArguments = @(
    (Join-Path $root 'scripts\assurance\write-production-dossier-live-evidence-readiness.mjs'),
    '--dossier',
    $dossierFile,
    '--artifact-root',
    $artifactRootPath,
    '--signer-policy',
    $signerPolicyFile,
    '--signature-report-policy',
    $signaturePolicyFile,
    '--require-no-sentinels',
    '--output',
    $liveEvidenceReadinessOutput
)
if ($generationManifestFile) {
    $liveEvidenceReadinessArguments += @('--generation-manifest', $generationManifestFile)
}
Invoke-ProcessChecked -FileName $node -Name 'production dossier live-evidence readiness' -Arguments $liveEvidenceReadinessArguments | Out-Null
$liveEvidenceReadinessResult = Read-JsonFile -Path $liveEvidenceReadinessOutput
Assert-True ([string]$liveEvidenceReadinessResult.result -eq 'pass') 'Production dossier live-evidence readiness did not pass.'
Assert-True ([int]$liveEvidenceReadinessResult.live_acceptance_evidence_count -ge 24) 'Production dossier live-evidence readiness retained too few live evidence records.'
Assert-True ([int]$liveEvidenceReadinessResult.production_stop_conditions -eq 10) 'Production dossier live-evidence readiness did not retain all ten production stop conditions.'
Assert-True ([int]$liveEvidenceReadinessResult.production_stop_conditions_ready -eq 10) 'Production dossier live-evidence readiness did not mark all ten production stop conditions ready.'
Assert-True ([int]$liveEvidenceReadinessResult.production_stop_conditions_failed -eq 0) 'Production dossier live-evidence readiness retained failed production stop conditions.'
Assert-True ([int]$liveEvidenceReadinessResult.product_requirements -eq 8) 'Production dossier live-evidence readiness did not retain all eight product requirements.'
Assert-True ([int]$liveEvidenceReadinessResult.product_requirements_ready -eq 8) 'Production dossier live-evidence readiness did not mark all eight product requirements ready.'
Assert-True ([int]$liveEvidenceReadinessResult.product_requirements_failed -eq 0) 'Production dossier live-evidence readiness retained failed product requirements.'
Add-StepRecord -Steps $steps -Name 'live_evidence_readiness' -OutputPath $liveEvidenceReadinessOutput -ParsedJson $liveEvidenceReadinessResult

$artifactCustodyOutput = Join-Path $outputRoot 'artifact-custody.json'
Invoke-ProcessChecked -FileName $powershell -Name 'artifact custody verifier' -Arguments @(
    '-NoProfile',
    '-ExecutionPolicy',
    'Bypass',
    '-File',
    (Join-Path $root 'scripts\assurance\verify-production-dossier-artifact-custody.ps1'),
    '-DossierPath',
    $dossierFile,
    '-ArtifactRoot',
    $artifactRootPath,
    '-OutputPath',
    $artifactCustodyOutput
) | Out-Null
Add-StepRecord -Steps $steps -Name 'artifact_custody' -OutputPath $artifactCustodyOutput -ParsedJson (Read-JsonFile -Path $artifactCustodyOutput)

$signerPolicyOutput = Join-Path $outputRoot 'signer-policy.json'
Invoke-ProcessChecked -FileName $powershell -Name 'signer policy verifier' -Arguments @(
    '-NoProfile',
    '-ExecutionPolicy',
    'Bypass',
    '-File',
    (Join-Path $root 'scripts\assurance\verify-production-dossier-signer-policy.ps1'),
    '-DossierPath',
    $dossierFile,
    '-SignerPolicyPath',
    $signerPolicyFile,
    '-OutputPath',
    $signerPolicyOutput
) | Out-Null
Add-StepRecord -Steps $steps -Name 'signer_policy' -OutputPath $signerPolicyOutput -ParsedJson (Read-JsonFile -Path $signerPolicyOutput)

$signatureReportsOutput = Join-Path $outputRoot 'signature-reports.json'
Invoke-ProcessChecked -FileName $powershell -Name 'signature reports verifier' -Arguments @(
    '-NoProfile',
    '-ExecutionPolicy',
    'Bypass',
    '-File',
    (Join-Path $root 'scripts\assurance\verify-production-dossier-signature-reports.ps1'),
    '-DossierPath',
    $dossierFile,
    '-SignerPolicyPath',
    $signerPolicyFile,
    '-SignatureReportPolicyPath',
    $signaturePolicyFile,
    '-ArtifactRoot',
    $artifactRootPath,
    '-OutputPath',
    $signatureReportsOutput
) | Out-Null
Add-StepRecord -Steps $steps -Name 'signature_reports' -OutputPath $signatureReportsOutput -ParsedJson (Read-JsonFile -Path $signatureReportsOutput)

$preflightRequested = $false
if ($siteValuesFile -and $externalAccessContractFile -and $offlineLockFile -and $evidenceManifestFile -and $siteWorkbookFile) {
    $preflightRequested = $true
    $preflightOutput = Join-Path $outputRoot 'production-promotion-preflight.json'
    Invoke-ProcessChecked -FileName $node -Name 'production promotion preflight' -Arguments @(
        (Join-Path $root 'scripts\assurance\run-production-promotion-preflight-guard.mjs'),
        '--site-values',
        $siteValuesFile,
        '--dossier',
        $dossierFile,
        '--external-access-contract',
        $externalAccessContractFile,
        '--offline-lock',
        $offlineLockFile,
        '--manifest',
        $evidenceManifestFile,
        '--site-workbook',
        $siteWorkbookFile,
        '--require-no-sentinels',
        '--output',
        $preflightOutput
    ) | Out-Null
    $productionPromotionPreflightResult = Read-JsonFile -Path $preflightOutput
    Assert-True ([string]$productionPromotionPreflightResult.result -eq 'pass') 'Production promotion preflight did not pass.'
    Assert-True (@($productionPromotionPreflightResult.checks).Count -ge 31) 'Production promotion preflight retained fewer than 31 checks.'
    Assert-True ([int]$productionPromotionPreflightResult.contract_summary.synthetic_negative_cases -ge 10) 'Production promotion preflight retained fewer than 10 synthetic negative cases.'
    Add-StepRecord -Steps $steps -Name 'production_promotion_preflight' -OutputPath $preflightOutput -ParsedJson $productionPromotionPreflightResult
}

$result = [pscustomobject]@{
    kind = 'secure-transmission.production-dossier-verification-suite.v1'
    generated_at_utc = (Get-Date).ToUniversalTime().ToString('o')
    output_directory = $outputRoot
    dossier = Get-FileRecord -Path $dossierFile
    artifact_root = $artifactRootPath
    signer_policy = Get-FileRecord -Path $signerPolicyFile
    signature_report_policy = Get-FileRecord -Path $signaturePolicyFile
    signature_report_generation_manifest = if ($generationManifestFile) { Get-FileRecord -Path $generationManifestFile } else { $null }
    artifact_set_assembly_requested = $assemblyRequested
    artifact_source_directories = @($resolvedArtifactSourceDirectories)
    artifact_set_assembly = if ($assemblyRequested) { Get-FileRecord -Path $assemblyOutput } else { $null }
    artifact_set_assembly_custody = if ($assemblyRequested) { Get-FileRecord -Path $assemblyCustodyOutput } else { $null }
    external_access_contract = if ($externalAccessContractFile) { Get-FileRecord -Path $externalAccessContractFile } else { $null }
    offline_lock = if ($offlineLockFile) { Get-FileRecord -Path $offlineLockFile } else { $null }
    evidence_manifest = if ($evidenceManifestFile) { Get-FileRecord -Path $evidenceManifestFile } else { $null }
    site_workbook = if ($siteWorkbookFile) { Get-FileRecord -Path $siteWorkbookFile } else { $null }
    production_promotion_preflight_requested = $preflightRequested
    production_acceptance_dossier_guard_check_count = @($productionAcceptanceDossierGuardResult.checks).Count
    production_acceptance_dossier_guard_production_stop_conditions = [int]$productionAcceptanceDossierGuardResult.contract_summary.production_stop_conditions
    production_acceptance_dossier_guard_unmapped_stop_conditions = [int]$productionAcceptanceDossierGuardResult.contract_summary.unmapped_production_stop_conditions
    production_acceptance_dossier_guard_duplicate_stop_condition_numbers = [int]$productionAcceptanceDossierGuardResult.contract_summary.duplicate_production_stop_condition_numbers
    production_acceptance_dossier_guard_stop_condition_live_evidence_links = [int]$productionAcceptanceDossierGuardResult.contract_summary.stop_condition_live_evidence_links
    production_acceptance_dossier_guard_stop_condition_static_guard_links = [int]$productionAcceptanceDossierGuardResult.contract_summary.stop_condition_static_guard_links
    production_acceptance_dossier_guard_stop_condition_invariant_links = [int]$productionAcceptanceDossierGuardResult.contract_summary.stop_condition_invariant_links
    production_acceptance_dossier_guard_stop_condition_retained_artifact_links = [int]$productionAcceptanceDossierGuardResult.contract_summary.stop_condition_retained_artifact_links
    production_acceptance_dossier_guard_retained_artifacts = [int]$productionAcceptanceDossierGuardResult.contract_summary.retained_dossier_artifacts
    live_evidence_readiness_live_acceptance_evidence_count = [int]$liveEvidenceReadinessResult.live_acceptance_evidence_count
    live_evidence_readiness_production_stop_conditions = [int]$liveEvidenceReadinessResult.production_stop_conditions
    live_evidence_readiness_production_stop_conditions_ready = [int]$liveEvidenceReadinessResult.production_stop_conditions_ready
    live_evidence_readiness_production_stop_conditions_failed = [int]$liveEvidenceReadinessResult.production_stop_conditions_failed
    live_evidence_readiness_product_requirements = [int]$liveEvidenceReadinessResult.product_requirements
    live_evidence_readiness_product_requirements_ready = [int]$liveEvidenceReadinessResult.product_requirements_ready
    live_evidence_readiness_product_requirements_failed = [int]$liveEvidenceReadinessResult.product_requirements_failed
    production_promotion_preflight_check_count = if ($preflightRequested) { @($productionPromotionPreflightResult.checks).Count } else { $null }
    production_promotion_preflight_synthetic_negative_cases = if ($preflightRequested) { [int]$productionPromotionPreflightResult.contract_summary.synthetic_negative_cases } else { $null }
    step_count = $steps.Count
    steps = @($steps)
    result = 'pass'
    proof_boundary = 'Local production dossier verification suite. It orchestrates static dossier validation, optional artifact-set assembly from operator-supplied source directories, static guard evidence verification, optional signature-report batch generation, live-evidence readiness with ten production stop-condition counters and eight product-requirement readiness counters, artifact custody, signer-policy, signature-report verification, and optional production-promotion preflight into one retained evidence directory. It does not replace live on-prem acceptance tests, owner signatures, approved verifier binaries or keys, or customer acceptance.'
}

$summaryPath = Join-Path $outputRoot 'summary.json'
$result | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $summaryPath -Encoding UTF8
$result | ConvertTo-Json -Depth 20 -Compress
