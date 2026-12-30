[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$DossierPath,
    [Parameter(Mandatory)]
    [string]$ArtifactRoot,
    [string]$OutputPath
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

function Test-Placeholder {
    param(
        [AllowNull()]
        [object]$Value
    )

    if ($null -eq $Value) {
        return $false
    }
    if ($Value -is [string]) {
        return $Value.StartsWith('CHANGE_ME') -or $Value.Contains('PENDING_ACCEPTANCE')
    }
    if ($Value -is [System.Array]) {
        foreach ($item in @($Value)) {
            if (Test-Placeholder -Value $item) {
                return $true
            }
        }
        return $false
    }
    if ($Value -is [pscustomobject]) {
        foreach ($property in $Value.PSObject.Properties) {
            if (Test-Placeholder -Value $property.Value) {
                return $true
            }
        }
    }
    return $false
}

function Test-StaticGuardEvidenceSecretBundleName {
    param(
        [Parameter(Mandatory)]
        [string]$Value
    )

    return $Value -match '(?<!no[-_])(?<![a-z0-9])(?:pfx|pkcs12|private[-_]?key|client[-_]?bundle|bundle[-_]?password|password[-_]?bundle|secret[-_]?(?:material|bundle)|raw[-_]?(?:key|seed|secret)|exported[-_]?key)(?![a-z0-9])'
}

function Assert-NotSecretBundleArtifactName {
    param(
        [Parameter(Mandatory)]
        [string]$Value,
        [Parameter(Mandatory)]
        [string]$Label
    )

    Assert-True (-not (Test-StaticGuardEvidenceSecretBundleName -Value $Value)) "$Label implies PFX, PKCS#12, private-key, client-bundle, password-bundle, secret-bundle, raw-key/seed/secret, or exported-key material: $Value"
}

function Resolve-CustodyPath {
    param(
        [Parameter(Mandatory)]
        [string]$Value,
        [Parameter(Mandatory)]
        [string]$Root,
        [Parameter(Mandatory)]
        [string]$Label
    )

    Assert-True (-not [string]::IsNullOrWhiteSpace($Value)) "$Label is empty."
    Assert-True (-not ($Value -match '^[a-zA-Z][a-zA-Z0-9+.-]*://')) "$Label must be a local artifact path, not a URI: $Value"

    $candidate = $Value
    if (-not [IO.Path]::IsPathRooted($candidate)) {
        $candidate = Join-Path $Root $candidate
    }

    $fullPath = [IO.Path]::GetFullPath($candidate)
    $rootFullPath = [IO.Path]::GetFullPath($Root)
    $comparison = [StringComparison]::OrdinalIgnoreCase
    $rootPrefix = $rootFullPath.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    Assert-True ($fullPath.Equals($rootFullPath, $comparison) -or $fullPath.StartsWith($rootPrefix, $comparison)) "$Label escapes ArtifactRoot: $Value"
    Assert-True (Test-Path -LiteralPath $fullPath -PathType Leaf) "$Label does not exist: $fullPath"
    return $fullPath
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

function Get-PropertyValue {
    param(
        [AllowNull()]
        [object]$Object,
        [Parameter(Mandatory)]
        [string]$Name
    )

    if ($null -eq $Object -or $null -eq $Object.PSObject.Properties[$Name]) {
        return $null
    }
    return $Object.PSObject.Properties[$Name].Value
}

function Assert-ExactPropertyNames {
    param(
        [AllowNull()]
        [object]$Object,
        [Parameter(Mandatory)]
        [string[]]$ExpectedNames,
        [Parameter(Mandatory)]
        [string]$Label
    )

    Assert-True ($null -ne $Object) "Production dossier has no $Label section."
    $actualNames = @($Object.PSObject.Properties | ForEach-Object { $_.Name })
    foreach ($name in $ExpectedNames) {
        Assert-True ($actualNames -contains $name) "Production dossier is missing $Label '$name'."
    }
    foreach ($name in $actualNames) {
        Assert-True ($ExpectedNames -contains $name) "Production dossier contains unknown $Label '$name'."
    }
    Assert-True ($actualNames.Count -eq $ExpectedNames.Count) "Production dossier $Label keys must exactly match the shared production dossier contract."
}

function Read-JsonFile {
    param(
        [Parameter(Mandatory)]
        [string]$Path,
        [Parameter(Mandatory)]
        [string]$Label
    )

    try {
        return Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json
    }
    catch {
        throw "$Label is not valid JSON: $($_.Exception.Message)"
    }
}

$expectedStaticGuardEvidence = @(
    'localProofPackSummary',
    'demoEvidenceManifest',
    'kubeadmHaBootstrapGuard',
    'onpremDependenciesCommissioningGuard',
    'externalHaServicesAcceptanceGuard',
    'operationsResilienceAcceptanceGuard',
    'entropyKeyRotationAcceptanceGuard',
    'securityAssuranceAcceptanceGuard',
    'productionIdentityPkiAcceptanceGuard',
    'brokerEdgeMtlsCrlAcceptanceGuard',
    'adminControlPlaneAcceptanceGuard',
    'offlineSupplyChainAcceptanceGuard',
    'externalAccessContractGuard',
    'linuxDataplaneCommissioningGuard',
    'targetPacketPathAcceptanceGuard',
    'targetPacketPathEvidenceBundleVerification',
    'vpnHaTrafficAcceptanceGuard',
    'gatewayFleetLifecycleAcceptanceGuard',
    'kubernetesDataplaneAcceptanceGuard',
    'windowsClientCommissioningGuard',
    'windowsClientReleaseAcceptanceGuard',
    'windowsClientInstallerEnrollmentAcceptanceGuard',
    'windowsClientAppGuardDnsAcceptanceGuard',
    'windowsClientBypassAcceptanceGuard',
    'windowsClientProductionPromotionGuard',
    'productionPromotionPreflightGuard'
)

$dossierFile = (Resolve-Path -LiteralPath $DossierPath).Path
$artifactRootPath = (Resolve-Path -LiteralPath $ArtifactRoot).Path
$dossier = Read-JsonFile -Path $dossierFile -Label 'production dossier'

Assert-True ([string]$dossier.kind -eq 'secure-transmission.production-acceptance-dossier.v1') 'Production dossier kind mismatch.'
Assert-True (-not (Test-Placeholder -Value $dossier)) 'Production dossier still contains CHANGE_ME or PENDING_ACCEPTANCE placeholders.'
Assert-True ([string]$dossier.site.deploymentStage -eq 'production') 'Production dossier deploymentStage must be production.'

$staticEvidence = $dossier.staticGuardEvidenceRequired
Assert-ExactPropertyNames -Object $staticEvidence -ExpectedNames $expectedStaticGuardEvidence -Label 'static guard evidence'

$records = [System.Collections.Generic.List[object]]::new()
$staticGuardEvidenceArtifactPaths = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$duplicateStaticGuardEvidenceArtifactPaths = [System.Collections.Generic.List[string]]::new()
$forbiddenSecretBundleStaticGuardEvidenceArtifactNames = [System.Collections.Generic.List[string]]::new()
foreach ($name in $expectedStaticGuardEvidence) {
    $rawValue = [string](Get-PropertyValue -Object $staticEvidence -Name $name)
    if (Test-StaticGuardEvidenceSecretBundleName -Value $rawValue) {
        $forbiddenSecretBundleStaticGuardEvidenceArtifactNames.Add($rawValue) | Out-Null
    }
    Assert-NotSecretBundleArtifactName -Value $rawValue -Label "static guard evidence '$name' artifact name"
    $path = Resolve-CustodyPath -Value $rawValue -Root $artifactRootPath -Label "static guard evidence '$name'"
    if (-not $staticGuardEvidenceArtifactPaths.Add($path)) {
        $duplicateStaticGuardEvidenceArtifactPaths.Add($rawValue) | Out-Null
    }
    Assert-True ($duplicateStaticGuardEvidenceArtifactPaths.Count -eq 0) "duplicate static guard evidence artifact path: $rawValue"
    $source = Get-Content -Raw -LiteralPath $path
    Assert-True (-not ($source.Contains('CHANGE_ME') -or $source.Contains('PENDING_ACCEPTANCE'))) "static guard evidence '$name' still contains CHANGE_ME or PENDING_ACCEPTANCE placeholders."
    $json = Read-JsonFile -Path $path -Label "static guard evidence '$name'"
    $kind = [string](Get-PropertyValue -Object $json -Name 'kind')
    Assert-True (-not [string]::IsNullOrWhiteSpace($kind)) "static guard evidence '$name' has no kind."

    $resultValue = Get-PropertyValue -Object $json -Name 'result'
    $accepted = $false
    if ($null -ne $resultValue) {
        $resultText = ([string]$resultValue).ToLowerInvariant()
        $accepted = $resultText -eq 'pass' -or $resultText -eq 'success'
    } elseif ($name -eq 'demoEvidenceManifest' -and $kind -eq 'secure-transmission.demo-evidence-manifest.v1') {
        $accepted = $true
    }
    Assert-True $accepted "static guard evidence '$name' does not report pass or success."

    $checksValue = Get-PropertyValue -Object $json -Name 'checks'
    $checkCountValue = Get-PropertyValue -Object $json -Name 'check_count'
    $checksCount = $null
    if ($checksValue -is [System.Array]) {
        $checksCount = @($checksValue).Count
    } elseif ($null -ne $checksValue -and "$checksValue" -match '^\d+$') {
        $checksCount = [int]$checksValue
    } elseif ($null -ne $checkCountValue -and "$checkCountValue" -match '^\d+$') {
        $checksCount = [int]$checkCountValue
    }

    $records.Add([pscustomobject]@{
        name = $name
        evidence = Get-FileRecord -Path $path
        kind = $kind
        result = if ($null -eq $resultValue) { 'recognized' } else { [string]$resultValue }
        checks = $checksCount
    })
}

$verification = [pscustomobject]@{
    kind = 'secure-transmission.production-dossier-static-guard-evidence.verified.v1'
    verified_at_utc = (Get-Date).ToUniversalTime().ToString('o')
    dossier = Get-FileRecord -Path $dossierFile
    artifact_root = $artifactRootPath
    static_guard_evidence_count = $records.Count
    unique_static_guard_evidence_artifact_paths = ($staticGuardEvidenceArtifactPaths.Count -eq $records.Count)
    duplicate_static_guard_evidence_artifact_path_count = $duplicateStaticGuardEvidenceArtifactPaths.Count
    forbidden_secret_bundle_static_guard_evidence_artifact_name_count = $forbiddenSecretBundleStaticGuardEvidenceArtifactNames.Count
    static_guard_evidence = @($records)
    result = 'pass'
    proof_boundary = 'Local production dossier static-guard evidence verification. It proves every required static guard evidence record in a completed production dossier is present, local to the approved artifact root, JSON parseable, placeholder-free, hash-recorded, uniquely retained, free of secret-bundle-like artifact names, and reports pass or success. It does not prove live on-prem target behavior, owner signatures, approved verifier key custody, or customer acceptance.'
}

if ($OutputPath) {
    $parent = Split-Path -Parent $OutputPath
    if ($parent) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    $verification | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
}

$verification | ConvertTo-Json -Depth 20 -Compress
