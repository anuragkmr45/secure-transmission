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

function Read-JsonFile {
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    return Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json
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

function Get-ArtifactRecord {
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    $hash = Get-FileHash -Algorithm SHA256 -LiteralPath $Path
    return [pscustomobject]@{
        path = $Path
        sha256 = $hash.Hash.ToLowerInvariant()
    }
}

function Test-SignaturePathLike {
    param(
        [Parameter(Mandatory)]
        [string]$Value
    )

    return $Value.Contains('/') -or $Value.Contains('\') -or $Value.EndsWith('.sig') -or $Value.EndsWith('.p7s') -or $Value.EndsWith('.cms') -or $Value.EndsWith('.minisig')
}

function Test-RetainedDossierArtifactSecretBundleName {
    param(
        [Parameter(Mandatory)]
        [string]$Value
    )

    return $Value -match '(?<!no[-_])(?<![a-z0-9])(?:pfx|pkcs12|private[-_]?key|client[-_]?bundle|bundle[-_]?password|password[-_]?bundle|secret[-_]?(?:material|bundle)|raw[-_]?(?:key|seed|secret)|exported[-_]?key)(?![a-z0-9])'
}

function Test-LiveEvidenceArtifactLooksStaticOrDemo {
    param(
        [Parameter(Mandatory)]
        [string]$Value
    )

    $normalized = $Value.Replace('\', '/')
    return $normalized -match '(?:^|/)(?:static|test-evidence|demo-evidence-manifest|local-proof-pack|commissioning|examples?)(?:/|$)' `
        -or $normalized -match '(?:^|/)(?:run-|verify-|write-).*(?:guard|gate|manifest|proof-pack|verifier)' `
        -or $normalized -match '(?:guard|gate|proof-pack|demo-acceptance|demo-evidence-manifest|summary-verification|commissioning)\.json$'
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

function Assert-ExactStringArray {
    param(
        [AllowNull()]
        [object[]]$Values,
        [Parameter(Mandatory)]
        [string[]]$ExpectedValues,
        [Parameter(Mandatory)]
        [string]$Label
    )

    $actualValues = @($Values | ForEach-Object { [string]$_ })
    $seenValues = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($value in $actualValues) {
        Assert-True ($seenValues.Add($value)) "duplicate $Label name '$value'."
    }
    foreach ($value in $ExpectedValues) {
        Assert-True ($actualValues -contains $value) "Production dossier is missing $Label '$value'."
    }
    foreach ($value in $actualValues) {
        Assert-True ($ExpectedValues -contains $value) "Production dossier contains unknown $Label '$value'."
    }
    Assert-True ($actualValues.Count -eq $ExpectedValues.Count) "Production dossier $Label list must exactly match the shared production dossier contract."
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

$expectedLiveAcceptanceEvidence = @(
    'threeControlPlaneApiFailoverReport',
    'externalPostgresHaRestoreReport',
    'externalHaServicesAcceptanceReport',
    'idpMfaClaimAcceptanceReport',
    'hsmCaCrlOcspRevocationReport',
    'brokerEdgeMtlsCrlRolloverReport',
    'adminJumpHostDevicePostureReport',
    'loadBalancerSourceIpAndSniReport',
    'physicalNoBypassMatrixReport',
    'linuxGatewayFirewallTargetHostReport',
    'strongSwanIpsecTargetPacketPathReport',
    'vpnHa300UserFailoverSoakReport',
    'gatewayFleetLifecycleFailoverReport',
    'windowsClientSignedInstallerReport',
    'windowsClientInstallerEnrollmentReport',
    'windowsClientAppGuardDnsReport',
    'windowsClientTpmWfpBypassReport',
    'windowsClientHardwareBypassMatrixReport',
    'windowsClientProductionPromotionReport',
    'offlineSupplyChainSignatureSbomReport',
    'siemWormAuditExportReport',
    'backupRestoreDrillReport',
    'threatModelPenetrationTestReport',
    'securityAssuranceKeyCeremonyFailureDrillReport'
)

$expectedRetainedProductionDossierArtifacts = @(
    'production-acceptance-dossier.json',
    'signed-customer-acceptance.pdf',
    'approved-site-values.yaml',
    'production-render-output.yaml',
    'production-promotion-preflight-guard.json',
    'local-proof-pack-summary.json',
    'demo-evidence-manifest.json',
    'kubernetes-production-guard.json',
    'production-dossier-artifact-custody-report.json',
    'production-dossier-static-guard-evidence-report.json',
    'kubeadm-ha-bootstrap.site.json',
    'onprem-dependencies-commissioning.site.json',
    'admin-control-plane-acceptance.site.json',
    'external-access-commissioning.site.json',
    'external-ha-services-acceptance.site.json',
    'operations-resilience-acceptance.site.json',
    'entropy-key-rotation-acceptance.site.json',
    'security-assurance-acceptance.site.json',
    'production-identity-pki-acceptance.site.json',
    'broker-edge-mtls-crl-acceptance.site.json',
    'linux-dataplane-target-commissioning.site.json',
    'target-packet-path-acceptance.site.json',
    'vpn-ha-traffic-acceptance.site.json',
    'gateway-fleet-lifecycle-acceptance.site.json',
    'kubernetes-dataplane-acceptance.site.json',
    'windows-client-target-commissioning.site.json',
    'windows-client-release-acceptance.site.json',
    'windows-client-installer-enrollment-acceptance.site.json',
    'windows-client-app-guard-dns-acceptance.site.json',
    'windows-client-bypass-acceptance.site.json',
    'windows-client-production-promotion.site.json',
    'offline-supply-chain-acceptance.site.json',
    'production-dossier-signer-policy.site.json',
    'production-dossier-signature-report-policy.site.json',
    'production-dossier-signature-report-generation.site.json',
    'production-dossier-signature-reports.tar.zst',
    'physical-no-bypass-evidence.tar.zst',
    'packet-path-and-ipsec-evidence.tar.zst',
    'target-packet-path-evidence-bundle-verification.json',
    'broker-edge-mtls-crl-evidence.tar.zst',
    'external-ha-services-evidence.tar.zst',
    'gateway-fleet-lifecycle-evidence.tar.zst',
    'operations-resilience-drill-evidence.tar.zst',
    'siem-worm-audit-export.tar.zst',
    'signed-msi-and-driver-evidence.tar.zst',
    'windows-client-installer-enrollment-evidence.tar.zst',
    'windows-client-app-guard-dns-evidence.tar.zst',
    'windows-client-hardware-bypass-evidence.tar.zst',
    'windows-client-production-promotion-evidence.tar.zst',
    'security-assurance-and-key-ceremony-evidence.tar.zst',
    'backup-restore-drill-evidence.tar.zst',
    'rollback-and-break-glass-drill-evidence.tar.zst'
)

$dossierFile = (Resolve-Path -LiteralPath $DossierPath).Path
$artifactRootPath = (Resolve-Path -LiteralPath $ArtifactRoot).Path
$dossierSource = Get-Content -Raw -LiteralPath $dossierFile
$dossier = $dossierSource | ConvertFrom-Json

Assert-True ([string]$dossier.kind -eq 'secure-transmission.production-acceptance-dossier.v1') 'Production dossier kind mismatch.'
Assert-True (-not (Test-Placeholder -Value $dossier)) 'Production dossier still contains CHANGE_ME or PENDING_ACCEPTANCE placeholders.'
Assert-True ([string]$dossier.site.deploymentStage -eq 'production') 'Production dossier deploymentStage must be production.'
Assert-ExactPropertyNames -Object $dossier.staticGuardEvidenceRequired -ExpectedNames $expectedStaticGuardEvidence -Label 'static guard evidence'
Assert-ExactPropertyNames -Object $dossier.liveAcceptanceEvidenceRequired -ExpectedNames $expectedLiveAcceptanceEvidence -Label 'live acceptance evidence'
foreach ($artifact in @($dossier.retainedProductionDossierArtifacts)) {
    $artifactName = [string]$artifact
    Assert-True (-not (Test-RetainedDossierArtifactSecretBundleName -Value $artifactName)) "retained production dossier artifact name implies PFX, PKCS#12, private-key, client-bundle, password-bundle, secret-bundle, raw-key/seed/secret, or exported-key material: '$artifactName'."
}
Assert-ExactStringArray -Values @($dossier.retainedProductionDossierArtifacts) -ExpectedValues $expectedRetainedProductionDossierArtifacts -Label 'retained production dossier artifact'

$seenPaths = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$staticGuardArtifactPaths = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$liveEvidenceIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$liveEvidenceArtifactPaths = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$liveEvidenceSignatureReferences = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$retainedArtifactNames = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$retainedArtifactPaths = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$forbiddenSecretBundleLiveEvidenceArtifactNames = [System.Collections.Generic.List[string]]::new()
$forbiddenSecretBundleLiveEvidenceSignatureReferences = [System.Collections.Generic.List[string]]::new()
$forbiddenSecretBundleRetainedArtifactNames = [System.Collections.Generic.List[string]]::new()
$forbiddenStaticOrDemoLiveEvidenceArtifacts = [System.Collections.Generic.List[string]]::new()
$forbiddenStaticOrDemoLiveEvidenceSignatureReferences = [System.Collections.Generic.List[string]]::new()
$forbiddenSecretBundleSemanticEvidenceArtifactNames = [System.Collections.Generic.List[string]]::new()
$forbiddenStaticOrDemoSemanticEvidenceArtifacts = [System.Collections.Generic.List[string]]::new()
$staticGuardRecords = [System.Collections.Generic.List[object]]::new()
$liveEvidenceRecords = [System.Collections.Generic.List[object]]::new()
$retainedArtifactRecords = [System.Collections.Generic.List[object]]::new()
$signaturePathRecords = [System.Collections.Generic.List[object]]::new()
$semanticEvidenceArtifactPaths = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$semanticEvidenceArtifactRecords = [System.Collections.Generic.List[object]]::new()

foreach ($name in $expectedStaticGuardEvidence) {
    $path = Resolve-CustodyPath -Value ([string](Get-PropertyValue -Object $dossier.staticGuardEvidenceRequired -Name $name)) -Root $artifactRootPath -Label "static guard evidence '$name'"
    Assert-True ($staticGuardArtifactPaths.Add($path)) "duplicate static guard evidence artifact path '$path' used by '$name'."
    [void]$seenPaths.Add($path)
    $hash = Get-ArtifactRecord -Path $path
    $staticGuardRecords.Add([pscustomobject]@{
        name = $name
        artifact = $hash
    })
}

foreach ($name in $expectedLiveAcceptanceEvidence) {
    $evidence = Get-PropertyValue -Object $dossier.liveAcceptanceEvidenceRequired -Name $name
    Assert-True ([string]$evidence.result -eq 'pass') "live evidence '$name' did not pass."
    $evidenceId = [string]$evidence.id
    Assert-True (-not [string]::IsNullOrWhiteSpace($evidenceId)) "live evidence '$name' has no id."
    Assert-True ($liveEvidenceIds.Add($evidenceId)) "duplicate live evidence id '$evidenceId' used by '$name'."
    Assert-True (-not [string]::IsNullOrWhiteSpace([string]$evidence.signedBy)) "live evidence '$name' has no signer."
    Assert-True (-not [string]::IsNullOrWhiteSpace([string]$evidence.acceptedAtUtc)) "live evidence '$name' has no acceptedAtUtc."
    Assert-True ([string]$evidence.sha256 -match '^[a-fA-F0-9]{64}$') "live evidence '$name' has malformed sha256."

    $evidenceArtifactName = [string]$evidence.artifact
    if (Test-RetainedDossierArtifactSecretBundleName -Value $evidenceArtifactName) {
        $forbiddenSecretBundleLiveEvidenceArtifactNames.Add($evidenceArtifactName)
    }
    Assert-True (-not (Test-RetainedDossierArtifactSecretBundleName -Value $evidenceArtifactName)) "live evidence artifact name implies PFX, PKCS#12, private-key, client-bundle, password-bundle, secret-bundle, raw-key/seed/secret, or exported-key material: '$evidenceArtifactName'."
    if (Test-LiveEvidenceArtifactLooksStaticOrDemo -Value $evidenceArtifactName) {
        $forbiddenStaticOrDemoLiveEvidenceArtifacts.Add($evidenceArtifactName)
    }
    Assert-True (-not (Test-LiveEvidenceArtifactLooksStaticOrDemo -Value $evidenceArtifactName)) "live evidence artifact '$name' appears to reference static guard, demo, proof-pack, commissioning, example, or test-evidence material instead of retained live target evidence: '$evidenceArtifactName'."

    $path = Resolve-CustodyPath -Value $evidenceArtifactName -Root $artifactRootPath -Label "live evidence artifact '$name'"
    Assert-True ($liveEvidenceArtifactPaths.Add($path)) "duplicate live evidence artifact path '$path' used by '$name'."
    [void]$seenPaths.Add($path)
    $hash = Get-ArtifactRecord -Path $path
    Assert-True ([string]$hash.sha256 -eq ([string]$evidence.sha256).ToLowerInvariant()) "live evidence '$name' sha256 does not match artifact."

    $semanticEvidenceRecordsForLiveReport = [System.Collections.Generic.List[object]]::new()
    Assert-True ($evidenceArtifactName.EndsWith('.json')) "live evidence '$name' must be a JSON report retaining evidenceArtifacts."
    $liveReport = Read-JsonFile -Path $path
    $semanticEvidenceArtifacts = Get-PropertyValue -Object $liveReport -Name 'evidenceArtifacts'
    Assert-True ($null -ne $semanticEvidenceArtifacts) "live evidence '$name' must retain evidenceArtifacts."
    Assert-True ($semanticEvidenceArtifacts -is [pscustomobject]) "live evidence '$name' evidenceArtifacts must be an object."
    $semanticEvidenceArtifactProperties = @($semanticEvidenceArtifacts.PSObject.Properties)
    Assert-True ($semanticEvidenceArtifactProperties.Count -gt 0) "live evidence '$name' evidenceArtifacts must retain at least one semantic artifact."
    $semanticEvidenceArtifactSha256 = Get-PropertyValue -Object $liveReport -Name 'evidenceArtifactSha256'
    Assert-True ($null -ne $semanticEvidenceArtifactSha256) "live evidence '$name' must retain evidenceArtifactSha256."
    Assert-True ($semanticEvidenceArtifactSha256 -is [pscustomobject]) "live evidence '$name' evidenceArtifactSha256 must be an object."
    $semanticEvidenceArtifactNames = @($semanticEvidenceArtifactProperties | ForEach-Object { [string]$_.Name })
    $semanticEvidenceArtifactSha256Names = @($semanticEvidenceArtifactSha256.PSObject.Properties | ForEach-Object { [string]$_.Name })
    foreach ($semanticHashName in $semanticEvidenceArtifactSha256Names) {
        Assert-True ($semanticEvidenceArtifactNames -contains $semanticHashName) "live evidence '$name' evidenceArtifactSha256 contains unknown semantic artifact '$semanticHashName'."
    }
    foreach ($semanticArtifactName in $semanticEvidenceArtifactNames) {
        Assert-True ($semanticEvidenceArtifactSha256Names -contains $semanticArtifactName) "live evidence '$name' evidenceArtifactSha256 is missing semantic artifact '$semanticArtifactName'."
    }
    Assert-True ($semanticEvidenceArtifactSha256Names.Count -eq $semanticEvidenceArtifactNames.Count) "live evidence '$name' evidenceArtifactSha256 keys must exactly match evidenceArtifacts keys."
    foreach ($property in $semanticEvidenceArtifactProperties) {
        $semanticArtifactName = [string]$property.Value
        Assert-True (-not [string]::IsNullOrWhiteSpace($semanticArtifactName)) "live evidence '$name' semantic evidenceArtifacts.$($property.Name) is empty."
        $expectedSemanticSha256 = [string](Get-PropertyValue -Object $semanticEvidenceArtifactSha256 -Name $property.Name)
        Assert-True ($expectedSemanticSha256 -match '^[a-fA-F0-9]{64}$') "live evidence '$name' semantic evidenceArtifactSha256.$($property.Name) is missing or malformed."
        if (Test-RetainedDossierArtifactSecretBundleName -Value $semanticArtifactName) {
            $forbiddenSecretBundleSemanticEvidenceArtifactNames.Add($semanticArtifactName)
        }
        Assert-True (-not (Test-RetainedDossierArtifactSecretBundleName -Value $semanticArtifactName)) "semantic evidence artifact '$name.$($property.Name)' implies PFX, PKCS#12, private-key, client-bundle, password-bundle, secret-bundle, raw-key/seed/secret, or exported-key material: '$semanticArtifactName'."
        if (Test-LiveEvidenceArtifactLooksStaticOrDemo -Value $semanticArtifactName) {
            $forbiddenStaticOrDemoSemanticEvidenceArtifacts.Add($semanticArtifactName)
        }
        Assert-True (-not (Test-LiveEvidenceArtifactLooksStaticOrDemo -Value $semanticArtifactName)) "semantic evidence artifact '$name.$($property.Name)' appears to reference static guard, demo, proof-pack, commissioning, example, or test-evidence material instead of retained live target evidence: '$semanticArtifactName'."
        $semanticPath = Resolve-CustodyPath -Value $semanticArtifactName -Root $artifactRootPath -Label "semantic evidence artifact '$name.$($property.Name)'"
        Assert-True (-not $semanticPath.Equals($path, [StringComparison]::OrdinalIgnoreCase)) "semantic evidence artifact '$name.$($property.Name)' must not reference the live report artifact itself."
        Assert-True ($semanticEvidenceArtifactPaths.Add($semanticPath)) "duplicate semantic evidence artifact path '$semanticPath' used by '$name.$($property.Name)'."
        [void]$seenPaths.Add($semanticPath)
        $semanticHash = Get-ArtifactRecord -Path $semanticPath
        Assert-True ([string]$semanticHash.sha256 -eq $expectedSemanticSha256.ToLowerInvariant()) "semantic evidence artifact '$name.$($property.Name)' sha256 does not match evidenceArtifactSha256."
        $semanticRecord = [pscustomobject]@{
            live_evidence = $name
            name = [string]$property.Name
            artifact = $semanticHash
            }
        $semanticEvidenceRecordsForLiveReport.Add($semanticRecord)
        $semanticEvidenceArtifactRecords.Add($semanticRecord)
        }

    $signature = [string]$evidence.signature
    Assert-True (-not [string]::IsNullOrWhiteSpace($signature)) "live evidence '$name' has no signature reference."
    if (Test-RetainedDossierArtifactSecretBundleName -Value $signature) {
        $forbiddenSecretBundleLiveEvidenceSignatureReferences.Add($signature)
    }
    Assert-True (-not (Test-RetainedDossierArtifactSecretBundleName -Value $signature)) "live evidence signature reference implies PFX, PKCS#12, private-key, client-bundle, password-bundle, secret-bundle, raw-key/seed/secret, or exported-key material: '$signature'."
    if (Test-LiveEvidenceArtifactLooksStaticOrDemo -Value $signature) {
        $forbiddenStaticOrDemoLiveEvidenceSignatureReferences.Add($signature)
    }
    Assert-True (-not (Test-LiveEvidenceArtifactLooksStaticOrDemo -Value $signature)) "live evidence signature reference '$name' appears to reference static guard, demo, proof-pack, commissioning, example, or test-evidence material instead of retained live target evidence: '$signature'."
    $signatureRecord = $null
    $signatureReferenceKey = $signature
    if (Test-SignaturePathLike -Value $signature) {
        $signaturePath = Resolve-CustodyPath -Value $signature -Root $artifactRootPath -Label "live evidence signature '$name'"
        $signatureReferenceKey = $signaturePath
        [void]$seenPaths.Add($signaturePath)
        $signatureRecord = Get-ArtifactRecord -Path $signaturePath
        $signaturePathRecords.Add([pscustomobject]@{
            name = $name
            artifact = $signatureRecord
        })
    }
    Assert-True ($liveEvidenceSignatureReferences.Add($signatureReferenceKey)) "duplicate live evidence signature reference '$signatureReferenceKey' used by '$name'."

    $liveEvidenceRecords.Add([pscustomobject]@{
        name = $name
        id = $evidenceId
        artifact = $hash
        signature = if ($null -eq $signatureRecord) { $signature } else { $signatureRecord }
        semantic_evidence_artifacts = @($semanticEvidenceRecordsForLiveReport)
        signed_by = [string]$evidence.signedBy
        accepted_at_utc = [string]$evidence.acceptedAtUtc
    })
}

foreach ($artifact in $expectedRetainedProductionDossierArtifacts) {
    $artifactName = [string]$artifact
    if (Test-RetainedDossierArtifactSecretBundleName -Value $artifactName) {
        $forbiddenSecretBundleRetainedArtifactNames.Add($artifactName)
    }
    Assert-True (-not (Test-RetainedDossierArtifactSecretBundleName -Value $artifactName)) "retained production dossier artifact name implies PFX, PKCS#12, private-key, client-bundle, password-bundle, secret-bundle, raw-key/seed/secret, or exported-key material: '$artifactName'."
    Assert-True ($retainedArtifactNames.Add($artifactName)) "duplicate retained production dossier artifact name '$artifact'."
    $path = Resolve-CustodyPath -Value $artifactName -Root $artifactRootPath -Label "retained production dossier artifact '$artifact'"
    Assert-True ($retainedArtifactPaths.Add($path)) "duplicate retained production dossier artifact path '$path'."
    [void]$seenPaths.Add($path)
    $hash = Get-ArtifactRecord -Path $path
    $retainedArtifactRecords.Add([pscustomobject]@{
        name = $artifactName
        artifact = $hash
    })
}

$custody = [pscustomobject]@{
    kind = 'secure-transmission.production-dossier-artifact-custody.verified.v1'
    verified_at_utc = (Get-Date).ToUniversalTime().ToString('o')
    dossier = Get-ArtifactRecord -Path $dossierFile
    artifact_root = $artifactRootPath
    static_guard_evidence_count = $staticGuardRecords.Count
    live_acceptance_evidence_count = $liveEvidenceRecords.Count
    retained_dossier_artifact_count = $retainedArtifactRecords.Count
    signature_artifact_count = $signaturePathRecords.Count
    semantic_evidence_artifact_count = $semanticEvidenceArtifactRecords.Count
    unique_artifact_path_count = $seenPaths.Count
    unique_static_guard_artifact_path_count = $staticGuardArtifactPaths.Count
    unique_live_evidence_id_count = $liveEvidenceIds.Count
    unique_live_evidence_artifact_path_count = $liveEvidenceArtifactPaths.Count
    unique_live_evidence_signature_reference_count = $liveEvidenceSignatureReferences.Count
    unique_semantic_evidence_artifact_path_count = $semanticEvidenceArtifactPaths.Count
    unique_retained_dossier_artifact_name_count = $retainedArtifactNames.Count
    unique_retained_dossier_artifact_path_count = $retainedArtifactPaths.Count
    forbidden_secret_bundle_live_evidence_artifact_name_count = $forbiddenSecretBundleLiveEvidenceArtifactNames.Count
    forbidden_secret_bundle_live_evidence_signature_reference_count = $forbiddenSecretBundleLiveEvidenceSignatureReferences.Count
    forbidden_secret_bundle_retained_dossier_artifact_name_count = $forbiddenSecretBundleRetainedArtifactNames.Count
    forbidden_static_or_demo_live_evidence_artifact_count = $forbiddenStaticOrDemoLiveEvidenceArtifacts.Count
    forbidden_static_or_demo_live_evidence_signature_reference_count = $forbiddenStaticOrDemoLiveEvidenceSignatureReferences.Count
    forbidden_secret_bundle_semantic_evidence_artifact_name_count = $forbiddenSecretBundleSemanticEvidenceArtifactNames.Count
    forbidden_static_or_demo_semantic_evidence_artifact_count = $forbiddenStaticOrDemoSemanticEvidenceArtifacts.Count
    static_guard_evidence = @($staticGuardRecords)
    live_acceptance_evidence = @($liveEvidenceRecords)
    semantic_evidence_artifacts = @($semanticEvidenceArtifactRecords)
    retained_dossier_artifacts = @($retainedArtifactRecords)
    result = 'pass'
    proof_boundary = 'Local production dossier artifact custody verification. It proves a completed production dossier has no placeholders, references only local files inside the approved artifact root, every referenced static/live/retained artifact exists, every live evidence artifact is a JSON report with non-empty evidenceArtifacts and evidenceArtifactSha256 maps, semantic evidenceArtifacts references are local, present, SHA-256-bound, unique, non-self-referential, and not static/demo/proof-pack/test or secret-bundle material, static guard paths are unique, retained artifact names/paths are unique, live report IDs/artifacts/signature references are unique, live/retained artifact and signature-reference names do not imply secret bundles, live evidence artifact and signature-reference names do not look like static guard, demo, proof-pack, commissioning, example, or test-evidence files, and every live evidence artifact SHA-256 matches the signed dossier record. It does not prove the live tests were honestly executed; owner signatures and independent site acceptance remain required.'
}

if ($OutputPath) {
    $parent = Split-Path -Parent $OutputPath
    if ($parent) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    $custody | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
}

$custody | ConvertTo-Json -Depth 20 -Compress
