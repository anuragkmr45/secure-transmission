[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$DossierPath,
    [Parameter(Mandatory)]
    [string]$SignerPolicyPath,
    [Parameter(Mandatory)]
    [string]$SignatureReportPolicyPath,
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

function Get-StringArray {
    param(
        [AllowNull()]
        [object]$Value
    )

    if ($null -eq $Value) {
        return @()
    }
    return @($Value | ForEach-Object { [string]$_ })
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

function Get-FileRecord {
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    $resolved = (Resolve-Path -LiteralPath $Path).Path
    return Get-ArtifactRecord -Path $resolved
}

function Assert-LiveEvidenceReportHasSemanticArtifacts {
    param(
        [Parameter(Mandatory)]
        [string]$Name,
        [Parameter(Mandatory)]
        [string]$ArtifactName,
        [Parameter(Mandatory)]
        [string]$ArtifactFullPath,
        [Parameter(Mandatory)]
        [string]$ArtifactRoot
    )

    Assert-True ($ArtifactName.ToLowerInvariant().EndsWith('.json')) "live evidence artifact '$Name' must be a JSON report retaining evidenceArtifacts."
    $liveReport = Read-JsonFile -Path $ArtifactFullPath
    $evidenceArtifacts = Get-PropertyValue -Object $liveReport -Name 'evidenceArtifacts'
    Assert-True ($null -ne $evidenceArtifacts) "live evidence artifact '$Name' must retain evidenceArtifacts."
    Assert-True ($evidenceArtifacts -is [pscustomobject]) "live evidence artifact '$Name' evidenceArtifacts must be an object."
    $evidenceArtifactProperties = @($evidenceArtifacts.PSObject.Properties)
    Assert-True ($evidenceArtifactProperties.Count -gt 0) "live evidence artifact '$Name' evidenceArtifacts must retain at least one semantic artifact."
    $evidenceArtifactSha256 = Get-PropertyValue -Object $liveReport -Name 'evidenceArtifactSha256'
    Assert-True ($null -ne $evidenceArtifactSha256) "live evidence artifact '$Name' must retain evidenceArtifactSha256."
    Assert-True ($evidenceArtifactSha256 -is [pscustomobject]) "live evidence artifact '$Name' evidenceArtifactSha256 must be an object."
    $evidenceArtifactNames = @($evidenceArtifactProperties | ForEach-Object { [string]$_.Name })
    $evidenceArtifactSha256Names = @($evidenceArtifactSha256.PSObject.Properties | ForEach-Object { [string]$_.Name })
    foreach ($semanticHashName in $evidenceArtifactSha256Names) {
        Assert-True ($evidenceArtifactNames -contains $semanticHashName) "live evidence artifact '$Name' evidenceArtifactSha256 contains unknown semantic artifact '$semanticHashName'."
    }
    foreach ($semanticArtifactName in $evidenceArtifactNames) {
        Assert-True ($evidenceArtifactSha256Names -contains $semanticArtifactName) "live evidence artifact '$Name' evidenceArtifactSha256 is missing semantic artifact '$semanticArtifactName'."
    }
    Assert-True ($evidenceArtifactSha256Names.Count -eq $evidenceArtifactNames.Count) "live evidence artifact '$Name' evidenceArtifactSha256 keys must exactly match evidenceArtifacts keys."
    $liveReportFullPath = [IO.Path]::GetFullPath($ArtifactFullPath)
    foreach ($property in $evidenceArtifactProperties) {
        $semanticArtifactName = [string]$property.Value
        Assert-True (-not [string]::IsNullOrWhiteSpace($semanticArtifactName)) "live evidence artifact '$Name' evidenceArtifacts.$($property.Name) is empty."
        Assert-NotSecretBundleArtifactName -Value $semanticArtifactName -Label "live evidence artifact '$Name' semantic evidence artifact '$($property.Name)'"
        Assert-NotStaticOrDemoLiveArtifactName -Value $semanticArtifactName -Label "live evidence artifact '$Name' semantic evidence artifact '$($property.Name)'"
        $expectedSemanticSha256 = [string](Get-PropertyValue -Object $evidenceArtifactSha256 -Name $property.Name)
        Assert-True ($expectedSemanticSha256 -match '^[a-fA-F0-9]{64}$') "live evidence artifact '$Name' evidenceArtifactSha256.$($property.Name) is missing or malformed."
        $semanticPath = Resolve-CustodyPath -Value $semanticArtifactName -Root $ArtifactRoot -Label "live evidence artifact '$Name' semantic evidence artifact '$($property.Name)'"
        Assert-True (-not ([IO.Path]::GetFullPath($semanticPath).Equals($liveReportFullPath, [StringComparison]::OrdinalIgnoreCase))) "live evidence artifact '$Name' semantic evidence artifact '$($property.Name)' must not point back to the live report itself."
        $semanticHash = Get-ArtifactRecord -Path $semanticPath
        Assert-True ([string]$semanticHash.sha256 -eq $expectedSemanticSha256.ToLowerInvariant()) "live evidence artifact '$Name' semantic evidence artifact '$($property.Name)' sha256 does not match evidenceArtifactSha256."
    }
}

function Test-SignatureReportArtifactSecretBundleName {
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

    Assert-True (-not (Test-SignatureReportArtifactSecretBundleName -Value $Value)) "$Label implies PFX, PKCS#12, private-key, client-bundle, password-bundle, secret-bundle, raw-key/seed/secret, or exported-key material: $Value"
}

function Test-SignatureReportArtifactLooksStaticOrDemo {
    param(
        [Parameter(Mandatory)]
        [string]$Value
    )

    $normalized = $Value.Replace('\', '/')
    return $normalized -match '(?:^|/|["''\s])(?:static|test-evidence|demo-evidence-manifest|local-proof-pack|commissioning|examples?)(?:/|$|["''\s])' `
        -or $normalized -match '(?:^|/)(?:run-|verify-|write-).*(?:guard|gate|manifest|proof-pack|verifier)' `
        -or $normalized -match '(?:guard|gate|proof-pack|demo-acceptance|demo-evidence-manifest|summary-verification|commissioning)\.json$'
}

function Assert-NotStaticOrDemoLiveArtifactName {
    param(
        [Parameter(Mandatory)]
        [string]$Value,
        [Parameter(Mandatory)]
        [string]$Label
    )

    Assert-True (-not (Test-SignatureReportArtifactLooksStaticOrDemo -Value $Value)) "$Label appears to reference static guard, demo, proof-pack, commissioning, example, or test-evidence material instead of retained live target evidence: $Value"
}

function Assert-NotStaticOrDemoVerifierInput {
    param(
        [Parameter(Mandatory)]
        [string]$Value,
        [Parameter(Mandatory)]
        [string]$Label
    )

    Assert-True (-not (Test-SignatureReportArtifactLooksStaticOrDemo -Value $Value)) "$Label appears to reference static guard, demo, proof-pack, commissioning, example, or test-evidence material instead of retained production verifier input: $Value"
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

$dossierFile = (Resolve-Path -LiteralPath $DossierPath).Path
$signerPolicyFile = (Resolve-Path -LiteralPath $SignerPolicyPath).Path
$signaturePolicyFile = (Resolve-Path -LiteralPath $SignatureReportPolicyPath).Path
$artifactRootPath = (Resolve-Path -LiteralPath $ArtifactRoot).Path
$dossier = Read-JsonFile -Path $dossierFile
$signerPolicy = Read-JsonFile -Path $signerPolicyFile
$signaturePolicy = Read-JsonFile -Path $signaturePolicyFile

Assert-True ([string]$dossier.kind -eq 'secure-transmission.production-acceptance-dossier.v1') 'Production dossier kind mismatch.'
Assert-True ([string]$signerPolicy.kind -eq 'secure-transmission.production-dossier-signer-policy.v1') 'Signer policy kind mismatch.'
Assert-True ([string]$signaturePolicy.kind -eq 'secure-transmission.production-dossier-signature-report-policy.v1') 'Signature report policy kind mismatch.'
Assert-True (-not (Test-Placeholder -Value $dossier)) 'Production dossier still contains CHANGE_ME or PENDING_ACCEPTANCE placeholders.'
Assert-True (-not (Test-Placeholder -Value $signerPolicy)) 'Signer policy still contains CHANGE_ME or PENDING_ACCEPTANCE placeholders.'
Assert-True (-not (Test-Placeholder -Value $signaturePolicy)) 'Signature report policy still contains CHANGE_ME or PENDING_ACCEPTANCE placeholders.'
Assert-True ([string]$dossier.site.siteId -eq [string]$signerPolicy.siteId) 'Signer policy siteId does not match production dossier siteId.'
Assert-True ([string]$dossier.site.siteId -eq [string]$signaturePolicy.siteId) 'Signature report policy siteId does not match production dossier siteId.'
Assert-True ([string]$dossier.site.deploymentStage -eq 'production') 'Production dossier deploymentStage must be production.'
Assert-ExactPropertyNames -Object $dossier.liveAcceptanceEvidenceRequired -ExpectedNames $expectedLiveAcceptanceEvidence -Label 'live acceptance evidence'

$maximumSignatureReportAgeDays = [int]$signaturePolicy.maximumSignatureReportAgeDays
Assert-True ($maximumSignatureReportAgeDays -ge 1 -and $maximumSignatureReportAgeDays -le 366) 'maximumSignatureReportAgeDays must be between 1 and 366.'
$now = (Get-Date).ToUniversalTime()
$maximumFutureSkew = [TimeSpan]::FromMinutes(5)
$maximumAge = [TimeSpan]::FromDays($maximumSignatureReportAgeDays)

$acceptedTools = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($tool in @(Get-StringArray -Value $signaturePolicy.acceptedVerificationTools)) {
    Assert-True (-not [string]::IsNullOrWhiteSpace($tool)) 'acceptedVerificationTools contains an empty value.'
    Assert-True ($acceptedTools.Add($tool)) "acceptedVerificationTools contains duplicate tool '$tool'."
}
Assert-True ($acceptedTools.Count -gt 0) 'acceptedVerificationTools must not be empty.'

$approvedPrincipals = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($role in $signerPolicy.ownerPrincipalsByRole.PSObject.Properties) {
    foreach ($principal in @(Get-StringArray -Value $role.Value)) {
        Assert-True (-not [string]::IsNullOrWhiteSpace($principal)) "role '$($role.Name)' contains an empty principal."
        [void]$approvedPrincipals.Add($principal)
    }
}

$acceptedKeyIdsByPrincipal = @{}
$keyIdPrincipals = @{}
foreach ($principalProperty in $signaturePolicy.acceptedSignerKeyIds.PSObject.Properties) {
    $principal = [string]$principalProperty.Name
    Assert-True ($approvedPrincipals.Contains($principal)) "signature report policy maps unknown signer principal '$principal'."
    $keyIds = @(Get-StringArray -Value $principalProperty.Value)
    Assert-True (@($keyIds).Count -gt 0) "signature report policy has no accepted key IDs for signer '$principal'."
    $keySet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($keyIdCandidate in $keyIds) {
        Assert-True (-not [string]::IsNullOrWhiteSpace($keyIdCandidate)) "signature report policy signer '$principal' contains an empty key ID."
        Assert-True ($keySet.Add($keyIdCandidate)) "signature report policy signer '$principal' contains duplicate key ID '$keyIdCandidate'."
        $keyIdKey = $keyIdCandidate.ToLowerInvariant()
        Assert-True (-not $keyIdPrincipals.ContainsKey($keyIdKey)) "signer key ID '$keyIdCandidate' is assigned to multiple principals: $($keyIdPrincipals[$keyIdKey]) and $principal."
        $keyIdPrincipals[$keyIdKey] = $principal
    }
    $acceptedKeyIdsByPrincipal[$principal] = $keySet
}

$verifiedReports = [System.Collections.Generic.List[object]]::new()
$signatureArtifacts = [System.Collections.Generic.List[object]]::new()
$liveEvidenceIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$liveEvidenceArtifactPaths = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$signatureReportPaths = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$detachedSignatureArtifactPaths = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$forbiddenSecretBundleLiveEvidenceArtifactNames = [System.Collections.Generic.List[string]]::new()
$forbiddenSecretBundleSignatureReportReferences = [System.Collections.Generic.List[string]]::new()
$forbiddenSecretBundleReportedArtifactNames = [System.Collections.Generic.List[string]]::new()
$forbiddenSecretBundleDetachedSignatureArtifactNames = [System.Collections.Generic.List[string]]::new()
$forbiddenStaticOrDemoLiveEvidenceArtifactNames = [System.Collections.Generic.List[string]]::new()
$forbiddenStaticOrDemoSignatureReportReferences = [System.Collections.Generic.List[string]]::new()
$forbiddenStaticOrDemoReportedArtifactNames = [System.Collections.Generic.List[string]]::new()
$forbiddenStaticOrDemoDetachedSignatureArtifactNames = [System.Collections.Generic.List[string]]::new()
$forbiddenSecretBundleVerifierInputs = [System.Collections.Generic.List[string]]::new()
$forbiddenStaticOrDemoVerifierInputs = [System.Collections.Generic.List[string]]::new()

foreach ($name in $expectedLiveAcceptanceEvidence) {
    $evidence = Get-PropertyValue -Object $dossier.liveAcceptanceEvidenceRequired -Name $name
    Assert-True ([string]$evidence.result -eq 'pass') "live evidence '$name' did not pass."
    $evidenceId = [string]$evidence.id
    Assert-True (-not [string]::IsNullOrWhiteSpace($evidenceId)) "live evidence '$name' has no evidence id."
    Assert-True ($liveEvidenceIds.Add($evidenceId)) "live evidence id '$evidenceId' is reused across multiple live evidence records."
    Assert-True ([string]$evidence.sha256 -match '^[a-fA-F0-9]{64}$') "live evidence '$name' has malformed sha256."
    $signedBy = [string]$evidence.signedBy
    Assert-True ($approvedPrincipals.Contains($signedBy)) "live evidence '$name' signer '$signedBy' is not present in the signer policy principals."

    $evidenceArtifactName = [string]$evidence.artifact
    if (Test-SignatureReportArtifactSecretBundleName -Value $evidenceArtifactName) {
        $forbiddenSecretBundleLiveEvidenceArtifactNames.Add($evidenceArtifactName)
    }
    if (Test-SignatureReportArtifactLooksStaticOrDemo -Value $evidenceArtifactName) {
        $forbiddenStaticOrDemoLiveEvidenceArtifactNames.Add($evidenceArtifactName)
    }
    Assert-NotSecretBundleArtifactName -Value $evidenceArtifactName -Label "live evidence artifact '$name'"
    Assert-NotStaticOrDemoLiveArtifactName -Value $evidenceArtifactName -Label "live evidence artifact '$name'"
    $artifactPath = Resolve-CustodyPath -Value $evidenceArtifactName -Root $artifactRootPath -Label "live evidence artifact '$name'"
    Assert-True ($liveEvidenceArtifactPaths.Add($artifactPath)) "live evidence artifact path is reused across multiple live evidence records: $evidenceArtifactName"
    $artifactRecord = Get-ArtifactRecord -Path $artifactPath
    Assert-True ([string]$artifactRecord.sha256 -eq ([string]$evidence.sha256).ToLowerInvariant()) "live evidence '$name' sha256 does not match artifact."
    Assert-LiveEvidenceReportHasSemanticArtifacts -Name $name -ArtifactName $evidenceArtifactName -ArtifactFullPath $artifactPath -ArtifactRoot $artifactRootPath

    $reportReferenceName = [string]$evidence.signature
    if (Test-SignatureReportArtifactSecretBundleName -Value $reportReferenceName) {
        $forbiddenSecretBundleSignatureReportReferences.Add($reportReferenceName)
    }
    if (Test-SignatureReportArtifactLooksStaticOrDemo -Value $reportReferenceName) {
        $forbiddenStaticOrDemoSignatureReportReferences.Add($reportReferenceName)
    }
    Assert-NotSecretBundleArtifactName -Value $reportReferenceName -Label "signature verification report '$name'"
    Assert-NotStaticOrDemoLiveArtifactName -Value $reportReferenceName -Label "signature verification report '$name'"
    $reportPath = Resolve-CustodyPath -Value $reportReferenceName -Root $artifactRootPath -Label "signature verification report '$name'"
    Assert-True ($signatureReportPaths.Add($reportPath)) "signature verification report path is reused across multiple live evidence records: $reportReferenceName"
    $reportRecord = Get-ArtifactRecord -Path $reportPath
    $report = Read-JsonFile -Path $reportPath
    Assert-True ([string]$report.kind -eq 'secure-transmission.signature-verification-report.v1') "signature verification report '$name' kind mismatch."
    Assert-True ([string]$report.result -eq 'pass') "signature verification report '$name' did not pass."
    Assert-True ([string]$report.siteId -eq [string]$dossier.site.siteId) "signature verification report '$name' siteId mismatch."
    Assert-True ([string]$report.evidenceName -eq $name) "signature verification report '$name' evidenceName mismatch."
    Assert-True ([string]$report.evidenceId -eq $evidenceId) "signature verification report '$name' evidenceId mismatch."
    $reportedArtifactName = [string]$report.artifact
    if (Test-SignatureReportArtifactSecretBundleName -Value $reportedArtifactName) {
        $forbiddenSecretBundleReportedArtifactNames.Add($reportedArtifactName)
    }
    if (Test-SignatureReportArtifactLooksStaticOrDemo -Value $reportedArtifactName) {
        $forbiddenStaticOrDemoReportedArtifactNames.Add($reportedArtifactName)
    }
    Assert-NotSecretBundleArtifactName -Value $reportedArtifactName -Label "signature report artifact '$name'"
    Assert-NotStaticOrDemoLiveArtifactName -Value $reportedArtifactName -Label "signature report artifact '$name'"
    Assert-True ([string]$report.artifactSha256 -eq [string]$artifactRecord.sha256) "signature verification report '$name' artifactSha256 mismatch."
    Assert-True ([string]$report.signedBy -eq $signedBy) "signature verification report '$name' signer mismatch."

    $tool = [string]$report.verificationTool
    Assert-True ($acceptedTools.Contains($tool)) "signature verification report '$name' used unaccepted verification tool '$tool'."

    $keyId = [string]$report.keyId
    Assert-True (-not [string]::IsNullOrWhiteSpace($keyId)) "signature verification report '$name' has no keyId."
    Assert-True ($acceptedKeyIdsByPrincipal.ContainsKey($signedBy)) "signature report policy has no accepted key IDs for signer '$signedBy'."
    Assert-True ($acceptedKeyIdsByPrincipal[$signedBy].Contains($keyId)) "signature verification report '$name' used unaccepted keyId '$keyId' for signer '$signedBy'."

    $reportedArtifactPath = Resolve-CustodyPath -Value $reportedArtifactName -Root $artifactRootPath -Label "signature report artifact '$name'"
    Assert-True ($reportedArtifactPath -eq $artifactPath) "signature verification report '$name' artifact path does not match dossier artifact."

    $detachedSignatureArtifactName = [string]$report.signatureArtifact
    if (Test-SignatureReportArtifactSecretBundleName -Value $detachedSignatureArtifactName) {
        $forbiddenSecretBundleDetachedSignatureArtifactNames.Add($detachedSignatureArtifactName)
    }
    if (Test-SignatureReportArtifactLooksStaticOrDemo -Value $detachedSignatureArtifactName) {
        $forbiddenStaticOrDemoDetachedSignatureArtifactNames.Add($detachedSignatureArtifactName)
    }
    Assert-NotSecretBundleArtifactName -Value $detachedSignatureArtifactName -Label "detached signature artifact '$name'"
    Assert-NotStaticOrDemoLiveArtifactName -Value $detachedSignatureArtifactName -Label "detached signature artifact '$name'"
    $signaturePath = Resolve-CustodyPath -Value $detachedSignatureArtifactName -Root $artifactRootPath -Label "detached signature artifact '$name'"
    Assert-True ($detachedSignatureArtifactPaths.Add($signaturePath)) "detached signature artifact path is reused across multiple live evidence records: $detachedSignatureArtifactName"
    $signatureRecord = Get-ArtifactRecord -Path $signaturePath
    Assert-True ([string]$report.signatureSha256 -eq [string]$signatureRecord.sha256) "signature verification report '$name' signatureSha256 mismatch."

    Assert-True ($null -ne $report.verifier) "signature verification report '$name' has no retained verifier command record."
    $verifierExecutable = [string](Get-PropertyValue -Object $report.verifier -Name 'executable')
    Assert-True (-not [string]::IsNullOrWhiteSpace($verifierExecutable)) "signature verification report '$name' has no verifier executable."
    if (Test-SignatureReportArtifactSecretBundleName -Value $verifierExecutable) {
        $forbiddenSecretBundleVerifierInputs.Add("verifierExecutable:$name")
    }
    if (Test-SignatureReportArtifactLooksStaticOrDemo -Value $verifierExecutable) {
        $forbiddenStaticOrDemoVerifierInputs.Add("verifierExecutable:$name")
    }
    Assert-NotSecretBundleArtifactName -Value $verifierExecutable -Label "signature report verifier executable '$name'"
    Assert-NotStaticOrDemoVerifierInput -Value $verifierExecutable -Label "signature report verifier executable '$name'"
    foreach ($verifierArgument in @(Get-StringArray -Value (Get-PropertyValue -Object $report.verifier -Name 'arguments'))) {
        Assert-True (-not [string]::IsNullOrWhiteSpace($verifierArgument)) "signature verification report '$name' retained an empty verifier argument."
        if (Test-SignatureReportArtifactSecretBundleName -Value $verifierArgument) {
            $forbiddenSecretBundleVerifierInputs.Add("verifierArgument:$name")
        }
        if (Test-SignatureReportArtifactLooksStaticOrDemo -Value $verifierArgument) {
            $forbiddenStaticOrDemoVerifierInputs.Add("verifierArgument:$name")
        }
        Assert-NotSecretBundleArtifactName -Value $verifierArgument -Label "signature report verifier argument '$name'"
        Assert-NotStaticOrDemoVerifierInput -Value $verifierArgument -Label "signature report verifier argument '$name'"
    }

    $verifiedAt = [DateTimeOffset]::Parse([string]$report.verifiedAtUtc).UtcDateTime
    Assert-True ($verifiedAt -le $now.Add($maximumFutureSkew)) "signature verification report '$name' verifiedAtUtc is in the future."
    Assert-True (($now - $verifiedAt) -le $maximumAge) "signature verification report '$name' is older than maximumSignatureReportAgeDays."

    $signatureArtifacts.Add([pscustomobject]@{
        name = $name
        artifact = $signatureRecord
    })
    $verifiedReports.Add([pscustomobject]@{
        name = $name
        report = $reportRecord
        evidence_artifact = $artifactRecord
        signature_artifact = $signatureRecord
        signed_by = $signedBy
        key_id = $keyId
        verification_tool = $tool
        verified_at_utc = $verifiedAt.ToString('o')
    })
}

$result = [pscustomobject]@{
    kind = 'secure-transmission.production-dossier-signature-reports.verified.v1'
    verified_at_utc = $now.ToString('o')
    dossier = Get-FileRecord -Path $dossierFile
    signer_policy = Get-FileRecord -Path $signerPolicyFile
    signature_report_policy = Get-FileRecord -Path $signaturePolicyFile
    artifact_root = $artifactRootPath
    site_id = [string]$dossier.site.siteId
    maximum_signature_report_age_days = $maximumSignatureReportAgeDays
    accepted_verification_tools = @($acceptedTools)
    accepted_signer_key_id_count = $keyIdPrincipals.Count
    live_acceptance_evidence_count = $verifiedReports.Count
    signature_report_count = $verifiedReports.Count
    signature_artifact_count = $signatureArtifacts.Count
    unique_live_evidence_id_count = $liveEvidenceIds.Count
    unique_live_evidence_artifact_path_count = $liveEvidenceArtifactPaths.Count
    unique_signature_report_path_count = $signatureReportPaths.Count
    unique_detached_signature_artifact_path_count = $detachedSignatureArtifactPaths.Count
    forbidden_secret_bundle_live_evidence_artifact_name_count = $forbiddenSecretBundleLiveEvidenceArtifactNames.Count
    forbidden_secret_bundle_signature_report_reference_count = $forbiddenSecretBundleSignatureReportReferences.Count
    forbidden_secret_bundle_reported_artifact_name_count = $forbiddenSecretBundleReportedArtifactNames.Count
    forbidden_secret_bundle_detached_signature_artifact_name_count = $forbiddenSecretBundleDetachedSignatureArtifactNames.Count
    forbidden_static_or_demo_live_evidence_artifact_name_count = $forbiddenStaticOrDemoLiveEvidenceArtifactNames.Count
    forbidden_static_or_demo_signature_report_reference_count = $forbiddenStaticOrDemoSignatureReportReferences.Count
    forbidden_static_or_demo_reported_artifact_name_count = $forbiddenStaticOrDemoReportedArtifactNames.Count
    forbidden_static_or_demo_detached_signature_artifact_name_count = $forbiddenStaticOrDemoDetachedSignatureArtifactNames.Count
    forbidden_secret_bundle_verifier_input_count = $forbiddenSecretBundleVerifierInputs.Count
    forbidden_static_or_demo_verifier_input_count = $forbiddenStaticOrDemoVerifierInputs.Count
    verified_signature_reports = @($verifiedReports)
    result = 'pass'
    proof_boundary = 'Local production dossier signature-report verification. It proves every completed live acceptance evidence record has a unique evidence ID, JSON live artifact path with non-empty evidenceArtifacts and evidenceArtifactSha256 maps, signature-report path, and detached-signature artifact path; points to a retained signature verification report; that report was produced by an accepted verifier tool, names an accepted signer key ID for the approved signer principal, is recent, does not name secret-bundle-like evidence/report/signature/verifier inputs, does not use live evidence, signature-report reference, reported artifact, detached-signature artifact, verifier-executable, or verifier-argument values that look like static guard, demo, proof-pack, commissioning, example, or test-evidence files, and hash-binds the evidence artifact, semantic evidence artifacts, and detached signature artifact. It does not itself execute or replace the cryptographic verifier such as cosign, minisign, GPG, OpenSSL CMS, or an HSM-backed site verifier.'
}

if ($OutputPath) {
    $parent = Split-Path -Parent $OutputPath
    if ($parent) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    $result | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
}

$result | ConvertTo-Json -Depth 20 -Compress
