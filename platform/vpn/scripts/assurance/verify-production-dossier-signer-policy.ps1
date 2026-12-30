[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$DossierPath,
    [Parameter(Mandatory)]
    [string]$SignerPolicyPath,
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

function Test-SignerPolicyEvidenceSecretBundleName {
    param(
        [Parameter(Mandatory)]
        [string]$Value
    )

    return $Value -match '(?<!no[-_])(?<![a-z0-9])(?:pfx|pkcs12|private[-_]?key|client[-_]?bundle|bundle[-_]?password|password[-_]?bundle|secret[-_]?(?:material|bundle)|raw[-_]?(?:key|seed|secret)|exported[-_]?key)(?![a-z0-9])'
}

function Assert-NotSecretBundleEvidenceName {
    param(
        [Parameter(Mandatory)]
        [string]$Value,
        [Parameter(Mandatory)]
        [string]$Label
    )

    Assert-True (-not (Test-SignerPolicyEvidenceSecretBundleName -Value $Value)) "$Label implies PFX, PKCS#12, private-key, client-bundle, password-bundle, secret-bundle, raw-key/seed/secret, or exported-key material: $Value"
}

function Test-SignerPolicyEvidenceLooksStaticOrDemo {
    param(
        [Parameter(Mandatory)]
        [string]$Value
    )

    $normalized = $Value.Replace('\', '/')
    return $normalized -match '(?:^|/)(?:static|test-evidence|demo-evidence-manifest|local-proof-pack|commissioning|examples?)(?:/|$)' `
        -or $normalized -match '(?:^|/)(?:run-|verify-|write-).*(?:guard|gate|manifest|proof-pack|verifier)' `
        -or $normalized -match '(?:guard|gate|proof-pack|demo-acceptance|demo-evidence-manifest|summary-verification|commissioning)\.json$'
}

function Assert-NotStaticOrDemoLiveEvidenceName {
    param(
        [Parameter(Mandatory)]
        [string]$Value,
        [Parameter(Mandatory)]
        [string]$Label
    )

    Assert-True (-not (Test-SignerPolicyEvidenceLooksStaticOrDemo -Value $Value)) "$Label appears to reference static guard, demo, proof-pack, commissioning, example, or test-evidence material instead of retained live target evidence: $Value"
}

function Assert-LiveEvidenceArtifactNameIsJsonReport {
    param(
        [Parameter(Mandatory)]
        [string]$Name,
        [Parameter(Mandatory)]
        [string]$Value
    )

    Assert-True ($Value.ToLowerInvariant().EndsWith('.json')) "live evidence artifact '$Name' must be a JSON report retaining evidenceArtifacts."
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

function Read-JsonFile {
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    return Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json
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

$dossier = Read-JsonFile -Path $DossierPath
$policy = Read-JsonFile -Path $SignerPolicyPath

Assert-True ([string]$dossier.kind -eq 'secure-transmission.production-acceptance-dossier.v1') 'Production dossier kind mismatch.'
Assert-True ([string]$policy.kind -eq 'secure-transmission.production-dossier-signer-policy.v1') 'Signer policy kind mismatch.'
Assert-True (-not (Test-Placeholder -Value $dossier)) 'Production dossier still contains CHANGE_ME or PENDING_ACCEPTANCE placeholders.'
Assert-True (-not (Test-Placeholder -Value $policy)) 'Signer policy still contains CHANGE_ME or PENDING_ACCEPTANCE placeholders.'
Assert-True ([string]$dossier.site.siteId -eq [string]$policy.siteId) 'Signer policy siteId does not match production dossier siteId.'
Assert-True ([string]$dossier.site.deploymentStage -eq 'production') 'Production dossier deploymentStage must be production.'
Assert-ExactPropertyNames -Object $dossier.liveAcceptanceEvidenceRequired -ExpectedNames $expectedLiveAcceptanceEvidence -Label 'live acceptance evidence'
Assert-ExactPropertyNames -Object $policy.liveEvidenceSignerRoles -ExpectedNames $expectedLiveAcceptanceEvidence -Label 'signer policy live evidence mapping'

$maximumEvidenceAgeDays = [int]$policy.maximumEvidenceAgeDays
Assert-True ($maximumEvidenceAgeDays -ge 1 -and $maximumEvidenceAgeDays -le 366) 'maximumEvidenceAgeDays must be between 1 and 366.'
$now = (Get-Date).ToUniversalTime()
$maximumFutureSkew = [TimeSpan]::FromMinutes(5)
$maximumAge = [TimeSpan]::FromDays($maximumEvidenceAgeDays)

$knownRoles = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$rolePrincipals = @{}
$principalRoles = @{}
foreach ($role in $policy.ownerPrincipalsByRole.PSObject.Properties) {
    [void]$knownRoles.Add($role.Name)
    $principals = @(Get-StringArray -Value $role.Value)
    Assert-True (@($principals).Count -gt 0) "role '$($role.Name)' has no approved principals."
    $principalSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($principal in $principals) {
        Assert-True (-not [string]::IsNullOrWhiteSpace($principal)) "role '$($role.Name)' contains an empty principal."
        Assert-True ($principalSet.Add($principal)) "role '$($role.Name)' contains duplicate principal '$principal'."
        $principalKey = $principal.ToLowerInvariant()
        Assert-True (-not $principalRoles.ContainsKey($principalKey)) "principal '$principal' is assigned to multiple owner roles: $($principalRoles[$principalKey]) and $($role.Name)."
        $principalRoles[$principalKey] = $role.Name
    }
    $rolePrincipals[$role.Name] = $principalSet
}

$requiredApprovalRoles = @{
    customerOwnerSigned = 'customerOwner'
    securityOwnerSigned = 'securityOwner'
    networkOwnerSigned = 'networkOwner'
    platformOwnerSigned = 'platformOwner'
    identityPkiOwnerSigned = 'identityPkiOwner'
    windowsClientOwnerSigned = 'windowsClientOwner'
    operationsOwnerSigned = 'operationsOwner'
    rollbackOwnerSigned = 'rollbackOwner'
}
foreach ($approval in $requiredApprovalRoles.GetEnumerator()) {
    $approvalProperty = $dossier.signedApprovalsRequired.PSObject.Properties[$approval.Key]
    Assert-True ($null -ne $approvalProperty -and $approvalProperty.Value -eq $true) "dossier does not require approval '$($approval.Key)'."
    Assert-True ($knownRoles.Contains($approval.Value)) "signer policy is missing approval role '$($approval.Value)'."
}

$accepted = [System.Collections.Generic.List[object]]::new()
$liveEvidenceIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$liveEvidenceArtifactNames = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$liveEvidenceSignatureReferences = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$duplicateLiveEvidenceIds = [System.Collections.Generic.List[string]]::new()
$duplicateLiveEvidenceArtifactNames = [System.Collections.Generic.List[string]]::new()
$duplicateLiveEvidenceSignatureReferences = [System.Collections.Generic.List[string]]::new()
$forbiddenSecretBundleLiveEvidenceArtifactNames = [System.Collections.Generic.List[string]]::new()
$forbiddenSecretBundleLiveEvidenceSignatureReferences = [System.Collections.Generic.List[string]]::new()
$forbiddenStaticOrDemoLiveEvidenceArtifactNames = [System.Collections.Generic.List[string]]::new()
$forbiddenStaticOrDemoLiveEvidenceSignatureReferences = [System.Collections.Generic.List[string]]::new()
foreach ($name in $expectedLiveAcceptanceEvidence) {
    $evidence = Get-PropertyValue -Object $dossier.liveAcceptanceEvidenceRequired -Name $name
    Assert-True ($null -ne $evidence) "live evidence '$name' is missing from the production dossier."
    $mapping = Get-PropertyValue -Object $policy.liveEvidenceSignerRoles -Name $name
    Assert-True ($null -ne $mapping) "live evidence '$name' has no signer-role mapping."
    $roles = @(Get-StringArray -Value $mapping)
    Assert-True (@($roles).Count -gt 0) "live evidence '$name' has no permitted signer roles."
    foreach ($role in $roles) {
        Assert-True ($knownRoles.Contains($role)) "live evidence '$name' references unknown signer role '$role'."
    }

    $signedBy = [string]$evidence.signedBy
    Assert-True (-not [string]::IsNullOrWhiteSpace($signedBy)) "live evidence '$name' has no signedBy."
    $allowedPrincipals = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($role in $roles) {
        foreach ($principal in $rolePrincipals[$role]) {
            [void]$allowedPrincipals.Add($principal)
        }
    }
    Assert-True ($allowedPrincipals.Contains($signedBy)) "live evidence '$name' was signed by '$signedBy', which is not permitted for roles: $($roles -join ', ')."

    $evidenceId = [string]$evidence.id
    $artifactName = [string]$evidence.artifact
    $signatureReference = [string]$evidence.signature
    Assert-True (-not [string]::IsNullOrWhiteSpace($evidenceId)) "live evidence '$name' has no id."
    Assert-True (-not [string]::IsNullOrWhiteSpace($artifactName)) "live evidence '$name' has no artifact."
    Assert-True (-not [string]::IsNullOrWhiteSpace($signatureReference)) "live evidence '$name' has no signature reference."
    if (-not $liveEvidenceIds.Add($evidenceId)) {
        $duplicateLiveEvidenceIds.Add($evidenceId) | Out-Null
    }
    if (-not $liveEvidenceArtifactNames.Add($artifactName)) {
        $duplicateLiveEvidenceArtifactNames.Add($artifactName) | Out-Null
    }
    if (-not $liveEvidenceSignatureReferences.Add($signatureReference)) {
        $duplicateLiveEvidenceSignatureReferences.Add($signatureReference) | Out-Null
    }
    Assert-True ($duplicateLiveEvidenceIds.Count -eq 0) "duplicate live evidence id: $evidenceId"
    Assert-True ($duplicateLiveEvidenceArtifactNames.Count -eq 0) "duplicate live evidence artifact name: $artifactName"
    Assert-True ($duplicateLiveEvidenceSignatureReferences.Count -eq 0) "duplicate live evidence signature reference: $signatureReference"
    if (Test-SignerPolicyEvidenceSecretBundleName -Value $artifactName) {
        $forbiddenSecretBundleLiveEvidenceArtifactNames.Add($artifactName) | Out-Null
    }
    if (Test-SignerPolicyEvidenceSecretBundleName -Value $signatureReference) {
        $forbiddenSecretBundleLiveEvidenceSignatureReferences.Add($signatureReference) | Out-Null
    }
    if (Test-SignerPolicyEvidenceLooksStaticOrDemo -Value $artifactName) {
        $forbiddenStaticOrDemoLiveEvidenceArtifactNames.Add($artifactName) | Out-Null
    }
    if (Test-SignerPolicyEvidenceLooksStaticOrDemo -Value $signatureReference) {
        $forbiddenStaticOrDemoLiveEvidenceSignatureReferences.Add($signatureReference) | Out-Null
    }
    Assert-NotSecretBundleEvidenceName -Value $artifactName -Label "live evidence artifact '$name'"
    Assert-NotSecretBundleEvidenceName -Value $signatureReference -Label "live evidence signature reference '$name'"
    Assert-NotStaticOrDemoLiveEvidenceName -Value $artifactName -Label "live evidence artifact '$name'"
    Assert-NotStaticOrDemoLiveEvidenceName -Value $signatureReference -Label "live evidence signature reference '$name'"
    Assert-LiveEvidenceArtifactNameIsJsonReport -Name $name -Value $artifactName

    $acceptedAt = [DateTimeOffset]::Parse([string]$evidence.acceptedAtUtc).UtcDateTime
    Assert-True ($acceptedAt -le $now.Add($maximumFutureSkew)) "live evidence '$name' acceptedAtUtc is in the future."
    Assert-True (($now - $acceptedAt) -le $maximumAge) "live evidence '$name' is older than maximumEvidenceAgeDays."
    Assert-True ([string]$evidence.result -eq 'pass') "live evidence '$name' did not pass."
    Assert-True ([string]$evidence.sha256 -match '^[a-fA-F0-9]{64}$') "live evidence '$name' has malformed sha256."

    $accepted.Add([pscustomobject]@{
        name = $name
        id = $evidenceId
        artifact = $artifactName
        signature = $signatureReference
        signed_by = $signedBy
        permitted_roles = $roles
        accepted_at_utc = $acceptedAt.ToString('o')
    })
}

$result = [pscustomobject]@{
    kind = 'secure-transmission.production-dossier-signer-policy.verified.v1'
    verified_at_utc = $now.ToString('o')
    dossier = Get-FileRecord -Path $DossierPath
    signer_policy = Get-FileRecord -Path $SignerPolicyPath
    site_id = [string]$dossier.site.siteId
    maximum_evidence_age_days = $maximumEvidenceAgeDays
    owner_role_count = $knownRoles.Count
    approved_principal_count = $principalRoles.Count
    live_acceptance_evidence_count = $accepted.Count
    unique_live_evidence_ids = ($liveEvidenceIds.Count -eq $accepted.Count)
    unique_live_evidence_artifact_names = ($liveEvidenceArtifactNames.Count -eq $accepted.Count)
    unique_live_evidence_signature_references = ($liveEvidenceSignatureReferences.Count -eq $accepted.Count)
    duplicate_live_evidence_id_count = $duplicateLiveEvidenceIds.Count
    duplicate_live_evidence_artifact_name_count = $duplicateLiveEvidenceArtifactNames.Count
    duplicate_live_evidence_signature_reference_count = $duplicateLiveEvidenceSignatureReferences.Count
    forbidden_secret_bundle_live_evidence_artifact_name_count = $forbiddenSecretBundleLiveEvidenceArtifactNames.Count
    forbidden_secret_bundle_live_evidence_signature_reference_count = $forbiddenSecretBundleLiveEvidenceSignatureReferences.Count
    forbidden_static_or_demo_live_evidence_artifact_name_count = $forbiddenStaticOrDemoLiveEvidenceArtifactNames.Count
    forbidden_static_or_demo_live_evidence_signature_reference_count = $forbiddenStaticOrDemoLiveEvidenceSignatureReferences.Count
    accepted_live_evidence = @($accepted)
    result = 'pass'
    proof_boundary = 'Local production dossier signer-policy verification. It proves every live acceptance evidence record in a completed production dossier has a non-empty unique report id, JSON report artifact name, and signature reference, is mapped to an approved owner role, signedBy is one of the approved principals for that report class, owner principals are unique to one role, the evidence is recent, owner approval roles are present, live evidence artifact/signature reference names do not imply secret-bundle material, and live evidence artifact/signature reference names do not look like static guard, demo, proof-pack, commissioning, example, or test-evidence files. It does not parse live report evidenceArtifacts, cryptographically verify detached signatures, or prove the underlying live tests were honestly executed.'
}

if ($OutputPath) {
    $parent = Split-Path -Parent $OutputPath
    if ($parent) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    $result | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
}

$result | ConvertTo-Json -Depth 20 -Compress
