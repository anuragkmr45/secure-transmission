[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$DossierPath,
    [Parameter(Mandatory)]
    [string]$GenerationManifestPath,
    [Parameter(Mandatory)]
    [string]$ArtifactRoot,
    [string]$WriterPath,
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

    Assert-True ($null -ne $Object) "Signature report set input has no $Label section."
    $actualNames = @($Object.PSObject.Properties | ForEach-Object { $_.Name })
    foreach ($name in $ExpectedNames) {
        Assert-True ($actualNames -contains $name) "Signature report set input is missing $Label '$name'."
    }
    foreach ($name in $actualNames) {
        Assert-True ($ExpectedNames -contains $name) "Signature report set input contains unknown $Label '$name'."
    }
    Assert-True ($actualNames.Count -eq $ExpectedNames.Count) "Signature report set input $Label keys must exactly match the shared production dossier contract."
}

function Resolve-RootedPath {
    param(
        [Parameter(Mandatory)]
        [string]$Value,
        [Parameter(Mandatory)]
        [string]$Root,
        [Parameter(Mandatory)]
        [string]$Label,
        [bool]$MustExist = $true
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
    if ($MustExist) {
        Assert-True (Test-Path -LiteralPath $fullPath -PathType Leaf) "$Label does not exist: $fullPath"
    }
    return $fullPath
}

function Test-SignatureReportSetSecretBundleName {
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

    Assert-True (-not (Test-SignatureReportSetSecretBundleName -Value $Value)) "$Label implies PFX, PKCS#12, private-key, client-bundle, password-bundle, secret-bundle, raw-key/seed/secret, or exported-key material: $Value"
}

function Test-SignatureReportSetArtifactLooksStaticOrDemo {
    param(
        [Parameter(Mandatory)]
        [string]$Value
    )

    $normalized = $Value.Replace('\', '/')
    return $normalized -match '(?:^|/|["''\s])(?:static|test-evidence|demo-evidence-manifest|local-proof-pack|commissioning|examples?)(?:/|$|["''\s])' `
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

    Assert-True (-not (Test-SignatureReportSetArtifactLooksStaticOrDemo -Value $Value)) "$Label appears to reference static guard, demo, proof-pack, commissioning, example, or test-evidence material instead of retained live target evidence: $Value"
}

function Assert-NotStaticOrDemoVerifierInput {
    param(
        [Parameter(Mandatory)]
        [string]$Value,
        [Parameter(Mandatory)]
        [string]$Label
    )

    Assert-True (-not (Test-SignatureReportSetArtifactLooksStaticOrDemo -Value $Value)) "$Label appears to reference static guard, demo, proof-pack, commissioning, example, or test-evidence material instead of retained production verifier input: $Value"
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
    $evidenceArtifactSha256 = Get-PropertyValue -Object $liveReport -Name 'evidenceArtifactSha256'
    Assert-True ($null -ne $evidenceArtifacts) "live evidence artifact '$Name' must retain evidenceArtifacts."
    Assert-True ($evidenceArtifacts -is [pscustomobject]) "live evidence artifact '$Name' evidenceArtifacts must be an object."
    Assert-True (@($evidenceArtifacts.PSObject.Properties).Count -gt 0) "live evidence artifact '$Name' evidenceArtifacts must retain at least one semantic artifact."
    Assert-True ($null -ne $evidenceArtifactSha256) "live evidence artifact '$Name' must retain evidenceArtifactSha256."
    Assert-True ($evidenceArtifactSha256 -is [pscustomobject]) "live evidence artifact '$Name' evidenceArtifactSha256 must be an object."

    $evidenceArtifactNames = @($evidenceArtifacts.PSObject.Properties | ForEach-Object { [string]$_.Name })
    $evidenceArtifactSha256Names = @($evidenceArtifactSha256.PSObject.Properties | ForEach-Object { [string]$_.Name })
    foreach ($semanticHashName in $evidenceArtifactSha256Names) {
        Assert-True ($evidenceArtifactNames -contains $semanticHashName) "live evidence artifact '$Name' evidenceArtifactSha256 contains unknown semantic artifact '$semanticHashName'."
    }
    foreach ($semanticArtifactName in $evidenceArtifactNames) {
        Assert-True ($evidenceArtifactSha256Names -contains $semanticArtifactName) "live evidence artifact '$Name' evidenceArtifactSha256 is missing semantic artifact '$semanticArtifactName'."
    }
    Assert-True ($evidenceArtifactSha256Names.Count -eq $evidenceArtifactNames.Count) "live evidence artifact '$Name' evidenceArtifactSha256 keys must exactly match evidenceArtifacts keys."

    $liveReportFullPath = [IO.Path]::GetFullPath($ArtifactFullPath)
    foreach ($property in $evidenceArtifacts.PSObject.Properties) {
        $semanticName = [string]$property.Name
        $semanticArtifact = [string]$property.Value
        Assert-True (-not [string]::IsNullOrWhiteSpace($semanticArtifact)) "live evidence artifact '$Name' semantic evidence artifact '$semanticName' path is empty."
        Assert-NotSecretBundleEvidenceName -Value $semanticArtifact -Label "semantic evidence artifact '$Name/$semanticName'"
        Assert-NotStaticOrDemoLiveEvidenceName -Value $semanticArtifact -Label "semantic evidence artifact '$Name/$semanticName'"
        $expectedSha256 = [string](Get-PropertyValue -Object $evidenceArtifactSha256 -Name $semanticName)
        Assert-True ($expectedSha256 -match '^[a-fA-F0-9]{64}$') "live evidence artifact '$Name' semantic evidence artifact '$semanticName' has no valid evidenceArtifactSha256 binding."
        $semanticFullPath = Resolve-RootedPath -Value $semanticArtifact -Root $ArtifactRoot -Label "semantic evidence artifact '$Name/$semanticName'"
        Assert-True (-not ([IO.Path]::GetFullPath($semanticFullPath).Equals($liveReportFullPath, [StringComparison]::OrdinalIgnoreCase))) "live evidence artifact '$Name' semantic evidence artifact '$semanticName' must not point back to the live report itself."
        $semanticRecord = Get-FileRecord -Path $semanticFullPath
        Assert-True ([string]$semanticRecord.sha256 -eq $expectedSha256.ToLowerInvariant()) "live evidence artifact '$Name' semantic evidence artifact '$semanticName' sha256 does not match evidenceArtifactSha256."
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

function Invoke-ChildPowerShell {
    param(
        [Parameter(Mandatory)]
        [string[]]$Arguments,
        [int]$TimeoutSeconds = 3600
    )

    $processInfo = [System.Diagnostics.ProcessStartInfo]::new()
    $processInfo.FileName = 'powershell.exe'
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
        throw "child PowerShell timed out after $TimeoutSeconds seconds."
    }
    $process.WaitForExit()
    return [pscustomobject]@{
        exit_code = $process.ExitCode
        stdout = [string]$stdoutTask.Result
        stderr = [string]$stderrTask.Result
    }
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
$generationManifestFile = (Resolve-Path -LiteralPath $GenerationManifestPath).Path
$artifactRootPath = (Resolve-Path -LiteralPath $ArtifactRoot).Path
if ([string]::IsNullOrWhiteSpace($WriterPath)) {
    $scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
    $WriterPath = Join-Path $scriptRoot 'write-production-dossier-signature-report.ps1'
}
$writerFile = (Resolve-Path -LiteralPath $WriterPath).Path
$dossier = Read-JsonFile -Path $dossierFile
$manifest = Read-JsonFile -Path $generationManifestFile

Assert-True ([string]$dossier.kind -eq 'secure-transmission.production-acceptance-dossier.v1') 'Production dossier kind mismatch.'
Assert-True ([string]$manifest.kind -eq 'secure-transmission.production-dossier-signature-report-generation-manifest.v1') 'Signature report generation manifest kind mismatch.'
Assert-True (-not (Test-Placeholder -Value $dossier)) 'Production dossier still contains CHANGE_ME or PENDING_ACCEPTANCE placeholders.'
Assert-True (-not (Test-Placeholder -Value $manifest)) 'Signature report generation manifest still contains CHANGE_ME or PENDING_ACCEPTANCE placeholders.'
Assert-True ([string]$dossier.site.siteId -eq [string]$manifest.siteId) 'Signature report generation manifest siteId does not match production dossier siteId.'
Assert-ExactPropertyNames -Object $dossier.liveAcceptanceEvidenceRequired -ExpectedNames $expectedLiveAcceptanceEvidence -Label 'live acceptance evidence'
Assert-ExactPropertyNames -Object $manifest.reports -ExpectedNames $expectedLiveAcceptanceEvidence -Label 'signature report generation manifest live evidence'

$dossierEvidenceNames = @($expectedLiveAcceptanceEvidence)

$generatedReports = [System.Collections.Generic.List[object]]::new()
$pendingReports = [System.Collections.Generic.List[object]]::new()
$liveEvidenceArtifactPaths = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$detachedSignatureArtifactPaths = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$signatureReportOutputPaths = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$duplicateLiveEvidenceArtifactPaths = [System.Collections.Generic.List[string]]::new()
$duplicateDetachedSignatureArtifactPaths = [System.Collections.Generic.List[string]]::new()
$duplicateSignatureReportOutputPaths = [System.Collections.Generic.List[string]]::new()
$forbiddenSecretBundleLiveEvidenceArtifactNames = [System.Collections.Generic.List[string]]::new()
$forbiddenSecretBundleDetachedSignatureArtifactNames = [System.Collections.Generic.List[string]]::new()
$forbiddenSecretBundleSignatureReportOutputNames = [System.Collections.Generic.List[string]]::new()
$forbiddenStaticOrDemoLiveEvidenceArtifactNames = [System.Collections.Generic.List[string]]::new()
$forbiddenStaticOrDemoDetachedSignatureArtifactNames = [System.Collections.Generic.List[string]]::new()
$forbiddenStaticOrDemoSignatureReportOutputNames = [System.Collections.Generic.List[string]]::new()
$forbiddenSecretBundleVerifierInputs = [System.Collections.Generic.List[string]]::new()
$forbiddenStaticOrDemoVerifierInputs = [System.Collections.Generic.List[string]]::new()
$defaults = $manifest.verifierDefaults
$defaultTool = [string](Get-PropertyValue -Object $defaults -Name 'verificationTool')
$defaultVerifierPath = [string](Get-PropertyValue -Object $defaults -Name 'verifierPath')
$defaultArgumentsJson = [string](Get-PropertyValue -Object $defaults -Name 'verifierArgumentsJson')
$defaultTimeout = Get-PropertyValue -Object $defaults -Name 'verifierTimeoutSeconds'
if ($null -eq $defaultTimeout) {
    $defaultTimeout = 120
}

foreach ($name in $expectedLiveAcceptanceEvidence) {
    $evidence = Get-PropertyValue -Object $dossier.liveAcceptanceEvidenceRequired -Name $name
    Assert-True ($null -ne $evidence) "live evidence '$name' is missing from the production dossier."
    $config = Get-PropertyValue -Object $manifest.reports -Name $name
    Assert-True ($null -ne $config) "signature report generation manifest is missing live evidence '$name'."
    Assert-True ([string]$evidence.result -eq 'pass') "live evidence '$name' did not pass."
    Assert-True ([string]$evidence.sha256 -match '^[a-fA-F0-9]{64}$') "live evidence '$name' has malformed sha256."

    $keyId = [string](Get-PropertyValue -Object $config -Name 'keyId')
    $signatureArtifact = [string](Get-PropertyValue -Object $config -Name 'signatureArtifact')
    $verificationTool = [string](Get-PropertyValue -Object $config -Name 'verificationTool')
    if ([string]::IsNullOrWhiteSpace($verificationTool)) {
        $verificationTool = $defaultTool
    }
    $verifierPath = [string](Get-PropertyValue -Object $config -Name 'verifierPath')
    if ([string]::IsNullOrWhiteSpace($verifierPath)) {
        $verifierPath = $defaultVerifierPath
    }
    $verifierArgumentsJson = [string](Get-PropertyValue -Object $config -Name 'verifierArgumentsJson')
    if ([string]::IsNullOrWhiteSpace($verifierArgumentsJson)) {
        $verifierArgumentsJson = $defaultArgumentsJson
    }
    $verifierTimeout = Get-PropertyValue -Object $config -Name 'verifierTimeoutSeconds'
    if ($null -eq $verifierTimeout) {
        $verifierTimeout = $defaultTimeout
    }

    Assert-True (-not [string]::IsNullOrWhiteSpace($keyId)) "signature report generation manifest '$name' has no keyId."
    Assert-True (-not [string]::IsNullOrWhiteSpace($signatureArtifact)) "signature report generation manifest '$name' has no signatureArtifact."
    Assert-True (-not [string]::IsNullOrWhiteSpace($verificationTool)) "signature report generation manifest '$name' has no verificationTool."
    Assert-True (-not [string]::IsNullOrWhiteSpace($verifierPath)) "signature report generation manifest '$name' has no verifierPath."
    Assert-True (-not [string]::IsNullOrWhiteSpace($verifierArgumentsJson)) "signature report generation manifest '$name' has no verifierArgumentsJson."

    $artifactName = [string]$evidence.artifact
    $reportOutputName = [string]$evidence.signature
    if (Test-SignatureReportSetSecretBundleName -Value $artifactName) {
        $forbiddenSecretBundleLiveEvidenceArtifactNames.Add($artifactName) | Out-Null
    }
    if (Test-SignatureReportSetSecretBundleName -Value $signatureArtifact) {
        $forbiddenSecretBundleDetachedSignatureArtifactNames.Add($signatureArtifact) | Out-Null
    }
    if (Test-SignatureReportSetSecretBundleName -Value $reportOutputName) {
        $forbiddenSecretBundleSignatureReportOutputNames.Add($reportOutputName) | Out-Null
    }
    if (Test-SignatureReportSetArtifactLooksStaticOrDemo -Value $artifactName) {
        $forbiddenStaticOrDemoLiveEvidenceArtifactNames.Add($artifactName) | Out-Null
    }
    if (Test-SignatureReportSetArtifactLooksStaticOrDemo -Value $signatureArtifact) {
        $forbiddenStaticOrDemoDetachedSignatureArtifactNames.Add($signatureArtifact) | Out-Null
    }
    if (Test-SignatureReportSetArtifactLooksStaticOrDemo -Value $reportOutputName) {
        $forbiddenStaticOrDemoSignatureReportOutputNames.Add($reportOutputName) | Out-Null
    }
    if (Test-SignatureReportSetSecretBundleName -Value $verifierPath) {
        $forbiddenSecretBundleVerifierInputs.Add("verifierPath:$name") | Out-Null
    }
    if (Test-SignatureReportSetSecretBundleName -Value $verifierArgumentsJson) {
        $forbiddenSecretBundleVerifierInputs.Add("verifierArgumentsJson:$name") | Out-Null
    }
    if (Test-SignatureReportSetArtifactLooksStaticOrDemo -Value $verifierPath) {
        $forbiddenStaticOrDemoVerifierInputs.Add("verifierPath:$name") | Out-Null
    }
    if (Test-SignatureReportSetArtifactLooksStaticOrDemo -Value $verifierArgumentsJson) {
        $forbiddenStaticOrDemoVerifierInputs.Add("verifierArgumentsJson:$name") | Out-Null
    }
    Assert-NotSecretBundleEvidenceName -Value $artifactName -Label "live evidence artifact '$name'"
    Assert-NotSecretBundleEvidenceName -Value $signatureArtifact -Label "detached signature artifact '$name'"
    Assert-NotSecretBundleEvidenceName -Value $reportOutputName -Label "signature report output '$name'"
    Assert-NotSecretBundleEvidenceName -Value $verifierPath -Label "verifier path '$name'"
    Assert-NotSecretBundleEvidenceName -Value $verifierArgumentsJson -Label "verifier arguments '$name'"
    Assert-NotStaticOrDemoLiveEvidenceName -Value $artifactName -Label "live evidence artifact '$name'"
    Assert-NotStaticOrDemoLiveEvidenceName -Value $signatureArtifact -Label "detached signature artifact '$name'"
    Assert-NotStaticOrDemoLiveEvidenceName -Value $reportOutputName -Label "signature report output '$name'"
    Assert-NotStaticOrDemoVerifierInput -Value $verifierPath -Label "verifier path '$name'"
    Assert-NotStaticOrDemoVerifierInput -Value $verifierArgumentsJson -Label "verifier arguments '$name'"

    $artifactFullPath = Resolve-RootedPath -Value $artifactName -Root $artifactRootPath -Label "live evidence artifact '$name'"
    $signatureFullPath = Resolve-RootedPath -Value $signatureArtifact -Root $artifactRootPath -Label "detached signature artifact '$name'"
    $reportFullPath = Resolve-RootedPath -Value $reportOutputName -Root $artifactRootPath -Label "signature report output '$name'" -MustExist $false
    Assert-LiveEvidenceReportHasSemanticArtifacts -Name $name -ArtifactName $artifactName -ArtifactFullPath $artifactFullPath -ArtifactRoot $artifactRootPath
    if (-not $liveEvidenceArtifactPaths.Add($artifactFullPath)) {
        $duplicateLiveEvidenceArtifactPaths.Add($artifactName) | Out-Null
    }
    if (-not $detachedSignatureArtifactPaths.Add($signatureFullPath)) {
        $duplicateDetachedSignatureArtifactPaths.Add($signatureArtifact) | Out-Null
    }
    if (-not $signatureReportOutputPaths.Add($reportFullPath)) {
        $duplicateSignatureReportOutputPaths.Add($reportOutputName) | Out-Null
    }
    Assert-True ($duplicateLiveEvidenceArtifactPaths.Count -eq 0) "duplicate live evidence artifact path: $artifactName"
    Assert-True ($duplicateDetachedSignatureArtifactPaths.Count -eq 0) "duplicate detached signature artifact path: $signatureArtifact"
    Assert-True ($duplicateSignatureReportOutputPaths.Count -eq 0) "duplicate signature report output path: $reportOutputName"

    $pendingReports.Add([pscustomobject]@{
        name = $name
        artifact_name = $artifactName.Replace('\', '/')
        signature_artifact_name = $signatureArtifact.Replace('\', '/')
        report_output_name = $reportOutputName.Replace('\', '/')
        artifact_full_path = $artifactFullPath
        signature_full_path = $signatureFullPath
        report_full_path = $reportFullPath
        evidence_id = [string]$evidence.id
        signed_by = [string]$evidence.signedBy
        key_id = $keyId
        verification_tool = $verificationTool
        verifier_path = $verifierPath
        verifier_timeout = [int]$verifierTimeout
        expected_artifact_sha256 = [string]$evidence.sha256
        verifier_arguments_json = $verifierArgumentsJson
    }) | Out-Null
}

foreach ($pending in $pendingReports) {
    $writerArgs = @(
        '-NoProfile',
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        $writerFile,
        '-ArtifactRoot',
        $artifactRootPath,
        '-ArtifactPath',
        [string]$pending.artifact_full_path,
        '-SignatureArtifactPath',
        [string]$pending.signature_full_path,
        '-OutputPath',
        [string]$pending.report_full_path,
        '-SiteId',
        [string]$dossier.site.siteId,
        '-EvidenceName',
        [string]$pending.name,
        '-EvidenceId',
        [string]$pending.evidence_id,
        '-SignedBy',
        [string]$pending.signed_by,
        '-KeyId',
        [string]$pending.key_id,
        '-VerificationTool',
        [string]$pending.verification_tool,
        '-VerifierPath',
        [string]$pending.verifier_path,
        '-VerifierTimeoutSeconds',
        [string]([int]$pending.verifier_timeout),
        '-ExpectedArtifactSha256',
        [string]$pending.expected_artifact_sha256,
        '-VerifierArgumentsJson',
        [string]$pending.verifier_arguments_json
    )

    $writerResult = Invoke-ChildPowerShell -Arguments $writerArgs -TimeoutSeconds ([Math]::Max(60, ([int]$pending.verifier_timeout + 60)))
    if ($writerResult.exit_code -ne 0) {
        throw "signature report writer failed for '$($pending.name)' with exit code $($writerResult.exit_code). Output: $($writerResult.stdout)$($writerResult.stderr)"
    }

    $writerLines = @($writerResult.stdout -split "`r?`n" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    Assert-True (@($writerLines).Count -gt 0) "signature report writer produced no JSON output for '$($pending.name)'."
    $reportJson = ($writerLines | Select-Object -Last 1) | ConvertFrom-Json
    Assert-True ([string]$reportJson.kind -eq 'secure-transmission.signature-verification-report.v1') "signature report writer returned unexpected kind for '$($pending.name)'."
    Assert-True ([string]$reportJson.result -eq 'pass') "signature report writer returned non-pass result for '$($pending.name)'."
    Assert-True ([string]$reportJson.siteId -eq [string]$dossier.site.siteId) "signature report writer returned siteId mismatch for '$($pending.name)'."
    Assert-True ([string]$reportJson.evidenceName -eq [string]$pending.name) "signature report writer returned evidenceName mismatch for '$($pending.name)'."
    Assert-True ([string]$reportJson.evidenceId -eq [string]$pending.evidence_id) "signature report writer returned evidenceId mismatch for '$($pending.name)'."
    Assert-True ([string]$reportJson.artifact -eq [string]$pending.artifact_name) "signature report writer returned artifact path mismatch for '$($pending.name)'."
    Assert-True ([string]$reportJson.artifactSha256 -eq ([string]$pending.expected_artifact_sha256).ToLowerInvariant()) "signature report writer returned artifactSha256 mismatch for '$($pending.name)'."
    Assert-True ([string]$reportJson.signatureArtifact -eq [string]$pending.signature_artifact_name) "signature report writer returned signatureArtifact mismatch for '$($pending.name)'."
    $signatureRecord = Get-FileRecord -Path ([string]$pending.signature_full_path)
    Assert-True ([string]$reportJson.signatureSha256 -eq [string]$signatureRecord.sha256) "signature report writer returned signatureSha256 mismatch for '$($pending.name)'."
    Assert-True ([string]$reportJson.signedBy -eq [string]$pending.signed_by) "signature report writer returned signedBy mismatch for '$($pending.name)'."
    Assert-True ([string]$reportJson.keyId -eq [string]$pending.key_id) "signature report writer returned keyId mismatch for '$($pending.name)'."
    Assert-True ([string]$reportJson.verificationTool -eq [string]$pending.verification_tool) "signature report writer returned verificationTool mismatch for '$($pending.name)'."
    $generatedReports.Add([pscustomobject]@{
        name = [string]$pending.name
        report = Get-FileRecord -Path ([string]$pending.report_full_path)
        artifact = Get-FileRecord -Path ([string]$pending.artifact_full_path)
        signature_artifact = $signatureRecord
        verification_tool = [string]$reportJson.verificationTool
        key_id = [string]$reportJson.keyId
        signed_by = [string]$reportJson.signedBy
    })
}

$result = [pscustomobject]@{
    kind = 'secure-transmission.production-dossier-signature-report-set.generated.v1'
    generated_at_utc = (Get-Date).ToUniversalTime().ToString('o')
    dossier = Get-FileRecord -Path $dossierFile
    generation_manifest = Get-FileRecord -Path $generationManifestFile
    writer = Get-FileRecord -Path $writerFile
    artifact_root = $artifactRootPath
    site_id = [string]$dossier.site.siteId
    live_acceptance_evidence_count = $dossierEvidenceNames.Count
    generated_signature_report_count = $generatedReports.Count
    unique_live_evidence_artifact_paths = ($liveEvidenceArtifactPaths.Count -eq $generatedReports.Count)
    unique_detached_signature_artifact_paths = ($detachedSignatureArtifactPaths.Count -eq $generatedReports.Count)
    unique_signature_report_output_paths = ($signatureReportOutputPaths.Count -eq $generatedReports.Count)
    duplicate_live_evidence_artifact_path_count = $duplicateLiveEvidenceArtifactPaths.Count
    duplicate_detached_signature_artifact_path_count = $duplicateDetachedSignatureArtifactPaths.Count
    duplicate_signature_report_output_path_count = $duplicateSignatureReportOutputPaths.Count
    forbidden_secret_bundle_live_evidence_artifact_name_count = $forbiddenSecretBundleLiveEvidenceArtifactNames.Count
    forbidden_secret_bundle_detached_signature_artifact_name_count = $forbiddenSecretBundleDetachedSignatureArtifactNames.Count
    forbidden_secret_bundle_signature_report_output_name_count = $forbiddenSecretBundleSignatureReportOutputNames.Count
    forbidden_static_or_demo_live_evidence_artifact_name_count = $forbiddenStaticOrDemoLiveEvidenceArtifactNames.Count
    forbidden_static_or_demo_detached_signature_artifact_name_count = $forbiddenStaticOrDemoDetachedSignatureArtifactNames.Count
    forbidden_static_or_demo_signature_report_output_name_count = $forbiddenStaticOrDemoSignatureReportOutputNames.Count
    forbidden_secret_bundle_verifier_input_count = $forbiddenSecretBundleVerifierInputs.Count
    forbidden_static_or_demo_verifier_input_count = $forbiddenStaticOrDemoVerifierInputs.Count
    generated_signature_reports = @($generatedReports)
    result = 'pass'
    proof_boundary = 'Local production dossier signature-report batch generation. It proves every live evidence record in a completed dossier had a matching generation-manifest entry, a JSON live report with non-empty evidenceArtifacts and SHA-256-matched evidenceArtifactSha256 semantic artifact bindings, unique live artifact, detached-signature artifact, and report-output paths, no secret-bundle-like artifact/report/verifier inputs, no live artifact, detached-signature, report-output, verifier-path, or verifier-argument values that look like static guard, demo, proof-pack, commissioning, example, or test-evidence files, and that the single-report writer executed for each record. Trust still depends on the site-approved verifier binaries, key material, verification arguments, and signing ceremony.'
}

if ($OutputPath) {
    $parent = Split-Path -Parent $OutputPath
    if ($parent) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    $result | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
}

$result | ConvertTo-Json -Depth 20 -Compress
