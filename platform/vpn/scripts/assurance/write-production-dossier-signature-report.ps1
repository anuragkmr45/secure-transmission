[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$ArtifactRoot,
    [Parameter(Mandatory)]
    [string]$ArtifactPath,
    [Parameter(Mandatory)]
    [string]$SignatureArtifactPath,
    [Parameter(Mandatory)]
    [string]$OutputPath,
    [Parameter(Mandatory)]
    [string]$SiteId,
    [Parameter(Mandatory)]
    [string]$EvidenceName,
    [Parameter(Mandatory)]
    [string]$EvidenceId,
    [Parameter(Mandatory)]
    [string]$SignedBy,
    [Parameter(Mandatory)]
    [string]$KeyId,
    [Parameter(Mandatory)]
    [string]$VerificationTool,
    [Parameter(Mandatory)]
    [string]$VerifierPath,
    [int]$VerifierTimeoutSeconds = 120,
    [string]$ExpectedArtifactSha256,
    [string]$ExpectedSignatureSha256,
    [string]$VerifierArgumentsJson = '[]'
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

function Assert-NotPlaceholder {
    param(
        [Parameter(Mandatory)]
        [string]$Value,
        [Parameter(Mandatory)]
        [string]$Label
    )

    Assert-True (-not [string]::IsNullOrWhiteSpace($Value)) "$Label is empty."
    Assert-True (-not ($Value.StartsWith('CHANGE_ME') -or $Value.Contains('PENDING_ACCEPTANCE'))) "$Label contains CHANGE_ME or PENDING_ACCEPTANCE."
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

    Assert-NotPlaceholder -Value $Value -Label $Label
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

function Resolve-OutputCustodyPath {
    param(
        [Parameter(Mandatory)]
        [string]$Value,
        [Parameter(Mandatory)]
        [string]$Root,
        [Parameter(Mandatory)]
        [string]$Label
    )

    Assert-NotPlaceholder -Value $Value -Label $Label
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
    return $fullPath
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
    return $normalized -match '(?:^|/)(?:static|test-evidence|demo-evidence-manifest|local-proof-pack|commissioning|examples?)(?:/|$)' `
        -or $normalized -match '(?:^|/)(?:run-|verify-|write-).*(?:guard|gate|manifest|proof-pack|verifier)' `
        -or $normalized -match '(?:guard|gate|proof-pack|demo-acceptance|demo-evidence-manifest|summary-verification|commissioning)\.json$'
}

function Assert-NotStaticOrDemoArtifactName {
    param(
        [Parameter(Mandatory)]
        [string]$Value,
        [Parameter(Mandatory)]
        [string]$Label
    )

    Assert-True (-not (Test-SignatureReportArtifactLooksStaticOrDemo -Value $Value)) "$Label appears to reference static guard, demo, proof-pack, commissioning, example, or test-evidence material instead of retained production evidence: $Value"
}

function Assert-NotStaticOrDemoLiveArtifactName {
    param(
        [Parameter(Mandatory)]
        [string]$Value,
        [Parameter(Mandatory)]
        [string]$Label
    )

    Assert-NotStaticOrDemoArtifactName -Value $Value -Label $Label
}

function Assert-VerifierInvocationDoesNotReferenceSecretBundleMaterial {
    param(
        [Parameter(Mandatory)]
        [string]$VerifierExecutable,
        [Parameter(Mandatory)]
        [string[]]$VerifierArguments
    )

    Assert-NotSecretBundleArtifactName -Value $VerifierExecutable -Label 'VerifierPath'
    Assert-NotStaticOrDemoArtifactName -Value $VerifierExecutable -Label 'VerifierPath'
    for ($index = 0; $index -lt $VerifierArguments.Count; $index += 1) {
        $argument = [string]$VerifierArguments[$index]
        Assert-True (-not (Test-SignatureReportArtifactSecretBundleName -Value $argument)) "VerifierArgumentsJson argument $index implies PFX, PKCS#12, private-key, client-bundle, password-bundle, secret-bundle, raw-key/seed/secret, or exported-key material: $argument"
        Assert-True (-not (Test-SignatureReportArtifactLooksStaticOrDemo -Value $argument)) "VerifierArgumentsJson argument $index appears to reference static guard, demo, proof-pack, commissioning, example, or test-evidence material instead of retained production verifier input: $argument"
    }
}

function Assert-VerifierArgumentsBindRequiredEvidence {
    param(
        [Parameter(Mandatory)]
        [string[]]$VerifierArguments
    )

    $joinedArguments = $VerifierArguments -join "`n"
    foreach ($requiredToken in @('artifact', 'signature', 'keyId')) {
        Assert-True ($joinedArguments.Contains("{$requiredToken}")) "VerifierArgumentsJson must include {$requiredToken} so the verifier is bound to the live artifact, detached signature, and signer key."
    }

    $allowedTokens = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($allowedToken in @('artifact', 'signature', 'artifactSha256', 'signatureSha256', 'siteId', 'evidenceName', 'evidenceId', 'signedBy', 'keyId')) {
        [void]$allowedTokens.Add($allowedToken)
    }
    for ($index = 0; $index -lt $VerifierArguments.Count; $index += 1) {
        $argument = [string]$VerifierArguments[$index]
        foreach ($match in [regex]::Matches($argument, '\{([A-Za-z][A-Za-z0-9]*)\}')) {
            $tokenName = [string]$match.Groups[1].Value
            Assert-True ($allowedTokens.Contains($tokenName)) "VerifierArgumentsJson argument $index contains unsupported token '{$tokenName}'."
        }
    }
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

function ConvertTo-RelativeArtifactPath {
    param(
        [Parameter(Mandatory)]
        [string]$Path,
        [Parameter(Mandatory)]
        [string]$Root
    )

    $rootFullPath = [IO.Path]::GetFullPath($Root).TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar)
    $fullPath = [IO.Path]::GetFullPath($Path)
    if ($fullPath.Equals($rootFullPath, [StringComparison]::OrdinalIgnoreCase)) {
        return '.'
    }
    $relative = $fullPath.Substring($rootFullPath.Length).TrimStart([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar)
    return $relative.Replace([IO.Path]::DirectorySeparatorChar, '/')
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

function Expand-VerifierArgument {
    param(
        [Parameter(Mandatory)]
        [string]$Value,
        [Parameter(Mandatory)]
        [hashtable]$Tokens
    )

    $expanded = $Value
    foreach ($token in $Tokens.GetEnumerator()) {
        $expanded = $expanded.Replace("{$($token.Key)}", [string]$token.Value)
    }
    return $expanded
}

Assert-NotPlaceholder -Value $SiteId -Label 'SiteId'
Assert-NotPlaceholder -Value $EvidenceName -Label 'EvidenceName'
Assert-NotPlaceholder -Value $EvidenceId -Label 'EvidenceId'
Assert-NotPlaceholder -Value $SignedBy -Label 'SignedBy'
Assert-NotPlaceholder -Value $KeyId -Label 'KeyId'
Assert-NotPlaceholder -Value $VerificationTool -Label 'VerificationTool'
Assert-NotPlaceholder -Value $VerifierPath -Label 'VerifierPath'
Assert-NotSecretBundleArtifactName -Value $VerifierPath -Label 'VerifierPath'
Assert-NotStaticOrDemoArtifactName -Value $VerifierPath -Label 'VerifierPath'
Assert-True ($VerifierTimeoutSeconds -ge 1 -and $VerifierTimeoutSeconds -le 3600) 'VerifierTimeoutSeconds must be between 1 and 3600.'
Assert-NotPlaceholder -Value $VerifierArgumentsJson -Label 'VerifierArgumentsJson'

$artifactRootPath = (Resolve-Path -LiteralPath $ArtifactRoot).Path
Assert-NotSecretBundleArtifactName -Value $ArtifactPath -Label 'ArtifactPath'
Assert-NotStaticOrDemoLiveArtifactName -Value $ArtifactPath -Label 'ArtifactPath'
Assert-NotSecretBundleArtifactName -Value $SignatureArtifactPath -Label 'SignatureArtifactPath'
Assert-NotStaticOrDemoArtifactName -Value $SignatureArtifactPath -Label 'SignatureArtifactPath'
Assert-NotSecretBundleArtifactName -Value $OutputPath -Label 'OutputPath'
Assert-NotStaticOrDemoArtifactName -Value $OutputPath -Label 'OutputPath'
$artifactFullPath = Resolve-CustodyPath -Value $ArtifactPath -Root $artifactRootPath -Label 'ArtifactPath'
$signatureFullPath = Resolve-CustodyPath -Value $SignatureArtifactPath -Root $artifactRootPath -Label 'SignatureArtifactPath'
$outputFullPath = Resolve-OutputCustodyPath -Value $OutputPath -Root $artifactRootPath -Label 'OutputPath'
$artifactRecord = Get-ArtifactRecord -Path $artifactFullPath
$signatureRecord = Get-ArtifactRecord -Path $signatureFullPath

if ($ExpectedArtifactSha256) {
    Assert-True ($ExpectedArtifactSha256 -match '^[a-fA-F0-9]{64}$') 'ExpectedArtifactSha256 is malformed.'
    Assert-True ($ExpectedArtifactSha256.ToLowerInvariant() -eq $artifactRecord.sha256) 'ExpectedArtifactSha256 does not match ArtifactPath.'
}
if ($ExpectedSignatureSha256) {
    Assert-True ($ExpectedSignatureSha256 -match '^[a-fA-F0-9]{64}$') 'ExpectedSignatureSha256 is malformed.'
    Assert-True ($ExpectedSignatureSha256.ToLowerInvariant() -eq $signatureRecord.sha256) 'ExpectedSignatureSha256 does not match SignatureArtifactPath.'
}

$verifierCommand = Get-Command -Name $VerifierPath -ErrorAction Stop
Assert-True ($null -ne $verifierCommand.Source -and (Test-Path -LiteralPath $verifierCommand.Source -PathType Leaf)) "VerifierPath does not resolve to an executable file: $VerifierPath"

$tokens = @{
    artifact = $artifactFullPath
    signature = $signatureFullPath
    artifactSha256 = $artifactRecord.sha256
    signatureSha256 = $signatureRecord.sha256
    siteId = $SiteId
    evidenceName = $EvidenceName
    evidenceId = $EvidenceId
    signedBy = $SignedBy
    keyId = $KeyId
}
try {
    $parsedVerifierArguments = $VerifierArgumentsJson | ConvertFrom-Json
} catch {
    throw "VerifierArgumentsJson must be a JSON array of strings: $($_.Exception.Message)"
}
Assert-True (($parsedVerifierArguments -is [System.Array]) -or ($parsedVerifierArguments -is [string])) 'VerifierArgumentsJson must be a JSON array of strings.'
$verifierArguments = @($parsedVerifierArguments | ForEach-Object { [string]$_ })
Assert-VerifierInvocationDoesNotReferenceSecretBundleMaterial -VerifierExecutable $VerifierPath -VerifierArguments $verifierArguments
Assert-VerifierArgumentsBindRequiredEvidence -VerifierArguments $verifierArguments
$expandedArguments = @($verifierArguments | ForEach-Object { Expand-VerifierArgument -Value ([string]$_) -Tokens $tokens })

$processInfo = [System.Diagnostics.ProcessStartInfo]::new()
$processInfo.FileName = $verifierCommand.Source
$processInfo.Arguments = ($expandedArguments | ForEach-Object { ConvertTo-CommandLineArgument -Value $_ }) -join ' '
$processInfo.RedirectStandardOutput = $true
$processInfo.RedirectStandardError = $true
$processInfo.UseShellExecute = $false
$processInfo.CreateNoWindow = $true
$process = [System.Diagnostics.Process]::new()
$process.StartInfo = $processInfo
[void]$process.Start()
$stdoutTask = $process.StandardOutput.ReadToEndAsync()
$stderrTask = $process.StandardError.ReadToEndAsync()
$completed = $process.WaitForExit($VerifierTimeoutSeconds * 1000)
if (-not $completed) {
    try {
        $process.Kill()
    } catch {
        # Best effort: the verifier is already considered failed.
    }
    throw "signature verifier timed out after $VerifierTimeoutSeconds seconds."
}
$process.WaitForExit()
$stdout = $stdoutTask.Result
$stderr = $stderrTask.Result
Assert-True ($process.ExitCode -eq 0) "signature verifier failed with exit code $($process.ExitCode). stderr: $stderr"

$stdoutSha = [System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::Create().ComputeHash([System.Text.Encoding]::UTF8.GetBytes($stdout))).Replace('-', '').ToLowerInvariant()
$stderrSha = [System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::Create().ComputeHash([System.Text.Encoding]::UTF8.GetBytes($stderr))).Replace('-', '').ToLowerInvariant()
$now = (Get-Date).ToUniversalTime()
$report = [pscustomobject]@{
    kind = 'secure-transmission.signature-verification-report.v1'
    siteId = $SiteId
    evidenceName = $EvidenceName
    evidenceId = $EvidenceId
    artifact = ConvertTo-RelativeArtifactPath -Path $artifactFullPath -Root $artifactRootPath
    artifactSha256 = $artifactRecord.sha256
    signatureArtifact = ConvertTo-RelativeArtifactPath -Path $signatureFullPath -Root $artifactRootPath
    signatureSha256 = $signatureRecord.sha256
    signedBy = $SignedBy
    keyId = $KeyId
    verificationTool = $VerificationTool
    verifiedAtUtc = $now.ToString('o')
    verifier = [pscustomobject]@{
        executable = $verifierCommand.Source
        arguments = @($expandedArguments)
        exitCode = $process.ExitCode
        stdoutSha256 = $stdoutSha
        stderrSha256 = $stderrSha
    }
    result = 'pass'
    proofBoundary = 'This report was generated by executing the configured detached-signature verifier command and recording its successful exit plus artifact and signature hashes after rejecting live ArtifactPath, SignatureArtifactPath, OutputPath, VerifierPath, and VerifierArgumentsJson values that look like static guard, demo, proof-pack, commissioning, example, or test-evidence material. Trust still depends on the site-approved verifier binary, key material, verification arguments, and signing ceremony.'
}

$parent = Split-Path -Parent $outputFullPath
if ($parent) {
    New-Item -ItemType Directory -Force -Path $parent | Out-Null
}
$report | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $outputFullPath -Encoding UTF8
$report | ConvertTo-Json -Depth 20 -Compress
