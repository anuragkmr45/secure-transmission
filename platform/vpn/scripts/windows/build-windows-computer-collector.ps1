#Requires -Version 5.1

[CmdletBinding()]
param(
    [string] $OutputPath,
    [string] $AuthenticodeCertificateThumbprint,
    [string] $SignToolPath,
    [string] $AuthenticodeTimestampUrl,
    [switch] $SkipRestore,
    [switch] $AllowUnsignedDevelopment
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$workspaceRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$windowsRoot = Join-Path $workspaceRoot 'client\windows'
$projectPath = Join-Path $windowsRoot 'src\SecureTransmission.ComputerCollector\SecureTransmission.ComputerCollector.csproj'
$publishRoot = Join-Path $windowsRoot 'artifacts\computer-collector\win-x64'
$publishedExecutable = Join-Path $publishRoot 'SecureTransmissionComputerCollector.exe'
if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $OutputPath = Join-Path $workspaceRoot 'web\tools\SecureTransmissionComputerCollector.exe'
}
$outputFullPath = [IO.Path]::GetFullPath($OutputPath)
$workspacePrefix = $workspaceRoot.TrimEnd('\') + '\'
if (-not $outputFullPath.StartsWith($workspacePrefix, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Collector output must remain inside the Secure Transmission workspace.'
}

$dotnetCandidates = @(
    (Join-Path $env:LOCALAPPDATA 'Microsoft\dotnet\dotnet.exe'),
    'C:\Program Files\dotnet\dotnet.exe'
)
$dotnet = $dotnetCandidates |
    Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } |
    Select-Object -First 1
if (-not $dotnet) {
    throw 'The pinned .NET 10 SDK is not installed. Install the repository SDK before building the collector.'
}

if (-not (Test-Path -LiteralPath $publishRoot -PathType Container)) {
    New-Item -ItemType Directory -Path $publishRoot -Force | Out-Null
}

if (-not $SkipRestore) {
    & $dotnet restore $projectPath -p:NuGetAudit=false
    if ($LASTEXITCODE -ne 0) {
        throw 'The computer collector restore failed.'
    }
}

& $dotnet publish $projectPath `
    --configuration Release `
    --runtime win-x64 `
    --self-contained true `
    --no-restore `
    -p:PublishSingleFile=true `
    -p:IncludeNativeLibrariesForSelfExtract=true `
    -p:EnableCompressionInSingleFile=true `
    -p:PublishTrimmed=false `
    -p:DebugType=embedded `
    -p:DebugSymbols=false `
    --output $publishRoot
if ($LASTEXITCODE -ne 0) {
    throw 'The computer collector publish failed.'
}
if (-not (Test-Path -LiteralPath $publishedExecutable -PathType Leaf)) {
    throw 'The published computer collector executable is missing.'
}

function Find-CodeSigningCertificate {
    param([Parameter(Mandatory)][string] $Thumbprint)

    $normalized = $Thumbprint.Replace(' ', '').ToUpperInvariant()
    if ($normalized -notmatch '^[A-F0-9]{40,128}$') {
        throw 'The Authenticode certificate thumbprint is invalid.'
    }
    foreach ($store in @('Cert:\CurrentUser\My', 'Cert:\LocalMachine\My')) {
        $certificate = Get-ChildItem -Path $store -CodeSigningCert |
            Where-Object {
                $_.Thumbprint -eq $normalized -and
                $_.HasPrivateKey -and
                $_.NotBefore -le (Get-Date) -and
                $_.NotAfter -gt (Get-Date).AddDays(1)
            } |
            Select-Object -First 1
        if ($certificate) {
            return $certificate
        }
    }
    throw 'The requested valid code-signing certificate with a private key was not found.'
}

$certificate = $null
$signingMode = $null
if (-not [string]::IsNullOrWhiteSpace($AuthenticodeCertificateThumbprint)) {
    $certificate = Find-CodeSigningCertificate -Thumbprint $AuthenticodeCertificateThumbprint
    $signingMode = 'provided-certificate'
    if ([string]::IsNullOrWhiteSpace($SignToolPath) -or
        [string]::IsNullOrWhiteSpace($AuthenticodeTimestampUrl)) {
        throw 'Signed publication requires -SignToolPath and -AuthenticodeTimestampUrl for SHA-256 RFC3161 timestamping.'
    }
    $timestampUri = $null
    if (-not [Uri]::TryCreate($AuthenticodeTimestampUrl, [UriKind]::Absolute, [ref]$timestampUri) -or
        $timestampUri.Scheme -notin @('http', 'https') -or
        -not [string]::IsNullOrWhiteSpace($timestampUri.UserInfo)) {
        throw 'The Authenticode timestamp URL must be an absolute HTTP(S) URL without embedded credentials.'
    }
    $resolvedSignTool = Get-Command -Name $SignToolPath -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if (-not $resolvedSignTool) {
        throw 'The requested signtool executable was not found.'
    }
}
elseif ($AllowUnsignedDevelopment) {
    $signingMode = 'unsigned-development'
}
else {
    throw 'Authenticode signing is required. Supply -AuthenticodeCertificateThumbprint or explicitly use -AllowUnsignedDevelopment for an isolated build that may be blocked by Windows application-control policy.'
}

if ($certificate) {
    & $resolvedSignTool.Source sign `
        /fd SHA256 `
        /td SHA256 `
        /tr $AuthenticodeTimestampUrl `
        /sha1 $certificate.Thumbprint `
        $publishedExecutable
    if ($LASTEXITCODE -ne 0) {
        throw 'signtool failed to sign the computer collector.'
    }
    $signature = Get-AuthenticodeSignature -LiteralPath $publishedExecutable
    if ($signature.Status -ne 'Valid') {
        throw "Authenticode signing failed: $($signature.StatusMessage)"
    }
}

$outputDirectory = Split-Path -Parent $outputFullPath
if (-not (Test-Path -LiteralPath $outputDirectory -PathType Container)) {
    New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null
}
Copy-Item -LiteralPath $publishedExecutable -Destination $outputFullPath -Force

$stagedSignature = Get-AuthenticodeSignature -LiteralPath $outputFullPath
if ($certificate -and
    ($stagedSignature.Status -ne 'Valid' -or
        $stagedSignature.SignerCertificate.Thumbprint -ne $certificate.Thumbprint)) {
    throw 'The staged collector did not retain its verified Authenticode signature.'
}
if (-not $certificate -and $stagedSignature.Status -ne 'NotSigned') {
    throw 'The explicitly unsigned development collector has an unexpected signature state.'
}
$hash = Get-FileHash -LiteralPath $outputFullPath -Algorithm SHA256
$file = Get-Item -LiteralPath $outputFullPath
$signerSubject = $null
$signerThumbprint = $null
$signerNotAfterUtc = $null
if ($certificate) {
    $signerSubject = $certificate.Subject
    $signerThumbprint = $certificate.Thumbprint
    $signerNotAfterUtc = $certificate.NotAfter.ToUniversalTime().ToString('o')
}

[ordered]@{
    kind = 'secure-transmission.computer-collector-build.v1'
    path = $file.FullName
    size_bytes = $file.Length
    sha256 = $hash.Hash
    signature_status = [string] $stagedSignature.Status
    signing_mode = $signingMode
    signer_subject = $signerSubject
    signer_thumbprint = $signerThumbprint
    signer_not_after_utc = $signerNotAfterUtc
} | ConvertTo-Json
