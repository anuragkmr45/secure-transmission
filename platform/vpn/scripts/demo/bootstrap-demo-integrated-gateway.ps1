[CmdletBinding()]
param(
    [string]$EnvFile = '.env.demo',
    [int]$ExpiresInDays = 30
)

$ErrorActionPreference = 'Stop'

if ($ExpiresInDays -lt 1 -or $ExpiresInDays -gt 365) {
    throw '-ExpiresInDays must be from 1 through 365.'
}

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$envPath = [IO.Path]::GetFullPath((Join-Path $root $EnvFile))
$secretDirectory = Join-Path $root 'deploy\runtime\secrets'
$thumbprintPath = Join-Path $root 'deploy\runtime\tunnel\gateway-agent-client.sha256'
$destination = Join-Path $secretDirectory 'demo-gateway-agent-token'

if (-not (Test-Path -LiteralPath $envPath -PathType Leaf)) {
    throw "Compose environment file was not found: $envPath"
}
if (-not (Test-Path -LiteralPath $thumbprintPath -PathType Leaf)) {
    throw 'Prepare the integrated strongSwan demo certificates before bootstrapping the gateway.'
}

$thumbprint = ([IO.File]::ReadAllText($thumbprintPath)).Trim().ToLowerInvariant()
if ($thumbprint -notmatch '^[a-f0-9]{64}$') {
    throw 'The gateway-agent certificate SHA-256 thumbprint is invalid.'
}

if (Test-Path -LiteralPath $destination -PathType Leaf) {
    $existing = ([IO.File]::ReadAllText($destination)).Trim()
    if ($existing -match '^st_service_[A-Za-z0-9_-]{43}$') {
        throw 'A commissioned gateway token already exists. Revoke it through the audited administrator API before issuing a replacement.'
    }
}

$temporaryDirectory = Join-Path $secretDirectory ('.gateway-bootstrap-' + [Guid]::NewGuid().ToString('N'))
$resolvedSecretDirectory = [IO.Path]::GetFullPath($secretDirectory).TrimEnd('\')
$resolvedTemporaryDirectory = [IO.Path]::GetFullPath($temporaryDirectory)
if (-not $resolvedTemporaryDirectory.StartsWith(
        $resolvedSecretDirectory + '\',
        [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Refusing to create the gateway bootstrap directory outside the runtime secret directory.'
}
$outputPath = Join-Path $temporaryDirectory 'record.json'
$stagedTokenPath = Join-Path $secretDirectory ('.demo-gateway-agent-token-' + [Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($temporaryDirectory) | Out-Null

try {
    $composeFiles = @(
        '-f', (Join-Path $root 'compose.yaml'),
        '-f', (Join-Path $root 'compose.demo-access.yaml'),
        '-f', (Join-Path $root 'compose.build.yaml')
    )
    $tokenName = 'demo-gateway-1-' + [DateTime]::UtcNow.ToString('yyyyMMddHHmmss')
    $mount = ([IO.Path]::GetFullPath($temporaryDirectory) -replace '\\', '/') + ':/bootstrap-output'
    & docker compose --env-file $envPath @composeFiles --profile local-db run --rm -T `
        --volume $mount migrate `
        node dist/cli/bootstrap.js gateway-token `
        --name $tokenName `
        --expires-in-days $ExpiresInDays `
        --gateway-id demo-gateway-1 `
        --certificate-thumbprint-sha256 $thumbprint `
        --output-file /bootstrap-output/record.json
    if ($LASTEXITCODE -ne 0) {
        throw "Gateway credential bootstrap failed with exit code $LASTEXITCODE."
    }

    if (-not (Test-Path -LiteralPath $outputPath -PathType Leaf)) {
        throw 'Gateway credential bootstrap returned no protected output record.'
    }
    $record = [IO.File]::ReadAllText($outputPath) | ConvertFrom-Json
    $token = [string]$record.token
    if ($token -notmatch '^st_service_[A-Za-z0-9_-]{43}$') {
        throw 'Gateway credential bootstrap returned an invalid raw token.'
    }

    [IO.File]::WriteAllText(
        $stagedTokenPath,
        $token + "`n",
        (New-Object Text.UTF8Encoding($false)))
    $token = $null

    if (-not (Test-Path -LiteralPath $destination -PathType Leaf)) {
        [IO.File]::WriteAllText(
            $destination,
            "UNCOMMISSIONED`n",
            (New-Object Text.UTF8Encoding($false)))
    }
    [IO.File]::Replace($stagedTokenPath, $destination, $null)
    Write-Host 'The gateway-bound broker token was commissioned without printing the secret.' -ForegroundColor Green
}
finally {
    if (Test-Path -LiteralPath $outputPath -PathType Leaf) {
        [IO.File]::WriteAllText($outputPath, '')
    }
    if (Test-Path -LiteralPath $temporaryDirectory) {
        $cleanupDirectory = [IO.Path]::GetFullPath($temporaryDirectory)
        if (-not $cleanupDirectory.StartsWith(
                $resolvedSecretDirectory + '\',
                [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Refusing to remove a gateway bootstrap directory outside the runtime secret directory.'
        }
        Remove-Item -LiteralPath $cleanupDirectory -Recurse -Force
    }
    if (Test-Path -LiteralPath $stagedTokenPath -PathType Leaf) {
        [IO.File]::WriteAllText($stagedTokenPath, '')
        Remove-Item -LiteralPath $stagedTokenPath -Force
    }
}
