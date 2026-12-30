[CmdletBinding()]
param(
    [ValidateRange(200, 507)]
    [int]$TargetSessions = 300,
    [ValidateRange(200, 507)]
    [int]$MinimumSessions = 200,
    [string]$DatabaseUrl = $env:TEST_DATABASE_URL,
    [switch]$UseExistingDatabase,
    [switch]$RunPostgresIntegration,
    [string]$PostgresImage = 'postgres:17.10-alpine3.24',
    [ValidateRange(1024, 65535)]
    [int]$PostgresHostPort = 55432,
    [switch]$AllowTagWithoutDigestForDemo
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$containerName = "secure-transmission-capacity-pg-$PID-$(Get-Random)"
$started = $false
$previousDatabaseUrl = $env:TEST_DATABASE_URL
$previousRunCapacity = $env:RUN_CAPACITY_TEST
$previousCapacitySessionCount = $env:CAPACITY_SESSION_COUNT
$previousCapacityMinimumSessionCount = $env:CAPACITY_MINIMUM_SESSION_COUNT

function Invoke-Checked {
    param(
        [Parameter(Mandatory)]
        [string]$FilePath,
        [Parameter(Mandatory)]
        [string[]]$Arguments,
        [Parameter(Mandatory)]
        [string]$FailureMessage
    )

    & $FilePath @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$FailureMessage Exit code: $LASTEXITCODE"
    }
}

function Resolve-PostgresImageReference {
    param(
        [Parameter(Mandatory)]
        [string]$Image,
        [switch]$AllowTag
    )

    if ($Image -match '@sha256:[0-9a-f]{64}$') {
        return $Image
    }

    $digest = (& docker image inspect $Image --format '{{index .RepoDigests 0}}' 2>$null)
    if ($LASTEXITCODE -eq 0 -and $digest -and $digest.Trim() -match '@sha256:[0-9a-f]{64}$') {
        return $digest.Trim()
    }

    if ($AllowTag) {
        Write-Warning 'Using a mutable PostgreSQL image tag for a demo-only run. Production evidence must use an approved immutable digest.'
        return $Image
    }

    throw "PostgreSQL image '$Image' is not available as an immutable digest. Load the approved image first, pass an image@sha256 reference, or add -AllowTagWithoutDigestForDemo for a demo-only run."
}

if ($TargetSessions -lt $MinimumSessions) {
    throw '-TargetSessions must be greater than or equal to -MinimumSessions.'
}

try {
    if ($UseExistingDatabase) {
        if (-not $DatabaseUrl) {
            throw 'Supply -DatabaseUrl or TEST_DATABASE_URL when using -UseExistingDatabase.'
        }
    }
    else {
        $resolvedImage = Resolve-PostgresImageReference -Image $PostgresImage -AllowTag:$AllowTagWithoutDigestForDemo
        Write-Host "Starting disposable PostgreSQL container $containerName for capacity gate..."
        Invoke-Checked -FilePath 'docker' -Arguments @(
            'run', '-d', '--rm', '--name', $containerName,
            '-e', 'POSTGRES_USER=securetransmission',
            '-e', 'POSTGRES_PASSWORD=securetransmission_test',
            '-e', 'POSTGRES_DB=securetransmission',
            '-p', "127.0.0.1:$($PostgresHostPort):5432",
            $resolvedImage
        ) -FailureMessage 'Disposable PostgreSQL start failed.'
        $started = $true
        $ready = $false
        for ($attempt = 0; $attempt -lt 45; $attempt++) {
            & docker exec $containerName pg_isready -U securetransmission -d securetransmission | Out-Null
            if ($LASTEXITCODE -eq 0) {
                $ready = $true
                break
            }
            Start-Sleep -Seconds 1
        }
        if (-not $ready) {
            throw 'PostgreSQL did not become ready within 45 seconds.'
        }
        $DatabaseUrl = "postgres://securetransmission:securetransmission_test@127.0.0.1:$($PostgresHostPort)/securetransmission"
    }

    $env:TEST_DATABASE_URL = $DatabaseUrl
    if ($RunPostgresIntegration) {
        Write-Host 'Running PostgreSQL migration/integration suites...'
        Invoke-Checked -FilePath 'npm.cmd' -Arguments @('--prefix', 'server', 'run', 'test:postgres') -FailureMessage 'PostgreSQL integration suites failed.'
    }

    $env:RUN_CAPACITY_TEST = '1'
    $env:CAPACITY_MINIMUM_SESSION_COUNT = [string]$MinimumSessions
    $env:CAPACITY_SESSION_COUNT = [string]$TargetSessions
    Write-Host "Running control-plane capacity gate for $TargetSessions sessions; minimum accepted target is $MinimumSessions..."
    Invoke-Checked -FilePath 'npm.cmd' -Arguments @('--prefix', 'server', 'run', 'test:capacity') -FailureMessage 'Control-plane capacity gate failed.'

    [pscustomobject]@{
        kind = 'secure-transmission.capacity-gate.completed.v1'
        target_sessions = $TargetSessions
        minimum_sessions = $MinimumSessions
        database = $(if ($UseExistingDatabase) { 'existing' } else { 'disposable-postgres' })
        note = 'Control-plane only. This does not prove packet throughput, IPsec/XFRM, N+1 failover, application latency, or hardware capacity.'
    } | ConvertTo-Json -Compress
}
finally {
    if ($null -eq $previousDatabaseUrl) { Remove-Item Env:TEST_DATABASE_URL -ErrorAction SilentlyContinue } else { $env:TEST_DATABASE_URL = $previousDatabaseUrl }
    if ($null -eq $previousRunCapacity) { Remove-Item Env:RUN_CAPACITY_TEST -ErrorAction SilentlyContinue } else { $env:RUN_CAPACITY_TEST = $previousRunCapacity }
    if ($null -eq $previousCapacitySessionCount) { Remove-Item Env:CAPACITY_SESSION_COUNT -ErrorAction SilentlyContinue } else { $env:CAPACITY_SESSION_COUNT = $previousCapacitySessionCount }
    if ($null -eq $previousCapacityMinimumSessionCount) { Remove-Item Env:CAPACITY_MINIMUM_SESSION_COUNT -ErrorAction SilentlyContinue } else { $env:CAPACITY_MINIMUM_SESSION_COUNT = $previousCapacityMinimumSessionCount }
    if ($started) {
        docker rm -f $containerName | Out-Null
    }
}
