[CmdletBinding()]
param(
    [ValidateSet(
        'setup',
        'refresh',
        'start',
        'stop',
        'status',
        'logs',
        'register-device',
        'build-client',
        'verify-hexdns'
    )]
    [string]$Action = 'setup',
    [string]$LanAddress,
    [string]$LanCidr = '192.168.0.0/24',
    [string]$PublicFqdn = 'secure-transmission.local',
    [ValidateSet('local-hosts', 'hexdns')]
    [string]$NameResolutionMode = 'local-hosts',
    [string]$ManagementDeviceIp,
    [string]$AdminUsername = 'demo.admin',
    [string]$AdminDisplayName = 'Demo Administrator',
    [switch]$GenerateAdminPassword,
    [switch]$BootstrapAdmin,
    [string]$DeviceIp,
    [string]$DeviceMac,
    [string]$DeviceHostname,
    [string]$AdminPasswordFile,
    [string]$MfaCodeFile,
    [string]$ClientProductVersion = '0.1.14',
    [switch]$RegisterBuiltClient,
    [string]$HexDnsResolver,
    [switch]$ReleaseWindowsIkePorts,
    [switch]$IntegratedIke,
    [switch]$ReuseValidatedCertificates
)

$ErrorActionPreference = 'Stop'
$PublicFqdnWasExplicit = $PSBoundParameters.ContainsKey('PublicFqdn')
$NameResolutionModeWasExplicit =
    $PSBoundParameters.ContainsKey('NameResolutionMode')

if ($null -ne $LanAddress) { $LanAddress = $LanAddress.Trim() }
if ($null -ne $LanCidr) { $LanCidr = $LanCidr.Trim() }
if ($null -ne $PublicFqdn) { $PublicFqdn = $PublicFqdn.Trim() }
if ($null -ne $HexDnsResolver) { $HexDnsResolver = $HexDnsResolver.Trim() }
if ($null -ne $ManagementDeviceIp) {
    $ManagementDeviceIp = $ManagementDeviceIp.Trim()
}

$RepositoryRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$ComposeFile = Join-Path $RepositoryRoot 'compose.yaml'
$BuildComposeFile = Join-Path $RepositoryRoot 'compose.build.yaml'
$DemoAccessComposeFile = Join-Path $RepositoryRoot 'compose.demo-access.yaml'
$PrepareStrongSwanDemoScript =
    Join-Path $RepositoryRoot 'scripts\demo\prepare-local-strongswan-demo.ps1'
$TestIntegratedIkeHostScript =
    Join-Path $RepositoryRoot 'scripts\demo\test-integrated-ike-host.ps1'
$BootstrapIntegratedGatewayScript =
    Join-Path $RepositoryRoot 'scripts\demo\bootstrap-demo-integrated-gateway.ps1'
$ConfigureLocalDemoHostScript =
    Join-Path $RepositoryRoot 'scripts\demo\configure-local-demo-host.ps1'
$BuildWindowsClientScript =
    Join-Path $RepositoryRoot 'scripts\windows\build-windows-client-release.ps1'
$RegisterGenericClientPackageScript =
    Join-Path $RepositoryRoot 'scripts\demo\register-generic-client-package.mjs'
$EnvFile = Join-Path $RepositoryRoot '.env.demo'
$RuntimeRoot = Join-Path $RepositoryRoot 'deploy\runtime'
$SecretsDirectory = Join-Path $RuntimeRoot 'secrets'
$TlsDirectory = Join-Path $RuntimeRoot 'tls'
$TrustDirectory = Join-Path $RuntimeRoot 'trust'
$AdminMfaQrFile = Join-Path $SecretsDirectory 'demo-admin-mfa-qr.svg'
$StateDirectory = Join-Path $RepositoryRoot 'deploy\state'
$GateDirectory = Join-Path $StateDirectory 'gates'
$ClientReleaseDirectory = Join-Path $RepositoryRoot 'client\windows\artifacts\release'
$TunnelAssertionPrivateKey = Join-Path $SecretsDirectory 'tunnel-assertion-private.pem'
$TunnelAssertionPublicKey = Join-Path $TrustDirectory 'tunnel-assertion-public.pem'
$PolicySigningPrivateKey = Join-Path $SecretsDirectory 'policy-signing-private.pem'
$PolicySigningPublicKey = Join-Path $TrustDirectory 'policy-signing-public.pem'
$FirewallPolicyPrivateKey = Join-Path $SecretsDirectory 'firewall-policy-signing-private.pem'
$FirewallPolicyPublicKey = Join-Path $TrustDirectory 'firewall-policy-signing-public.pem'
$GenerateBootstrapMaterialScript =
    Join-Path $RepositoryRoot 'deploy\demo\generate-bootstrap-material.sh'

function Invoke-Docker {
    param([Parameter(Mandatory)][string[]]$DockerArguments)
    & docker @DockerArguments
    if ($LASTEXITCODE -ne 0) {
        throw "docker $($DockerArguments -join ' ') failed with exit code $LASTEXITCODE"
    }
}

function Invoke-DockerCapture {
    param([Parameter(Mandatory)][string[]]$DockerArguments)

    $previousErrorActionPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = @(& docker @DockerArguments 2>&1)
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }
    if ($exitCode -ne 0) {
        $output | ForEach-Object { Write-Host ([string]$_) }
        throw "docker $($DockerArguments -join ' ') failed with exit code $exitCode"
    }
    return @($output | ForEach-Object { [string]$_ })
}

function Sync-DemoDatabasePassword {
    param([Parameter(Mandatory)][string[]]$ComposeArguments)

    # A retained local-db volume may have been initialized by an earlier demo
    # configuration. Rotate only the demo PostgreSQL role through the
    # container-local trusted socket, reading the current secret from its
    # mounted file and never placing the password in the host command line.
    $databaseUserLine = Get-Content -LiteralPath $EnvFile |
        Where-Object { $_ -match '^POSTGRES_USER=' } |
        Select-Object -First 1
    $databaseUser = if ($databaseUserLine) {
        $databaseUserLine.Substring('POSTGRES_USER='.Length)
    }
    else {
        ''
    }
    if ($databaseUser -notmatch '^[a-z_][a-z0-9_]{0,62}$') {
        throw 'POSTGRES_USER must be one lowercase PostgreSQL role identifier for the local demo.'
    }

    $syncSql = @'
DO $secure_transmission$
DECLARE
  demo_password text := btrim(pg_read_file('/run/secrets/postgres_password'));
BEGIN
  EXECUTE format('ALTER ROLE %I PASSWORD %L', current_user, demo_password);
END
$secure_transmission$;
'@
    Write-Host 'Synchronizing the retained demo database role with the current file-sourced password...'
    Invoke-Docker ($ComposeArguments + @(
        'exec', '-T', 'database',
        'psql', '--username', $databaseUser, '--dbname', 'postgres',
        '--set=ON_ERROR_STOP=1', '--command', $syncSql
    ))
}

function Test-DemoActiveAdministratorExists {
    param([Parameter(Mandatory)][string[]]$ComposeArguments)

    $databaseUserLine = Get-Content -LiteralPath $EnvFile |
        Where-Object { $_ -match '^POSTGRES_USER=' } |
        Select-Object -First 1
    $databaseUser = if ($databaseUserLine) {
        $databaseUserLine.Substring('POSTGRES_USER='.Length)
    }
    else {
        ''
    }
    if ($databaseUser -notmatch '^[a-z_][a-z0-9_]{0,62}$') {
        throw 'POSTGRES_USER must be one lowercase PostgreSQL role identifier for the local demo.'
    }
    $sql = "SELECT EXISTS(SELECT 1 FROM identities WHERE status='active' AND 'admin'=ANY(roles));"
    $previousErrorActionPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & docker @($ComposeArguments + @(
            'exec', '-T', 'database',
            'psql', '--username', $databaseUser,
            '--dbname', 'secure_transmission',
            '--tuples-only', '--no-align', '--command', $sql
        )) 2>&1
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }
    if ($exitCode -ne 0) {
        $output | ForEach-Object { Write-Host $_ }
        throw "Could not inspect existing demo administrator state (exit code $exitCode)."
    }
    $answer = $output | Where-Object { $_ -match '^[tf]$' } | Select-Object -Last 1
    return $answer -eq 't'
}

function Sync-DemoAdminMfaQr {
    param(
        [Parameter(Mandatory)][string[]]$ComposeArguments,
        [Parameter(Mandatory)][string]$Username,
        [Parameter(Mandatory)][string]$QrFile
    )

    Write-Host "Synchronizing the protected MFA enrollment QR for $Username..."
    $arguments = $ComposeArguments + @(
        'run', '--rm', '--no-deps',
        'api-a', 'node', 'dist/cli/demo-admin-mfa-enrollment.js',
        '--username', $Username,
        '--repair-unreadable', 'true'
    )
    $previousErrorActionPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & docker @arguments 2>&1
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }
    if ($exitCode -ne 0) {
        $output | ForEach-Object { Write-Host $_ }
        throw "Demo administrator MFA synchronization failed with exit code $exitCode"
    }
    $record = $output | Where-Object { $_ -match '^\{"id"' } | Select-Object -Last 1
    if (-not $record) {
        throw 'Demo administrator MFA synchronization returned no JSON record.'
    }
    $result = $record | ConvertFrom-Json
    $qrCodeDataUri = [string]$result.mfa_enrollment.qr_code_data_uri
    if ($qrCodeDataUri -notmatch '^data:image/svg\+xml;base64,(?<payload>[A-Za-z0-9+/=]+)$') {
        throw 'Demo administrator MFA synchronization returned no QR code.'
    }
    Repair-DemoRequiredFilePath -Path $QrFile
    [System.IO.File]::WriteAllBytes($QrFile, [System.Convert]::FromBase64String($Matches['payload']))
    Protect-DemoTemporaryInput $QrFile

    if ([bool]$result.mfa_rotated) {
        Write-Host (
            'The previous demo MFA seed could not be read with the active ' +
            'field-encryption key. A replacement seed was generated and all ' +
            'old administrator sessions were revoked.') -ForegroundColor Yellow
        Write-Host 'Delete the old authenticator entry and scan the QR below again.' -ForegroundColor Yellow
    }
    Write-Host "Current MFA enrollment QR saved to: $QrFile" -ForegroundColor Yellow
    Write-Host 'Scan it locally. This protected demo QR is refreshed on every setup/start.' -ForegroundColor Yellow
}

function Write-DemoGeneratedMaterialBundle {
    param(
        [Parameter(Mandatory)][string[]]$OutputLines,
        [switch]$OnlyTls
    )

    $targetPaths = @{
        'tls/demo-ca.pem' = Join-Path $TlsDirectory 'demo-ca.pem'
        'tls/fullchain.pem' = Join-Path $TlsDirectory 'fullchain.pem'
        'tls/privkey.pem' = Join-Path $TlsDirectory 'privkey.pem'
        'secrets/demo-ca-private.pem' =
            Join-Path $SecretsDirectory 'demo-ca-private.pem'
    }
    if (-not $OnlyTls) {
        $targetPaths['secrets/policy-signing-private.pem'] =
            Join-Path $SecretsDirectory 'policy-signing-private.pem'
        $targetPaths['trust/policy-signing-public.pem'] =
            Join-Path $TrustDirectory 'policy-signing-public.pem'
        $targetPaths['secrets/tunnel-assertion-private.pem'] =
            $TunnelAssertionPrivateKey
        $targetPaths['trust/tunnel-assertion-public.pem'] =
            $TunnelAssertionPublicKey
        $targetPaths['secrets/firewall-policy-signing-private.pem'] =
            $FirewallPolicyPrivateKey
        $targetPaths['trust/firewall-policy-signing-public.pem'] =
            $FirewallPolicyPublicKey
    }

    $written = @{}
    $currentName = ''
    $currentContent = [System.Text.StringBuilder]::new()
    foreach ($line in $OutputLines) {
        if ($line -match '^__SECURE_TRANSMISSION_DEMO_FILE__(.+)$') {
            if (-not [string]::IsNullOrWhiteSpace($currentName)) {
                throw 'Demo bootstrap material bundle started a file before ending the previous file.'
            }
            $currentName = $Matches[1]
            if (-not $targetPaths.ContainsKey($currentName)) {
                throw "Demo bootstrap material bundle included an unexpected file: $currentName"
            }
            [void]$currentContent.Clear()
            continue
        }
        if ($line -ceq '__SECURE_TRANSMISSION_DEMO_END__') {
            if ([string]::IsNullOrWhiteSpace($currentName)) {
                throw 'Demo bootstrap material bundle ended a file before starting one.'
            }
            $targetPath = $targetPaths[$currentName]
            $targetDirectory = Split-Path -Parent $targetPath
            New-Item -ItemType Directory -Force -Path $targetDirectory | Out-Null
            [IO.File]::WriteAllBytes(
                $targetPath,
                [Convert]::FromBase64String($currentContent.ToString()))
            $written[$currentName] = $true
            $currentName = ''
            [void]$currentContent.Clear()
            continue
        }
        if (-not [string]::IsNullOrWhiteSpace($currentName)) {
            [void]$currentContent.Append($line.Trim())
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($currentName)) {
        throw 'Demo bootstrap material bundle ended before closing the current file.'
    }
    $missing = @($targetPaths.Keys | Where-Object { -not $written.ContainsKey($_) })
    if ($missing.Count -gt 0) {
        throw (
            'Demo bootstrap material bundle did not include expected files: ' +
            ($missing -join ', '))
    }
}

function Invoke-DemoBootstrapMaterialGenerator {
    param([switch]$OnlyTls)

    if (-not (Test-Path -LiteralPath $GenerateBootstrapMaterialScript -PathType Leaf)) {
        throw "Demo bootstrap material generator is missing: $GenerateBootstrapMaterialScript"
    }

    Invoke-Docker @('pull', 'alpine:3.21')
    $generatorArguments = @(
        'run', '--rm',
        '--volume', "$(Convert-ToComposePath $GenerateBootstrapMaterialScript):/generate-bootstrap-material.sh:ro",
        '--env', "DEMO_IP=$LanAddress",
        '--env', "DEMO_FQDN=$PublicFqdn",
        '--env', 'DEMO_EMIT_FILE_BUNDLE=true'
    )
    if ($OnlyTls) {
        $generatorArguments += @('--env', 'DEMO_GENERATE_ONLY_TLS=true')
    }
    $generatorArguments += @(
        'alpine:3.21', 'sh', '/generate-bootstrap-material.sh'
    )
    $output = & docker @generatorArguments
    if ($LASTEXITCODE -ne 0) {
        throw "docker $($generatorArguments -join ' ') failed with exit code $LASTEXITCODE"
    }
    Write-DemoGeneratedMaterialBundle -OutputLines $output -OnlyTls:$OnlyTls
}

function Get-DemoLanAddress {
    $output = ipconfig.exe
    $candidates = foreach ($line in $output) {
        if ($line -match 'IPv4[^:]*:\s*([0-9]+(?:\.[0-9]+){3})') {
            $address = $Matches[1]
            if ($address -notlike '127.*' -and $address -notlike '169.254.*') {
                $address
            }
        }
    }
    $selected = $candidates | Select-Object -First 1
    if (-not $selected) {
        throw 'Could not discover a LAN IPv4 address. Supply -LanAddress explicitly.'
    }
    return $selected
}

function Assert-Ikev2HostPortsAvailable {
    $ikeExt = Get-CimInstance `
        -ClassName Win32_Service `
        -Filter "Name='IKEEXT'" `
        -ErrorAction SilentlyContinue
    if ($null -eq $ikeExt -or $ikeExt.State -ne 'Running') {
        return
    }

    $ownedPorts = @(
        Get-NetUDPEndpoint `
            -LocalPort 500, 4500 `
            -ErrorAction SilentlyContinue |
            Where-Object { $_.OwningProcess -eq $ikeExt.ProcessId })
    if ($ownedPorts.Count -eq 0) {
        return
    }

    throw (
        'Windows IKEEXT owns UDP 500/4500, so Docker strongSwan cannot ' +
        'publish the local IKEv2 gateway. On this dedicated validation ' +
        'host, rerun this command with -ReleaseWindowsIkePorts or first ' +
        'run scripts\demo\configure-local-demo-host.ps1 with ' +
        '-ConfigureIntegratedIke -ReleaseWindowsIkePorts. This temporarily ' +
        'disables Windows-native IPsec/VPN on the server PC; production ' +
        'gateways require a dedicated Linux host or VM and IP address.')
}

function Invoke-LocalDemoHostPreparation {
    if (-not (Test-Path -LiteralPath $ConfigureLocalDemoHostScript -PathType Leaf)) {
        throw "Local demo host preparation script is missing: $ConfigureLocalDemoHostScript"
    }

    $hostPreparationArguments = @{
        LanAddress = $LanAddress
        LanCidr = $LanCidr
        ManagementDeviceIp = $ManagementDeviceIp
        DemoCaCertificatePath = $demoCaPath
        PortalDnsName = $PublicFqdn
    }
    if ($NameResolutionMode -eq 'hexdns') {
        $hostPreparationArguments.SkipHostsFilePin = $true
    }
    if ($IntegratedIke) {
        $hostPreparationArguments.ConfigureIntegratedIke = $true
    }
    if ($ReleaseWindowsIkePorts) {
        $hostPreparationArguments.ReleaseWindowsIkePorts = $true
    }

    & $ConfigureLocalDemoHostScript @hostPreparationArguments
    if (-not $?) {
        throw 'Local demo host firewall and IKEv2 port preparation failed.'
    }
}

function New-RandomHex {
    param([Parameter(Mandatory)][int]$ByteCount)
    $bytes = New-Object byte[] $ByteCount
    $generator = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $generator.GetBytes($bytes)
    }
    finally {
        $generator.Dispose()
    }
    return (($bytes | ForEach-Object { $_.ToString('x2') }) -join '')
}

function Write-Utf8WithoutBom {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Value
    )
    $encoding = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Value, $encoding)
}

function Test-DemoNonEmptyFile {
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return $false
    }
    return (Get-Item -LiteralPath $Path).Length -gt 0
}

function Repair-DemoRequiredFilePath {
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        return
    }

    $entries = @(Get-ChildItem -LiteralPath $Path -Force)
    if ($entries.Count -gt 0) {
        throw (
            'A required demo file path is an unexpected non-empty directory. ' +
            "Move it out of the runtime tree and rerun setup: $Path")
    }

    Remove-Item -LiteralPath $Path -Force
    Write-Host (
        'Removed an empty directory that Docker created for a missing demo file: ' +
        $Path) -ForegroundColor Yellow
}

function Assert-ReusableDemoCertificates {
    param([Parameter(Mandatory)][string]$ExpectedLanAddress)

    $requiredPaths = @(
        (Join-Path $TlsDirectory 'demo-ca.pem'),
        (Join-Path $TlsDirectory 'fullchain.pem'),
        (Join-Path $TlsDirectory 'privkey.pem'),
        (Join-Path $SecretsDirectory 'demo-ca-private.pem'),
        (Join-Path $RuntimeRoot 'tunnel\tunnel-ca.pem'),
        (Join-Path $RuntimeRoot 'tunnel\tunnel-ca-key.pem'),
        (Join-Path $RuntimeRoot 'tunnel\tunnel-ca.crl.pem'),
        (Join-Path $RuntimeRoot 'tunnel\gateway.pem'),
        (Join-Path $RuntimeRoot 'tunnel\gateway-key.pem'),
        (Join-Path $RuntimeRoot 'tunnel\app.pem'),
        (Join-Path $RuntimeRoot 'tunnel\app-key.pem'),
        (Join-Path $RuntimeRoot 'tunnel\gateway-agent-client.pem'),
        (Join-Path $RuntimeRoot 'tunnel\gateway-agent-client-key.pem')
    )
    $missing = @($requiredPaths | Where-Object {
        -not (Test-Path -LiteralPath $_ -PathType Leaf) -or
        (Get-Item -LiteralPath $_).Length -le 0
    })
    if ($missing.Count -gt 0) {
        throw (
            '-ReuseValidatedCertificates requires a complete existing demo PKI. ' +
            "Missing or empty: $($missing -join ', ')")
    }

    $gatewayCertificate =
        [Security.Cryptography.X509Certificates.X509Certificate2]::new(
            (Join-Path $RuntimeRoot 'tunnel\gateway.pem'))
    $webCertificate =
        [Security.Cryptography.X509Certificates.X509Certificate2]::new(
            (Join-Path $TlsDirectory 'fullchain.pem'))
    $minimumExpiry = (Get-Date).ToUniversalTime().AddHours(24)
    if ($gatewayCertificate.NotAfter.ToUniversalTime() -le $minimumExpiry -or
        $webCertificate.NotAfter.ToUniversalTime() -le $minimumExpiry) {
        throw '-ReuseValidatedCertificates refused certificates with less than 24 hours remaining.'
    }
    $gatewayCommonName = $gatewayCertificate.GetNameInfo(
        [Security.Cryptography.X509Certificates.X509NameType]::SimpleName,
        $false)
    if ($gatewayCommonName -cne $ExpectedLanAddress) {
        throw (
            "The reusable gateway certificate is configured for $gatewayCommonName, " +
            "not $ExpectedLanAddress.")
    }
    Write-Host (
        "Reusing the complete, previously validated demo PKI for $ExpectedLanAddress; " +
        'online OpenSSL preparation was skipped.') -ForegroundColor Yellow
}

function Convert-ToComposePath {
    param([Parameter(Mandatory)][string]$Path)
    return ([System.IO.Path]::GetFullPath($Path) -replace '\\', '/')
}

function Get-DemoEnvironmentValue {
    param([Parameter(Mandatory)][string]$Name)

    $line = Get-Content -LiteralPath $EnvFile |
        Where-Object { $_ -like "${Name}=*" } |
        Select-Object -First 1
    if (-not $line) {
        throw "The demo environment is missing $Name."
    }
    $value = $line.Substring($Name.Length + 1).Trim()
    if ([string]::IsNullOrWhiteSpace($value)) {
        throw "The demo environment value $Name is empty."
    }
    return $value
}

function Assert-DemoAppliedMigrationsCurrent {
    param([Parameter(Mandatory)][string[]]$ComposeArguments)

    $migrationDirectory = Join-Path $RepositoryRoot 'server\migrations'
    $sourceMigrations = @(
        Get-ChildItem -LiteralPath $migrationDirectory -File |
            Where-Object { $_.Name -match '^\d+_[a-z0-9_-]+\.sql$' } |
            Sort-Object Name
    )
    if ($sourceMigrations.Count -eq 0) {
        throw 'No source database migrations were found.'
    }
    foreach ($requiredPrefix in @('028_', '029_', '030_', '031_', '032_')) {
        if (-not ($sourceMigrations.Name -like "${requiredPrefix}*")) {
            throw "The required $requiredPrefix demo migration is missing from the source tree."
        }
    }

    $databaseUser = Get-DemoEnvironmentValue -Name 'POSTGRES_USER'
    if ($databaseUser -notmatch '^[a-z_][a-z0-9_]{0,62}$') {
        throw 'POSTGRES_USER must be one lowercase PostgreSQL role identifier for the local demo.'
    }
    $sql = "SELECT version || '|' || checksum FROM schema_migrations ORDER BY version;"
    $output = @(Invoke-DockerCapture ($ComposeArguments + @(
        'exec', '-T', 'database',
        'psql', '--username', $databaseUser,
        '--dbname', 'secure_transmission',
        '--tuples-only', '--no-align', '--command', $sql
    )))
    $applied = @{}
    foreach ($line in $output) {
        $trimmed = $line.Trim()
        if ($trimmed -match '^(?<version>\d+_[a-z0-9_-]+\.sql)\|(?<checksum>[a-f0-9]{64})$') {
            if ($applied.ContainsKey($Matches['version'])) {
                throw "The database reported duplicate migration $($Matches['version'])."
            }
            $applied[$Matches['version']] = $Matches['checksum']
        }
    }
    if ($applied.Count -ne $sourceMigrations.Count) {
        throw (
            'The running database migration count does not match the current source tree: ' +
            "$($applied.Count) applied, $($sourceMigrations.Count) expected.")
    }
    foreach ($migration in $sourceMigrations) {
        $expected = (Get-FileHash -LiteralPath $migration.FullName -Algorithm SHA256).
            Hash.ToLowerInvariant()
        if (-not $applied.ContainsKey($migration.Name)) {
            throw "The running database is missing migration $($migration.Name)."
        }
        if ([string]$applied[$migration.Name] -cne $expected) {
            throw "The running database checksum for $($migration.Name) does not match current source."
        }
    }
    Write-Host (
        "Verified $($sourceMigrations.Count) database migrations through " +
        "$($sourceMigrations[-1].Name).") -ForegroundColor Green
}

function Assert-DemoRunningImagesCurrent {
    param(
        [Parameter(Mandatory)][string[]]$ComposeArguments,
        [string[]]$AdditionalSourceServices = @()
    )

    $expectedImages = @{
        'api-a' = Get-DemoEnvironmentValue -Name 'API_IMAGE'
        'api-b' = Get-DemoEnvironmentValue -Name 'API_IMAGE'
        'web' = Get-DemoEnvironmentValue -Name 'WEB_IMAGE'
    }
    $servicesToVerify = @('api-a', 'api-b', 'web')
    if ($IntegratedIke) {
        $integratedImages = [ordered]@{
            'demo-app' = 'secure-transmission-demo-app:demo'
            'demo-tunnel-proxy' = 'secure-transmission-demo-tunnel-proxy:demo'
            'strongswan-gateway' = 'secure-transmission-strongswan:local'
            'firewall-reconciler' = 'secure-transmission-firewall-reconciler:demo'
            'gateway-agent' = 'secure-transmission-gateway-agent:demo'
        }
        foreach ($service in $integratedImages.Keys) {
            $expectedImages[$service] = $integratedImages[$service]
            $servicesToVerify += $service
        }
    }
    $optionalSourceImages = @{
        'demo-app' = 'secure-transmission-demo-app:demo'
        'demo-gateway' = 'secure-transmission-demo-gateway:demo'
    }
    foreach ($service in @($AdditionalSourceServices)) {
        if (-not $optionalSourceImages.ContainsKey($service)) {
            throw "Unknown optional source-built demo service in freshness evidence: $service"
        }
        $expectedImages[$service] = $optionalSourceImages[$service]
        if ($servicesToVerify -notcontains $service) {
            $servicesToVerify += $service
        }
    }

    foreach ($service in $servicesToVerify) {
        $containerId = @(
            Invoke-DockerCapture ($ComposeArguments + @('ps', '-q', $service)) |
                Where-Object { $_.Trim() -match '^[a-f0-9]{12,64}$' }
        ) | Select-Object -Last 1
        if ([string]::IsNullOrWhiteSpace($containerId)) {
            throw "The refreshed $service container is not running."
        }
        $runningImage = @(
            Invoke-DockerCapture @('inspect', '--format', '{{.Image}}', $containerId) |
                Where-Object { $_.Trim() -match '^sha256:[a-f0-9]{64}$' }
        ) | Select-Object -Last 1
        $builtImage = @(
            Invoke-DockerCapture @(
                'image', 'inspect', '--format', '{{.Id}}', $expectedImages[$service]) |
                Where-Object { $_.Trim() -match '^sha256:[a-f0-9]{64}$' }
        ) | Select-Object -Last 1
        if ([string]::IsNullOrWhiteSpace($runningImage) -or
            [string]::IsNullOrWhiteSpace($builtImage) -or
            $runningImage.Trim() -cne $builtImage.Trim()) {
            throw "$service is not running the image that was just built and tagged."
        }
    }
    if ($servicesToVerify.Count -eq 3) {
        Write-Host 'Verified both API replicas and the web service use the current built images.' -ForegroundColor Green
    }
    else {
        Write-Host (
            'Verified current built image IDs for: ' +
            ($servicesToVerify -join ', ')) -ForegroundColor Green
    }
}

function Assert-DemoWebSourceCurrent {
    param([Parameter(Mandatory)][string[]]$ComposeArguments)

    $webRoot = [IO.Path]::GetFullPath((Join-Path $RepositoryRoot 'web')).TrimEnd('\')
    $webPrefix = $webRoot + '\'
    $sourceFiles = @(
        Get-Item -LiteralPath (Join-Path $webRoot 'index.html')
        Get-Item -LiteralPath (Join-Path $webRoot 'styles.css')
        foreach ($directoryName in @('access', 'js', 'tools')) {
            Get-ChildItem -LiteralPath (Join-Path $webRoot $directoryName) -Recurse -File
        }
    )
    $expected = @{}
    foreach ($file in $sourceFiles) {
        $fullPath = [IO.Path]::GetFullPath($file.FullName)
        if (-not $fullPath.StartsWith(
                $webPrefix,
                [StringComparison]::OrdinalIgnoreCase)) {
            throw "A web source file escaped the expected source root: $fullPath"
        }
        $relativePath = $fullPath.Substring($webPrefix.Length).Replace('\', '/')
        $expected[$relativePath] =
            (Get-FileHash -LiteralPath $fullPath -Algorithm SHA256).
                Hash.ToLowerInvariant()
    }
    $containerPaths = @(
        $expected.Keys |
            Sort-Object |
            ForEach-Object { "/usr/share/nginx/html/$_" }
    )
    $output = @(Invoke-DockerCapture ($ComposeArguments + @(
        'exec', '-T', 'web', 'sha256sum'
    ) + $containerPaths))
    $actual = @{}
    foreach ($line in $output) {
        if ($line.Trim() -match (
                '^(?<hash>[a-f0-9]{64})\s+\*?' +
                '/usr/share/nginx/html/(?<path>.+)$')) {
            $actual[$Matches['path']] = $Matches['hash']
        }
    }
    if ($actual.Count -ne $expected.Count) {
        throw (
            'The running web image did not expose the complete current UI file set: ' +
            "$($actual.Count) observed, $($expected.Count) expected.")
    }
    foreach ($relativePath in $expected.Keys) {
        if (-not $actual.ContainsKey($relativePath) -or
            [string]$actual[$relativePath] -cne [string]$expected[$relativePath]) {
            throw "The running web image is stale for $relativePath."
        }
    }
    Write-Host "Verified $($expected.Count) running UI files against current source hashes." -ForegroundColor Green
}

function Invoke-DemoHttpsRequest {
    param(
        [Parameter(Mandatory)][string]$Uri,
        [Parameter(Mandatory)][int]$Port,
        [switch]$ReturnBody
    )

    $arguments = @(
        '--cacert', $demoCaPath,
        '--ssl-no-revoke',
        '--silent',
        '--show-error',
        '--fail',
        '--connect-timeout', '5',
        '--max-time', '15',
        '--resolve', "${PublicFqdn}:${Port}:${LanAddress}"
    )
    if (-not $ReturnBody) {
        $arguments += @('--output', 'NUL')
    }
    $arguments += $Uri
    $previousErrorActionPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = @(& curl.exe @arguments 2>&1)
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }
    if ($exitCode -ne 0) {
        $output | ForEach-Object { Write-Host ([string]$_) }
        throw "HTTPS verification failed for $Uri with curl exit code $exitCode."
    }
    if ($ReturnBody) {
        return ($output -join [Environment]::NewLine)
    }
}

function Assert-DemoCurrentDeployment {
    param(
        [Parameter(Mandatory)][string[]]$ComposeArguments,
        [string[]]$AdditionalSourceServices = @()
    )

    $readyPayload = Invoke-DemoHttpsRequest `
        -Uri $readyUrl `
        -Port 8443 `
        -ReturnBody
    $readyRecord = $readyPayload | ConvertFrom-Json
    if ([string]$readyRecord.status -cne 'ready' -or
        [string]$readyRecord.checks.database -cne 'ok' -or
        [string]$readyRecord.checks.schema -cne 'ok') {
        throw 'The refreshed API did not report database/schema readiness.'
    }
    Invoke-DemoHttpsRequest -Uri $adminUrl -Port $adminPortalPort
    Invoke-DemoHttpsRequest -Uri "${url}access/" -Port 8443
    Assert-DemoAppliedMigrationsCurrent -ComposeArguments $ComposeArguments
    Assert-DemoRunningImagesCurrent `
        -ComposeArguments $ComposeArguments `
        -AdditionalSourceServices $AdditionalSourceServices
    Assert-DemoWebSourceCurrent -ComposeArguments $ComposeArguments
    Write-Host 'Verified current API readiness plus administrator and access UI endpoints.' -ForegroundColor Green
}

function Assert-DemoHexDnsResolution {
    param(
        [Parameter(Mandatory)][string]$ExpectedAddress,
        [Parameter(Mandatory)][string]$ResolverAddress,
        [Parameter(Mandatory)][string]$DnsName
    )

    $canonicalName = 'securetransmission.local'
    if ($DnsName -cne $canonicalName) {
        throw (
            "HexDNS verification requires the canonical name $canonicalName; " +
            "received '$DnsName'. The hyphenated local-demo name is a separate compatibility mode.")
    }
    Assert-DemoCanonicalIPv4 -Value $ExpectedAddress -Name 'LanAddress'
    Assert-DemoCanonicalIPv4 -Value $ResolverAddress -Name 'HexDnsResolver'
    if (-not (Get-Command Resolve-DnsName -ErrorAction SilentlyContinue)) {
        throw 'Resolve-DnsName is required for read-only HexDNS verification.'
    }

    $hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    $hostsLines = @([IO.File]::ReadAllLines($hostsPath))
    $taggedOverrides = @(
        $hostsLines |
            Where-Object { $_ -match '#\s*Secure Transmission local validation\s*$' }
    )
    if ($taggedOverrides.Count -gt 0) {
        throw (
            'HexDNS verification rejected the tagged Secure Transmission local ' +
            "hosts-file override in $hostsPath. Remove only that reviewed tagged " +
            'line before treating DNS as HexDNS-backed.')
    }
    $canonicalHostsOverrides = @(
        foreach ($line in $hostsLines) {
            $record = ($line -split '#', 2)[0].Trim()
            if ([string]::IsNullOrWhiteSpace($record)) {
                continue
            }
            $fields = @($record -split '\s+')
            if ($fields.Count -gt 1 -and
                @($fields[1..($fields.Count - 1)] |
                    Where-Object { $_.TrimEnd('.').ToLowerInvariant() -ceq $canonicalName }).Count -gt 0) {
                $line
            }
        }
    )
    if ($canonicalHostsOverrides.Count -gt 0) {
        throw (
            "HexDNS verification rejected a hosts-file answer for $canonicalName. " +
            'Acceptance requires DNS resolution, not a local override.')
    }

    function Resolve-ExpectedDemoAddress {
        param(
            [string]$Server,
            [switch]$TcpOnly,
            [Parameter(Mandatory)][string]$PathName
        )

        $parameters = @{
            Name = $canonicalName
            Type = 'A'
            DnsOnly = $true
            NoHostsFile = $true
            QuickTimeout = $true
            ErrorAction = 'Stop'
        }
        if (-not [string]::IsNullOrWhiteSpace($Server)) {
            $parameters.Server = $Server
        }
        if ($TcpOnly) {
            $parameters.TcpOnly = $true
        }
        $answers = @(
            Resolve-DnsName @parameters |
                Where-Object { $_.Type -eq 'A' -and $_.IPAddress } |
                ForEach-Object { [string]$_.IPAddress } |
                Sort-Object -Unique
        )
        if ($answers.Count -ne 1 -or $answers[0] -cne $ExpectedAddress) {
            $observed = if ($answers.Count -eq 0) { '<no A answer>' } else { $answers -join ', ' }
            throw (
                "$PathName returned $observed for $canonicalName; " +
                "expected exactly $ExpectedAddress.")
        }
        return $answers[0]
    }

    $udpAnswer = Resolve-ExpectedDemoAddress `
        -Server $ResolverAddress `
        -PathName "HexDNS resolver $ResolverAddress over UDP"
    $tcpAnswer = Resolve-ExpectedDemoAddress `
        -Server $ResolverAddress `
        -TcpOnly `
        -PathName "HexDNS resolver $ResolverAddress over TCP"
    $systemAnswer = Resolve-ExpectedDemoAddress `
        -PathName 'the current Windows DNS resolver path'
    Write-Host (
        "HexDNS verification passed: $canonicalName -> $ExpectedAddress " +
        "(resolver UDP=$udpAnswer, resolver TCP=$tcpAnswer, system=$systemAnswer).") `
        -ForegroundColor Green
    Write-Host 'No hosts file, adapter DNS, firewall, or route state was changed.' -ForegroundColor Green
}

function Get-DemoHostInventory {
    param(
        [Parameter(Mandatory)][string]$LanAddress,
        [Parameter(Mandatory)][string]$LanCidr
    )

    $interfaces = @(
        [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
            Where-Object {
                if ($_.OperationalStatus -ne [System.Net.NetworkInformation.OperationalStatus]::Up) {
                    return $false
                }
                foreach ($unicast in $_.GetIPProperties().UnicastAddresses) {
                    if ($unicast.Address.ToString() -eq $LanAddress) {
                        return $true
                    }
                }
                return $false
            }
    )
    if ($interfaces.Count -ne 1) {
        throw "Exactly one active network interface must own the commissioned LAN address $LanAddress; found $($interfaces.Count)."
    }

    $compactMac = $interfaces[0].GetPhysicalAddress().ToString().ToUpperInvariant()
    if ($compactMac -notmatch '^[0-9A-F]{12}$' -or $compactMac -eq '000000000000') {
        throw "The active interface for $LanAddress has no usable 48-bit MAC address."
    }
    $macAddress = $compactMac -replace '([0-9A-F]{2})(?!$)', '$1:'
    $hostname = [System.Net.Dns]::GetHostName()
    if ([string]::IsNullOrWhiteSpace($hostname) -or $hostname.Length -gt 253) {
        throw 'The demo host name is unavailable or exceeds the device registry limit.'
    }

    return @(
        [pscustomobject]@{
            ip = $LanAddress
            mac = $macAddress
            hostname = $hostname
            classification = 'demo-host'
            discovery_method = 'commissioned-local-interface'
            discovery_scope = $LanCidr
        }
    )
}

function Assert-DemoCanonicalIPv4 {
    param(
        [Parameter(Mandatory)][string]$Value,
        [Parameter(Mandatory)][string]$Name
    )

    $parsed = $null
    if (-not [System.Net.IPAddress]::TryParse($Value, [ref]$parsed) -or
        $parsed.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork -or
        $parsed.ToString() -ne $Value) {
        throw "$Name must be a canonical dotted-decimal IPv4 address."
    }
}

function ConvertTo-DemoMacAddress {
    param([Parameter(Mandatory)][string]$Value)

    $normalized = $Value.Trim().ToUpperInvariant().Replace('-', ':')
    if ($normalized -match '^[0-9A-F]{12}$') {
        $normalized = $normalized -replace '([0-9A-F]{2})(?!$)', '$1:'
    }
    if ($normalized -notmatch '^(?:[0-9A-F]{2}:){5}[0-9A-F]{2}$' -or
        $normalized -eq '00:00:00:00:00:00') {
        throw 'DeviceMac must be a real 48-bit MAC address such as 02:00:00:00:00:10.'
    }
    return $normalized
}

function Read-DemoRegularFileText {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Name
    )

    $item = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($item.PSIsContainer -or
        (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
        throw "$Name must identify a regular, non-symlink file."
    }
    return (Get-Content -LiteralPath $item.FullName -Raw).Trim()
}

function ConvertFrom-DemoSecureString {
    param([Parameter(Mandatory)][securestring]$Value)

    $pointer = [IntPtr]::Zero
    try {
        $pointer = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Value)
        return [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
    }
    finally {
        if ($pointer -ne [IntPtr]::Zero) {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
        }
    }
}

function Protect-DemoTemporaryInput {
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Temporary demo input does not exist: $Path"
    }
    $currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    & icacls.exe `
        $Path `
        '/inheritance:r' `
        '/grant:r' `
        "*${currentSid}:(F)" `
        '*S-1-5-18:(F)' *> $null
    if ($LASTEXITCODE -ne 0) {
        throw "Could not restrict the temporary demo input ACL: $Path"
    }
}

function Remove-DemoTemporaryInput {
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return
    }
    try {
        $length = (Get-Item -LiteralPath $Path).Length
        if ($length -gt 0) {
            [System.IO.File]::WriteAllBytes($Path, (New-Object byte[] $length))
        }
    }
    finally {
        Remove-Item -LiteralPath $Path -Force
    }
}

function Get-DemoPortalCertificateProfile {
    param(
        [Parameter(Mandatory)][string]$CertificatePath
    )

    if (-not (Test-Path -LiteralPath $CertificatePath -PathType Leaf)) {
        return $null
    }

    try {
        $certificate =
            [Security.Cryptography.X509Certificates.X509Certificate2]::new(
                $CertificatePath)
        $san = @(
            $certificate.Extensions |
                Where-Object { $_.Oid.Value -eq '2.5.29.17' }
        )
        return [pscustomobject]@{
            DnsName = $certificate.GetNameInfo(
                [Security.Cryptography.X509Certificates.X509NameType]::DnsName,
                $false)
            SubjectAlternativeName = if ($san.Count -eq 1) {
                $san[0].Format($true)
            }
            else {
                ''
            }
        }
    }
    catch {
        return [pscustomobject]@{
            DnsName = ''
            SubjectAlternativeName = ''
        }
    }
}

function Test-DemoPortalCertificateMatchesEndpoint {
    param(
        [Parameter(Mandatory)][string]$CertificatePath,
        [Parameter(Mandatory)][string]$ExpectedLanAddress,
        [Parameter(Mandatory)][string]$ExpectedFqdn
    )

    $profile = Get-DemoPortalCertificateProfile -CertificatePath $CertificatePath
    if ($null -eq $profile) {
        return $false
    }

    return (
        $profile.DnsName -ceq $ExpectedFqdn -and
        $profile.SubjectAlternativeName -match
            "(?m)(^|\s)DNS Name=$([regex]::Escape($ExpectedFqdn))(\s|$)" -and
        $profile.SubjectAlternativeName -match
            "(?m)(^|\s)IP Address=$([regex]::Escape($ExpectedLanAddress))(\s|$)")
}

function Move-StaleDemoPortalCertificates {
    param(
        [Parameter(Mandatory)][string]$Reason
    )

    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $retiredDirectory = Join-Path $RuntimeRoot "retired-pki\$stamp"
    New-Item -ItemType Directory -Force -Path $retiredDirectory | Out-Null

    $staleFiles = @(
        (Join-Path $TlsDirectory 'demo-ca.pem'),
        (Join-Path $TlsDirectory 'fullchain.pem'),
        (Join-Path $TlsDirectory 'privkey.pem'),
        (Join-Path $SecretsDirectory 'demo-ca-private.pem')
    )
    foreach ($staleFile in $staleFiles) {
        if (Test-Path -LiteralPath $staleFile -PathType Leaf) {
            Move-Item `
                -LiteralPath $staleFile `
                -Destination (Join-Path $retiredDirectory (Split-Path -Leaf $staleFile))
        }
    }

    Write-Host (
        "$Reason Retired stale demo portal PKI to $retiredDirectory; " +
        'setup will generate a certificate for the requested LAN address.') `
        -ForegroundColor Yellow
}

function Invoke-DemoInventoryRegistration {
    param(
        [Parameter(Mandatory)][string[]]$ComposeArguments,
        [Parameter(Mandatory)][string]$RepositoryRoot,
        [Parameter(Mandatory)][string]$PublicOrigin,
        [Parameter(Mandatory)][string]$AdminUsername,
        [Parameter(Mandatory)][string]$PasswordFile,
        [string]$TotpSecretFile,
        [string]$MfaCodeFile,
        [Parameter(Mandatory)][string]$InventoryFile
    )

    $scriptsMount = "$(Convert-ToComposePath (Join-Path $RepositoryRoot 'scripts')):/demo-scripts:ro"
    $passwordMount = "$(Convert-ToComposePath $PasswordFile):/run/demo-input/admin-password:ro"
    $inventoryMount = "$(Convert-ToComposePath $InventoryFile):/run/demo-input/devices.json:ro"
    if ([string]::IsNullOrWhiteSpace($TotpSecretFile) -eq [string]::IsNullOrWhiteSpace($MfaCodeFile)) {
        throw 'Supply exactly one of TotpSecretFile or MfaCodeFile for demo registration.'
    }
    $authMount = if ($TotpSecretFile) {
        "$(Convert-ToComposePath $TotpSecretFile):/run/demo-input/admin-totp:ro"
    }
    else {
        "$(Convert-ToComposePath $MfaCodeFile):/run/demo-input/admin-mfa-code:ro"
    }
    $authEnv = if ($TotpSecretFile) {
        'SECURE_TRANSMISSION_TOTP_SECRET_FILE=/run/demo-input/admin-totp'
    }
    else {
        'SECURE_TRANSMISSION_MFA_CODE_FILE=/run/demo-input/admin-mfa-code'
    }
    $arguments = $ComposeArguments + @(
        '--profile', 'operations',
        'run', '--rm', '--no-deps',
        '--volume', $scriptsMount,
        '--volume', $passwordMount,
        '--volume', $authMount,
        '--volume', $inventoryMount,
        '--env', 'SECURE_TRANSMISSION_BASE_URL=http://api-a:3000',
        '--env', "SECURE_TRANSMISSION_PUBLIC_ORIGIN=$PublicOrigin",
        '--env', "SECURE_TRANSMISSION_ADMIN_USERNAME=$AdminUsername",
        '--env', 'SECURE_TRANSMISSION_ADMIN_PASSWORD_FILE=/run/demo-input/admin-password',
        '--env', $authEnv,
        '--env', 'SECURE_TRANSMISSION_LAN_DEVICES_FILE=/run/demo-input/devices.json',
        '--env', 'SECURE_TRANSMISSION_MFA_MODULE=file:///app/dist/auth/mfa.js',
        'migrate',
        'node', '/demo-scripts/demo/register-lan-inventory.mjs'
    )

    Write-Host 'Registering quarantined LAN device inventory...'
    Invoke-Docker $arguments
}

function Invoke-DemoGenericClientPackageRegistration {
    param(
        [Parameter(Mandatory)][string[]]$ComposeArguments,
        [Parameter(Mandatory)][string]$RelativePath
    )

    if (-not (Test-Path -LiteralPath $RegisterGenericClientPackageScript -PathType Leaf)) {
        throw "The generic client registration helper is missing: $RegisterGenericClientPackageScript"
    }
    $passwordFile = Join-Path $SecretsDirectory (
        '.demo-client-register-password-' + [guid]::NewGuid().ToString('N') + '.tmp')
    $mfaCodeTempFile = Join-Path $SecretsDirectory (
        '.demo-client-register-mfa-' + [guid]::NewGuid().ToString('N') + '.tmp')
    $plainPassword = $null
    $mfaCode = $null
    try {
        if ($AdminPasswordFile) {
            $plainPassword = Read-DemoRegularFileText `
                -Path $AdminPasswordFile `
                -Name 'AdminPasswordFile'
        }
        else {
            $password = Read-Host "Enter the password for $AdminUsername" -AsSecureString
            $plainPassword = ConvertFrom-DemoSecureString -Value $password
        }
        if ([Text.Encoding]::UTF8.GetByteCount($plainPassword) -lt 15) {
            throw 'The administrator password must contain at least 15 bytes.'
        }
        if ($MfaCodeFile) {
            $mfaCode = Read-DemoRegularFileText -Path $MfaCodeFile -Name 'MfaCodeFile'
        }
        else {
            $mfaCode = Read-Host "Enter the current six-digit MFA code for $AdminUsername"
        }
        $mfaCode = $mfaCode.Trim()
        if ($mfaCode -notmatch '^\d{6}$') {
            throw 'The MFA code must contain exactly six digits.'
        }

        Write-Utf8WithoutBom -Path $passwordFile -Value $plainPassword
        Write-Utf8WithoutBom -Path $mfaCodeTempFile -Value $mfaCode
        Protect-DemoTemporaryInput -Path $passwordFile
        Protect-DemoTemporaryInput -Path $mfaCodeTempFile
        $scriptsMount =
            "$(Convert-ToComposePath (Join-Path $RepositoryRoot 'scripts')):/demo-scripts:ro"
        $passwordMount =
            "$(Convert-ToComposePath $passwordFile):/run/demo-input/admin-password:ro"
        $mfaMount =
            "$(Convert-ToComposePath $mfaCodeTempFile):/run/demo-input/admin-mfa-code:ro"
        $arguments = $ComposeArguments + @(
            '--profile', 'operations',
            'run', '--rm', '--no-deps',
            '--volume', $scriptsMount,
            '--volume', $passwordMount,
            '--volume', $mfaMount,
            '--env', 'SECURE_TRANSMISSION_BASE_URL=http://api-a:3000',
            '--env', "SECURE_TRANSMISSION_PUBLIC_ORIGIN=$($adminUrl.TrimEnd('/'))",
            '--env', "SECURE_TRANSMISSION_ADMIN_USERNAME=$AdminUsername",
            '--env', 'SECURE_TRANSMISSION_ADMIN_PASSWORD_FILE=/run/demo-input/admin-password',
            '--env', 'SECURE_TRANSMISSION_MFA_CODE_FILE=/run/demo-input/admin-mfa-code',
            '--env', "SECURE_TRANSMISSION_GENERIC_CLIENT_RELATIVE_PATH=$RelativePath",
            'demo-client-package-register',
            'node', '/demo-scripts/demo/register-generic-client-package.mjs'
        )
        Write-Host 'Registering the verified generic Windows client package...'
        Invoke-Docker $arguments
    }
    finally {
        $plainPassword = $null
        $mfaCode = $null
        $cleanupFailures = @()
        foreach ($temporaryInput in @($passwordFile, $mfaCodeTempFile)) {
            try {
                Remove-DemoTemporaryInput -Path $temporaryInput
            }
            catch {
                $cleanupFailures += "${temporaryInput}: $($_.Exception.Message)"
            }
        }
        if ($cleanupFailures.Count -gt 0) {
            throw "Failed to remove temporary client registration input: $($cleanupFailures -join '; ')"
        }
    }
}

function Invoke-DemoWindowsClientBuild {
    param(
        [Parameter(Mandatory)][string[]]$ComposeArguments,
        [Parameter(Mandatory)][string]$ProductVersion,
        [switch]$Register
    )

    if ($ProductVersion -notmatch '^\d+\.\d+\.\d+$') {
        throw 'ClientProductVersion must be a three-part numeric MSI version.'
    }
    if (-not (Test-Path -LiteralPath $BuildWindowsClientScript -PathType Leaf)) {
        throw "The Windows client release builder is missing: $BuildWindowsClientScript"
    }
    if ($Register) {
        $null = Invoke-DemoHttpsRequest -Uri $readyUrl -Port 8443 -ReturnBody
    }

    $builderArguments = @{
        ProductVersion = $ProductVersion
        LanAddress = $LanAddress
        PinnedServerName = $PublicFqdn
        ControlPlanePort = 8443
        BrokerServerName = $PublicFqdn
        BrokerPort = 9444
        AdmissionPort = 9445
        DemoGatewayId = 'demo-gateway-1'
        ApplicationFqdn = 'restricted-app.campus.internal'
        ApplicationVip = '10.80.0.10'
        ApplicationPort = 9443
        ProtectedNetwork = '10.80.0.0/24'
        ProtectedDnsAddress = '10.80.0.53'
        GenericPreEnrollment = $true
        DemoLocalCaHardwareKeyAssurance = $true
        LocalDevTrustedSigning = $true
    }
    $builderOutput = @()
    try {
        $builderOutput = @(& $BuildWindowsClientScript @builderArguments *>&1)
    }
    catch {
        $builderOutput | ForEach-Object { Write-Host ([string]$_) }
        throw
    }
    $builderOutput | ForEach-Object { Write-Host ([string]$_) }
    $releaseLine = @(
        $builderOutput |
            ForEach-Object { [string]$_ } |
            Where-Object { $_ -match '^Release directory:\s+.+' }
    ) | Select-Object -Last 1
    if (-not $releaseLine) {
        throw 'The Windows client builder returned no verified release directory.'
    }
    $releaseDirectory = $releaseLine.Substring('Release directory:'.Length).Trim()
    $releaseDirectory = [IO.Path]::GetFullPath($releaseDirectory)
    $releaseRoot = [IO.Path]::GetFullPath($ClientReleaseDirectory).TrimEnd('\') + '\'
    if (-not $releaseDirectory.StartsWith(
            $releaseRoot,
            [StringComparison]::OrdinalIgnoreCase) -or
        (Split-Path -Leaf $releaseDirectory) -notmatch
            '^windows-client-\d+\.\d+\.\d+-generic-\d{8}T\d{6}Z$') {
        throw 'The Windows client builder returned an unsafe generic release path.'
    }
    $manifestPath = Join-Path $releaseDirectory 'release-manifest.json'
    $msiPath = Join-Path $releaseDirectory 'installer\SecureTransmission.Client.Installer.msi'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf) -or
        -not (Test-Path -LiteralPath $msiPath -PathType Leaf)) {
        throw 'The verified generic Windows client release is incomplete.'
    }
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    if ([string]$manifest.kind -cne 'secure-transmission.windows-client.release.v2' -or
        -not [bool]$manifest.generic_pre_enrollment -or
        [string]$manifest.product_version -cne $ProductVersion) {
        throw 'The generated Windows client release manifest has the wrong mode or version.'
    }
    $msiFullPath = [IO.Path]::GetFullPath($msiPath)
    if (-not $msiFullPath.StartsWith(
            $releaseRoot,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw 'The generated Windows client MSI escaped the configured package root.'
    }
    $relativePath = $msiFullPath.Substring($releaseRoot.Length).Replace('\', '/')
    if ($relativePath -notmatch '^[A-Za-z0-9][A-Za-z0-9._/-]*$' -or
        $relativePath -match '(?:^|/)\.\.?($|/)') {
        throw 'The generated Windows client registration path is unsafe.'
    }

    if ($Register) {
        Invoke-DemoGenericClientPackageRegistration `
            -ComposeArguments $ComposeArguments `
            -RelativePath $relativePath
        Write-Host 'The current generic Windows client is built and registered.' -ForegroundColor Green
    }
    else {
        Write-Host ''
        Write-Host 'The current generic Windows client is built but not registered.' -ForegroundColor Green
        Write-Host "Registration-relative MSI path: $relativePath"
        Write-Host (
            'To register it explicitly, rerun build-client with ' +
            '-RegisterBuiltClient and current administrator password/MFA input.')
    }
    Write-Host (
        'This local validation build installs/reuses a CurrentUser development ' +
        'code-signing certificate; it does not modify firewall, adapters, routes, or DNS.') `
        -ForegroundColor Yellow
}

if ($Action -eq 'verify-hexdns') {
    if ([string]::IsNullOrWhiteSpace($LanAddress) -or
        [string]::IsNullOrWhiteSpace($HexDnsResolver)) {
        throw 'verify-hexdns requires -LanAddress (expected VIP) and -HexDnsResolver.'
    }
    if ($RegisterBuiltClient -or $BootstrapAdmin -or $ReleaseWindowsIkePorts -or
        $IntegratedIke -or $ReuseValidatedCertificates -or
        $NameResolutionModeWasExplicit) {
        throw 'verify-hexdns accepts no deployment, client-registration, or host-network mutation switches.'
    }
    Assert-DemoHexDnsResolution `
        -ExpectedAddress $LanAddress `
        -ResolverAddress $HexDnsResolver.Trim() `
        -DnsName $PublicFqdn
    exit 0
}

$hostPreparationActions = @('setup', 'start', 'register-device')
if ($NameResolutionMode -eq 'hexdns') {
    if ($Action -notin $hostPreparationActions) {
        throw '-NameResolutionMode hexdns is valid only with setup, start, or register-device.'
    }
    if ([string]::IsNullOrWhiteSpace($HexDnsResolver)) {
        throw '-NameResolutionMode hexdns requires -HexDnsResolver.'
    }
}
elseif (-not [string]::IsNullOrWhiteSpace($HexDnsResolver)) {
    throw '-HexDnsResolver requires -NameResolutionMode hexdns or the verify-hexdns action.'
}

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw 'Docker was not found. Install and start Docker Desktop with the WSL 2 Linux-container backend, then reopen PowerShell.'
}

& docker info *> $null
if ($LASTEXITCODE -ne 0) {
    throw 'Docker Desktop is installed but its Linux container engine is not running.'
}

$ComposeArguments = @(
    'compose',
    '--env-file', $EnvFile,
    '-f', $ComposeFile,
    '-f', $DemoAccessComposeFile,
    '-f', $BuildComposeFile,
    '--profile', 'local-db'
)
if ($IntegratedIke) {
    $ComposeArguments += @('--profile', 'integrated-ike')
}

if ($Action -eq 'stop') {
    if (-not (Test-Path $EnvFile)) { throw '.env.demo does not exist; the demo has not been set up.' }
    Invoke-Docker ($ComposeArguments + @('down'))
    Write-Host 'Demo stopped. PostgreSQL data is preserved in its Docker volume.'
    exit 0
}

if ($Action -eq 'status') {
    if (-not (Test-Path $EnvFile)) { throw '.env.demo does not exist; the demo has not been set up.' }
    Invoke-Docker ($ComposeArguments + @('ps'))
    exit 0
}

if ($Action -eq 'logs') {
    if (-not (Test-Path $EnvFile)) { throw '.env.demo does not exist; the demo has not been set up.' }
    Invoke-Docker ($ComposeArguments + @('logs', '--tail', '100'))
    exit 0
}

if ($Action -ne 'setup' -and -not (Test-Path $EnvFile)) {
    throw '.env.demo does not exist; run the setup action first.'
}
if ($RegisterBuiltClient -and $Action -ne 'build-client') {
    throw '-RegisterBuiltClient is valid only with the build-client action.'
}
if ($Action -eq 'build-client' -and -not $RegisterBuiltClient -and
    ($AdminPasswordFile -or $MfaCodeFile)) {
    throw 'Administrator credential files are accepted only with -RegisterBuiltClient.'
}
if ($ReleaseWindowsIkePorts -and
    $Action -notin @('setup', 'start', 'register-device')) {
    throw '-ReleaseWindowsIkePorts is not allowed for refresh or client build actions.'
}
if ($BootstrapAdmin -and $Action -in @('refresh', 'build-client')) {
    throw '-BootstrapAdmin is not allowed for refresh or client build actions.'
}
if ($ReuseValidatedCertificates -and
    ($Action -ne 'setup' -or -not $BootstrapAdmin)) {
    throw '-ReuseValidatedCertificates is allowed only with setup -BootstrapAdmin after a validated setup run.'
}

$configuredAddress = $null
$configuredManagementDeviceIp = $null
$configuredPublicFqdn = $null
if (Test-Path $EnvFile) {
    $configuredLine = Get-Content $EnvFile | Where-Object { $_ -match '^HTTPS_BIND_ADDRESS=' } | Select-Object -First 1
    if ($configuredLine) { $configuredAddress = $configuredLine.Substring('HTTPS_BIND_ADDRESS='.Length) }
    $configuredManagementLine = Get-Content $EnvFile |
        Where-Object { $_ -match '^MANAGEMENT_DEVICE_IP=' } |
        Select-Object -First 1
    if ($configuredManagementLine) {
        $configuredManagementDeviceIp =
            $configuredManagementLine.Substring('MANAGEMENT_DEVICE_IP='.Length)
    }
    $configuredPublicFqdnLine = Get-Content $EnvFile |
        Where-Object { $_ -match '^PUBLIC_FQDN=' } |
        Select-Object -First 1
    if ($configuredPublicFqdnLine) {
        $configuredPublicFqdn =
            $configuredPublicFqdnLine.Substring('PUBLIC_FQDN='.Length).Trim()
    }
}
if (-not $PublicFqdnWasExplicit -and
    -not [string]::IsNullOrWhiteSpace($configuredPublicFqdn)) {
    $PublicFqdn = $configuredPublicFqdn
}
if (-not $LanAddress -and $configuredAddress) {
    $LanAddress = $configuredAddress
}
elseif (-not $LanAddress) {
    $LanAddress = Get-DemoLanAddress
}
if (-not $ManagementDeviceIp -and $configuredManagementDeviceIp) {
    $ManagementDeviceIp = $configuredManagementDeviceIp
}
$explicitAddressDiffers = $configuredAddress -and $LanAddress -ne $configuredAddress
if ($explicitAddressDiffers) {
    throw "The demo certificate is configured for $configuredAddress, not $LanAddress. Keep a DHCP reservation for the demo host or create a fresh demo configuration."
}
$parsedAddress = $null
if (-not [System.Net.IPAddress]::TryParse($LanAddress, [ref]$parsedAddress) -or $parsedAddress.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
    throw "LanAddress must be an IPv4 address; received '$LanAddress'."
}
if ([Uri]::CheckHostName($PublicFqdn) -ne [UriHostNameType]::Dns -or
    $PublicFqdn.Contains('*')) {
    throw "PublicFqdn must be one exact DNS name; received '$PublicFqdn'."
}
if ($Action -in $hostPreparationActions) {
    $requiredName = if ($NameResolutionMode -eq 'hexdns') {
        'securetransmission.local'
    }
    else {
        'secure-transmission.local'
    }
    if ($PublicFqdn -cne $requiredName) {
        throw (
            "$NameResolutionMode name-resolution mode requires PublicFqdn " +
            "'$requiredName'; received '$PublicFqdn'.")
    }
}
$addressOctets = $LanAddress.Split('.')
$demoLanCidr = "$($addressOctets[0]).$($addressOctets[1]).$($addressOctets[2]).0/24"
$cidrMatch = [regex]::Match($LanCidr, '^(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})$')
if (-not $cidrMatch.Success -or
    [int]$cidrMatch.Groups[2].Value -ne 24 -or
    $LanCidr -cne $demoLanCidr) {
    throw "LanCidr must be $demoLanCidr for LanAddress $LanAddress; received '$LanCidr'."
}
if ([string]::IsNullOrWhiteSpace($ManagementDeviceIp)) {
    throw (
        'The first setup/start requires -ManagementDeviceIp with the exact ' +
        'static IPv4 address of the one PC allowed to open the administrator dashboard.')
}
Assert-DemoCanonicalIPv4 -Value $ManagementDeviceIp -Name 'ManagementDeviceIp'
$managementOctets = $ManagementDeviceIp.Split('.')
if ($managementOctets[0] -ne $addressOctets[0] -or
    $managementOctets[1] -ne $addressOctets[1] -or
    $managementOctets[2] -ne $addressOctets[2] -or
    [int]$managementOctets[3] -lt 1 -or
    [int]$managementOctets[3] -gt 254) {
    throw "ManagementDeviceIp must be one usable host address inside $demoLanCidr."
}
if ($NameResolutionMode -eq 'hexdns') {
    Write-Host (
        'Running the fail-closed HexDNS preflight before any demo material or ' +
        'Windows host preparation is changed...')
    Assert-DemoHexDnsResolution `
        -ExpectedAddress $LanAddress `
        -ResolverAddress $HexDnsResolver `
        -DnsName $PublicFqdn
}
# Docker Desktop rewrites host-published connections to the fixed edge
# gateway. The Windows Firewall rule on TCP 8446 is the authoritative exact-PC
# boundary; this include limits the container side to that gateway and the
# selected source on runtimes that preserve client addresses.
$demoPortalCidrs = "10.83.0.1/32,$ManagementDeviceIp/32"
$adminPortalPort = 8446
$url = "https://${PublicFqdn}:8443/"
$adminUrl = "https://${PublicFqdn}:${adminPortalPort}/"
$readyUrl = "https://${PublicFqdn}:8443/recovery/ready"
$demoCaPath = Join-Path $TlsDirectory 'demo-ca.pem'

$portalTlsMaterial = @(
    (Join-Path $TlsDirectory 'demo-ca.pem'),
    (Join-Path $TlsDirectory 'fullchain.pem'),
    (Join-Path $TlsDirectory 'privkey.pem'),
    (Join-Path $SecretsDirectory 'demo-ca-private.pem')
)
$configurationMaterial = @(
    $portalTlsMaterial
    (Join-Path $SecretsDirectory 'postgres_password'),
    (Join-Path $SecretsDirectory 'session_secret'),
    (Join-Path $SecretsDirectory 'field_encryption_key')
)
$policySigningMaterial = @(
    $PolicySigningPrivateKey,
    $PolicySigningPublicKey
)
$brokerSigningMaterial = @(
    $TunnelAssertionPrivateKey,
    $TunnelAssertionPublicKey,
    $FirewallPolicyPrivateKey,
    $FirewallPolicyPublicKey
)

# Docker Desktop creates a directory at a missing bind-secret source path.
# Repair only empty placeholders; never remove a non-empty operator path.
foreach ($requiredFilePath in @(
        $configurationMaterial +
        $policySigningMaterial +
        $brokerSigningMaterial)) {
    Repair-DemoRequiredFilePath -Path $requiredFilePath
}
# A planned .env.demo may be staged before first setup. Treat missing required
# runtime material as a fresh configuration so setup completes the matching
# certificate and secret generation instead of assuming the file alone means
# the environment was fully initialized.
$missingConfigurationMaterial = @(
    $configurationMaterial |
        Where-Object { -not (Test-DemoNonEmptyFile -Path $_) }
)
$missingPortalTlsMaterial = @(
    $portalTlsMaterial |
        Where-Object { -not (Test-DemoNonEmptyFile -Path $_) }
)
$missingNonPortalMaterial = @(
    $missingConfigurationMaterial |
        Where-Object { $portalTlsMaterial -notcontains $_ }
)
$newConfiguration = -not (Test-Path $EnvFile)
$missingStableSecretMaterial = @(
    $missingNonPortalMaterial |
        Where-Object {
            (Split-Path -Leaf $_) -in @(
                'postgres_password',
                'session_secret',
                'field_encryption_key'
            )
        }
)
$preserveOnlyActions = @('refresh', 'build-client')
if ($Action -in $preserveOnlyActions) {
    $missingPreservedRuntimeMaterial = @(
        ($configurationMaterial + $policySigningMaterial + $brokerSigningMaterial) |
            Where-Object { -not (Test-DemoNonEmptyFile -Path $_) }
    )
    if ($missingPreservedRuntimeMaterial.Count -gt 0) {
        throw (
            "$Action refuses to generate or rotate runtime trust/secret material. " +
            'Run the explicit setup/recommissioning workflow after reviewing the missing paths: ' +
            ($missingPreservedRuntimeMaterial -join ', '))
    }
}
$stableSecretMaterialRegenerated = $false
if (-not $newConfiguration -and $missingStableSecretMaterial.Count -gt 0) {
    New-Item -ItemType Directory -Force -Path $SecretsDirectory | Out-Null
    Write-Host (
        'One or more stable demo secrets are missing. Only the missing files ' +
        'will be regenerated; existing database-bound secrets are preserved.') `
        -ForegroundColor Yellow
    foreach ($missingSecret in $missingStableSecretMaterial) {
        $secretName = Split-Path -Leaf $missingSecret
        $byteCount = if ($secretName -eq 'session_secret') { 48 } else { 32 }
        Write-Utf8WithoutBom $missingSecret (New-RandomHex $byteCount)
    }
    $stableSecretMaterialRegenerated = $true
}
$portalTlsRecommissionRequired = $false
if ($Action -eq 'setup' -and -not $ReuseValidatedCertificates -and
    -not $newConfiguration) {
    if ($missingPortalTlsMaterial.Count -gt 0) {
        Write-Host (
            'Demo portal TLS material is missing; setup will generate ' +
            'a certificate for the requested LAN address.') `
            -ForegroundColor Yellow
        $portalTlsRecommissionRequired = $true
    }
    elseif (-not (Test-DemoPortalCertificateMatchesEndpoint `
            -CertificatePath (Join-Path $TlsDirectory 'fullchain.pem') `
            -ExpectedLanAddress $LanAddress `
            -ExpectedFqdn $PublicFqdn)) {
        Move-StaleDemoPortalCertificates `
            -Reason (
                "The existing demo portal certificate does not match " +
                "${PublicFqdn}/$LanAddress.")
        $portalTlsRecommissionRequired = $true
    }
}
elseif ($missingPortalTlsMaterial.Count -gt 0) {
    $newConfiguration = $true
}
if (-not $newConfiguration) {
    # Local clients use the commissioned DNS name and therefore send SNI.
    $existingEnvironment = [System.Collections.Generic.List[string]](Get-Content $EnvFile)
    for ($index = $existingEnvironment.Count - 1; $index -ge 0; $index--) {
        if (
            $existingEnvironment[$index] -like 'ALLOW_IP_NO_SNI_DEMO=*' -or
            $existingEnvironment[$index] -like 'PUBLIC_FQDN=*' -or
            $existingEnvironment[$index] -like 'PUBLIC_BASE_URL=*' -or
            $existingEnvironment[$index] -like 'ADMIN_PORTAL_BASE_URL=*' -or
            $existingEnvironment[$index] -like 'ADMIN_PORTAL_PORT=*' -or
            $existingEnvironment[$index] -like 'MANAGEMENT_DEVICE_IP=*' -or
            $existingEnvironment[$index] -like 'HTTPS_BIND_ADDRESS=*' -or
            $existingEnvironment[$index] -like 'DEMO_TUNNEL_BIND_ADDRESS=*' -or
            $existingEnvironment[$index] -like 'DEMO_TUNNEL_IDENTITY_ID=*' -or
            $existingEnvironment[$index] -like 'DEMO_LAN_CIDR=*' -or
            $existingEnvironment[$index] -like 'DEMO_CLIENT_RELEASES_DIR=*' -or
            $existingEnvironment[$index] -like 'DEMO_TUNNEL_BROKER_HOST=*' -or
            $existingEnvironment[$index] -like 'DEMO_TUNNEL_BROKER_ORIGIN=*' -or
            $existingEnvironment[$index] -like 'TUNNEL_BROKER_FQDN=*' -or
            $existingEnvironment[$index] -like 'TUNNEL_BROKER_LISTEN_PORT=*' -or
            $existingEnvironment[$index] -like 'TUNNEL_BROKER_PUBLIC_PORT=*' -or
            $existingEnvironment[$index] -like 'RELEASE_ARTIFACT_SIGNING_FORMAT=*' -or
            $existingEnvironment[$index] -like 'RELEASE_ARTIFACT_ML_DSA65_KEY_ID=*' -or
            $existingEnvironment[$index] -like 'RELEASE_ARTIFACT_ML_DSA65_PROVIDER_COMMAND_JSON=*' -or
            $existingEnvironment[$index] -like 'ADMIN_PORTAL_ALLOW_CIDRS=*'
        ) {
            $existingEnvironment.RemoveAt($index)
        }
    }
    $existingEnvironment.Add('ALLOW_IP_NO_SNI_DEMO=false')
    $existingEnvironment.Add("PUBLIC_FQDN=$PublicFqdn")
    $existingEnvironment.Add("PUBLIC_BASE_URL=https://${PublicFqdn}:8443")
    $existingEnvironment.Add("ADMIN_PORTAL_BASE_URL=https://${PublicFqdn}:${adminPortalPort}")
    $existingEnvironment.Add("ADMIN_PORTAL_PORT=$adminPortalPort")
    $existingEnvironment.Add("MANAGEMENT_DEVICE_IP=$ManagementDeviceIp")
    $existingEnvironment.Add("HTTPS_BIND_ADDRESS=$LanAddress")
    $existingEnvironment.Add("DEMO_TUNNEL_BIND_ADDRESS=$LanAddress")
    $existingEnvironment.Add("DEMO_LAN_CIDR=$demoLanCidr")
    $existingEnvironment.Add("DEMO_CLIENT_RELEASES_DIR=$(Convert-ToComposePath $ClientReleaseDirectory)")
    $existingEnvironment.Add("DEMO_TUNNEL_BROKER_HOST=$PublicFqdn")
    $existingEnvironment.Add("DEMO_TUNNEL_BROKER_ORIGIN=https://${PublicFqdn}:9444")
    $existingEnvironment.Add("TUNNEL_BROKER_FQDN=$PublicFqdn")
    $existingEnvironment.Add('TUNNEL_BROKER_LISTEN_PORT=9444')
    $existingEnvironment.Add('TUNNEL_BROKER_PUBLIC_PORT=9444')
    $existingEnvironment.Add('RELEASE_ARTIFACT_SIGNING_FORMAT=legacy')
    $existingEnvironment.Add('RELEASE_ARTIFACT_ML_DSA65_KEY_ID=uncommissioned-release-provider')
    $existingEnvironment.Add('RELEASE_ARTIFACT_ML_DSA65_PROVIDER_COMMAND_JSON=["/bin/false"]')
    $existingEnvironment.Add("ADMIN_PORTAL_ALLOW_CIDRS=$demoPortalCidrs")
    [System.IO.File]::WriteAllLines(
        $EnvFile,
        $existingEnvironment,
        (New-Object System.Text.UTF8Encoding($false))
    )
}
if ($portalTlsRecommissionRequired) {
    New-Item -ItemType Directory -Force -Path $SecretsDirectory, $TlsDirectory | Out-Null

    Write-Host 'Generating demo portal TLS material for the requested LAN address...'
    Invoke-DemoBootstrapMaterialGenerator -OnlyTls

    foreach ($generatedFile in $portalTlsMaterial) {
        if (-not (Test-Path -LiteralPath $generatedFile -PathType Leaf)) {
            throw "TLS generation did not produce the expected file: $generatedFile"
        }
    }
}
if ($newConfiguration) {
    New-Item -ItemType Directory -Force -Path $SecretsDirectory, $TlsDirectory, $TrustDirectory, $GateDirectory | Out-Null

    Write-Utf8WithoutBom (Join-Path $SecretsDirectory 'postgres_password') (New-RandomHex 32)
    Write-Utf8WithoutBom (Join-Path $SecretsDirectory 'session_secret') (New-RandomHex 48)
    Write-Utf8WithoutBom (Join-Path $SecretsDirectory 'field_encryption_key') (New-RandomHex 32)
    $stableSecretMaterialRegenerated = $true

    Write-Host 'Generating demo TLS and policy-signing keys in a temporary Alpine container...'
    Invoke-DemoBootstrapMaterialGenerator

    $generatedFiles = @(
        (Join-Path $TlsDirectory 'demo-ca.pem'),
        (Join-Path $TlsDirectory 'fullchain.pem'),
        (Join-Path $TlsDirectory 'privkey.pem'),
        (Join-Path $SecretsDirectory 'policy-signing-private.pem'),
        (Join-Path $TrustDirectory 'policy-signing-public.pem'),
        $TunnelAssertionPrivateKey,
        $TunnelAssertionPublicKey,
        $FirewallPolicyPrivateKey,
        $FirewallPolicyPublicKey
    )
    foreach ($generatedFile in $generatedFiles) {
        if (-not (Test-Path -LiteralPath $generatedFile -PathType Leaf)) {
            throw "Key generation did not produce the expected file: $generatedFile"
        }
    }

    $root = Convert-ToComposePath $RepositoryRoot
    $envText = @"
COMPOSE_PROJECT_NAME=secure-transmission-demo
DEPLOYMENT_UID=10001
DEPLOYMENT_GID=10001
API_IMAGE=secure-transmission-api:demo
WEB_IMAGE=secure-transmission-web:demo
POSTGRES_IMAGE=postgres:17.10-alpine3.24
PUBLIC_FQDN=$PublicFqdn
PUBLIC_BASE_URL=https://${PublicFqdn}:8443
ADMIN_PORTAL_BASE_URL=https://${PublicFqdn}:${adminPortalPort}
ADMIN_PORTAL_PORT=$adminPortalPort
MANAGEMENT_DEVICE_IP=$ManagementDeviceIp
HTTPS_BIND_ADDRESS=$LanAddress
DEMO_TUNNEL_BIND_ADDRESS=$LanAddress
DEMO_LAN_CIDR=$demoLanCidr
DEMO_CLIENT_RELEASES_DIR=$root/client/windows/artifacts/release
DEMO_TUNNEL_BROKER_HOST=$PublicFqdn
DEMO_TUNNEL_BROKER_ORIGIN=https://${PublicFqdn}:9444
TUNNEL_BROKER_FQDN=$PublicFqdn
TUNNEL_BROKER_LISTEN_PORT=9444
TUNNEL_BROKER_PUBLIC_PORT=9444
HTTPS_PORT=8443
METRICS_ALLOW_CIDR=$demoLanCidr
ADMIN_PORTAL_ALLOW_CIDRS=$demoPortalCidrs
TLS_CERT_FILE=$root/deploy/runtime/tls/fullchain.pem
TLS_KEY_FILE=$root/deploy/runtime/tls/privkey.pem
TLS_PROTOCOLS=TLSv1.3
ALLOW_IP_NO_SNI_DEMO=false
POSTGRES_DB=secure_transmission
POSTGRES_USER=secure_transmission
DATABASE_MODE=local
DATABASE_HOST=database
DATABASE_PORT=5432
DATABASE_NETWORK_INTERNAL=true
POSTGRES_PASSWORD_FILE=$root/deploy/runtime/secrets/postgres_password
SESSION_SECRET_FILE=$root/deploy/runtime/secrets/session_secret
FIELD_ENCRYPTION_KEY_FILE=$root/deploy/runtime/secrets/field_encryption_key
POLICY_SIGNING_PRIVATE_KEY_FILE=$root/deploy/runtime/secrets/policy-signing-private.pem
POLICY_SIGNING_PUBLIC_KEY_FILE=$root/deploy/runtime/trust/policy-signing-public.pem
POLICY_SIGNING_KEY_ID=demo-policy-1
RELEASE_ARTIFACT_SIGNING_FORMAT=legacy
RELEASE_ARTIFACT_ML_DSA65_KEY_ID=uncommissioned-release-provider
RELEASE_ARTIFACT_ML_DSA65_PROVIDER_COMMAND_JSON=["/bin/false"]
DATABASE_SSL=disable
DATABASE_SSL_CA_FILE=$root/deploy/runtime/tls/demo-ca.pem
DATABASE_SSL_SERVER_NAME=database
LOG_LEVEL=info
API_CPU_LIMIT=1.0
API_MEMORY_LIMIT=768m
WEB_CPU_LIMIT=0.50
WEB_MEMORY_LIMIT=256m
POSTGRES_CPU_LIMIT=2.0
POSTGRES_MEMORY_LIMIT=2g
POSTGRES_SHARED_MEMORY=256m
STATE_DIR=$root/deploy/state
"@
    Write-Utf8WithoutBom $EnvFile $envText
    $ComposeArguments = @(
        'compose', '--env-file', $EnvFile,
        '-f', $ComposeFile, '-f', $DemoAccessComposeFile,
        '-f', $BuildComposeFile,
        '--profile', 'local-db'
    )
    if ($IntegratedIke) {
        $ComposeArguments += @('--profile', 'integrated-ike')
    }
}

$missingPolicySigningMaterial = @(
    $policySigningMaterial |
        Where-Object { -not (Test-DemoNonEmptyFile -Path $_) }
)
if ($missingPolicySigningMaterial.Count -gt 0) {
    New-Item -ItemType Directory -Force -Path $SecretsDirectory, $TrustDirectory | Out-Null
    Write-Host 'Generating missing demo policy-signing material...'
    Invoke-Docker @('pull', 'alpine:3.21')
    Invoke-Docker @(
        'run', '--rm',
        '--volume', "$(Convert-ToComposePath $SecretsDirectory):/secrets",
        '--volume', "$(Convert-ToComposePath $TrustDirectory):/trust",
        'alpine:3.21', 'sh', '-euc',
        'if [ ! -s /secrets/policy-signing-private.pem ]; then apk add --no-cache openssl >/dev/null; openssl genpkey -algorithm ED25519 -out /secrets/policy-signing-private.pem; else apk add --no-cache openssl >/dev/null; fi; openssl pkey -in /secrets/policy-signing-private.pem -pubout -out /trust/policy-signing-public.pem; chmod 0644 /secrets/policy-signing-private.pem /trust/policy-signing-public.pem'
    )
    foreach ($generatedFile in $policySigningMaterial) {
        if (-not (Test-DemoNonEmptyFile -Path $generatedFile)) {
            throw "Policy-signing generation did not produce the expected file: $generatedFile"
        }
    }
}

$missingBrokerSigningMaterial = @(
    $brokerSigningMaterial |
        Where-Object { -not (Test-DemoNonEmptyFile -Path $_) }
)
if ($missingBrokerSigningMaterial.Count -gt 0) {
    New-Item -ItemType Directory -Force -Path $SecretsDirectory, $TrustDirectory | Out-Null
    Write-Host 'Generating independent demo tunnel-assertion and firewall-policy signing keys...'
    Invoke-Docker @('pull', 'alpine:3.21')
    Invoke-Docker @(
        'run', '--rm',
        '--volume', "$(Convert-ToComposePath $SecretsDirectory):/secrets",
        '--volume', "$(Convert-ToComposePath $TrustDirectory):/trust",
        'alpine:3.21', 'sh', '-euc',
        'apk add --no-cache openssl >/dev/null; if [ ! -s /secrets/tunnel-assertion-private.pem ]; then openssl genpkey -algorithm ED25519 -out /secrets/tunnel-assertion-private.pem; fi; openssl pkey -in /secrets/tunnel-assertion-private.pem -pubout -out /trust/tunnel-assertion-public.pem; if [ ! -s /secrets/firewall-policy-signing-private.pem ]; then openssl genpkey -algorithm ED25519 -out /secrets/firewall-policy-signing-private.pem; fi; openssl pkey -in /secrets/firewall-policy-signing-private.pem -pubout -out /trust/firewall-policy-signing-public.pem; chmod 0644 /secrets/tunnel-assertion-private.pem /trust/tunnel-assertion-public.pem /secrets/firewall-policy-signing-private.pem /trust/firewall-policy-signing-public.pem'
    )
}

if ($Action -eq 'build-client') {
    Invoke-DemoWindowsClientBuild `
        -ComposeArguments $ComposeArguments `
        -ProductVersion $ClientProductVersion `
        -Register:$RegisterBuiltClient
    exit 0
}

if ($Action -in @('setup', 'start', 'register-device')) {
    if ($ReleaseWindowsIkePorts -and -not $IntegratedIke) {
        throw '-ReleaseWindowsIkePorts is valid only with -IntegratedIke.'
    }
    if ($ReuseValidatedCertificates) {
        Assert-ReusableDemoCertificates -ExpectedLanAddress $LanAddress
    }
    else {
        if (-not (Test-Path -LiteralPath $PrepareStrongSwanDemoScript -PathType Leaf)) {
            throw "Local strongSwan preparation script is missing: $PrepareStrongSwanDemoScript"
        }
        & $PrepareStrongSwanDemoScript -LanAddress $LanAddress
        if (-not $?) {
            throw 'Local strongSwan PKI and enrollment bootstrap preparation failed.'
        }
    }
    # Commission the host-edge firewall on every start. This is the security
    # boundary that keeps TCP 8446 reachable only from ManagementDeviceIp;
    # Docker Desktop does not preserve the original LAN source inside NGINX.
    Invoke-LocalDemoHostPreparation
    if ($IntegratedIke) {
        Assert-Ikev2HostPortsAvailable
    }
}

if ($Action -in @('setup', 'refresh')) {
    if ($Action -eq 'refresh') {
        Write-Host (
            'Refreshing only Docker images, the retained database schema, and ' +
            'containers. Host firewall, adapters, routes, and DNS are not changed.') `
            -ForegroundColor Yellow
    }
    Invoke-Docker ($ComposeArguments + @('config', '--quiet'))
    if ($Action -eq 'setup') {
        Invoke-Docker @('pull', 'postgres:17.10-alpine3.24')
    }
    Invoke-Docker ($ComposeArguments + @('build', '--pull'))
    if ($IntegratedIke) {
        if (-not (Test-Path -LiteralPath $TestIntegratedIkeHostScript -PathType Leaf)) {
            throw "Integrated IKE host preflight is missing: $TestIntegratedIkeHostScript"
        }
        & $TestIntegratedIkeHostScript
        if (-not $?) {
            throw 'Integrated IKE host preflight failed.'
        }
    }
    $databaseUpArguments = @('up', '-d')
    if ($stableSecretMaterialRegenerated) {
        $databaseUpArguments += '--force-recreate'
    }
    $databaseUpArguments += 'database'
    Invoke-Docker ($ComposeArguments + $databaseUpArguments)
    Sync-DemoDatabasePassword -ComposeArguments $ComposeArguments
    Invoke-Docker ($ComposeArguments + @('--profile', 'operations', 'run', '--rm', 'migrate'))
    if ($IntegratedIke) {
        $gatewayTokenPath = Join-Path $SecretsDirectory 'demo-gateway-agent-token'
        $gatewayToken = if (Test-Path -LiteralPath $gatewayTokenPath -PathType Leaf) {
            ([IO.File]::ReadAllText($gatewayTokenPath)).Trim()
        }
        else {
            ''
        }
        if ($gatewayToken -notmatch '^st_service_[A-Za-z0-9_-]{43}$') {
            if ($Action -eq 'refresh') {
                throw (
                    'refresh refuses to commission a missing integrated gateway. ' +
                    'Use the explicit setup/bootstrap workflow.')
            }
            if (-not (Test-Path -LiteralPath $BootstrapIntegratedGatewayScript -PathType Leaf)) {
                throw "Integrated gateway bootstrap is missing: $BootstrapIntegratedGatewayScript"
            }
            & $BootstrapIntegratedGatewayScript -EnvFile '.env.demo'
            if (-not $?) {
                throw 'Integrated gateway credential bootstrap failed.'
            }
        }
        $gatewayToken = $null
    }
}
elseif ($Action -in @('start', 'register-device')) {
    # Bring the database up first so a retained volume can be synchronized
    # before either API replica attempts password authentication.
    $databaseUpArguments = @('up', '-d')
    if ($stableSecretMaterialRegenerated) {
        $databaseUpArguments += '--force-recreate'
    }
    $databaseUpArguments += 'database'
    Invoke-Docker ($ComposeArguments + $databaseUpArguments)
    Sync-DemoDatabasePassword -ComposeArguments $ComposeArguments
}

$services = @(
    'database',
    'api-a',
    'api-b',
    'web'
)
if ($IntegratedIke) {
    if ($Action -notin @('setup', 'refresh')) {
        if (-not (Test-Path -LiteralPath $TestIntegratedIkeHostScript -PathType Leaf)) {
            throw "Integrated IKE host preflight is missing: $TestIntegratedIkeHostScript"
        }
        & $TestIntegratedIkeHostScript
        if (-not $?) {
            throw 'Integrated IKE host preflight failed.'
        }
    }
    $gatewayTokenPath = Join-Path $SecretsDirectory 'demo-gateway-agent-token'
    $gatewayToken = if (Test-Path -LiteralPath $gatewayTokenPath -PathType Leaf) {
        ([IO.File]::ReadAllText($gatewayTokenPath)).Trim()
    }
    else {
        ''
    }
    if ($gatewayToken -notmatch '^st_service_[A-Za-z0-9_-]{43}$') {
        throw 'The integrated gateway is not commissioned. Run scripts\demo\bootstrap-demo-integrated-gateway.ps1 after the database migration.'
    }
    $gatewayToken = $null
    $services += @(
        'demo-app',
        'demo-tunnel-proxy',
        'strongswan-gateway',
        'firewall-reconciler',
        'gateway-agent'
    )
}
$refreshAdditionalSourceServices = @()
if ($Action -eq 'refresh') {
    # Stage 1 is commissioned by setup-secure-app-demo.ps1 rather than this
    # launcher. Preserve any currently running source-built Stage 1 containers,
    # but never leave their old image IDs outside refresh evidence.
    $runningStageOneServices = @()
    foreach ($service in @('demo-app', 'demo-gateway')) {
        $containerId = @(
            Invoke-DockerCapture ($ComposeArguments + @('ps', '-q', $service)) |
                Where-Object { $_.Trim() -match '^[a-f0-9]{12,64}$' }
        ) | Select-Object -Last 1
        if (-not [string]::IsNullOrWhiteSpace($containerId)) {
            $runningStageOneServices += $service
        }
    }
    if ($runningStageOneServices -contains 'demo-gateway' -and
        $runningStageOneServices -notcontains 'demo-app') {
        # Compose will start this declared dependency while recreating the
        # gateway, so include it in both recreation and freshness evidence.
        $runningStageOneServices += 'demo-app'
    }
    foreach ($service in $runningStageOneServices) {
        if ($services -notcontains $service) {
            $services += $service
        }
        if ($refreshAdditionalSourceServices -notcontains $service) {
            $refreshAdditionalSourceServices += $service
        }
    }
    if ($refreshAdditionalSourceServices.Count -gt 0) {
        Write-Host (
            'Refresh will preserve, recreate, and verify the running Stage 1 ' +
            'source services: ' + ($refreshAdditionalSourceServices -join ', '))
    }
}
if ($stableSecretMaterialRegenerated -or $Action -eq 'refresh') {
    # The database was already recreated and synchronized above. Recreate the
    # remaining services so no long-running process retains an obsolete
    # session or field-encryption key in memory.
    $applicationServices = @($services | Where-Object { $_ -ne 'database' })
    Invoke-Docker ($ComposeArguments + @('up', '-d', '--force-recreate') + $applicationServices)
}
else {
    Invoke-Docker ($ComposeArguments + @('up', '-d') + $services)
}

$ready = $false
for ($attempt = 1; $attempt -le 30; $attempt++) {
    & curl.exe --cacert $demoCaPath --ssl-no-revoke --silent --show-error --fail `
        --resolve "${PublicFqdn}:8443:${LanAddress}" $readyUrl *> $null
    if ($LASTEXITCODE -eq 0) {
        $ready = $true
        break
    }
    Start-Sleep -Seconds 2
}
if (-not $ready) {
    throw "The containers started, but readiness did not succeed at $readyUrl. Run this script with the logs action."
}
if ($Action -eq 'refresh') {
    Assert-DemoCurrentDeployment `
        -ComposeArguments $ComposeArguments `
        -AdditionalSourceServices $refreshAdditionalSourceServices
}

if ($Action -eq 'register-device') {
    if ([string]::IsNullOrWhiteSpace($DeviceIp) -or
        [string]::IsNullOrWhiteSpace($DeviceMac)) {
        throw 'register-device requires -DeviceIp and -DeviceMac for the physical client PC.'
    }
    Assert-DemoCanonicalIPv4 -Value $DeviceIp -Name 'DeviceIp'
    $normalizedDeviceMac = ConvertTo-DemoMacAddress -Value $DeviceMac
    $resolvedDeviceHostname = if ([string]::IsNullOrWhiteSpace($DeviceHostname)) {
        "device-$($DeviceIp.Replace('.', '-'))"
    }
    else {
        $DeviceHostname.Trim()
    }
    if ($resolvedDeviceHostname.Length -gt 253 -or
        $resolvedDeviceHostname -notmatch '^[A-Za-z0-9][A-Za-z0-9_.-]{0,252}$') {
        throw 'DeviceHostname must be 1-253 characters and contain only letters, digits, underscore, dot, or hyphen.'
    }

    $passwordPointer = [IntPtr]::Zero
    $plainPassword = $null
    $mfaCode = $null
    $passwordFile = Join-Path $SecretsDirectory '.demo-register-password.tmp'
    $mfaCodeTempFile = Join-Path $SecretsDirectory '.demo-register-mfa.tmp'
    $inventoryFile = Join-Path $SecretsDirectory '.demo-register-device.tmp.json'
    try {
        if ($AdminPasswordFile) {
            $plainPassword = Read-DemoRegularFileText -Path $AdminPasswordFile -Name 'AdminPasswordFile'
        }
        else {
            $password = Read-Host "Enter the password for $AdminUsername" -AsSecureString
            $plainPassword = ConvertFrom-DemoSecureString -Value $password
        }
        if ([System.Text.Encoding]::UTF8.GetByteCount($plainPassword) -lt 15) {
            throw 'The administrator password must contain at least 15 bytes.'
        }

        if ($MfaCodeFile) {
            $mfaCode = Read-DemoRegularFileText -Path $MfaCodeFile -Name 'MfaCodeFile'
        }
        else {
            $mfaCode = Read-Host "Enter the current six-digit MFA code for $AdminUsername"
        }
        $mfaCode = $mfaCode.Trim()
        if ($mfaCode -notmatch '^\d{6}$') {
            throw 'The MFA code must contain exactly six digits.'
        }

        $deviceInventory = @(
            [pscustomobject]@{
                ip = $DeviceIp
                mac = $normalizedDeviceMac
                hostname = $resolvedDeviceHostname
                classification = 'client-pc'
                discovery_method = 'administrator-supplied'
                discovery_scope = $demoLanCidr
            }
        )
        Write-Utf8WithoutBom $passwordFile $plainPassword
        Write-Utf8WithoutBom $mfaCodeTempFile $mfaCode
        Write-Utf8WithoutBom $inventoryFile (ConvertTo-Json -InputObject $deviceInventory -Compress -Depth 4)
        Protect-DemoTemporaryInput $passwordFile
        Protect-DemoTemporaryInput $mfaCodeTempFile
        Protect-DemoTemporaryInput $inventoryFile

        Invoke-DemoInventoryRegistration `
            -ComposeArguments $ComposeArguments `
            -RepositoryRoot $RepositoryRoot `
            -PublicOrigin ($url.TrimEnd('/')) `
            -AdminUsername $AdminUsername `
            -PasswordFile $passwordFile `
            -MfaCodeFile $mfaCodeTempFile `
            -InventoryFile $inventoryFile
    }
    finally {
        $plainPassword = $null
        $mfaCode = $null
        $cleanupFailures = @()
        foreach ($temporaryInput in @($passwordFile, $mfaCodeTempFile, $inventoryFile)) {
            try {
                Remove-DemoTemporaryInput $temporaryInput
            }
            catch {
                $cleanupFailures += "${temporaryInput}: $($_.Exception.Message)"
            }
        }
        if ($cleanupFailures.Count -gt 0) {
            throw "Failed to remove temporary demo input: $($cleanupFailures -join '; ')"
        }
    }

    Write-Host ''
    Write-Host "Registered $resolvedDeviceHostname ($DeviceIp / $normalizedDeviceMac) as a quarantined LAN device." -ForegroundColor Green
    Write-Host 'Run setup-secure-app-demo.ps1 -Action setup after registering all client PCs so each one receives a distinct bundle.'
    exit 0
}

$activeAdministratorExists = if ($Action -in @('setup', 'start')) {
    Test-DemoActiveAdministratorExists -ComposeArguments $ComposeArguments
}
else {
    $false
}
if (($newConfiguration -and $Action -eq 'setup' -and
        -not $activeAdministratorExists) -or $BootstrapAdmin) {
    $passwordPointer = [IntPtr]::Zero
    $plainPassword = $null
    $generatedPassword = $null
    $passwordFile = Join-Path $SecretsDirectory '.demo-admin-password.tmp'
    $totpSecretFile = Join-Path $SecretsDirectory '.demo-admin-totp.tmp'
    $mfaQrFile = $AdminMfaQrFile
    $inventoryFile = Join-Path $SecretsDirectory '.demo-host-inventory.tmp.json'
    try {
        if ($GenerateAdminPassword) {
            $generatedPassword = New-RandomHex 12
            $plainPassword = $generatedPassword
        }
        else {
            $password = Read-Host "Enter a demo password of at least 15 characters for $AdminUsername" -AsSecureString
            $passwordPointer = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($password)
            $plainPassword = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($passwordPointer)
        }
        if ([System.Text.Encoding]::UTF8.GetByteCount($plainPassword) -lt 15) {
            throw 'The demo administrator password must contain at least 15 bytes.'
        }
        Write-Utf8WithoutBom $passwordFile $plainPassword
        Protect-DemoTemporaryInput $passwordFile
        $bootstrapArguments = $ComposeArguments + @(
            'run', '--rm', '--no-deps',
            '--volume', "$(Convert-ToComposePath $passwordFile):/run/secrets/admin_password:ro",
            'api-a', 'node', 'dist/cli/bootstrap.js', 'admin',
            '--username', $AdminUsername,
            '--display-name', $AdminDisplayName,
            '--password-file', '/run/secrets/admin_password',
            '--allow-stdout-mfa-enrollment', 'true'
        )
        $previousErrorActionPreference = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $bootstrapOutput = & docker @bootstrapArguments 2>&1
            $bootstrapExitCode = $LASTEXITCODE
        }
        finally {
            $ErrorActionPreference = $previousErrorActionPreference
        }
        if ($bootstrapExitCode -ne 0) {
            $bootstrapOutput | ForEach-Object { Write-Host $_ }
            throw "Administrator bootstrap failed with exit code $bootstrapExitCode"
        }
        $record = $bootstrapOutput | Where-Object { $_ -match '^\{"id"' } | Select-Object -Last 1
        if (-not $record) {
            throw 'Administrator bootstrap returned no JSON record.'
        }
        $bootstrap = $record | ConvertFrom-Json
        $mfaEnrollment = if ($bootstrap.mfa_enrollment) { $bootstrap.mfa_enrollment } else { $bootstrap }
        $otpauthUri = [string]$mfaEnrollment.otpauth_uri
        if ([string]::IsNullOrWhiteSpace($otpauthUri)) {
            throw 'Administrator bootstrap returned no MFA enrollment URI.'
        }
        $qrCodeDataUri = [string]$mfaEnrollment.qr_code_data_uri
        if ($qrCodeDataUri -notmatch '^data:image/svg\+xml;base64,(?<payload>[A-Za-z0-9+/=]+)$') {
            throw 'Administrator bootstrap returned no MFA enrollment QR code.'
        }
        [System.IO.File]::WriteAllBytes($mfaQrFile, [System.Convert]::FromBase64String($Matches['payload']))
        Protect-DemoTemporaryInput $mfaQrFile
        $totpSecret = ([System.Uri]$otpauthUri).Query -split '&' |
            Where-Object { $_ -like '?secret=*' -or $_ -like 'secret=*' } |
            ForEach-Object { ($_ -replace '^\?', '') -replace '^secret=', '' } |
            Select-Object -First 1
        if ([string]::IsNullOrWhiteSpace($totpSecret)) {
            throw 'Administrator bootstrap returned no TOTP enrollment secret.'
        }
        Write-Host "MFA enrollment QR saved to: $mfaQrFile" -ForegroundColor Yellow
        Write-Host 'Open that SVG locally and scan it with Google Authenticator. Delete it after enrollment.' -ForegroundColor Yellow
        if ($generatedPassword) {
            Write-Host "Generated demo password for ${AdminUsername}: $generatedPassword" -ForegroundColor Yellow
        }

        $demoHostInventory = Get-DemoHostInventory -LanAddress $LanAddress -LanCidr $demoLanCidr
        Write-Utf8WithoutBom $totpSecretFile $totpSecret
        Write-Utf8WithoutBom $inventoryFile (ConvertTo-Json -InputObject @($demoHostInventory) -Compress -Depth 4)
        Protect-DemoTemporaryInput $totpSecretFile
        Protect-DemoTemporaryInput $inventoryFile
        Invoke-DemoInventoryRegistration `
            -ComposeArguments $ComposeArguments `
            -RepositoryRoot $RepositoryRoot `
            -PublicOrigin ($url.TrimEnd('/')) `
            -AdminUsername $AdminUsername `
            -PasswordFile $passwordFile `
            -TotpSecretFile $totpSecretFile `
            -InventoryFile $inventoryFile
    }
    finally {
        if ($passwordPointer -ne [IntPtr]::Zero) {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($passwordPointer)
        }
        $plainPassword = $null
        $totpSecret = $null
        $cleanupFailures = @()
        foreach ($temporaryInput in @($passwordFile, $totpSecretFile, $inventoryFile)) {
            try {
                Remove-DemoTemporaryInput $temporaryInput
            }
            catch {
                $cleanupFailures += "${temporaryInput}: $($_.Exception.Message)"
            }
        }
        if ($cleanupFailures.Count -gt 0) {
            throw "Failed to remove temporary demo input: $($cleanupFailures -join '; ')"
        }
    }
}

if ($Action -in @('setup', 'start')) {
    Sync-DemoAdminMfaQr `
        -ComposeArguments $ComposeArguments `
        -Username $AdminUsername `
        -QrFile $AdminMfaQrFile
}

Write-Host ''
if ($Action -eq 'refresh') {
    Write-Host 'Name resolution: unchanged by refresh.'
}
elseif ($NameResolutionMode -eq 'hexdns') {
    Write-Host (
        "Name resolution: HexDNS/system DNS for $PublicFqdn via the " +
        "operator-provided resolver $HexDnsResolver; the hosts file was not changed.") `
        -ForegroundColor Green
}
else {
    Write-Host "Name resolution: standalone hosts-file pin for $PublicFqdn."
}
Write-Host "Administrator dashboard (only $ManagementDeviceIp): $adminUrl" -ForegroundColor Green
Write-Host "Enrolled LAN devices use only the access portal at ${url}access/."
Write-Host 'The LAN-facing HTTPS listener redirects / to /access/ and exposes no administration API.'
Write-Host "The enrolled-client mTLS broker is https://${LanAddress}:9444/."
if ($IntegratedIke) {
    Write-Host 'The integrated device admission endpoint is available on TCP 9445.'
}
else {
    Write-Host 'Stage 1 is active. Use -IntegratedIke only on a host that passes the XFRM preflight.'
}
Write-Host "Demo CA certificate (trusted on this host): $(Join-Path $TlsDirectory 'demo-ca.pem')"
