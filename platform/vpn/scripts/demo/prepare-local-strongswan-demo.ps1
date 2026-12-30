[CmdletBinding()]
param(
    [string]$LanAddress = '192.168.0.9'
)

$ErrorActionPreference = 'Stop'

function Assert-PrivateIpv4Address {
    param([Parameter(Mandatory)][string]$Address)

    $parsed = $null
    if (-not [Net.IPAddress]::TryParse($Address, [ref]$parsed) -or
        $parsed.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) {
        throw '-LanAddress must be an IPv4 address.'
    }
    $bytes = $parsed.GetAddressBytes()
    $private = $bytes[0] -eq 10 -or
        ($bytes[0] -eq 172 -and $bytes[1] -ge 16 -and $bytes[1] -le 31) -or
        ($bytes[0] -eq 192 -and $bytes[1] -eq 168)
    if (-not $private) {
        throw '-LanAddress must be an RFC 1918 address for local validation.'
    }
}

function Resolve-RequiredRegularFile {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Description
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Description was not found: $Path"
    }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.PSIsContainer -or
        -not [string]::IsNullOrEmpty([string]$item.LinkType) -or
        @($item.Target).Count -gt 0 -or
        $item.Length -le 0) {
        throw "$Description must be a non-empty regular file: $Path"
    }
    return $item.FullName
}

Assert-PrivateIpv4Address -Address $LanAddress

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$tlsDirectory = Join-Path $root 'deploy\runtime\tls'
$secretDirectory = Join-Path $root 'deploy\runtime\secrets'
$tunnelDirectory = Join-Path $root 'deploy\runtime\tunnel'
$trustDirectory = Join-Path $root 'deploy\runtime\trust'
$certificateScript = Join-Path $root 'deploy\local-strongswan\prepare-certificates.sh'

New-Item -ItemType Directory -Force -Path $tunnelDirectory | Out-Null

$tunnelCaCertificate = Join-Path $tunnelDirectory 'tunnel-ca.pem'
$tunnelCaPrivateKey = Join-Path $tunnelDirectory 'tunnel-ca-key.pem'
$tunnelCaDer = Join-Path $tunnelDirectory 'tunnel-ca.cer'
$tunnelCaCertificateExists = Test-Path -LiteralPath $tunnelCaCertificate -PathType Leaf
$tunnelCaPrivateKeyExists = Test-Path -LiteralPath $tunnelCaPrivateKey -PathType Leaf

if ($tunnelCaCertificateExists -ne $tunnelCaPrivateKeyExists) {
    throw (
        'The local tunnel CA is incomplete. Restore the matching certificate ' +
        'and private key together; never generate a replacement beside retained ' +
        'device or gateway credentials.')
}

if (-not $tunnelCaCertificateExists) {
    Write-Host 'Generating the fresh-install demo tunnel CA...' -ForegroundColor Yellow
    $tunnelMount = [IO.Path]::GetFullPath($tunnelDirectory) -replace '\\', '/'
    & docker run --rm `
        --volume "${tunnelMount}:/tunnel" `
        alpine:3.22 `
        sh -euc 'umask 077; apk add --no-cache openssl >/dev/null; openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out /tunnel/tunnel-ca-key.pem; openssl req -x509 -new -sha256 -days 365 -key /tunnel/tunnel-ca-key.pem -out /tunnel/tunnel-ca.pem -subj "/CN=Secure Transmission Demo Tunnel CA" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"; openssl x509 -in /tunnel/tunnel-ca.pem -outform DER -out /tunnel/tunnel-ca.cer; chmod 0644 /tunnel/tunnel-ca-key.pem /tunnel/tunnel-ca.pem /tunnel/tunnel-ca.cer'
    if ($LASTEXITCODE -ne 0) {
        throw "Fresh-install tunnel CA generation failed with exit code $LASTEXITCODE."
    }
}

foreach ($path in @(
    (Join-Path $tlsDirectory 'demo-ca.pem'),
    (Join-Path $secretDirectory 'demo-ca-private.pem'),
    $tunnelCaCertificate,
    $tunnelCaPrivateKey,
    (Join-Path $trustDirectory 'firewall-policy-signing-public.pem'),
    $certificateScript
)) {
    Resolve-RequiredRegularFile -Path $path -Description 'Local-validation PKI input' | Out-Null
}

$bootstrapSecretPath = Join-Path $secretDirectory 'device-certificate-bootstrap-hmac'
if (-not (Test-Path -LiteralPath $bootstrapSecretPath -PathType Leaf)) {
    $bytes = New-Object byte[] 48
    $generator = [Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $generator.GetBytes($bytes)
    }
    finally {
        $generator.Dispose()
    }
    [IO.File]::WriteAllText(
        $bootstrapSecretPath,
        [Convert]::ToBase64String($bytes),
        (New-Object Text.UTF8Encoding($false)))
    [Array]::Clear($bytes, 0, $bytes.Length)
}

$bootstrapSecret = Resolve-RequiredRegularFile `
    -Path $bootstrapSecretPath `
    -Description 'Device certificate bootstrap HMAC secret'
if ((Get-Item -LiteralPath $bootstrapSecret).Length -lt 32) {
    throw 'The device certificate bootstrap HMAC secret is too short.'
}

$tlsMount = [IO.Path]::GetFullPath($tlsDirectory) -replace '\\', '/'
$secretMount = [IO.Path]::GetFullPath($secretDirectory) -replace '\\', '/'
$tunnelMount = [IO.Path]::GetFullPath($tunnelDirectory) -replace '\\', '/'
$trustMount = [IO.Path]::GetFullPath($trustDirectory) -replace '\\', '/'
$scriptMount = [IO.Path]::GetFullPath($certificateScript) -replace '\\', '/'

& docker run --rm `
    --env "DEMO_IP=$LanAddress" `
    --volume "${tlsMount}:/tls" `
    --volume "${secretMount}:/secrets" `
    --volume "${tunnelMount}:/tunnel" `
    --volume "${trustMount}:/trust" `
    --volume "${scriptMount}:/prepare-certificates.sh:ro" `
    alpine:3.22 `
    sh -c 'apk add --no-cache openssl >/dev/null && sh /prepare-certificates.sh'
if ($LASTEXITCODE -ne 0) {
    throw "Local-validation certificate preparation failed with exit code $LASTEXITCODE."
}

$tunnelMount = [IO.Path]::GetFullPath($tunnelDirectory) -replace '\\', '/'
& docker run --rm `
    --volume "${tunnelMount}:/tunnel" `
    alpine:3.22 `
    sh -euc 'apk add --no-cache openssl >/dev/null; openssl x509 -in /tunnel/tunnel-ca.pem -outform DER -out /tunnel/tunnel-ca.cer; chmod 0644 /tunnel/tunnel-ca.cer'
if ($LASTEXITCODE -ne 0) {
    throw "Tunnel CA DER export failed with exit code $LASTEXITCODE."
}

foreach ($path in @(
    (Join-Path $tlsDirectory 'fullchain.pem'),
    (Join-Path $tlsDirectory 'privkey.pem'),
    (Join-Path $tunnelDirectory 'gateway.pem'),
    (Join-Path $tunnelDirectory 'gateway-key.pem'),
    (Join-Path $tunnelDirectory 'app.pem'),
    (Join-Path $tunnelDirectory 'app-key.pem'),
    $tunnelCaDer,
    (Join-Path $tunnelDirectory 'tunnel-ca.crl.pem'),
    (Join-Path $tunnelDirectory 'gateway-agent-client.pem'),
    (Join-Path $tunnelDirectory 'gateway-agent-client-key.pem'),
    (Join-Path $tunnelDirectory 'gateway-agent-client.sha256'),
    (Join-Path $trustDirectory 'firewall-policy-keyring.json'),
    (Join-Path $trustDirectory 'firewall-ack-keyring.json'),
    (Join-Path $secretDirectory 'firewall-ack-signing-private.pem'),
    (Join-Path $secretDirectory 'demo-gateway-agent-token')
)) {
    Resolve-RequiredRegularFile -Path $path -Description 'Prepared local-validation certificate material' | Out-Null
}

Write-Host 'Local strongSwan PKI and enrollment bootstrap inputs are ready.' -ForegroundColor Green
