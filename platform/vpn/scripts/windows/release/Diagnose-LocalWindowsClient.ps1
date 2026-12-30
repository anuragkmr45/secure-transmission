[CmdletBinding()]
param(
    [switch]$NoElevation
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'

$serviceName = 'Secure Transmission VPN Client'
$installDirectory = Join-Path $env:ProgramFiles 'Secure Transmission'
$configPath =
    Join-Path $env:ProgramData 'Secure Transmission\client-service.json'
$installerEvidencePath =
    Join-Path $env:ProgramData 'Secure Transmission\installer-evidence.json'
$enrollmentMetadataPath =
    Join-Path $PSScriptRoot 'metadata\local-enrollment.json'
$serviceExe =
    Join-Path $installDirectory 'SecureTransmission.VpnClient.Service.exe'
$ipsecExe =
    Join-Path $installDirectory 'SecureTransmission.IpsecClient.exe'
$uiExe =
    Join-Path $installDirectory 'SecureTransmission.VpnClient.Ui.exe'
$profileName = 'Secure Transmission Classical IKEv2'
$reportPath = Join-Path $PSScriptRoot 'diagnose-local-client.json'

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-Safely {
    param([Parameter(Mandatory)][scriptblock]$Operation)

    try {
        return & $Operation
    }
    catch {
        return [ordered]@{
            error = $_.Exception.GetType().FullName
            message = $_.Exception.Message
        }
    }
}

function Get-CertificateSha256 {
    param(
        [Parameter(Mandatory)]
        [Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
    )

    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        return -join ($sha.ComputeHash($Certificate.RawData) |
            ForEach-Object { $_.ToString('x2') })
    }
    finally {
        $sha.Dispose()
    }
}

function Get-FileEvidence {
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return [ordered]@{
            path = $Path
            exists = $false
        }
    }
    $item = Get-Item -LiteralPath $Path
    $hash = Get-FileHash -LiteralPath $Path -Algorithm SHA256
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    $signerHash = $null
    if ($null -ne $signature.SignerCertificate) {
        $signerHash =
            (Get-CertificateSha256 -Certificate $signature.SignerCertificate).
                ToUpperInvariant()
    }
    return [ordered]@{
        path = $Path
        exists = $true
        length = $item.Length
        lastWriteTimeUtc = $item.LastWriteTimeUtc.ToString('o')
        sha256 = $hash.Hash.ToLowerInvariant()
        authenticodeStatus = [string]$signature.Status
        authenticodeStatusMessage = $signature.StatusMessage
        signerSubject = if ($null -ne $signature.SignerCertificate) {
            $signature.SignerCertificate.Subject
        } else {
            $null
        }
        signerSha256Thumbprint = $signerHash
    }
}

function ConvertTo-ProcessArgument {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Value)

    if ($Value.Length -eq 0) {
        return '""'
    }
    if ($Value -notmatch '[\s"]') {
        return $Value
    }

    $builder = [Text.StringBuilder]::new()
    [void]$builder.Append('"')
    $backslashes = 0
    foreach ($character in $Value.ToCharArray()) {
        if ($character -eq '\') {
            $backslashes++
            continue
        }
        if ($character -eq '"') {
            if ($backslashes -gt 0) {
                [void]$builder.Append(('\' * ($backslashes * 2)))
                $backslashes = 0
            }
            [void]$builder.Append('\"')
            continue
        }
        if ($backslashes -gt 0) {
            [void]$builder.Append(('\' * $backslashes))
            $backslashes = 0
        }
        [void]$builder.Append($character)
    }
    if ($backslashes -gt 0) {
        [void]$builder.Append(('\' * ($backslashes * 2)))
    }
    [void]$builder.Append('"')
    return $builder.ToString()
}

function Invoke-ExecutableCheck {
    param(
        [Parameter(Mandatory)][string]$Executable,
        [Parameter(Mandatory)][string[]]$Arguments,
        [int]$TimeoutSeconds = 30
    )

    if (-not (Test-Path -LiteralPath $Executable -PathType Leaf)) {
        return [ordered]@{
            executableMissing = $true
            exitCode = $null
            timedOut = $false
            stdout = ''
            stderr = ''
        }
    }

    $startInfo = [Diagnostics.ProcessStartInfo]::new()
    $startInfo.FileName = $Executable
    $startInfo.Arguments = (($Arguments | ForEach-Object {
        ConvertTo-ProcessArgument -Value ([string]$_)
    }) -join ' ')
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $startInfo
    try {
        if (-not $process.Start()) {
            throw 'Process start returned false.'
        }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        $completed = $process.WaitForExit($TimeoutSeconds * 1000)
        if (-not $completed) {
            $process.Kill()
            $process.WaitForExit()
        }
        $stdout = $stdoutTask.GetAwaiter().GetResult()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        return [ordered]@{
            executableMissing = $false
            exitCode = if ($completed) { $process.ExitCode } else { $null }
            timedOut = -not $completed
            stdout = $stdout.Trim()
            stderr = $stderr.Trim()
        }
    }
    catch {
        return [ordered]@{
            executableMissing = $false
            exitCode = $null
            timedOut = $false
            stdout = ''
            stderr = ''
            error = $_.Exception.GetType().FullName
            message = $_.Exception.Message
        }
    }
    finally {
        $process.Dispose()
    }
}

function Get-ServiceSnapshot {
    $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if (-not $service) {
        return [ordered]@{ exists = $false }
    }
    $cim = Get-CimInstance Win32_Service -Filter (
        "Name='$($serviceName.Replace("'", "''"))'") -ErrorAction SilentlyContinue
    return [ordered]@{
        exists = $true
        name = $service.Name
        displayName = $service.DisplayName
        status = [string]$service.Status
        startType = [string]$service.StartType
        account = if ($null -ne $cim) { $cim.StartName } else { $null }
        imagePath = if ($null -ne $cim) { $cim.PathName } else { $null }
        processId = if ($null -ne $cim) { $cim.ProcessId } else { $null }
        exitCode = if ($null -ne $cim) { $cim.ExitCode } else { $null }
        serviceSpecificExitCode = if ($null -ne $cim) {
            $cim.ServiceSpecificExitCode
        } else {
            $null
        }
    }
}

function Get-ConfigProjection {
    if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
        return [ordered]@{
            exists = $false
            path = $configPath
        }
    }

    $config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
    $certificate = $null
    $configuredHash =
        [string]$config.machineCertificate.certificateThumbprintSha256
    if ($configuredHash -match '^[A-Fa-f0-9]{64}$') {
        $certificate = Get-ChildItem Cert:\LocalMachine\My |
            Where-Object {
                (Get-CertificateSha256 -Certificate $_) -eq
                    $configuredHash.ToLowerInvariant()
            } |
            Select-Object -First 1
    }
    return [ordered]@{
        exists = $true
        path = $configPath
        sha256 = (Get-FileHash -LiteralPath $configPath -Algorithm SHA256).
            Hash.ToLowerInvariant()
        schemaVersion = $config.schemaVersion
        deviceId = $config.deviceId
        approvedSecurityProfileId = $config.approvedSecurityProfileId
        localSecurityLabel = $config.localClassicalValidation.securityLabel
        localValidationExpiresAt = $config.localClassicalValidation.expiresAt
        localIpcSessionDiscoveryMode =
            $config.localIpc.sessionDiscoveryMode
        interactiveSessions = @($config.interactiveSessions)
        tunnelGatewayEndpoints =
            @($config.networkPolicy.tunnelGatewayEndpoints)
        protectedNetworks = @($config.networkPolicy.protectedNetworks)
        protectedDnsServers =
            @($config.networkPolicy.protectedDnsServers)
        applicationCatalog = @($config.applicationCatalog)
        machineCertificate = [ordered]@{
            configuredSha256 = $configuredHash
            cngKeyName = $config.machineCertificate.cngKeyName
            enrollmentAttestationVerified =
                $config.machineCertificate.enrollmentAttestationVerified
            installed = $null -ne $certificate
            subject = if ($null -ne $certificate) {
                $certificate.Subject
            } else {
                $null
            }
            issuer = if ($null -ne $certificate) {
                $certificate.Issuer
            } else {
                $null
            }
            notAfterUtc = if ($null -ne $certificate) {
                $certificate.NotAfter.ToUniversalTime().ToString('o')
            } else {
                $null
            }
            hasPrivateKey = if ($null -ne $certificate) {
                $certificate.HasPrivateKey
            } else {
                $false
            }
        }
    }
}

function Get-NetworkSnapshot {
    $controlName = 'secure-transmission.local'
    $controlAddress = $null
    $config = $null
    if (Test-Path -LiteralPath $configPath -PathType Leaf) {
        $config = Get-Content -LiteralPath $configPath -Raw |
            ConvertFrom-Json
        $controlName = [string]$config.brokerTls.expectedServerName
        $controlAddress =
            [string]$config.networkPolicy.tunnelGatewayEndpoints[0].address
    }
    $tcp = $null
    if (-not [string]::IsNullOrWhiteSpace($controlAddress)) {
        $client = [Net.Sockets.TcpClient]::new()
        try {
            $task = $client.ConnectAsync($controlAddress, 8443)
            if ($task.Wait(5000) -and $client.Connected) {
                $tcp = $true
            } else {
                $tcp = $false
            }
        }
        catch {
            $tcp = $false
        }
        finally {
            $client.Dispose()
        }
    }
    $resolved = @()
    try {
        $resolved = @([Net.Dns]::GetHostAddresses($controlName) |
            ForEach-Object { $_.ToString() })
    }
    catch {
        $resolved = @()
    }
    return [ordered]@{
        controlServerName = $controlName
        expectedControlAddress = $controlAddress
        resolvedControlAddresses = $resolved
        controlTcp8443Reachable = $tcp
    }
}

function Test-NamedPipeEnumerated {
    param([Parameter(Mandatory)][string]$Name)

    return $null -ne (
        Get-ChildItem -LiteralPath '\\.\pipe\' -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -ceq $Name } |
            Select-Object -First 1)
}

function Get-VpnSnapshot {
    Import-Module VpnClient -ErrorAction Stop
    $vpn = Get-VpnConnection `
        -Name $profileName `
        -AllUserConnection `
        -ErrorAction SilentlyContinue
    if (-not $vpn) {
        return [ordered]@{
            exists = $false
            profileName = $profileName
        }
    }
    $interfaces = @(Get-NetIPInterface `
        -InterfaceAlias $profileName `
        -AddressFamily IPv4 `
        -ErrorAction SilentlyContinue)
    $addresses = @(Get-NetIPAddress `
        -InterfaceAlias $profileName `
        -AddressFamily IPv4 `
        -ErrorAction SilentlyContinue |
        ForEach-Object { $_.IPAddress })
    return [ordered]@{
        exists = $true
        profileName = $profileName
        connectionStatus = [string]$vpn.ConnectionStatus
        serverAddress = $vpn.ServerAddress
        tunnelType = [string]$vpn.TunnelType
        authenticationMethod = @($vpn.AuthenticationMethod |
            ForEach-Object { [string]$_ })
        splitTunneling = $vpn.SplitTunneling
        interfaceIndexes = @($interfaces |
            ForEach-Object { $_.InterfaceIndex })
        assignedAddresses = $addresses
        routes = @(Get-NetRoute `
            -InterfaceAlias $profileName `
            -AddressFamily IPv4 `
            -ErrorAction SilentlyContinue |
            ForEach-Object { $_.DestinationPrefix })
    }
}

function Get-RecentServiceEvents {
    $start = (Get-Date).AddHours(-2)
    $events = @(Get-WinEvent -FilterHashtable @{
        LogName = 'System'
        ProviderName = 'Service Control Manager'
        StartTime = $start
    } -ErrorAction SilentlyContinue |
        Where-Object {
            $_.Message -like "*$serviceName*" -or
            $_.Id -in @(7000, 7009, 7031, 7034, 7045)
        } |
        Select-Object -First 20)
    return @($events | ForEach-Object {
        [ordered]@{
            timeCreatedUtc = $_.TimeCreated.ToUniversalTime().ToString('o')
            id = $_.Id
            level = $_.LevelDisplayName
            message = $_.Message
        }
    })
}

function Get-RecentApplicationEvents {
    $start = (Get-Date).AddHours(-2)
    $events = @(Get-WinEvent -FilterHashtable @{
        LogName = 'Application'
        StartTime = $start
    } -ErrorAction SilentlyContinue |
        Where-Object {
            $_.ProviderName -eq $serviceName -or
            $_.ProviderName -eq '.NET Runtime' -or
            $_.ProviderName -eq 'Application Error' -or
            $_.Message -like '*Secure Transmission service event*' -or
            $_.Message -like '*Secure Transmission service failure*' -or
            $_.Message -like '*Secure Transmission fatal startup*' -or
            $_.Message -like '*Secure Transmission VPN Client refused*' -or
            $_.Message -like '*SecureTransmission.VpnClient.Service*'
        } |
        Select-Object -First 30)
    return @($events | ForEach-Object {
        [ordered]@{
            timeCreatedUtc = $_.TimeCreated.ToUniversalTime().ToString('o')
            providerName = $_.ProviderName
            id = $_.Id
            level = $_.LevelDisplayName
            message = $_.Message
        }
    })
}

function Get-RecentCodeIntegrityEvents {
    $start = (Get-Date).AddHours(-2)
    $events = @(
        Get-WinEvent `
            -LogName 'Microsoft-Windows-CodeIntegrity/Operational' `
            -MaxEvents 200 `
            -ErrorAction SilentlyContinue |
            Where-Object {
                $_.TimeCreated -ge $start -and
                ($_.Message -like '*SecureTransmission*' -or
                    $_.Message -like '*Secure Transmission*')
            } |
            Select-Object -First 30)
    return @($events | ForEach-Object {
        $meaning = switch ($_.Id) {
            3033 { 'signature_level_requirement_not_met' }
            3077 { 'application_control_enforcement_block' }
            3089 { 'signature_information' }
            default { 'code_integrity_event' }
        }
        [ordered]@{
            timeCreatedUtc = $_.TimeCreated.ToUniversalTime().ToString('o')
            id = $_.Id
            meaning = $meaning
            level = $_.LevelDisplayName
            message = $_.Message
        }
    })
}

function Get-ApplicationControlSnapshot {
    $policyPath =
        'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy'
    $valueName = 'VerifiedAndReputablePolicyState'
    $state = $null
    if (Test-Path -LiteralPath $policyPath -PathType Container) {
        $policy = Get-ItemProperty `
            -LiteralPath $policyPath `
            -ErrorAction Stop
        $property = $policy.PSObject.Properties[$valueName]
        if ($null -ne $property) {
            $state = [int]$property.Value
        }
    }

    $mode = 'not_configured_or_unknown'
    if ($null -ne $state) {
        $mode = switch ($state) {
            0 { 'off' }
            1 { 'enforce' }
            2 { 'evaluation' }
            default { 'not_configured_or_unknown' }
        }
    }
    return [ordered]@{
        registryPath = $policyPath
        verifiedAndReputablePolicyState = $state
        smartAppControlMode = $mode
        localDevelopmentPublisherCompatible = ($state -ne 1)
        productionSigningRequirement =
            'RSA Authenticode rooted in Microsoft Trusted Root Program'
    }
}

if (-not $NoElevation -and -not (Test-IsAdministrator)) {
    $powerShell = Join-Path `
        $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $process = Start-Process `
        -FilePath $powerShell `
        -ArgumentList @(
            '-NoLogo',
            '-NoProfile',
            '-ExecutionPolicy', 'Bypass',
            '-File', ('"{0}"' -f $PSCommandPath),
            '-NoElevation'
        ) `
        -Verb RunAs `
        -Wait `
        -PassThru
    exit $process.ExitCode
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$sessionId = [Diagnostics.Process]::GetCurrentProcess().SessionId
$expectedPipeName = "SecureTransmission.VpnClient.v1.$sessionId"
$attemptedStart = $null
$serviceBefore = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($serviceBefore -and $serviceBefore.Status -ne 'Running') {
    $attemptedStart = Invoke-Safely {
        Start-Service -Name $serviceName -ErrorAction Stop
        Start-Sleep -Seconds 2
        [ordered]@{ started = $true }
    }
}

$selfChecks = [ordered]@{}
if (Test-Path -LiteralPath $configPath -PathType Leaf) {
    $selfChecks.validateConfig = Invoke-ExecutableCheck `
        -Executable $serviceExe `
        -Arguments @('--validate-config', $configPath)
    if (Test-Path -LiteralPath $installerEvidencePath -PathType Leaf) {
        $selfChecks.installerManifest = Invoke-ExecutableCheck `
            -Executable $serviceExe `
            -Arguments @(
                '--validate-installer-manifest',
                $installerEvidencePath,
                $configPath)
    }
    $selfChecks.executableInventory = Invoke-ExecutableCheck `
        -Executable $serviceExe `
        -Arguments @('--executable-inventory-self-check', $configPath)
    $selfChecks.wfpEnumeration = Invoke-ExecutableCheck `
        -Executable $serviceExe `
        -Arguments @('--wfp-enumeration-self-check')
    $selfChecks.wfpPolicyTransaction = Invoke-ExecutableCheck `
        -Executable $serviceExe `
        -Arguments @('--wfp-policy-transaction-self-check', $configPath)
    $selfChecks.wtsSessionDiscovery = Invoke-ExecutableCheck `
        -Executable $serviceExe `
        -Arguments @('--wts-session-self-check', $configPath)
    $selfChecks.wfp = Invoke-ExecutableCheck `
        -Executable $serviceExe `
        -Arguments @('--wfp-self-check', $configPath)
    $selfChecks.ipcReadiness = Invoke-ExecutableCheck `
        -Executable $serviceExe `
        -Arguments @('--ipc-readiness-self-check', [string]$sessionId)
    $selfChecks.tpmKeyProof = Invoke-ExecutableCheck `
        -Executable $serviceExe `
        -Arguments @('--tpm-key-self-check', $configPath)
}
if (Test-Path -LiteralPath $enrollmentMetadataPath -PathType Leaf) {
    $selfChecks.localEnrollmentNetwork = Invoke-ExecutableCheck `
        -Executable $serviceExe `
        -Arguments @(
            '--local-enrollment-network-self-check',
            $enrollmentMetadataPath)
}
$selfChecks.ipsecAdapter = Invoke-ExecutableCheck `
    -Executable $ipsecExe `
    -Arguments @('--self-check')

$report = [ordered]@{
    kind = 'secure-transmission.windows-client.local-diagnostic.v6'
    generatedAtUtc = [DateTime]::UtcNow.ToString('o')
    runningAsAdministrator = Test-IsAdministrator
    currentIdentity = [ordered]@{
        name = $identity.Name
        sid = $identity.User.Value
        sessionId = $sessionId
    }
    expectedUiPipeName = $expectedPipeName
    expectedUiPipeEnumerated = Test-NamedPipeEnumerated -Name $expectedPipeName
    attemptedServiceStart = $attemptedStart
    applicationControl = Invoke-Safely { Get-ApplicationControlSnapshot }
    service = Invoke-Safely { Get-ServiceSnapshot }
    installedFiles = @(
        Invoke-Safely { Get-FileEvidence -Path $serviceExe }
        Invoke-Safely { Get-FileEvidence -Path $uiExe }
        Invoke-Safely { Get-FileEvidence -Path $ipsecExe }
        Invoke-Safely { Get-FileEvidence -Path $configPath }
        Invoke-Safely { Get-FileEvidence -Path $installerEvidencePath }
    )
    config = Invoke-Safely { Get-ConfigProjection }
    network = Invoke-Safely { Get-NetworkSnapshot }
    nativeIkev2 = Invoke-Safely { Get-VpnSnapshot }
    selfChecks = $selfChecks
    recentServiceEvents = Invoke-Safely { Get-RecentServiceEvents }
    recentApplicationEvents = Invoke-Safely { Get-RecentApplicationEvents }
    recentCodeIntegrityEvents = Invoke-Safely {
        Get-RecentCodeIntegrityEvents
    }
}

$encoding = [Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllText(
    $reportPath,
    (($report | ConvertTo-Json -Depth 24) + [Environment]::NewLine),
    $encoding)
$serviceStatusProperty =
    $report.service.PSObject.Properties['status']
$serviceStatus = if ($null -ne $serviceStatusProperty) {
    [string]$serviceStatusProperty.Value
} else {
    'unavailable'
}
Write-Host "Diagnostic report: $reportPath"
Write-Host "Service status: $serviceStatus"
Write-Host (
    "Expected UI pipe: {0} (passively enumerated: {1})" -f
        $expectedPipeName, $report.expectedUiPipeEnumerated)
Write-Host 'The report contains no private keys, bearer tokens, or PFX material.'
