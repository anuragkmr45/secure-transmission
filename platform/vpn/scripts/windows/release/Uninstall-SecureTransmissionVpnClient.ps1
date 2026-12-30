#Requires -Version 5.1

[CmdletBinding()]
param(
    [switch]$ElevatedChild
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$trustAnchorOwnershipPath =
    Join-Path $env:ProgramData 'Secure Transmission\trust-anchor-ownership.json'

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Find-InstalledProductCode {
    $matches = @(
        @(
            'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
        ) | ForEach-Object {
            Get-ItemProperty -Path $_ -ErrorAction SilentlyContinue
        } | Where-Object {
            [string]$_.DisplayName -ceq 'Secure Transmission VPN Client' -and
            [string]$_.PSChildName -match
                '^\{[A-Fa-f0-9]{8}(?:-[A-Fa-f0-9]{4}){3}-[A-Fa-f0-9]{12}\}$'
        }
    )
    if ($matches.Count -ne 1) {
        throw 'Exactly one installed Secure Transmission VPN Client was not found.'
    }
    return [string]$matches[0].PSChildName
}

function Get-InstalledSecureTransmissionProducts {
    return @(
        @(
            'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
        ) | ForEach-Object {
            Get-ItemProperty -Path $_ -ErrorAction SilentlyContinue
        } | Where-Object {
            [string]$_.DisplayName -ceq 'Secure Transmission VPN Client'
        })
}

function Read-TrustAnchorOwnership {
    if (-not (Test-Path -LiteralPath $trustAnchorOwnershipPath -PathType Leaf)) {
        throw (
            'The trust-anchor ownership record is missing. Repair this exact ' +
            'client release before uninstalling so shared machine trust is not ' +
            'removed ambiguously.')
    }
    $record = Get-Content -LiteralPath $trustAnchorOwnershipPath -Raw |
        ConvertFrom-Json
    $entries = @($record.entries)
    if ([string]$record.kind -cne
            'secure-transmission.windows-client.trust-anchor-ownership.v1' -or
        $entries.Count -lt 1 -or $entries.Count -gt 4) {
        throw 'The trust-anchor ownership record is invalid.'
    }
    foreach ($entry in $entries) {
        if ([string]$entry.store -notin @(
                'Cert:\LocalMachine\Root',
                'Cert:\LocalMachine\TrustedPublisher') -or
            [string]$entry.sha256 -cnotmatch '^[A-F0-9]{64}$' -or
            [string]::IsNullOrWhiteSpace([string]$entry.purpose) -or
            $entry.remove_on_last_uninstall -isnot [bool]) {
            throw 'A trust-anchor ownership entry is invalid.'
        }
    }
    return $record
}

function Remove-OwnedTrustAnchors {
    param([Parameter(Mandatory)]$Ownership)

    if (@(Get-InstalledSecureTransmissionProducts).Count -ne 0) {
        throw (
            'Secure Transmission is still registered as installed; refusing ' +
            'to remove machine trust anchors.')
    }
    foreach ($entry in @($Ownership.entries | Where-Object {
                [bool]$_.remove_on_last_uninstall
            })) {
        $matches = @(
            Get-ChildItem -LiteralPath ([string]$entry.store) -ErrorAction Stop |
                Where-Object {
                    $_.GetCertHashString(
                        [Security.Cryptography.HashAlgorithmName]::SHA256).
                        ToUpperInvariant() -ceq [string]$entry.sha256
                })
        if ($matches.Count -gt 1) {
            throw (
                'A machine trust anchor is duplicated; refusing ambiguous ' +
                "removal from $($entry.store).")
        }
        if ($matches.Count -eq 1) {
            Remove-Item -LiteralPath $matches[0].PSPath -Force -ErrorAction Stop
        }
        $remaining = @(
            Get-ChildItem -LiteralPath ([string]$entry.store) -ErrorAction Stop |
                Where-Object {
                    $_.GetCertHashString(
                        [Security.Cryptography.HashAlgorithmName]::SHA256).
                        ToUpperInvariant() -ceq [string]$entry.sha256
                })
        if ($remaining.Count -ne 0) {
            throw "Owned trust anchor removal failed for $($entry.purpose)."
        }
    }
    if (Test-Path -LiteralPath $trustAnchorOwnershipPath -PathType Leaf) {
        Remove-Item -LiteralPath $trustAnchorOwnershipPath -Force -ErrorAction Stop
    }
}

function Write-ProtectedKeyInput {
    param([Parameter(Mandatory)][byte[]]$Bytes)

    if ($Bytes.Length -ne 6) {
        throw 'The uninstall key must contain exactly six digits.'
    }
    $directory = Join-Path `
        $env:ProgramData `
        'Secure Transmission\Uninstall Input'
    if (-not (Test-Path -LiteralPath $directory -PathType Container)) {
        throw 'The protected uninstall input directory is missing. Repair the client first.'
    }
    $path = Join-Path `
        $directory `
        ('uninstall-key-' + [guid]::NewGuid().ToString('N') + '.input')

    try {
        $stream = [IO.FileStream]::new(
            $path,
            [IO.FileMode]::CreateNew,
            [IO.FileAccess]::Write,
            [IO.FileShare]::None,
            4096,
            [IO.FileOptions]::WriteThrough)
        try {
            $stream.Write($Bytes, 0, $Bytes.Length)
            $stream.Flush($true)
        }
        finally {
            $stream.Dispose()
        }

        $administrators = [Security.Principal.SecurityIdentifier]::new(
            [Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid,
            $null)
        $system = [Security.Principal.SecurityIdentifier]::new(
            [Security.Principal.WellKnownSidType]::LocalSystemSid,
            $null)
        $security = [Security.AccessControl.FileSecurity]::new()
        $security.SetAccessRuleProtection($true, $false)
        $security.SetOwner($administrators)
        foreach ($sid in @($administrators, $system)) {
            $security.AddAccessRule(
                [Security.AccessControl.FileSystemAccessRule]::new(
                    $sid,
                    [Security.AccessControl.FileSystemRights]::FullControl,
                    [Security.AccessControl.AccessControlType]::Allow))
        }
        Set-Acl -LiteralPath $path -AclObject $security
        return $path
    }
    catch {
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            try {
                Remove-Item -LiteralPath $path -Force -ErrorAction Stop
            }
            catch {
                throw 'The protected uninstall-key input could not be secured or deleted.'
            }
        }
        throw
    }
}

if (-not (Test-IsAdministrator)) {
    if ($ElevatedChild) {
        throw 'Administrator elevation was requested but is not active.'
    }
    $arguments = @(
        '-NoLogo',
        '-NoProfile',
        '-ExecutionPolicy',
        'AllSigned',
        '-File',
        ('"' + $PSCommandPath + '"'),
        '-ElevatedChild'
    ) -join ' '
    $process = Start-Process `
        -FilePath (Join-Path `
            $env:SystemRoot `
            'System32\WindowsPowerShell\v1.0\powershell.exe') `
        -ArgumentList $arguments `
        -Verb RunAs `
        -Wait `
        -PassThru
    exit $process.ExitCode
}

$keyInputPath = $null
$keyBytes = $null
$bstr = [IntPtr]::Zero
try {
    Write-Host 'Secure Transmission VPN Client removal'
    Write-Host 'Ask the device administrator for this device''s six-digit uninstall key.'
    $secureKey = Read-Host 'Uninstall key' -AsSecureString
    if ($secureKey.Length -ne 6) {
        throw 'The uninstall key must contain exactly six digits.'
    }
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureKey)
    $keyBytes = [byte[]]::new(6)
    for ($index = 0; $index -lt $keyBytes.Length; $index++) {
        $character = [Runtime.InteropServices.Marshal]::ReadInt16(
            $bstr,
            $index * 2)
        if ($character -lt 48 -or $character -gt 57) {
            throw 'The uninstall key must contain exactly six digits.'
        }
        $keyBytes[$index] = [byte]$character
    }
    $keyInputPath = Write-ProtectedKeyInput -Bytes $keyBytes

    $trustOwnership = Read-TrustAnchorOwnership
    $productCode = Find-InstalledProductCode
    $logPath = Join-Path `
        $env:ProgramData `
        'Secure Transmission\uninstall-msi.log'
    $argumentLine = @(
        '/x',
        $productCode,
        '/passive',
        '/norestart',
        ('SECURETRANSMISSIONUNINSTALLKEYFILE="' + $keyInputPath + '"'),
        '/l*v',
        ('"' + $logPath + '"')
    ) -join ' '
    $uninstall = Start-Process `
        -FilePath (Join-Path $env:SystemRoot 'System32\msiexec.exe') `
        -ArgumentList $argumentLine `
        -Wait `
        -PassThru
    if ($uninstall.ExitCode -notin @(0, 3010)) {
        throw (
            'Removal was denied or incomplete. Confirm the device-specific ' +
            "key with the administrator. MSI exit code: $($uninstall.ExitCode). " +
            "Details: $logPath")
    }

    Remove-OwnedTrustAnchors -Ownership $trustOwnership

    Write-Host (
        'Secure Transmission VPN Client was removed, managed network state ' +
        'was restored, and installer-owned machine trust anchors were removed.')
    if ($uninstall.ExitCode -eq 3010) {
        Write-Host 'Windows requested a restart to finish removal.'
    }
}
finally {
    if ($null -ne $keyBytes) {
        [Array]::Clear($keyBytes, 0, $keyBytes.Length)
    }
    if ($bstr -ne [IntPtr]::Zero) {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
    if ($null -ne $keyInputPath -and
        (Test-Path -LiteralPath $keyInputPath -PathType Leaf)) {
        Remove-Item -LiteralPath $keyInputPath -Force -ErrorAction Stop
        if (Test-Path -LiteralPath $keyInputPath -PathType Leaf) {
            throw 'The transient uninstall-key input could not be deleted.'
        }
    }
}
