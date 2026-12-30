#Requires -Version 5.1

[CmdletBinding()]
param(
    [string]$LanAddress = '192.168.0.9',
    [string]$LanCidr = '192.168.0.0/24',
    [ValidateSet('Apply', 'Remove')]
    [string]$Action = 'Apply'
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$group = 'Secure Transmission Local strongSwan'
$definitions = @(
    [pscustomobject]@{
        Name = 'SecureTransmission.Local.IKE.500'
        DisplayName = 'Secure Transmission strongSwan IKEv2'
        Protocol = 'UDP'
        Port = 500
    },
    [pscustomobject]@{
        Name = 'SecureTransmission.Local.NATT.4500'
        DisplayName = 'Secure Transmission strongSwan NAT-T'
        Protocol = 'UDP'
        Port = 4500
    },
    [pscustomobject]@{
        Name = 'SecureTransmission.Local.Admission.9445'
        DisplayName = 'Secure Transmission device admission'
        Protocol = 'TCP'
        Port = 9445
    }
)

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-Inputs {
    $address = $null
    if (-not [Net.IPAddress]::TryParse($LanAddress, [ref]$address) -or
        $address.AddressFamily -ne
            [Net.Sockets.AddressFamily]::InterNetwork -or
        $address.ToString() -ne $LanAddress) {
        throw 'LanAddress must be one canonical IPv4 address.'
    }
    if ($LanCidr -notmatch
            '^(?:[0-9]{1,3}\.){3}[0-9]{1,3}/(?:[1-2][0-9]|3[0-2])$') {
        throw 'LanCidr must be one non-default IPv4 CIDR.'
    }

    $cidrParts = @($LanCidr -split '/', 2)
    $network = $null
    if (-not [Net.IPAddress]::TryParse(
            $cidrParts[0],
            [ref]$network) -or
        $network.AddressFamily -ne
            [Net.Sockets.AddressFamily]::InterNetwork -or
        $network.ToString() -ne $cidrParts[0]) {
        throw 'LanCidr must contain a canonical IPv4 network address.'
    }
    $prefixLength = [int]$cidrParts[1]
    $mask = [uint64]4294967295 -
        [uint64]([Math]::Pow(2, 32 - $prefixLength) - 1)
    $addressBytes = $address.GetAddressBytes()
    $networkBytes = $network.GetAddressBytes()
    $addressNumber =
        ([uint64]$addressBytes[0] * 16777216) +
        ([uint64]$addressBytes[1] * 65536) +
        ([uint64]$addressBytes[2] * 256) +
        [uint64]$addressBytes[3]
    $networkNumber =
        ([uint64]$networkBytes[0] * 16777216) +
        ([uint64]$networkBytes[1] * 65536) +
        ([uint64]$networkBytes[2] * 256) +
        [uint64]$networkBytes[3]
    if (($networkNumber -band $mask) -ne $networkNumber -or
        ($addressNumber -band $mask) -ne $networkNumber) {
        throw 'LanCidr must be canonical and contain LanAddress.'
    }
}

function Assert-PrivateInterface {
    $addresses = @(Get-NetIPAddress `
        -AddressFamily IPv4 `
        -IPAddress $LanAddress `
        -ErrorAction SilentlyContinue)
    if ($addresses.Count -ne 1) {
        throw "LanAddress $LanAddress is not assigned exactly once on this host."
    }
    $profile = Get-NetConnectionProfile `
        -InterfaceIndex $addresses[0].InterfaceIndex `
        -ErrorAction Stop
    if ($profile.NetworkCategory -ne 'Private') {
        throw (
            "The $LanAddress interface must use the Windows Private " +
            'network profile before opening IKEv2.')
    }
    $firewall = Get-NetFirewallProfile `
        -PolicyStore ActiveStore `
        -Name Private
    if (-not $firewall.Enabled -or
        -not $firewall.AllowInboundRules -or
        $firewall.DefaultInboundAction -ne 'Block') {
        throw (
            'The effective Private firewall profile must be enabled, allow ' +
            'inbound rules, and block inbound traffic by default.')
    }
}

function Convert-CidrToNetmaskAddress {
    param([Parameter(Mandatory)][string]$Cidr)

    $parts = @($Cidr -split '/', 2)
    $prefixLength = [int]$parts[1]
    $mask = [uint64]4294967295 -
        [uint64]([Math]::Pow(2, 32 - $prefixLength) - 1)
    $bytes = [byte[]]@(
        [byte](($mask -shr 24) -band 255),
        [byte](($mask -shr 16) -band 255),
        [byte](($mask -shr 8) -band 255),
        [byte]($mask -band 255)
    )
    return [Net.IPAddress]::new($bytes).ToString()
}

function Test-RemoteAddressMatchesLanCidr {
    param([Parameter(Mandatory)][string]$Value)

    $parts = @($LanCidr -split '/', 2)
    $netmaskNotation =
        "$($parts[0])/$(Convert-CidrToNetmaskAddress -Cidr $LanCidr)"
    return $Value -eq $LanCidr -or $Value -eq $netmaskNotation
}

function Assert-Rule {
    param([Parameter(Mandatory)]$Definition)

    $rules = @(Get-NetFirewallRule `
        -PolicyStore ActiveStore `
        -Name $Definition.Name `
        -ErrorAction Stop)
    if ($rules.Count -ne 1) {
        throw "Expected exactly one firewall rule $($Definition.Name)."
    }
    $rule = $rules[0]
    $port = @($rule | Get-NetFirewallPortFilter)
    $address = @($rule | Get-NetFirewallAddressFilter)
    $application = @($rule | Get-NetFirewallApplicationFilter)
    $service = @($rule | Get-NetFirewallServiceFilter)
    if ($port.Count -ne 1 -or
        $address.Count -ne 1 -or
        $application.Count -ne 1 -or
        $service.Count -ne 1 -or
        [string]$rule.DisplayName -ne $Definition.DisplayName -or
        [string]$rule.Group -ne $group -or
        [string]$rule.Enabled -ne 'True' -or
        [string]$rule.Direction -ne 'Inbound' -or
        [string]$rule.Action -ne 'Allow' -or
        [string]$rule.Profile -ne 'Private' -or
        [string]$rule.EdgeTraversalPolicy -ne 'Block' -or
        [string]$port[0].Protocol -ne $Definition.Protocol -or
        [int]$port[0].LocalPort -ne $Definition.Port -or
        [string]$port[0].RemotePort -ne 'Any' -or
        [string]$address[0].LocalAddress -ne $LanAddress -or
        -not (Test-RemoteAddressMatchesLanCidr `
            -Value ([string]$address[0].RemoteAddress)) -or
        [string]$application[0].Program -ne 'Any' -or
        [string]$service[0].Service -ne 'Any') {
        throw "Firewall verification failed for $($Definition.Name)."
    }
    return [pscustomobject]@{
        Name = $rule.Name
        Protocol = [string]$port[0].Protocol
        LocalPort = [string]$port[0].LocalPort
        LocalAddress = [string]$address[0].LocalAddress
        RemoteAddress = [string]$address[0].RemoteAddress
        Profile = [string]$rule.Profile
        Action = [string]$rule.Action
    }
}

Assert-Inputs
if (-not (Test-IsAdministrator)) {
    $powerShell = Join-Path `
        $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $arguments = @(
        '-NoLogo',
        '-NoProfile',
        '-ExecutionPolicy', 'Bypass',
        '-File', ('"{0}"' -f $PSCommandPath),
        '-LanAddress', $LanAddress,
        '-LanCidr', $LanCidr,
        '-Action', $Action
    )
    $process = Start-Process `
        -FilePath $powerShell `
        -ArgumentList $arguments `
        -Verb RunAs `
        -Wait `
        -PassThru
    exit $process.ExitCode
}

if ($Action -eq 'Remove') {
    foreach ($definition in $definitions) {
        Get-NetFirewallRule `
            -PolicyStore PersistentStore `
            -Name $definition.Name `
            -ErrorAction SilentlyContinue |
            Remove-NetFirewallRule
    }
    $remaining = @($definitions | ForEach-Object {
        Get-NetFirewallRule `
            -PolicyStore ActiveStore `
            -Name $_.Name `
            -ErrorAction SilentlyContinue
    })
    if ($remaining.Count -ne 0) {
        throw 'One or more Secure Transmission integrated-IKE firewall rules remain active.'
    }
    Write-Host 'Secure Transmission integrated-IKE firewall rules removed.' -ForegroundColor Green
    return
}

Assert-PrivateInterface
foreach ($definition in $definitions) {
    Get-NetFirewallRule `
        -PolicyStore PersistentStore `
        -Name $definition.Name `
        -ErrorAction SilentlyContinue |
        Remove-NetFirewallRule
    New-NetFirewallRule `
        -PolicyStore PersistentStore `
        -Name $definition.Name `
        -DisplayName $definition.DisplayName `
        -Group $group `
        -Enabled True `
        -Direction Inbound `
        -Action Allow `
        -Protocol $definition.Protocol `
        -LocalPort $definition.Port `
        -LocalAddress $LanAddress `
        -RemoteAddress $LanCidr `
        -Profile Private `
        -EdgeTraversalPolicy Block | Out-Null
}

$result = @($definitions | ForEach-Object {
    Assert-Rule -Definition $_
})
$result | Format-Table -AutoSize
