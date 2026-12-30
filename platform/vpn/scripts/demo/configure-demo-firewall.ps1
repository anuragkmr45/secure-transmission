#Requires -Version 5.1

[CmdletBinding()]
param(
    [Parameter()]
    [string]$LanAddress = '192.168.0.9',

    [Parameter()]
    [string]$LanCidr = '192.168.0.0/24',

    [Parameter()]
    [string]$ManagementDeviceIp = '',

    [Parameter(DontShow)]
    [string]$ResultPath
)

$ErrorActionPreference = 'Stop'
$persistentStore = 'PersistentStore'
$activeStore = 'ActiveStore'
$managedGroup = 'Secure Transmission Demo'

function Convert-IPv4ToNumber {
    param(
        [Parameter(Mandatory)]
        [string]$Value,

        [Parameter(Mandatory)]
        [string]$Name
    )

    $parsed = $null
    if (-not [Net.IPAddress]::TryParse($Value, [ref]$parsed) -or
        $parsed.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or
        $parsed.ToString() -ne $Value) {
        throw "$Name must be a canonical dotted-decimal IPv4 address."
    }

    $bytes = $parsed.GetAddressBytes()
    return [uint64](
        ([uint64]$bytes[0] * 16777216) +
        ([uint64]$bytes[1] * 65536) +
        ([uint64]$bytes[2] * 256) +
        [uint64]$bytes[3]
    )
}

function Get-IPv4Mask {
    param(
        [Parameter(Mandatory)]
        [ValidateRange(0, 32)]
        [int]$PrefixLength
    )

    if ($PrefixLength -eq 0) {
        return [uint64]0
    }

    $hostBits = 32 - $PrefixLength
    $hostMask = [uint64]([Math]::Pow(2, $hostBits) - 1)
    return [uint64]4294967295 - $hostMask
}

function Convert-FirewallAddressToRange {
    param(
        [Parameter(Mandatory)]
        [string]$Value,

        [Parameter(Mandatory)]
        [string]$Name
    )

    if ([string]::IsNullOrWhiteSpace($Value) -or $Value -eq 'Any') {
        throw "$Name is not an exact IPv4 range."
    }

    if ($Value.Contains('-')) {
        $parts = @($Value -split '-', 2)
        if ($parts.Count -ne 2) {
            throw "$Name contains an invalid IPv4 range."
        }
        $start = Convert-IPv4ToNumber -Value $parts[0] -Name "$Name start"
        $end = Convert-IPv4ToNumber -Value $parts[1] -Name "$Name end"
        if ($start -gt $end) {
            throw "$Name has a reversed IPv4 range."
        }
        return [pscustomobject]@{ Start = $start; End = $end }
    }

    if ($Value.Contains('/')) {
        $parts = @($Value -split '/', 2)
        if ($parts.Count -ne 2) {
            throw "$Name contains an invalid IPv4 CIDR."
        }

        $address = Convert-IPv4ToNumber -Value $parts[0] -Name "$Name address"
        $prefixLength = -1
        if ($parts[1] -match '^(?:[0-9]|[12][0-9]|3[0-2])$') {
            $prefixLength = [int]$parts[1]
        }
        else {
            $maskNumber = Convert-IPv4ToNumber `
                -Value $parts[1] `
                -Name "$Name netmask"
            for ($candidate = 0; $candidate -le 32; $candidate++) {
                if ((Get-IPv4Mask -PrefixLength $candidate) -eq $maskNumber) {
                    $prefixLength = $candidate
                    break
                }
            }
        }

        if ($prefixLength -lt 0) {
            throw "$Name contains a non-contiguous IPv4 netmask."
        }

        $mask = Get-IPv4Mask -PrefixLength $prefixLength
        $start = $address -band $mask
        $end = $start + ([uint64]4294967295 - $mask)
        return [pscustomobject]@{ Start = $start; End = $end }
    }

    $single = Convert-IPv4ToNumber -Value $Value -Name $Name
    return [pscustomobject]@{ Start = $single; End = $single }
}

function Test-RangeEqual {
    param(
        [Parameter(Mandatory)]
        $Left,

        [Parameter(Mandatory)]
        $Right
    )

    return $Left.Start -eq $Right.Start -and $Left.End -eq $Right.End
}

function Resolve-ManagementDeviceIp {
    param(
        [AllowEmptyString()][string]$Value,
        [Parameter(Mandatory)][string]$DefaultAddress,
        [Parameter(Mandatory)]$AllowedLanRange
    )

    $resolved = if ([string]::IsNullOrWhiteSpace($Value)) {
        $DefaultAddress
    }
    else {
        $Value
    }
    $number = Convert-IPv4ToNumber `
        -Value $resolved `
        -Name 'ManagementDeviceIp'
    $bytes = ([Net.IPAddress]$resolved).GetAddressBytes()
    $isSpecialPurpose = (
        $bytes[0] -eq 0 -or
        $bytes[0] -eq 127 -or
        ($bytes[0] -eq 169 -and $bytes[1] -eq 254) -or
        $bytes[0] -ge 224
    )
    if ($isSpecialPurpose -or
        $number -le $AllowedLanRange.Start -or
        $number -ge $AllowedLanRange.End) {
        throw (
            'ManagementDeviceIp must be a canonical, usable unicast IPv4 ' +
            'host address strictly inside LanCidr.')
    }
    return [pscustomobject]@{
        Address = $resolved
        Number = $number
        Range = [pscustomobject]@{
            Start = $number
            End = $number
        }
    }
}

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator
    )
}

function Resolve-ResultPath {
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    $fullPath = [IO.Path]::GetFullPath($Path)
    $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
    $fileName = [IO.Path]::GetFileName($fullPath)
    if (-not $fullPath.StartsWith(
            $tempRoot,
            [StringComparison]::OrdinalIgnoreCase) -or
        $fileName -notmatch
            '^secure-transmission-firewall-[0-9a-f]{32}\.json$') {
        throw 'The internal firewall result path is invalid.'
    }
    return $fullPath
}

function Write-ResultFile {
    param(
        [Parameter(Mandatory)]
        [string]$Path,

        [Parameter(Mandatory)]
        $Value
    )

    $json = $Value | ConvertTo-Json -Depth 6 -Compress
    [IO.File]::WriteAllText(
        $Path,
        $json,
        [Text.UTF8Encoding]::new($false)
    )
}

function Test-PortFilterIncludes {
    param(
        [Parameter(Mandatory)]
        $LocalPort,

        [Parameter(Mandatory)]
        [int[]]$TargetPorts
    )

    foreach ($value in @($LocalPort)) {
        foreach ($token in @(([string]$value) -split ',')) {
            $candidate = $token.Trim()
            if ($candidate -eq 'Any') {
                return $true
            }
            if ($candidate -match '^([0-9]{1,5})$') {
                if ($TargetPorts -contains [int]$Matches[1]) {
                    return $true
                }
                continue
            }
            if ($candidate -match '^([0-9]{1,5})-([0-9]{1,5})$') {
                $start = [int]$Matches[1]
                $end = [int]$Matches[2]
                foreach ($port in $TargetPorts) {
                    if ($port -ge $start -and $port -le $end) {
                        return $true
                    }
                }
            }
        }
    }
    return $false
}

function Assert-PrivateProfileAndInterface {
    param(
        [Parameter(Mandatory)]
        [string]$Address
    )

    $profiles = @(Get-NetFirewallProfile `
        -PolicyStore $activeStore `
        -Name Private)
    if ($profiles.Count -ne 1 -or
        [string]$profiles[0].Enabled -ne 'True' -or
        [string]$profiles[0].AllowInboundRules -ne 'True' -or
        [string]$profiles[0].DefaultInboundAction -ne 'Block') {
        throw 'The effective Private firewall profile must be enabled, permit inbound rules, and use default inbound action Block.'
    }
    $disabledInterfaceAliases = @(
        $profiles[0].DisabledInterfaceAliases |
            Where-Object {
                -not [string]::IsNullOrWhiteSpace([string]$_)
            }
    )

    $ipEntries = @(Get-NetIPAddress `
        -AddressFamily IPv4 `
        -IPAddress $Address `
        -ErrorAction SilentlyContinue)
    if ($ipEntries.Count -eq 0) {
        throw "LanAddress $Address is not assigned to this host."
    }

    $privateInterfaceFound = $false
    foreach ($interfaceIndex in @($ipEntries.InterfaceIndex | Select-Object -Unique)) {
        $adapter = Get-NetAdapter `
            -InterfaceIndex $interfaceIndex `
            -ErrorAction SilentlyContinue
        $connectionProfile = Get-NetConnectionProfile `
            -InterfaceIndex $interfaceIndex `
            -ErrorAction SilentlyContinue
        if ($adapter.Status -eq 'Up' -and
            $connectionProfile.NetworkCategory -eq 'Private' -and
            $connectionProfile.IPv4Connectivity -ne 'Disconnected' -and
            $disabledInterfaceAliases -notcontains
                [string]$adapter.InterfaceAlias) {
            $privateInterfaceFound = $true
            break
        }
    }

    if (-not $privateInterfaceFound) {
        throw "LanAddress $Address must belong to an active, firewall-enabled Private-profile interface."
    }
}

function Get-LegacyRules {
    param(
        [Parameter(Mandatory)]
        $Definition
    )

    $legacyRules = @(Get-NetFirewallRule `
        -PolicyStore $persistentStore `
        -DisplayName $Definition.DisplayName `
        -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -ne $Definition.Name })

    foreach ($rule in $legacyRules) {
        $portFilters = @($rule | Get-NetFirewallPortFilter)
        if (-not [string]::IsNullOrWhiteSpace([string]$rule.Group) -or
            [string]$rule.Direction -ne 'Inbound' -or
            [string]$rule.Action -ne 'Allow' -or
            $portFilters.Count -ne 1 -or
            [string]$portFilters[0].Protocol -ne 'TCP' -or
            [int]$portFilters[0].LocalPort -ne $Definition.LocalPort) {
            throw "A non-managed firewall rule collides with display name $($Definition.DisplayName)."
        }
    }

    return $legacyRules
}

function Get-OptionalRuleProperty {
    param(
        [Parameter(Mandatory)]
        $Rule,

        [Parameter(Mandatory)]
        [string]$Name
    )

    $property = $Rule.PSObject.Properties[$Name]
    if ($null -eq $property) {
        return ''
    }
    return [string]$property.Value
}

function Get-ConflictingRules {
    param(
        [Parameter(Mandatory)]
        [string[]]$ExcludedNames,

        [Parameter(Mandatory)]
        [uint64]$LocalAddressNumber,

        [Parameter(Mandatory)]
        $AllowedRemoteRange,

        [Parameter(Mandatory)]
        [int[]]$TargetPorts
    )

    $rules = @(Get-NetFirewallRule -PolicyStore $activeStore |
        Where-Object {
            [string]$_.Enabled -eq 'True' -and
            [string]$_.Direction -eq 'Inbound' -and
            [string]$_.Action -eq 'Allow' -and
            $ExcludedNames -notcontains $_.Name
        })

    foreach ($rule in $rules) {
        $profileNames = @(([string]$rule.Profile) -split ',\s*')
        if ($profileNames -notcontains 'Any' -and
            $profileNames -notcontains 'Private') {
            continue
        }
        if (-not [string]::IsNullOrWhiteSpace(
                (Get-OptionalRuleProperty `
                    -Rule $rule `
                    -Name 'PackageFamilyName')) -or
            -not [string]::IsNullOrWhiteSpace(
                (Get-OptionalRuleProperty -Rule $rule -Name 'Owner')) -or
            -not [string]::IsNullOrWhiteSpace(
                (Get-OptionalRuleProperty -Rule $rule -Name 'PolicyAppId')) -or
            -not [string]::IsNullOrWhiteSpace(
                (Get-OptionalRuleProperty `
                    -Rule $rule `
                    -Name 'LocalUserAuthorizedList'))) {
            continue
        }

        $portFilters = @($rule | Get-NetFirewallPortFilter)
        if ($portFilters.Count -ne 1 -or
            ([string]$portFilters[0].Protocol -notin @('TCP', 'Any')) -or
            -not (Test-PortFilterIncludes `
                -LocalPort $portFilters[0].LocalPort `
                -TargetPorts $TargetPorts)) {
            continue
        }

        $applicationFilters = @($rule | Get-NetFirewallApplicationFilter)
        $serviceFilters = @($rule | Get-NetFirewallServiceFilter)
        $program = if ($applicationFilters.Count -eq 1) {
            [string]$applicationFilters[0].Program
        }
        else {
            'Unknown'
        }
        $service = if ($serviceFilters.Count -eq 1) {
            [string]$serviceFilters[0].Service
        }
        else {
            'Unknown'
        }
        $canApplyToDocker = (
            ($program -eq 'Any' -and $service -eq 'Any') -or
            $program -match '(?i)(?:^|[\\/])com\.docker\.backend\.exe$' -or
            $service -match '(?i)docker'
        )
        if (-not $canApplyToDocker) {
            continue
        }

        $addressFilters = @($rule | Get-NetFirewallAddressFilter)
        $isConflict = $addressFilters.Count -ne 1
        if (-not $isConflict) {
            $localValues = @($addressFilters[0].LocalAddress)
            $localMatches = $localValues.Count -eq 0
            try {
                foreach ($localValue in $localValues) {
                    if ([string]$localValue -eq 'Any') {
                        $localMatches = $true
                        break
                    }
                    $localRange = Convert-FirewallAddressToRange `
                        -Value ([string]$localValue) `
                        -Name 'conflicting rule local address'
                    if ($LocalAddressNumber -ge $localRange.Start -and
                        $LocalAddressNumber -le $localRange.End) {
                        $localMatches = $true
                        break
                    }
                }
            }
            catch {
                $localMatches = $true
            }

            if (-not $localMatches) {
                continue
            }

            try {
                $remoteValues = @($addressFilters[0].RemoteAddress)
                if ($remoteValues.Count -eq 0) {
                    $isConflict = $true
                }
                foreach ($remoteValue in $remoteValues) {
                    if ([string]$remoteValue -eq 'Any') {
                        $isConflict = $true
                        break
                    }
                    $remoteRange = Convert-FirewallAddressToRange `
                        -Value ([string]$remoteValue) `
                        -Name 'conflicting rule remote address'
                    if ($remoteRange.Start -lt $AllowedRemoteRange.Start -or
                        $remoteRange.End -gt $AllowedRemoteRange.End) {
                        $isConflict = $true
                        break
                    }
                }
            }
            catch {
                $isConflict = $true
            }
        }

        if ($isConflict) {
            [pscustomobject]@{
                Name = $rule.Name
                DisplayName = $rule.DisplayName
                Program = $program
                Profile = $rule.Profile
                LocalPort = $portFilters[0].LocalPort
            }
        }
    }
}

function Assert-ManagedRule {
    param(
        [Parameter(Mandatory)]
        $Definition,

        [Parameter(Mandatory)]
        $ExpectedLocalRange,

        [Parameter(Mandatory)]
        $ExpectedRemoteRange
    )

    $rules = @(Get-NetFirewallRule `
        -PolicyStore $activeStore `
        -Name $Definition.Name)
    if ($rules.Count -ne 1) {
        throw "Expected exactly one active firewall rule named $($Definition.Name)."
    }

    $rule = $rules[0]
    $portFilters = @($rule | Get-NetFirewallPortFilter)
    $addressFilters = @($rule | Get-NetFirewallAddressFilter)
    $applicationFilters = @($rule | Get-NetFirewallApplicationFilter)
    $serviceFilters = @($rule | Get-NetFirewallServiceFilter)
    if ($portFilters.Count -ne 1 -or
        $addressFilters.Count -ne 1 -or
        $applicationFilters.Count -ne 1 -or
        $serviceFilters.Count -ne 1) {
        throw "Firewall filter inventory is invalid for $($Definition.Name)."
    }

    $localAddresses = @($addressFilters[0].LocalAddress)
    $remoteAddresses = @($addressFilters[0].RemoteAddress)
    if ($localAddresses.Count -ne 1 -or $remoteAddresses.Count -ne 1) {
        throw "Firewall address inventory is invalid for $($Definition.Name)."
    }
    $actualLocalRange = Convert-FirewallAddressToRange `
        -Value ([string]$localAddresses[0]) `
        -Name "$($Definition.Name) local address"
    $actualRemoteRange = Convert-FirewallAddressToRange `
        -Value ([string]$remoteAddresses[0]) `
        -Name "$($Definition.Name) remote address"

    if ([string]$rule.DisplayName -ne $Definition.DisplayName -or
        [string]$rule.Group -ne $managedGroup -or
        [string]$rule.Enabled -ne 'True' -or
        [string]$rule.Direction -ne 'Inbound' -or
        [string]$rule.Action -ne 'Allow' -or
        [string]$rule.Profile -ne 'Private' -or
        [string]$rule.EdgeTraversalPolicy -ne 'Block' -or
        [string]$portFilters[0].Protocol -ne 'TCP' -or
        [int]$portFilters[0].LocalPort -ne $Definition.LocalPort -or
        [string]$portFilters[0].RemotePort -ne 'Any' -or
        [string]$applicationFilters[0].Program -ne 'Any' -or
        [string]$serviceFilters[0].Service -ne 'Any' -or
        -not (Test-RangeEqual `
            -Left $actualLocalRange `
            -Right $ExpectedLocalRange) -or
        -not (Test-RangeEqual `
            -Left $actualRemoteRange `
            -Right $ExpectedRemoteRange)) {
        throw "Firewall verification failed for $($Definition.Name)."
    }

    return [pscustomobject]@{
        Name = [string]$rule.Name
        DisplayName = [string]$rule.DisplayName
        Enabled = [string]$rule.Enabled
        Direction = [string]$rule.Direction
        Action = [string]$rule.Action
        Profile = [string]$rule.Profile
        Protocol = [string]$portFilters[0].Protocol
        LocalPort = [string]$portFilters[0].LocalPort
        LocalAddress = [string]$addressFilters[0].LocalAddress
        RemoteAddress = [string]$addressFilters[0].RemoteAddress
    }
}

$lanAddressNumber = Convert-IPv4ToNumber `
    -Value $LanAddress `
    -Name 'LanAddress'
if ($lanAddressNumber -eq 0 -or $lanAddressNumber -eq [uint64]4294967295) {
    throw 'LanAddress must be a usable unicast host address.'
}

if ($LanCidr -notmatch '^([^/]+)/([1-9]|[12][0-9]|3[0-2])$') {
    throw 'LanCidr must be a canonical non-default IPv4 CIDR such as 192.168.0.0/24.'
}
$cidrNetworkText = $Matches[1]
$cidrPrefixLength = [int]$Matches[2]
$cidrNetworkNumber = Convert-IPv4ToNumber `
    -Value $cidrNetworkText `
    -Name 'LanCidr network address'
$cidrRange = Convert-FirewallAddressToRange `
    -Value $LanCidr `
    -Name 'LanCidr'
if ($cidrRange.Start -ne $cidrNetworkNumber) {
    throw 'LanCidr must use the canonical network address for its prefix.'
}
if ($lanAddressNumber -lt $cidrRange.Start -or
    $lanAddressNumber -gt $cidrRange.End) {
    throw 'LanAddress must belong to LanCidr.'
}
$localRange = [pscustomobject]@{
    Start = $lanAddressNumber
    End = $lanAddressNumber
}
$managementDevice = Resolve-ManagementDeviceIp `
    -Value $ManagementDeviceIp `
    -DefaultAddress $LanAddress `
    -AllowedLanRange $cidrRange
$ManagementDeviceIp = [string]$managementDevice.Address
$managementDeviceRange = $managementDevice.Range

$isAdministrator = Test-IsAdministrator
if (-not $isAdministrator) {
    if (-not [string]::IsNullOrWhiteSpace($ResultPath)) {
        throw 'ResultPath is reserved for the elevated helper process.'
    }
    $trustedPowerShell = [IO.Path]::GetFullPath(
        [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    )
    $trustedPowerShellDirectory = Split-Path `
        -Parent `
        -Path $trustedPowerShell
    if (-not (Test-Path -LiteralPath $trustedPowerShell -PathType Leaf)) {
        throw 'The trusted Windows PowerShell executable is unavailable.'
    }
    $childResultPath = Join-Path `
        ([IO.Path]::GetTempPath()) `
        "secure-transmission-firewall-$([guid]::NewGuid().ToString('N')).json"
    $arguments = @(
        '-NoProfile',
        '-ExecutionPolicy', 'Bypass',
        '-File', ('"{0}"' -f $PSCommandPath),
        '-LanAddress', $LanAddress,
        '-LanCidr', $LanCidr,
        '-ManagementDeviceIp', $ManagementDeviceIp,
        '-ResultPath', ('"{0}"' -f $childResultPath)
    )
    try {
        $process = Start-Process `
            -FilePath $trustedPowerShell `
            -WorkingDirectory $trustedPowerShellDirectory `
            -Verb RunAs `
            -ArgumentList $arguments `
            -Wait `
            -PassThru
        $childReport = if (Test-Path -LiteralPath $childResultPath) {
            Get-Content -LiteralPath $childResultPath -Raw |
                ConvertFrom-Json
        }
        else {
            $null
        }
        if ($process.ExitCode -ne 0 -or -not $childReport.success) {
            $safeError = if ($childReport.error) {
                [string]$childReport.error
            }
            else {
                'The elevated firewall process failed without a result.'
            }
            throw $safeError
        }
        $childReport.rules | Format-List
        Write-Host (
            'Administrator HTTPS firewall source: ' +
            [string]$childReport.management_device_ip)
        exit 0
    }
    finally {
        Remove-Item `
            -LiteralPath $childResultPath `
            -Force `
            -ErrorAction SilentlyContinue
    }
}

$resolvedResultPath = if ([string]::IsNullOrWhiteSpace($ResultPath)) {
    $null
}
else {
    Resolve-ResultPath -Path $ResultPath
}

try {
$ruleDefinitions = @(
    [pscustomobject]@{
        Name = 'SecureTransmission.Demo.Admin.8443'
        DisplayName = 'Secure Transmission LAN Demo'
        LocalPort = 8443
        RemoteAddress = $LanCidr
        ExpectedRemoteRange = $cidrRange
        ListenerClass = 'lan-access'
    },
    [pscustomobject]@{
        Name = 'SecureTransmission.Demo.App.9443'
        DisplayName = 'Secure Transmission Encrypted App Demo'
        LocalPort = 9443
        RemoteAddress = $LanCidr
        ExpectedRemoteRange = $cidrRange
        ListenerClass = 'lan-access'
    },
    [pscustomobject]@{
        Name = 'SecureTransmission.Demo.Broker.9444'
        DisplayName = 'Secure Transmission Device mTLS Broker Demo'
        LocalPort = 9444
        RemoteAddress = $LanCidr
        ExpectedRemoteRange = $cidrRange
        ListenerClass = 'lan-access'
    },
    [pscustomobject]@{
        Name = 'SecureTransmission.Demo.Admin.8446'
        DisplayName = 'Secure Transmission Administrator Management Demo'
        LocalPort = 8446
        RemoteAddress = $ManagementDeviceIp
        ExpectedRemoteRange = $managementDeviceRange
        ListenerClass = 'management-only'
    }
)
$lanTargetPorts = @(
    $ruleDefinitions |
        Where-Object { $_.ListenerClass -eq 'lan-access' } |
        ForEach-Object { $_.LocalPort }
)
$managementTargetPorts = @(8446)
$stableNames = @($ruleDefinitions.Name)

Assert-PrivateProfileAndInterface -Address $LanAddress

$legacyRules = @()
foreach ($definition in $ruleDefinitions) {
    $legacyRules += @(Get-LegacyRules -Definition $definition)
}
$preflightExcludedNames = @(
    $stableNames
    $legacyRules | ForEach-Object { $_.Name }
) | Where-Object {
    -not [string]::IsNullOrWhiteSpace([string]$_)
}
$preflightLanConflicts = @(Get-ConflictingRules `
    -ExcludedNames $preflightExcludedNames `
    -LocalAddressNumber $lanAddressNumber `
    -AllowedRemoteRange $cidrRange `
    -TargetPorts $lanTargetPorts)
$preflightManagementConflicts = @(Get-ConflictingRules `
    -ExcludedNames $preflightExcludedNames `
    -LocalAddressNumber $lanAddressNumber `
    -AllowedRemoteRange $managementDeviceRange `
    -TargetPorts $managementTargetPorts)
if ($preflightManagementConflicts.Count -gt 0) {
    $names = ($preflightManagementConflicts |
        ForEach-Object { "$($_.DisplayName) [$($_.Name)]" }) -join ', '
    throw (
        'Conflicting enabled inbound allow rules widen administrator ' +
        "listener TCP 8446 beyond ManagementDeviceIp ${ManagementDeviceIp}: $names")
}
if ($preflightLanConflicts.Count -gt 0) {
    $names = ($preflightLanConflicts |
        ForEach-Object { "$($_.DisplayName) [$($_.Name)]" }) -join ', '
    throw "Conflicting enabled inbound allow rules cover the demo listeners: $names"
}

$createdNames = [System.Collections.Generic.List[string]]::new()
try {
    foreach ($definition in $ruleDefinitions) {
        Get-NetFirewallRule `
            -PolicyStore $persistentStore `
            -Name $definition.Name `
            -ErrorAction SilentlyContinue |
            Remove-NetFirewallRule

        foreach ($legacyRule in @($legacyRules |
            Where-Object { $_.DisplayName -eq $definition.DisplayName })) {
            Remove-NetFirewallRule `
                -PolicyStore $persistentStore `
                -Name $legacyRule.Name
        }

        New-NetFirewallRule `
            -PolicyStore $persistentStore `
            -Name $definition.Name `
            -DisplayName $definition.DisplayName `
            -Group $managedGroup `
            -Direction Inbound `
            -Action Allow `
            -Enabled True `
            -Protocol TCP `
            -LocalPort $definition.LocalPort `
            -LocalAddress $LanAddress `
            -RemoteAddress $definition.RemoteAddress `
            -Profile Private | Out-Null
        $createdNames.Add($definition.Name)

        $null = Assert-ManagedRule `
            -Definition $definition `
            -ExpectedLocalRange $localRange `
            -ExpectedRemoteRange $definition.ExpectedRemoteRange
    }

    Assert-PrivateProfileAndInterface -Address $LanAddress
    $postApplyLanConflicts = @(Get-ConflictingRules `
        -ExcludedNames $stableNames `
        -LocalAddressNumber $lanAddressNumber `
        -AllowedRemoteRange $cidrRange `
        -TargetPorts $lanTargetPorts)
    $postApplyManagementConflicts = @(Get-ConflictingRules `
        -ExcludedNames $stableNames `
        -LocalAddressNumber $lanAddressNumber `
        -AllowedRemoteRange $managementDeviceRange `
        -TargetPorts $managementTargetPorts)
    if ($postApplyManagementConflicts.Count -gt 0) {
        $names = ($postApplyManagementConflicts |
            ForEach-Object { "$($_.DisplayName) [$($_.Name)]" }) -join ', '
        throw (
            'Conflicting enabled inbound allow rules widen administrator ' +
            "listener TCP 8446 beyond ManagementDeviceIp ${ManagementDeviceIp}: $names")
    }
    if ($postApplyLanConflicts.Count -gt 0) {
        $names = ($postApplyLanConflicts |
            ForEach-Object { "$($_.DisplayName) [$($_.Name)]" }) -join ', '
        throw "Conflicting enabled inbound allow rules cover the demo listeners: $names"
    }

    $result = foreach ($definition in $ruleDefinitions) {
        Assert-ManagedRule `
            -Definition $definition `
            -ExpectedLocalRange $localRange `
            -ExpectedRemoteRange $definition.ExpectedRemoteRange
    }
}
catch {
    $originalError = $_
    foreach ($createdName in $createdNames) {
        try {
            Get-NetFirewallRule `
                -PolicyStore $persistentStore `
                -Name $createdName `
                -ErrorAction SilentlyContinue |
                Remove-NetFirewallRule
        }
        catch {
            Write-Warning "Failed to remove rejected firewall rule $createdName."
        }
    }
    throw $originalError
}

if ($resolvedResultPath) {
    Write-ResultFile `
        -Path $resolvedResultPath `
        -Value ([pscustomobject]@{
            success = $true
            management_device_ip = $ManagementDeviceIp
            rules = @($result)
        })
}
else {
    $result | Format-List
}
}
catch {
    if ($resolvedResultPath) {
        try {
            Write-ResultFile `
                -Path $resolvedResultPath `
                -Value ([pscustomobject]@{
                    success = $false
                    management_device_ip = $ManagementDeviceIp
                    error = $_.Exception.Message
                    rules = @()
                })
        }
        catch {
            # Preserve the commissioning error even if the non-secret result
            # file cannot be written.
        }
    }
    throw
}
