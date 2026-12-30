[CmdletBinding()]
param(
    [string]$OutputDirectory,
    [string]$DemoEvidenceDirectory,
    [string]$CapacityEvidenceFile,
    [string]$ServerGatewayPolicyMaterializationEvidenceFile,
    [string]$GatewayRevocationEvidenceFile,
    [string]$FirewallTupleRemovalEvidenceFile,
    [string]$RevokeToFirewallPolicyEvidenceFile,
    [string]$FirewallProductionConfigGuardEvidenceFile,
    [string]$GatewayProductionConfigGuardEvidenceFile,
    [string]$GatewayAckRotationEvidenceFile,
    [string]$FirewallGatewayAckRotationEvidenceFile,
    [string]$SystemdDacGuardEvidenceFile,
    [string]$LinuxDataplaneCommissioningGuardEvidenceFile,
    [string]$TargetPacketPathAcceptanceGuardEvidenceFile,
    [string]$VpnHaTrafficAcceptanceGuardEvidenceFile,
    [string]$GatewayFleetLifecycleAcceptanceGuardEvidenceFile,
    [string]$KubeadmHaBootstrapGuardEvidenceFile,
    [string]$OnpremSiteWorkbookGuardEvidenceFile,
    [string]$OnpremDependenciesCommissioningGuardEvidenceFile,
    [string]$ExternalHaServicesAcceptanceGuardEvidenceFile,
    [string]$OperationsResilienceAcceptanceGuardEvidenceFile,
    [string]$EntropyKeyRotationAcceptanceGuardEvidenceFile,
    [string]$SecurityAssuranceAcceptanceGuardEvidenceFile,
    [string]$ProductionIdentityPkiAcceptanceGuardEvidenceFile,
    [string]$BrokerEdgeMtlsCrlAcceptanceGuardEvidenceFile,
    [string]$AdminControlPlaneAcceptanceGuardEvidenceFile,
    [string]$OfflineSupplyChainAcceptanceGuardEvidenceFile,
    [string]$ExternalAccessContractGuardEvidenceFile,
    [string]$KubernetesDataplaneAcceptanceGuardEvidenceFile,
    [string]$WindowsClientCommissioningGuardEvidenceFile,
    [string]$WindowsClientDotnetAcceptanceEvidenceFile,
    [string]$WindowsClientReleaseAcceptanceGuardEvidenceFile,
    [string]$WindowsClientInstallerEnrollmentAcceptanceGuardEvidenceFile,
    [string]$WindowsClientAppGuardDnsAcceptanceGuardEvidenceFile,
    [string]$WindowsClientBypassAcceptanceGuardEvidenceFile,
    [string]$WindowsClientProductionPromotionGuardEvidenceFile,
    [string]$ProductionAcceptanceDossierGuardEvidenceFile,
    [string]$ProductionPromotionPreflightGuardEvidenceFile,
    [string]$ProductionDossierVerificationSuiteProofEvidenceFile,
    [switch]$UseDockerHelm,
    [string]$HelmBin = 'helm',
    [switch]$SkipHaRender
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)

function Resolve-LatestDirectory {
    param(
        [Parameter(Mandatory)]
        [string]$Parent,
        [Parameter(Mandatory)]
        [string]$Filter,
        [Parameter(Mandatory)]
        [string]$RequiredLeaf,
        [Parameter(Mandatory)]
        [string]$Label
    )

    $directory = Get-ChildItem -LiteralPath $Parent -Directory -Filter $Filter -ErrorAction SilentlyContinue |
        Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName $RequiredLeaf) -PathType Leaf } |
        Sort-Object Name -Descending |
        Select-Object -First 1
    if ($null -eq $directory) {
        throw "No $Label directory with $RequiredLeaf was found under $Parent."
    }
    return $directory.FullName
}

function Resolve-LatestFile {
    param(
        [Parameter(Mandatory)]
        [string]$Parent,
        [Parameter(Mandatory)]
        [string]$Filter,
        [Parameter(Mandatory)]
        [string]$Label
    )

    $file = Get-ChildItem -LiteralPath $Parent -File -Filter $Filter -ErrorAction SilentlyContinue |
        Sort-Object Name -Descending |
        Select-Object -First 1
    if ($null -eq $file) {
        throw "No $Label file matching $Filter was found under $Parent."
    }
    return $file.FullName
}

function Resolve-LatestPassingJsonFile {
    param(
        [Parameter(Mandatory)]
        [string]$Parent,
        [Parameter(Mandatory)]
        [string]$Filter,
        [Parameter(Mandatory)]
        [string]$Label,
        [Parameter(Mandatory)]
        [string]$ExpectedKind
    )

    $files = Get-ChildItem -LiteralPath $Parent -File -Filter $Filter -ErrorAction SilentlyContinue |
        Sort-Object Name -Descending
    foreach ($file in @($files)) {
        try {
            $candidate = Get-Content -Raw -LiteralPath $file.FullName | ConvertFrom-Json
        }
        catch {
            continue
        }
        if ([string]$candidate.kind -ne $ExpectedKind) {
            continue
        }
        if ([string]$candidate.result -notin @('pass', 'success')) {
            continue
        }
        return $file.FullName
    }
    throw "No passing $Label file matching $Filter was found under $Parent."
}

function Get-ArtifactRecord {
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    $resolved = (Resolve-Path -LiteralPath $Path).Path
    $hash = Get-FileHash -Algorithm SHA256 -LiteralPath $resolved
    return [pscustomobject]@{
        path = $resolved
        sha256 = $hash.Hash.ToLowerInvariant()
    }
}

function Read-JsonFile {
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    return Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json
}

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

function Get-OptionalProperty {
    param(
        [object]$Object,
        [Parameter(Mandatory)]
        [string]$Name,
        [object]$Default = $null
    )

    if ($null -eq $Object) {
        return $Default
    }
    $property = $Object.PSObject.Properties[$Name]
    if ($null -eq $property) {
        return $Default
    }
    return $property.Value
}

function Assert-StringArray {
    param(
        [AllowNull()]
        [object]$Value,
        [Parameter(Mandatory)]
        [int]$ExpectedCount,
        [Parameter(Mandatory)]
        [string]$Label
    )

    Assert-True ($null -ne $Value) "$Label must be retained."
    $items = @($Value)
    Assert-True ($items.Count -eq $ExpectedCount) "$Label count mismatch."
    foreach ($item in $items) {
        Assert-True (-not [string]::IsNullOrWhiteSpace([string]$item)) "$Label must contain only non-empty strings."
    }
    Assert-True (@($items | Select-Object -Unique).Count -eq $items.Count) "$Label must contain unique strings."
    return $items
}

function Get-ManifestArtifactRecordCount {
    param(
        [AllowNull()]
        [object]$Value
    )

    if ($null -eq $Value -or $Value -is [string] -or $Value -is [ValueType]) {
        return 0
    }

    if ($Value -is [System.Collections.IEnumerable] -and -not ($Value -is [System.Collections.IDictionary])) {
        $count = 0
        foreach ($item in $Value) {
            $count += Get-ManifestArtifactRecordCount -Value $item
        }
        return $count
    }

    $properties = @($Value.PSObject.Properties)
    $hasArtifactPath = $properties.Name -contains 'path'
    $hasArtifactHash = $properties.Name -contains 'sha256'
    if ($hasArtifactPath -and $hasArtifactHash) {
        Assert-True ([string]$Value.sha256 -match '^[a-f0-9]{64}$') "Manifest artifact record for '$($Value.path)' has an invalid SHA-256 digest."
        return 1
    }

    $count = 0
    foreach ($property in $properties) {
        $count += Get-ManifestArtifactRecordCount -Value $property.Value
    }
    return $count
}

if (-not $DemoEvidenceDirectory) {
    $DemoEvidenceDirectory = Resolve-LatestDirectory `
        -Parent (Join-Path $root 'deploy\runtime\tunnel\evidence') `
        -Filter 'demo-acceptance-*' `
        -RequiredLeaf 'summary.json' `
        -Label 'demo acceptance evidence'
}
if (-not $CapacityEvidenceFile) {
    $CapacityEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'server\test-evidence') `
        -Filter 'postgres-capacity-*.txt' `
        -Label 'PostgreSQL capacity evidence'
}
if (-not $ServerGatewayPolicyMaterializationEvidenceFile) {
    $ServerGatewayPolicyMaterializationEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'server\test-evidence') `
        -Filter 'gateway-policy-materialization-*.json' `
        -Label 'server gateway policy materialization evidence'
}
if (-not $GatewayRevocationEvidenceFile) {
    $GatewayRevocationEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'gateway-agent\test-evidence') `
        -Filter 'gateway-revocation-latency-*.json' `
        -Label 'gateway revocation latency evidence'
}
if (-not $FirewallTupleRemovalEvidenceFile) {
    $FirewallTupleRemovalEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'firewall-reconciler\test-evidence') `
        -Filter 'firewall-tuple-removal-*.json' `
        -Label 'firewall tuple removal evidence'
}
if (-not $RevokeToFirewallPolicyEvidenceFile) {
    $RevokeToFirewallPolicyEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'firewall-reconciler\test-evidence') `
        -Filter 'revoke-to-firewall-policy-*.json' `
        -Label 'revoke-to-firewall policy evidence'
}
if (-not $FirewallProductionConfigGuardEvidenceFile) {
    $FirewallProductionConfigGuardEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'firewall-reconciler\test-evidence') `
        -Filter 'firewall-production-config-guard-*.json' `
        -Label 'firewall production config guard evidence'
}
if (-not $GatewayProductionConfigGuardEvidenceFile) {
    $GatewayProductionConfigGuardEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'gateway-agent\test-evidence') `
        -Filter 'gateway-production-config-guard-*.json' `
        -Label 'gateway production config guard evidence'
}
if (-not $GatewayAckRotationEvidenceFile) {
    $GatewayAckRotationEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'gateway-agent\test-evidence') `
        -Filter 'gateway-ack-rotation-*.json' `
        -Label 'gateway acknowledgement key rotation evidence'
}
if (-not $FirewallGatewayAckRotationEvidenceFile) {
    $FirewallGatewayAckRotationEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'firewall-reconciler\test-evidence') `
        -Filter 'firewall-gateway-ack-rotation-*.json' `
        -Label 'firewall-to-gateway acknowledgement key rotation evidence'
}
if (-not $SystemdDacGuardEvidenceFile) {
    $SystemdDacGuardEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'deploy\kubernetes\test-evidence') `
        -Filter 'systemd-dac-guard-*.json' `
        -Label 'systemd DAC guard evidence'
}
if (-not $LinuxDataplaneCommissioningGuardEvidenceFile) {
    $LinuxDataplaneCommissioningGuardEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'deploy\kubernetes\test-evidence') `
        -Filter 'linux-dataplane-commissioning-guard-*.json' `
        -Label 'Linux data-plane commissioning guard evidence'
}
if (-not $TargetPacketPathAcceptanceGuardEvidenceFile) {
    $TargetPacketPathAcceptanceGuardEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'deploy\kubernetes\test-evidence') `
        -Filter 'target-packet-path-acceptance-guard-*.json' `
        -Label 'target packet-path acceptance guard evidence'
}
if (-not $VpnHaTrafficAcceptanceGuardEvidenceFile) {
    $VpnHaTrafficAcceptanceGuardEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'deploy\kubernetes\test-evidence') `
        -Filter 'vpn-ha-traffic-acceptance-guard-*.json' `
        -Label 'VPN HA traffic acceptance guard evidence'
}
if (-not $GatewayFleetLifecycleAcceptanceGuardEvidenceFile) {
    $GatewayFleetLifecycleAcceptanceGuardEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'deploy\kubernetes\test-evidence') `
        -Filter 'gateway-fleet-lifecycle-acceptance-guard-*.json' `
        -Label 'gateway fleet lifecycle acceptance guard evidence'
}
if (-not $KubeadmHaBootstrapGuardEvidenceFile) {
    $KubeadmHaBootstrapGuardEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'deploy\kubernetes\test-evidence') `
        -Filter 'kubeadm-ha-bootstrap-guard-*.json' `
        -Label 'kubeadm HA bootstrap guard evidence'
}
if (-not $OnpremSiteWorkbookGuardEvidenceFile) {
    $OnpremSiteWorkbookGuardEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'deploy\test-evidence') `
        -Filter 'onprem-site-workbook-guard-*.json' `
        -Label 'on-prem site workbook guard evidence'
}
if (-not $OnpremDependenciesCommissioningGuardEvidenceFile) {
    $OnpremDependenciesCommissioningGuardEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'deploy\kubernetes\test-evidence') `
        -Filter 'onprem-dependencies-commissioning-guard-*.json' `
        -Label 'on-prem dependency commissioning guard evidence'
}
if (-not $ExternalHaServicesAcceptanceGuardEvidenceFile) {
    $ExternalHaServicesAcceptanceGuardEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'deploy\kubernetes\test-evidence') `
        -Filter 'external-ha-services-acceptance-guard-*.json' `
        -Label 'external HA services acceptance guard evidence'
}
if (-not $OperationsResilienceAcceptanceGuardEvidenceFile) {
    $OperationsResilienceAcceptanceGuardEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'deploy\kubernetes\test-evidence') `
        -Filter 'operations-resilience-acceptance-guard-*.json' `
        -Label 'operations resilience acceptance guard evidence'
}
if (-not $EntropyKeyRotationAcceptanceGuardEvidenceFile) {
    $EntropyKeyRotationAcceptanceGuardEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'deploy\kubernetes\test-evidence') `
        -Filter 'entropy-key-rotation-acceptance-guard-*.json' `
        -Label 'entropy and key-rotation acceptance guard evidence'
}
if (-not $SecurityAssuranceAcceptanceGuardEvidenceFile) {
    $SecurityAssuranceAcceptanceGuardEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'deploy\kubernetes\test-evidence') `
        -Filter 'security-assurance-acceptance-guard-*.json' `
        -Label 'security assurance acceptance guard evidence'
}
if (-not $ProductionIdentityPkiAcceptanceGuardEvidenceFile) {
    $ProductionIdentityPkiAcceptanceGuardEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'deploy\kubernetes\test-evidence') `
        -Filter 'production-identity-pki-acceptance-guard-*.json' `
        -Label 'production identity/PKI acceptance guard evidence'
}
if (-not $BrokerEdgeMtlsCrlAcceptanceGuardEvidenceFile) {
    $BrokerEdgeMtlsCrlAcceptanceGuardEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'deploy\kubernetes\test-evidence') `
        -Filter 'broker-edge-mtls-crl-acceptance-guard-*.json' `
        -Label 'broker edge mTLS/CRL acceptance guard evidence'
}
if (-not $AdminControlPlaneAcceptanceGuardEvidenceFile) {
    $AdminControlPlaneAcceptanceGuardEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'deploy\kubernetes\test-evidence') `
        -Filter 'admin-control-plane-acceptance-guard-*.json' `
        -Label 'admin control-plane acceptance guard evidence'
}
if (-not $OfflineSupplyChainAcceptanceGuardEvidenceFile) {
    $OfflineSupplyChainAcceptanceGuardEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'deploy\kubernetes\test-evidence') `
        -Filter 'offline-supply-chain-acceptance-guard-*.json' `
        -Label 'offline supply-chain acceptance guard evidence'
}
if (-not $ExternalAccessContractGuardEvidenceFile) {
    $ExternalAccessContractGuardEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'deploy\kubernetes\test-evidence') `
        -Filter 'external-access-contract-guard-*.json' `
        -Label 'external access contract guard evidence'
}
if (-not $KubernetesDataplaneAcceptanceGuardEvidenceFile) {
    $KubernetesDataplaneAcceptanceGuardEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'deploy\kubernetes\test-evidence') `
        -Filter 'kubernetes-dataplane-acceptance-guard-*.json' `
        -Label 'Kubernetes data-plane acceptance guard evidence'
}
if (-not $WindowsClientCommissioningGuardEvidenceFile) {
    $WindowsClientCommissioningGuardEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'client\windows\test-evidence') `
        -Filter 'windows-client-commissioning-guard-*.json' `
        -Label 'Windows client commissioning guard evidence'
}
if (-not $WindowsClientDotnetAcceptanceEvidenceFile) {
    $WindowsClientDotnetAcceptanceEvidenceFile = Resolve-LatestPassingJsonFile `
        -Parent (Join-Path $root 'client\windows\test-evidence') `
        -Filter 'windows-client-dotnet-acceptance-*.json' `
        -Label 'Windows client dotnet acceptance evidence' `
        -ExpectedKind 'secure-transmission.windows-client-dotnet-acceptance-result.v1'
}
if (-not $WindowsClientReleaseAcceptanceGuardEvidenceFile) {
    $WindowsClientReleaseAcceptanceGuardEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'client\windows\test-evidence') `
        -Filter 'windows-client-release-acceptance-guard-*.json' `
        -Label 'Windows client release acceptance guard evidence'
}
if (-not $WindowsClientInstallerEnrollmentAcceptanceGuardEvidenceFile) {
    $WindowsClientInstallerEnrollmentAcceptanceGuardEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'client\windows\test-evidence') `
        -Filter 'windows-client-installer-enrollment-acceptance-guard-*.json' `
        -Label 'Windows client installer/enrollment acceptance guard evidence'
}
if (-not $WindowsClientAppGuardDnsAcceptanceGuardEvidenceFile) {
    $WindowsClientAppGuardDnsAcceptanceGuardEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'client\windows\test-evidence') `
        -Filter 'windows-client-app-guard-dns-acceptance-guard-*.json' `
        -Label 'Windows client application guard/protected-DNS acceptance guard evidence'
}
if (-not $WindowsClientBypassAcceptanceGuardEvidenceFile) {
    $WindowsClientBypassAcceptanceGuardEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'client\windows\test-evidence') `
        -Filter 'windows-client-bypass-acceptance-guard-*.json' `
        -Label 'Windows client bypass acceptance guard evidence'
}
if (-not $WindowsClientProductionPromotionGuardEvidenceFile) {
    $WindowsClientProductionPromotionGuardEvidenceFile = Resolve-LatestFile `
        -Parent (Join-Path $root 'client\windows\test-evidence') `
        -Filter 'windows-client-production-promotion-guard-*.json' `
        -Label 'Windows client production promotion guard evidence'
}
if (-not $ProductionAcceptanceDossierGuardEvidenceFile) {
    $ProductionAcceptanceDossierGuardEvidenceFile = Resolve-LatestPassingJsonFile `
        -Parent (Join-Path $root 'deploy\kubernetes\test-evidence') `
        -Filter 'production-acceptance-dossier-guard-*.json' `
        -Label 'production acceptance dossier guard evidence' `
        -ExpectedKind 'secure-transmission.production-acceptance-dossier-guard-result.v1'
}
if (-not $ProductionPromotionPreflightGuardEvidenceFile) {
    $ProductionPromotionPreflightGuardEvidenceFile = Resolve-LatestPassingJsonFile `
        -Parent (Join-Path $root 'deploy\kubernetes\test-evidence') `
        -Filter 'production-promotion-preflight-guard-*.json' `
        -Label 'production promotion preflight guard evidence' `
        -ExpectedKind 'secure-transmission.production-promotion-preflight-guard-result.v1'
}
if (-not $ProductionDossierVerificationSuiteProofEvidenceFile) {
    $ProductionDossierVerificationSuiteProofEvidenceFile = Resolve-LatestPassingJsonFile `
        -Parent (Join-Path $root 'deploy\kubernetes\test-evidence') `
        -Filter 'production-dossier-verification-suite-proof-*.json' `
        -Label 'production dossier verification suite proof evidence' `
        -ExpectedKind 'secure-transmission.production-dossier-verification-suite-proof.v1'
}
if (-not $OutputDirectory) {
    $timestamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
    $OutputDirectory = Join-Path $root "deploy\runtime\tunnel\evidence\demo-evidence-manifest-$timestamp"
}
New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$OutputDirectory = (Resolve-Path -LiteralPath $OutputDirectory).Path

$demoSummaryPath = Join-Path $DemoEvidenceDirectory 'summary.json'
$demoSummary = Read-JsonFile -Path $demoSummaryPath
Assert-True ([string]$demoSummary.kind -eq 'secure-transmission.demo-acceptance-evidence.v1') 'Demo evidence summary has an unexpected kind.'
Assert-True ([string]$demoSummary.result -eq 'success') 'Demo evidence summary did not pass.'
$verifyAll = @($demoSummary.steps | Where-Object { $_.name -eq 'verify-all-bundles' } | Select-Object -Last 1)
Assert-True ($verifyAll.Count -eq 1) 'Demo evidence lacks verify-all-bundles step.'
Assert-True ([int]$verifyAll[0].exit_code -eq 0) 'verify-all-bundles did not pass.'
Assert-True ([int]$verifyAll[0].parsed_json.checked_bundles -gt 0) 'verify-all-bundles did not check any bundles.'
Assert-True ([string]$verifyAll[0].parsed_json.direct_denial -eq 'verified') 'verify-all-bundles did not include direct-denial proof.'
$diagnoseBundles = @($demoSummary.steps | Where-Object { $_.name -eq 'diagnose-client-bundles' } | Select-Object -Last 1)
Assert-True ($diagnoseBundles.Count -eq 1) 'Demo evidence lacks diagnose-client-bundles step.'
Assert-True ([int]$diagnoseBundles[0].exit_code -eq 0) 'diagnose-client-bundles did not pass.'
Assert-True ([int]$diagnoseBundles[0].parsed_json.checked_bundles -eq [int]$verifyAll[0].parsed_json.checked_bundles) 'diagnose-client-bundles count does not match verify-all-bundles.'
Assert-True ([bool]$diagnoseBundles[0].parsed_json.integrity_manifest_verified_all_bundles) 'diagnose-client-bundles did not prove integrity-manifest verification for every copied client bundle.'
Assert-True ([bool]$diagnoseBundles[0].parsed_json.pfx_password_matches_all_bundles) 'diagnose-client-bundles did not prove PFX/password/private-key consistency.'
Assert-True ([bool](Get-OptionalProperty -Object $diagnoseBundles[0].parsed_json -Name 'required_demo_tcp_reachability_present_all_bundles' -Default $false)) 'diagnose-client-bundles did not prove TCP 8443/9443 reachability for every copied client bundle.'
$promptFreeDemoRootReadyAllBundles = Get-OptionalProperty -Object $diagnoseBundles[0].parsed_json -Name 'prompt_free_demo_root_ready_all_bundles' -Default $null
Assert-True ($null -ne $promptFreeDemoRootReadyAllBundles -and $promptFreeDemoRootReadyAllBundles -is [bool]) 'diagnose-client-bundles did not retain prompt-free demo root trust readiness status for every copied client bundle.'
Assert-True ([bool](Get-OptionalProperty -Object $diagnoseBundles[0].parsed_json -Name 'ready_for_browser_demo_all_bundles' -Default $false)) 'diagnose-client-bundles did not prove every copied client bundle is ready for browser demo.'
Assert-True (-not [bool]$diagnoseBundles[0].parsed_json.certificate_import_attempted) 'diagnose-client-bundles attempted certificate import.'
Assert-True ([bool]$diagnoseBundles[0].parsed_json.production_enrollment_guard_rejected_all_bundles) 'diagnose-client-bundles did not prove the production enrollment guard rejects every demo PFX bundle.'
Assert-True (-not [bool]$diagnoseBundles[0].parsed_json.production_enrollment_guard_certificate_import_attempted) 'diagnose-client-bundles production enrollment guard attempted certificate import.'
$diagnosedBundleResults = @(Get-OptionalProperty -Object $diagnoseBundles[0].parsed_json -Name 'results' -Default @())
Assert-True ($diagnosedBundleResults.Count -eq [int]$diagnoseBundles[0].parsed_json.checked_bundles) 'diagnose-client-bundles result count does not match checked_bundles.'
foreach ($bundleResult in $diagnosedBundleResults) {
    Assert-True ([string](Get-OptionalProperty -Object $bundleResult -Name 'bundle_directory') -ne '') 'diagnose-client-bundles retained a bundle result without a bundle directory.'
    $bundleDiagnosisRecord = Get-OptionalProperty -Object $bundleResult -Name 'parsed_json'
    Assert-True ([string](Get-OptionalProperty -Object $bundleDiagnosisRecord -Name 'action') -eq 'diagnose-client-bundle') 'diagnose-client-bundles retained a bundle result that did not come from diagnose-client-bundle.'
    Assert-True ([bool](Get-OptionalProperty -Object $bundleDiagnosisRecord -Name 'required_evidence_present' -Default $false)) 'diagnose-client-bundles retained a bundle result without required_evidence_present.'
    Assert-True ([bool](Get-OptionalProperty -Object $bundleDiagnosisRecord -Name 'required_demo_tcp_reachability_present' -Default $false)) 'diagnose-client-bundles retained a bundle result without TCP 8443/9443 reachability proof.'
    $bundlePromptFreeDemoRootReady = Get-OptionalProperty -Object $bundleDiagnosisRecord -Name 'prompt_free_demo_root_ready' -Default $null
    Assert-True ($null -ne $bundlePromptFreeDemoRootReady -and $bundlePromptFreeDemoRootReady -is [bool]) 'diagnose-client-bundles retained a bundle result without prompt-free demo root trust readiness status.'
    Assert-True ([bool](Get-OptionalProperty -Object $bundleDiagnosisRecord -Name 'ready_for_browser_demo' -Default $false)) 'diagnose-client-bundles retained a bundle result that is not ready for browser demo.'
    Assert-True ([string](Get-OptionalProperty -Object $bundleDiagnosisRecord -Name 'browser_400_guidance') -match 'browser 400') 'diagnose-client-bundles retained a bundle result without browser 400 guidance.'
    $innerBundleDiagnosis = Get-OptionalProperty -Object $bundleDiagnosisRecord -Name 'diagnosis'
    Assert-True (-not [bool](Get-OptionalProperty -Object $innerBundleDiagnosis -Name 'certificate_import_attempted' -Default $true)) 'diagnose-client-bundles retained a helper diagnosis that attempted certificate import.'
    $innerPromptFreeDemoRootReady = Get-OptionalProperty -Object $innerBundleDiagnosis -Name 'prompt_free_demo_root_ready' -Default $null
    Assert-True ($null -ne $innerPromptFreeDemoRootReady -and $innerPromptFreeDemoRootReady -is [bool]) 'diagnose-client-bundles retained an inner diagnosis without prompt-free demo root trust readiness status.'
    Assert-True ([bool](Get-OptionalProperty -Object $innerBundleDiagnosis -Name 'admin_portal_tcp_reachable' -Default $false)) 'diagnose-client-bundles retained an inner diagnosis without admin portal TCP reachability.'
    Assert-True ([bool](Get-OptionalProperty -Object $innerBundleDiagnosis -Name 'protected_application_tcp_reachable' -Default $false)) 'diagnose-client-bundles retained an inner diagnosis without protected application TCP reachability.'
    Assert-True ([int](Get-OptionalProperty -Object $bundleResult -Name 'production_enrollment_guard_exit_code' -Default 0) -ne 0) 'diagnose-client-bundles retained a production enrollment guard result that did not fail closed.'
    Assert-True ([bool](Get-OptionalProperty -Object $bundleResult -Name 'production_enrollment_guard_rejected_demo_bundle' -Default $false)) 'diagnose-client-bundles retained a bundle result without per-bundle production enrollment guard rejection.'
    Assert-True (-not [bool](Get-OptionalProperty -Object $bundleResult -Name 'production_enrollment_guard_certificate_import_attempted' -Default $false)) 'diagnose-client-bundles retained a production enrollment guard result that attempted certificate import.'
}
$verifyTunnelLogin = @($demoSummary.steps | Where-Object { $_.name -eq 'verify-tunnel-login' } | Select-Object -Last 1)
$tunnelLoginProofRequested = [bool](Get-OptionalProperty -Object $demoSummary -Name 'tunnel_login_proof_requested' -Default $false)
Assert-True ((-not $tunnelLoginProofRequested) -or $verifyTunnelLogin.Count -eq 1) 'Demo evidence requested tunnel-login proof but lacks verify-tunnel-login step.'
$tunnelLoginProof = $null
if ($verifyTunnelLogin.Count -gt 0) {
    Assert-True ([int]$verifyTunnelLogin[0].exit_code -eq 0) 'verify-tunnel-login did not pass.'
    Assert-True ([string]$verifyTunnelLogin[0].parsed_json.identity_source -eq 'demo-login') 'verify-tunnel-login did not prove demo-login identity source.'
    Assert-True ([string]$verifyTunnelLogin[0].parsed_json.identity_id -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$') 'verify-tunnel-login did not report a valid identity id.'
    Assert-True ([string]$verifyTunnelLogin[0].parsed_json.tls_protocol -eq 'TLSv1.3') 'verify-tunnel-login did not prove client-to-gateway TLS 1.3.'
    Assert-True ([string]$verifyTunnelLogin[0].parsed_json.decision -in @('allow', 'deny')) 'verify-tunnel-login did not report an allow/deny policy decision.'
    Assert-True ([long]$verifyTunnelLogin[0].parsed_json.gateway_policy_epoch -gt 0) 'verify-tunnel-login did not report a positive gateway policy epoch.'
    if ([string]$verifyTunnelLogin[0].parsed_json.decision -eq 'allow') {
        Assert-True ([string]$verifyTunnelLogin[0].parsed_json.backend_tls_protocol -eq 'TLSv1.3') 'verify-tunnel-login allow proof did not prove gateway-to-backend TLS 1.3.'
    }
    $tunnelLoginProof = [pscustomobject]@{
        retained = $true
        decision = [string]$verifyTunnelLogin[0].parsed_json.decision
        identity_id = [string]$verifyTunnelLogin[0].parsed_json.identity_id
        identity_source = [string]$verifyTunnelLogin[0].parsed_json.identity_source
        gateway_policy_epoch = [long]$verifyTunnelLogin[0].parsed_json.gateway_policy_epoch
        tls_protocol = [string]$verifyTunnelLogin[0].parsed_json.tls_protocol
        backend_tls_protocol = [string]$verifyTunnelLogin[0].parsed_json.backend_tls_protocol
    }
}
else {
    $tunnelLoginProof = [pscustomobject]@{
        retained = $false
        decision = $null
        identity_id = $null
        identity_source = $null
        gateway_policy_epoch = $null
        tls_protocol = $null
        backend_tls_protocol = $null
    }
}

$capacityText = Get-Content -Raw -LiteralPath $CapacityEvidenceFile
$capacityMatch = [regex]::Match($capacityText, '\{"kind":"secure-transmission\.software-capacity-result\.v1".*?\}')
Assert-True ($capacityMatch.Success) 'Capacity evidence lacks software-capacity JSON.'
$capacityResult = $capacityMatch.Value | ConvertFrom-Json
Assert-True ([int]$capacityResult.sessions -ge 300) 'Capacity evidence is below 300 sessions.'
Assert-True ([int]$capacityResult.rejectedAtCapacity -eq 1) 'Capacity evidence did not reject exactly one over-capacity candidate.'

$serverGatewayPolicyMaterializationResult = Read-JsonFile -Path $ServerGatewayPolicyMaterializationEvidenceFile
Assert-True ([string]$serverGatewayPolicyMaterializationResult.kind -eq 'secure-transmission.server-gateway-policy-materialization-result.v1') 'Server gateway policy materialization evidence has an unexpected kind.'
Assert-True ([string]$serverGatewayPolicyMaterializationResult.result -eq 'pass') 'Server gateway policy materialization evidence did not pass.'
Assert-True ([int]$serverGatewayPolicyMaterializationResult.target_sessions -ge 300) 'Server gateway policy materialization evidence is below 300 sessions.'
Assert-True ([int]$serverGatewayPolicyMaterializationResult.expected_tuple_count -eq [int]$serverGatewayPolicyMaterializationResult.target_sessions) 'Server gateway policy materialization expected tuple count does not match sessions.'
Assert-True ([string]$serverGatewayPolicyMaterializationResult.expected_first_source_ip -eq '10.90.10.2') 'Server gateway policy materialization first tunnel IP changed.'
Assert-True ([string]$serverGatewayPolicyMaterializationResult.expected_last_source_ip -eq '10.90.11.47') 'Server gateway policy materialization last tunnel IP changed.'
Assert-True ([string]$serverGatewayPolicyMaterializationResult.expected_protocol -eq 'tcp') 'Server gateway policy materialization protocol changed.'
Assert-True ([int]$serverGatewayPolicyMaterializationResult.expected_destination_port -eq 8443) 'Server gateway policy materialization destination port changed.'
foreach ($check in @($serverGatewayPolicyMaterializationResult.source_checks)) {
    Assert-True ([bool]$check.passed) "Server gateway policy materialization source check failed: $($check.name)"
}
Assert-True ([string]$serverGatewayPolicyMaterializationResult.application_manifest_file -eq 'server/src/domain/application-manifest.ts') 'Server gateway policy materialization evidence did not bind the application manifest validator source.'
Assert-True ([string]$serverGatewayPolicyMaterializationResult.application_manifest_test_file -eq 'server/test/application-manifest.test.ts') 'Server gateway policy materialization evidence did not bind the application manifest tests.'
Assert-True ([int]$serverGatewayPolicyMaterializationResult.publication_safety_test_exit -eq 0) 'Server gateway policy materialization evidence did not retain a passing publication-safety test exit.'
Assert-True (@($serverGatewayPolicyMaterializationResult.publication_safety_checks).Count -ge 6) 'Server gateway policy materialization evidence did not retain enough publication-safety source checks.'
foreach ($check in @($serverGatewayPolicyMaterializationResult.publication_safety_checks)) {
    Assert-True ([bool]$check.passed) "Server gateway policy publication-safety source check failed: $($check.name)"
}
Assert-True ([string]$serverGatewayPolicyMaterializationResult.policy_file -eq 'server/src/domain/policy.ts') 'Server gateway policy materialization evidence did not bind the policy evaluator source.'
Assert-True ([string]$serverGatewayPolicyMaterializationResult.policy_test_file -eq 'server/test/policy.test.ts') 'Server gateway policy materialization evidence did not bind the policy evaluator tests.'
Assert-True ([string]$serverGatewayPolicyMaterializationResult.policy_routes_test_file -eq 'server/test/policy-routes.test.ts') 'Server gateway policy materialization evidence did not bind the policy decision route tests.'
Assert-True ([int]$serverGatewayPolicyMaterializationResult.policy_decision_safety_test_exit -eq 0) 'Server gateway policy materialization evidence did not retain a passing policy-decision safety test exit.'
Assert-True (@($serverGatewayPolicyMaterializationResult.policy_decision_safety_checks).Count -ge 4) 'Server gateway policy materialization evidence did not retain enough policy-decision safety source checks.'
foreach ($check in @($serverGatewayPolicyMaterializationResult.policy_decision_safety_checks)) {
    Assert-True ([bool]$check.passed) "Server gateway policy decision-safety source check failed: $($check.name)"
}
Assert-True ([string]$serverGatewayPolicyMaterializationResult.artifact_generator_file -eq 'server/src/domain/artifacts.ts') 'Server gateway policy materialization evidence did not bind the signed artifact generator source.'
Assert-True ([string]$serverGatewayPolicyMaterializationResult.artifact_verifier_file -eq 'server/src/cli/verify-artifact.ts') 'Server gateway policy materialization evidence did not bind the signed artifact verifier source.'
Assert-True ([string]$serverGatewayPolicyMaterializationResult.artifact_verifier_test_file -eq 'server/test/verify-artifact-cli.test.ts') 'Server gateway policy materialization evidence did not bind the signed artifact verifier tests.'
Assert-True ([string]$serverGatewayPolicyMaterializationResult.artifact_route_test_file -eq 'server/test/artifact-routes.test.ts') 'Server gateway policy materialization evidence did not bind the signed artifact route tests.'
Assert-True ([string]$serverGatewayPolicyMaterializationResult.gateway_policy_snapshot_file -eq 'server/src/domain/gateway-policy-snapshot.ts') 'Server gateway policy materialization evidence did not bind the signed firewall snapshot source.'
Assert-True ([string]$serverGatewayPolicyMaterializationResult.tunnel_route_file -eq 'server/src/routes/tunnel.ts') 'Server gateway policy materialization evidence did not bind the tunnel route source.'
Assert-True ([int]$serverGatewayPolicyMaterializationResult.artifact_safety_test_exit -eq 0) 'Server gateway policy materialization evidence did not retain a passing signed-artifact safety test exit.'
Assert-True (@($serverGatewayPolicyMaterializationResult.artifact_safety_checks).Count -ge 12) 'Server gateway policy materialization evidence did not retain enough signed-artifact safety source checks.'
foreach ($check in @($serverGatewayPolicyMaterializationResult.artifact_safety_checks)) {
    Assert-True ([bool]$check.passed) "Server gateway policy artifact-safety source check failed: $($check.name)"
}
Assert-True (@($serverGatewayPolicyMaterializationResult.gateway_policy_snapshot_safety_checks).Count -ge 8) 'Server gateway policy materialization evidence did not retain enough signed firewall snapshot source checks.'
foreach ($check in @($serverGatewayPolicyMaterializationResult.gateway_policy_snapshot_safety_checks)) {
    Assert-True ([bool]$check.passed) "Server gateway policy signed firewall snapshot source check failed: $($check.name)"
}
$serverGatewayPolicySnapshotRequiredChecks = @(
    'gateway policy route reads and signs current policy epoch',
    'gateway readiness requires positive signed policy epoch',
    'PostgreSQL policy materialization requires runtime-lease-bound gateway readiness',
    'policy cache deadline includes gateway runtime lease freshness',
    'PostgreSQL runtime test proves stale runtime lease drops policy material before heartbeat renewal',
    'revalidation tests cap cache deadline at runtime lease and reject stale runtime state'
)
foreach ($requiredCheckName in $serverGatewayPolicySnapshotRequiredChecks) {
    $matchingCheck = @($serverGatewayPolicyMaterializationResult.gateway_policy_snapshot_safety_checks | Where-Object { [string]$_.name -eq $requiredCheckName -and [bool]$_.passed })
    Assert-True ($matchingCheck.Count -gt 0) "Server gateway policy materialization evidence is missing required signed firewall snapshot source check: $requiredCheckName"
}
Assert-True ([string]$serverGatewayPolicyMaterializationResult.demo_device_access_domain_file -eq 'server/src/domain/demo-device-access.ts') 'Server gateway policy materialization evidence did not bind the demo device-access domain source.'
Assert-True ([string]$serverGatewayPolicyMaterializationResult.demo_device_access_route_file -eq 'server/src/routes/demo-device-access.ts') 'Server gateway policy materialization evidence did not bind the demo device-access route source.'
Assert-True ([string]$serverGatewayPolicyMaterializationResult.demo_device_access_domain_test_file -eq 'server/test/demo-device-access.test.ts') 'Server gateway policy materialization evidence did not bind the demo device-access domain tests.'
Assert-True ([string]$serverGatewayPolicyMaterializationResult.demo_device_access_route_test_file -eq 'server/test/demo-device-access-routes.test.ts') 'Server gateway policy materialization evidence did not bind the demo device-access route tests.'
Assert-True ([int]$serverGatewayPolicyMaterializationResult.demo_device_access_test_exit -eq 0) 'Server gateway policy materialization evidence did not retain a passing demo device-access test exit.'
Assert-True (@($serverGatewayPolicyMaterializationResult.demo_device_access_checks).Count -ge 10) 'Server gateway policy materialization evidence did not retain enough demo device-access source checks.'
foreach ($check in @($serverGatewayPolicyMaterializationResult.demo_device_access_checks)) {
    Assert-True ([bool]$check.passed) "Server gateway policy demo device-access source check failed: $($check.name)"
}

$gatewayRevocationResult = Read-JsonFile -Path $GatewayRevocationEvidenceFile
Assert-True ([string]$gatewayRevocationResult.kind -eq 'secure-transmission.gateway-revocation-latency-result.v1') 'Gateway revocation latency evidence has an unexpected kind.'
Assert-True ([string]$gatewayRevocationResult.result -eq 'pass') 'Gateway revocation latency evidence did not pass.'
Assert-True ([int]$gatewayRevocationResult.target_sessions -ge 300) 'Gateway revocation latency evidence is below 300 sessions.'
Assert-True ([int]$gatewayRevocationResult.killed_sessions -eq [int]$gatewayRevocationResult.target_sessions) 'Gateway revocation latency evidence did not kill every target session.'
Assert-True ([int]$gatewayRevocationResult.terminating_sessions -eq [int]$gatewayRevocationResult.target_sessions) 'Gateway revocation latency evidence did not mark every target session terminating.'
Assert-True ([int]$gatewayRevocationResult.pending_broker_termination_after_revocation -eq 0) 'Gateway revocation latency evidence left revoked sessions needing broker termination.'
Assert-True ([double]$gatewayRevocationResult.duration_ms -le [double]$gatewayRevocationResult.threshold_ms) 'Gateway revocation latency evidence exceeded its threshold.'

$firewallTupleRemovalResult = Read-JsonFile -Path $FirewallTupleRemovalEvidenceFile
Assert-True ([string]$firewallTupleRemovalResult.kind -eq 'secure-transmission.firewall-tuple-removal-result.v1') 'Firewall tuple-removal evidence has an unexpected kind.'
Assert-True ([string]$firewallTupleRemovalResult.result -eq 'pass') 'Firewall tuple-removal evidence did not pass.'
Assert-True ([int]$firewallTupleRemovalResult.target_sessions -ge 300) 'Firewall tuple-removal evidence is below 300 sessions.'
Assert-True ([int]$firewallTupleRemovalResult.removed_tuple_count -eq [int]$firewallTupleRemovalResult.target_sessions) 'Firewall tuple-removal evidence did not remove one tuple per target session.'
Assert-True ([int]$firewallTupleRemovalResult.conntrack_deletes -eq [int]$firewallTupleRemovalResult.target_sessions) 'Firewall tuple-removal evidence did not delete conntrack for every removed tuple.'
Assert-True ([bool]$firewallTupleRemovalResult.deleted_only_removed_tuples) 'Firewall tuple-removal evidence deleted conntrack outside the removed tuple set.'
Assert-True ([int]$firewallTupleRemovalResult.pending_conntrack_deletes -eq 0) 'Firewall tuple-removal evidence left pending conntrack deletes.'
Assert-True ([double]$firewallTupleRemovalResult.duration_ms -le [double]$firewallTupleRemovalResult.threshold_ms) 'Firewall tuple-removal evidence exceeded its threshold.'

$revokeToFirewallPolicyResult = Read-JsonFile -Path $RevokeToFirewallPolicyEvidenceFile
Assert-True ([string]$revokeToFirewallPolicyResult.kind -eq 'secure-transmission.revoke-to-firewall-policy-result.v1') 'Revoke-to-firewall policy evidence has an unexpected kind.'
Assert-True ([string]$revokeToFirewallPolicyResult.result -eq 'pass') 'Revoke-to-firewall policy evidence did not pass.'
Assert-True ([string]$revokeToFirewallPolicyResult.admin_operation -eq 'application_policy_removed') 'Revoke-to-firewall policy evidence has the wrong admin operation.'
Assert-True ([int]$revokeToFirewallPolicyResult.target_sessions -ge 300) 'Revoke-to-firewall policy evidence is below 300 sessions.'
Assert-True ([int]$revokeToFirewallPolicyResult.post_revoke_generation -gt [int]$revokeToFirewallPolicyResult.initial_generation) 'Revoke-to-firewall policy evidence lacks generation advancement.'
Assert-True ([int]$revokeToFirewallPolicyResult.post_revoke_policy_epoch -gt [int]$revokeToFirewallPolicyResult.initial_policy_epoch) 'Revoke-to-firewall policy evidence lacks signed policy-epoch advancement.'
Assert-True ([string]$revokeToFirewallPolicyResult.initial_payload_sha256 -ne [string]$revokeToFirewallPolicyResult.post_revoke_payload_sha256) 'Revoke-to-firewall policy evidence lacks distinct signed payload hashes.'
Assert-True ([int]$revokeToFirewallPolicyResult.removed_tuple_count -eq [int]$revokeToFirewallPolicyResult.target_sessions) 'Revoke-to-firewall policy evidence did not remove one tuple per target session.'
Assert-True ([int]$revokeToFirewallPolicyResult.conntrack_deletes -eq [int]$revokeToFirewallPolicyResult.target_sessions) 'Revoke-to-firewall policy evidence did not delete conntrack for every revoked tuple.'
Assert-True ([bool]$revokeToFirewallPolicyResult.deleted_only_revoked_tuples) 'Revoke-to-firewall policy evidence deleted unexpected conntrack tuples.'
Assert-True ([string]$revokeToFirewallPolicyResult.stale_policy_replay_status -eq 'rejected') 'Revoke-to-firewall policy evidence did not reject stale policy replay.'
Assert-True ([string]$revokeToFirewallPolicyResult.stale_policy_replay_code -eq 'REPLAY_ERROR') 'Revoke-to-firewall policy evidence did not reject stale policy replay as a replay.'
Assert-True ([string]$revokeToFirewallPolicyResult.stale_policy_epoch_status -eq 'rejected') 'Revoke-to-firewall policy evidence did not reject stale policy epoch.'
Assert-True ([string]$revokeToFirewallPolicyResult.stale_policy_epoch_code -eq 'VALIDATION_ERROR') 'Revoke-to-firewall policy evidence did not reject stale policy epoch as a validation failure.'
Assert-True ([int]$revokeToFirewallPolicyResult.pending_conntrack_deletes -eq 0) 'Revoke-to-firewall policy evidence left pending conntrack deletes.'
Assert-True ([string]$revokeToFirewallPolicyResult.applied_policy_payload_sha256 -eq [string]$revokeToFirewallPolicyResult.post_revoke_payload_sha256) 'Revoke-to-firewall policy evidence did not bind applied state to the post-revoke payload.'
Assert-True ([int]$revokeToFirewallPolicyResult.removed_tuple_count -eq [int]$revokeToFirewallPolicyResult.target_sessions) 'Revoke-to-firewall policy evidence did not remove one tuple per target session.'
Assert-True ([int]$revokeToFirewallPolicyResult.conntrack_deletes -eq [int]$revokeToFirewallPolicyResult.target_sessions) 'Revoke-to-firewall policy evidence did not delete conntrack for every revoked tuple.'
Assert-True ([bool]$revokeToFirewallPolicyResult.deleted_only_revoked_tuples) 'Revoke-to-firewall policy evidence deleted conntrack outside the revoked tuple set.'
Assert-True ([string]$revokeToFirewallPolicyResult.stale_policy_replay_status -eq 'rejected') 'Revoke-to-firewall policy evidence did not reject stale policy replay.'
Assert-True ([string]$revokeToFirewallPolicyResult.stale_policy_replay_code -eq 'REPLAY_ERROR') 'Revoke-to-firewall policy evidence rejected stale replay for the wrong reason.'
Assert-True ([int]$revokeToFirewallPolicyResult.pending_conntrack_deletes -eq 0) 'Revoke-to-firewall policy evidence left pending conntrack deletes.'
Assert-True ([double]$revokeToFirewallPolicyResult.duration_ms -le [double]$revokeToFirewallPolicyResult.threshold_ms) 'Revoke-to-firewall policy evidence exceeded its threshold.'

$firewallProductionConfigGuardResult = Read-JsonFile -Path $FirewallProductionConfigGuardEvidenceFile
Assert-True ([string]$firewallProductionConfigGuardResult.kind -eq 'secure-transmission.firewall-production-config-guard-result.v1') 'Firewall production config guard evidence has an unexpected kind.'
Assert-True ([string]$firewallProductionConfigGuardResult.result -eq 'pass') 'Firewall production config guard evidence did not pass.'
Assert-True ([int]$firewallProductionConfigGuardResult.accepted.watchdog_interval_ms -le 1000) 'Firewall production config guard accepted a slow watchdog interval.'
Assert-True ([int]$firewallProductionConfigGuardResult.accepted.minimum_policy_epoch -ge 1) 'Firewall production config guard did not require a minimum signed policy epoch.'
Assert-True ([bool]$firewallProductionConfigGuardResult.accepted.allow_ipv6_tuples -eq $false) 'Firewall production config guard accepted IPv6 tuple application before commissioning.'
Assert-True ([string]$firewallProductionConfigGuardResult.accepted.acknowledgement_signature_algorithm -eq 'SignedEnvelopeV2') 'Firewall production config guard did not require SignedEnvelopeV2 ACK publication.'
Assert-True ([string]$firewallProductionConfigGuardResult.accepted.acknowledgement_key_id -ne 'policy-2026-a') 'Firewall production config guard reused the policy key ID.'
Assert-True ([string]$firewallProductionConfigGuardResult.accepted.acknowledgement_ml_dsa65_key_id -ne '') 'Firewall production config guard did not retain an ML-DSA-65 acknowledgement key ID.'
$rejectedFirewallConfigChecks = @($firewallProductionConfigGuardResult.rejected)
Assert-True ($rejectedFirewallConfigChecks.Count -ge 9) 'Firewall production config guard did not exercise required rejection cases.'
foreach ($check in $rejectedFirewallConfigChecks) {
    Assert-True ([bool]$check.passed) "Firewall production config guard rejection failed: $($check.name)"
}
Assert-True (@($rejectedFirewallConfigChecks | Where-Object { $_.actual_code -eq 'ACKNOWLEDGEMENT_REQUIRED' }).Count -eq 1) 'Firewall production config guard did not reject missing acknowledgement.'
Assert-True (@($rejectedFirewallConfigChecks | Where-Object { $_.actual_code -eq 'ACK_KEY_ID_OVERLAPS_POLICY_KEYRING' }).Count -eq 1) 'Firewall production config guard did not reject overlapping policy/ack key ID.'
Assert-True (@($rejectedFirewallConfigChecks | Where-Object { $_.actual_code -eq 'ACK_SIGNED_ENVELOPE_V2_REQUIRED' }).Count -eq 1) 'Firewall production config guard did not reject missing SignedEnvelopeV2 acknowledgement profile.'
Assert-True (@($rejectedFirewallConfigChecks | Where-Object { [string]$_.name -eq 'SignedEnvelopeV2 ML-DSA provider command is malformed' -and $_.actual_code -eq 'VALIDATION_ERROR' }).Count -eq 1) 'Firewall production config guard did not reject malformed SignedEnvelopeV2 ML-DSA provider command.'
Assert-True (@($rejectedFirewallConfigChecks | Where-Object { $_.actual_code -eq 'ACK_PRIVATE_KEY_PATH_REUSED' }).Count -eq 1) 'Firewall production config guard did not reject reused acknowledgement private-key path.'
Assert-True (@($rejectedFirewallConfigChecks | Where-Object { $_.actual_code -eq 'WATCHDOG_TOO_SLOW' }).Count -eq 1) 'Firewall production config guard did not reject slow watchdog interval.'
Assert-True (@($rejectedFirewallConfigChecks | Where-Object { $_.actual_code -eq 'POLICY_EPOCH_FLOOR_REQUIRED' }).Count -eq 1) 'Firewall production config guard did not reject a missing minimum signed policy epoch floor.'
Assert-True (@($rejectedFirewallConfigChecks | Where-Object { $_.actual_code -eq 'IPV6_TUPLES_NOT_COMMISSIONED' }).Count -eq 1) 'Firewall production config guard did not reject uncommissioned IPv6 tuple application.'
Assert-True (@($rejectedFirewallConfigChecks | Where-Object { $_.actual_code -eq 'PRODUCTION_FIREWALL_CONFIG_KEYS_MISMATCH' }).Count -eq 1) 'Firewall production config guard did not reject unknown production shortcut keys.'
$firewallProductionConfigSourceChecks = @($firewallProductionConfigGuardResult.source_checks)
Assert-True ($firewallProductionConfigSourceChecks.Count -ge 7) 'Firewall production config guard did not retain enough source checks.'
foreach ($check in $firewallProductionConfigSourceChecks) {
    Assert-True ([bool]$check.passed) "Firewall production config guard source check failed: $($check.name)"
}
$firewallLockSourceCheck = @($firewallProductionConfigSourceChecks | Where-Object { [string]$_.name -eq 'firewall lock regression rejects malformed live-PID locks before trusting ownership' })
Assert-True ($firewallLockSourceCheck.Count -eq 1) 'Firewall production config guard did not retain the lock-regression source check.'
Assert-True ([bool]$firewallLockSourceCheck[0].passed) 'Firewall production config guard lock-regression source check did not pass.'
$firewallAckQueueSourceCheck = @($firewallProductionConfigSourceChecks | Where-Object { [string]$_.name -eq 'firewall acknowledgement publisher queue recovers after failed publication' })
Assert-True ($firewallAckQueueSourceCheck.Count -eq 1) 'Firewall production config guard did not retain the acknowledgement queue recovery source check.'
Assert-True ([bool]$firewallAckQueueSourceCheck[0].passed) 'Firewall production config guard acknowledgement queue recovery source check did not pass.'
$firewallConntrackRegrantSourceCheck = @($firewallProductionConfigSourceChecks | Where-Object { [string]$_.name -eq 'firewall conntrack cleanup drops re-authorized tuples from stale retry state' })
Assert-True ($firewallConntrackRegrantSourceCheck.Count -eq 1) 'Firewall production config guard did not retain the conntrack reauthorization cleanup source check.'
Assert-True ([bool]$firewallConntrackRegrantSourceCheck[0].passed) 'Firewall production config guard conntrack reauthorization cleanup source check did not pass.'
$firewallReservedBindingSourceCheck = @($firewallProductionConfigSourceChecks | Where-Object { [string]$_.name -eq 'firewall reserved state rejects unbound retained policy material before acknowledgement' })
Assert-True ($firewallReservedBindingSourceCheck.Count -eq 1) 'Firewall production config guard did not retain the reserved-state policy-binding source check.'
Assert-True ([bool]$firewallReservedBindingSourceCheck[0].passed) 'Firewall production config guard reserved-state policy-binding source check did not pass.'

$gatewayProductionConfigGuardResult = Read-JsonFile -Path $GatewayProductionConfigGuardEvidenceFile
Assert-True ([string]$gatewayProductionConfigGuardResult.kind -eq 'secure-transmission.gateway-production-config-guard-result.v1') 'Gateway production config guard evidence has an unexpected kind.'
Assert-True ([string]$gatewayProductionConfigGuardResult.result -eq 'pass') 'Gateway production config guard evidence did not pass.'
Assert-True ([int]$gatewayProductionConfigGuardResult.accepted.policy_poll_interval_ms -le 3000) 'Gateway production config guard accepted slow policy polling.'
Assert-True ([string]$gatewayProductionConfigGuardResult.accepted.firewall_ack_signature_algorithm -eq 'SignedEnvelopeV2') 'Gateway production config guard did not require SignedEnvelopeV2 firewall ACK verification.'
Assert-True ([string]$gatewayProductionConfigGuardResult.accepted.firewall_ack_signed_envelope_v2_mode -eq 'ga') 'Gateway production config guard did not require SignedEnvelopeV2 firewall ACK GA mode.'
Assert-True (@($gatewayProductionConfigGuardResult.accepted.firewall_ack_accepted_ml_dsa65_key_ids).Count -ge 1) 'Gateway production config guard did not retain accepted ML-DSA-65 acknowledgement key IDs.'
Assert-True ([int]$gatewayProductionConfigGuardResult.accepted.firewall_ack_maximum_staleness_ms -le 5000) 'Gateway production config guard accepted loose firewall ACK freshness.'
Assert-True ([int]$gatewayProductionConfigGuardResult.accepted.runtime_heartbeat_interval_ms -le 5000) 'Gateway production config guard accepted slow runtime heartbeat.'
Assert-True ([int]$gatewayProductionConfigGuardResult.accepted.runtime_heartbeat_maximum_lease_ms -le 20000) 'Gateway production config guard accepted loose runtime lease.'
Assert-True ([int]$gatewayProductionConfigGuardResult.accepted.max_concurrent_authorizations -le [int]$gatewayProductionConfigGuardResult.accepted.runtime_heartbeat_maximum_sessions) 'Gateway production config guard accepted overcommitted concurrent authorizations.'
Assert-True ([int]$gatewayProductionConfigGuardResult.accepted.revocation_poll_interval_ms -le 3000) 'Gateway production config guard accepted slow revocation polling.'
Assert-True ([int]$gatewayProductionConfigGuardResult.accepted.revocation_max_staleness_ms -le 30000) 'Gateway production config guard accepted loose revocation freshness.'
$rejectedGatewayConfigChecks = @($gatewayProductionConfigGuardResult.rejected)
Assert-True ($rejectedGatewayConfigChecks.Count -ge 13) 'Gateway production config guard did not exercise required rejection cases.'
foreach ($check in $rejectedGatewayConfigChecks) {
    Assert-True ([bool]$check.passed) "Gateway production config guard rejection failed: $($check.name)"
}
foreach ($code in @(
    'FIREWALL_ACKNOWLEDGEMENT_REQUIRED',
    'RUNTIME_HEARTBEAT_REQUIRED',
    'POLICY_POLL_TOO_SLOW',
    'FIREWALL_ACK_STALENESS_TOO_LOOSE',
    'FIREWALL_ACK_SIGNED_ENVELOPE_V2_REQUIRED',
    'FIREWALL_ACK_SIGNED_ENVELOPE_V2_GA_REQUIRED',
    'INVALID_CONFIG',
    'RUNTIME_HEARTBEAT_TOO_SLOW',
    'REVOCATION_FRESHNESS_TOO_LOOSE',
    'GATEWAY_ADMISSION_OVERCOMMITTED',
    'ACK_KEYRING_REUSES_BROKER_SECRET_PATH',
    'BROKER_SERVER_NAME_MISMATCH',
    'PRODUCTION_CONFIG_KEYS_MISMATCH'
)) {
    Assert-True (@($rejectedGatewayConfigChecks | Where-Object { $_.actual_code -eq $code }).Count -eq 1) "Gateway production config guard did not reject $code."
}
$gatewayProductionConfigSourceChecks = @($gatewayProductionConfigGuardResult.source_checks)
Assert-True ($gatewayProductionConfigSourceChecks.Count -ge 17) 'Gateway production config guard did not retain enough source checks.'
foreach ($check in $gatewayProductionConfigSourceChecks) {
    Assert-True ([bool]$check.passed) "Gateway production config guard source check failed: $($check.name)"
}
$gatewayStateSourceCheck = @($gatewayProductionConfigSourceChecks | Where-Object { [string]$_.name -eq 'gateway state regression rejects off-pool and replayed local session bindings before runtime trust' })
Assert-True ($gatewayStateSourceCheck.Count -eq 1) 'Gateway production config guard did not retain the durable-state source check.'
Assert-True ([bool]$gatewayStateSourceCheck[0].passed) 'Gateway production config guard durable-state source check did not pass.'
$gatewayStateWriteQueueSourceCheck = @($gatewayProductionConfigSourceChecks | Where-Object { [string]$_.name -eq 'gateway durable state write queue recovers after a failed persistence attempt' })
Assert-True ($gatewayStateWriteQueueSourceCheck.Count -eq 1) 'Gateway production config guard did not retain the durable-state write-queue recovery source check.'
Assert-True ([bool]$gatewayStateWriteQueueSourceCheck[0].passed) 'Gateway production config guard durable-state write-queue recovery source check did not pass.'
$gatewayStrongSwanControlSourceCheck = @($gatewayProductionConfigSourceChecks | Where-Object { [string]$_.name -eq 'gateway strongSwan control terminates IKE SAs through swanctl without a shell' })
Assert-True ($gatewayStrongSwanControlSourceCheck.Count -eq 1) 'Gateway production config guard did not retain the strongSwan swanctl control source check.'
Assert-True ([bool]$gatewayStrongSwanControlSourceCheck[0].passed) 'Gateway production config guard strongSwan swanctl control source check did not pass.'
$gatewayServiceTokenRevocationSourceCheck = @($gatewayProductionConfigSourceChecks | Where-Object { [string]$_.name -eq 'gateway service-token emergency revocation terminates active sessions immediately' })
Assert-True ($gatewayServiceTokenRevocationSourceCheck.Count -eq 1) 'Gateway production config guard did not retain the service-token emergency revocation source check.'
Assert-True ([bool]$gatewayServiceTokenRevocationSourceCheck[0].passed) 'Gateway production config guard service-token emergency revocation source check did not pass.'
$gatewayRuntimeWithdrawalSourceCheck = @($gatewayProductionConfigSourceChecks | Where-Object { [string]$_.name -eq 'gateway service-token revocation withdraws runtime readiness immediately' })
Assert-True ($gatewayRuntimeWithdrawalSourceCheck.Count -eq 1) 'Gateway production config guard did not retain the service-token runtime-withdrawal source check.'
Assert-True ([bool]$gatewayRuntimeWithdrawalSourceCheck[0].passed) 'Gateway production config guard service-token runtime-withdrawal source check did not pass.'
$gatewayRuntimeHeartbeatLocalValidationSourceCheck = @($gatewayProductionConfigSourceChecks | Where-Object { [string]$_.name -eq 'gateway runtime heartbeat request is locally validated before broker publication' })
Assert-True ($gatewayRuntimeHeartbeatLocalValidationSourceCheck.Count -eq 1) 'Gateway production config guard did not retain the runtime-heartbeat local-validation source check.'
Assert-True ([bool]$gatewayRuntimeHeartbeatLocalValidationSourceCheck[0].passed) 'Gateway production config guard runtime-heartbeat local-validation source check did not pass.'
$gatewayRuntimeAdmissionReservationSourceCheck = @($gatewayProductionConfigSourceChecks | Where-Object { [string]$_.name -eq 'gateway runtime admission reserves in-flight authorizations against maximum session capacity' })
Assert-True ($gatewayRuntimeAdmissionReservationSourceCheck.Count -eq 1) 'Gateway production config guard did not retain the in-flight admission capacity source check.'
Assert-True ([bool]$gatewayRuntimeAdmissionReservationSourceCheck[0].passed) 'Gateway production config guard in-flight admission capacity source check did not pass.'
$gatewayConfigAdmissionCapSourceCheck = @($gatewayProductionConfigSourceChecks | Where-Object { [string]$_.name -eq 'gateway configuration caps concurrent authorizations at runtime maximum sessions' })
Assert-True ($gatewayConfigAdmissionCapSourceCheck.Count -eq 1) 'Gateway production config guard did not retain the concurrent-authorization cap source check.'
Assert-True ([bool]$gatewayConfigAdmissionCapSourceCheck[0].passed) 'Gateway production config guard concurrent-authorization cap source check did not pass.'
$gatewayAssertionRuntimeTokenSourceCheck = @($gatewayProductionConfigSourceChecks | Where-Object { [string]$_.name -eq 'gateway assertion admission requires current runtime service-token binding' })
Assert-True ($gatewayAssertionRuntimeTokenSourceCheck.Count -eq 1) 'Gateway production config guard did not retain the assertion runtime-token binding source check.'
Assert-True ([bool]$gatewayAssertionRuntimeTokenSourceCheck[0].passed) 'Gateway production config guard assertion runtime-token binding source check did not pass.'
$gatewayRedemptionRuntimeTokenSourceCheck = @($gatewayProductionConfigSourceChecks | Where-Object { [string]$_.name -eq 'gateway assertion redemption requires runtime token-bound readiness' })
Assert-True ($gatewayRedemptionRuntimeTokenSourceCheck.Count -eq 1) 'Gateway production config guard did not retain the redemption runtime-token binding source check.'
Assert-True ([bool]$gatewayRedemptionRuntimeTokenSourceCheck[0].passed) 'Gateway production config guard redemption runtime-token binding source check did not pass.'
$gatewayHeartbeatRuntimeLeaseSourceCheck = @($gatewayProductionConfigSourceChecks | Where-Object { [string]$_.name -eq 'gateway session heartbeat renewal requires current runtime lease and firewall generation' })
Assert-True ($gatewayHeartbeatRuntimeLeaseSourceCheck.Count -eq 1) 'Gateway production config guard did not retain the heartbeat runtime-lease source check.'
Assert-True ([bool]$gatewayHeartbeatRuntimeLeaseSourceCheck[0].passed) 'Gateway production config guard heartbeat runtime-lease source check did not pass.'

$gatewayAckRotationResult = Read-JsonFile -Path $GatewayAckRotationEvidenceFile
Assert-True ([string]$gatewayAckRotationResult.kind -eq 'secure-transmission.gateway-ack-rotation-result.v1') 'Gateway acknowledgement key rotation evidence has an unexpected kind.'
Assert-True ([string]$gatewayAckRotationResult.result -eq 'pass') 'Gateway acknowledgement key rotation evidence did not pass.'
Assert-True ([string]$gatewayAckRotationResult.old_key_id -ne [string]$gatewayAckRotationResult.new_key_id) 'Gateway acknowledgement key rotation reused the old key ID.'
Assert-True ([string]$gatewayAckRotationResult.retired_key_status -eq 'rejected') 'Gateway acknowledgement key rotation did not reject the retired key.'
Assert-True ([string]$gatewayAckRotationResult.retired_key_error -eq 'not currently trusted') 'Gateway acknowledgement key rotation rejected the retired key for the wrong reason.'
Assert-True ([string]$gatewayAckRotationResult.fail_closed_generation_coverage_status -eq 'rejected') 'Gateway acknowledgement evidence did not reject stale fail-closed generation coverage.'
Assert-True ([string]$gatewayAckRotationResult.fail_closed_generation_coverage_error -eq 'does not cover the delivered policy generation') 'Gateway acknowledgement evidence rejected stale fail-closed generation coverage for the wrong reason.'
Assert-True ([string]$gatewayAckRotationResult.fail_closed_runtime_heartbeat_status -eq 'unavailable') 'Gateway acknowledgement runtime evidence did not report fail-closed as unavailable.'
Assert-True ([int]$gatewayAckRotationResult.fail_closed_runtime_firewall_generation -eq 0) 'Gateway acknowledgement runtime evidence did not withhold an applied firewall generation during fail-closed.'
Assert-True ([string]$gatewayAckRotationResult.runtime_heartbeat_policy_epoch_status -eq 'reported') 'Gateway acknowledgement runtime evidence did not retain signed policy-epoch reporting.'
Assert-True ([string]$gatewayAckRotationResult.misbound_acknowledgement_reader_status -eq 'rejected') 'Gateway acknowledgement evidence did not reject a misbound acknowledgement reader output.'
Assert-True ([string]$gatewayAckRotationResult.misbound_acknowledgement_reader_error -eq 'FIREWALL_POLICY_ACKNOWLEDGEMENT_MISMATCH') 'Gateway acknowledgement evidence rejected misbound reader output for the wrong reason.'
Assert-True ([string]$gatewayAckRotationResult.fail_closed_runtime_admission_status -eq 'denied') 'Gateway acknowledgement runtime evidence did not deny admission during fail-closed.'
Assert-True ([string]$gatewayAckRotationResult.fail_closed_runtime_admission_reason -eq 'gateway_not_ready') 'Gateway acknowledgement runtime evidence denied fail-closed admission for the wrong reason.'
foreach ($check in @($gatewayAckRotationResult.source_checks)) {
    Assert-True ([bool]$check.passed) "Gateway acknowledgement key rotation source check failed: $($check.name)"
}

$firewallGatewayAckRotationResult = Read-JsonFile -Path $FirewallGatewayAckRotationEvidenceFile
Assert-True ([string]$firewallGatewayAckRotationResult.kind -eq 'secure-transmission.firewall-gateway-ack-rotation-result.v1') 'Firewall-to-gateway acknowledgement key rotation evidence has an unexpected kind.'
Assert-True ([string]$firewallGatewayAckRotationResult.result -eq 'pass') 'Firewall-to-gateway acknowledgement key rotation evidence did not pass.'
Assert-True ([string]$firewallGatewayAckRotationResult.old_key_id -ne [string]$firewallGatewayAckRotationResult.new_key_id) 'Firewall-to-gateway acknowledgement key rotation reused the old key ID.'
Assert-True ([string]$firewallGatewayAckRotationResult.old_key_overlap_status -eq 'applied') 'Firewall-to-gateway acknowledgement key rotation did not accept the old key during overlap.'
Assert-True ([string]$firewallGatewayAckRotationResult.new_key_overlap_status -eq 'applied') 'Firewall-to-gateway acknowledgement key rotation did not accept the new key during overlap.'
Assert-True ([string]$firewallGatewayAckRotationResult.retired_old_key_status -eq 'rejected') 'Firewall-to-gateway acknowledgement key rotation did not reject retired old-key material.'
Assert-True ([string]$firewallGatewayAckRotationResult.retired_old_key_code -eq 'INVALID_FIREWALL_APPLY_ACKNOWLEDGEMENT') 'Firewall-to-gateway acknowledgement key rotation rejected retired old-key material for the wrong code.'
Assert-True ([string]$firewallGatewayAckRotationResult.retired_old_key_message -match 'not currently trusted') 'Firewall-to-gateway acknowledgement key rotation rejected retired old-key material for the wrong reason.'

$systemdDacGuardResult = Read-JsonFile -Path $SystemdDacGuardEvidenceFile
Assert-True ([string]$systemdDacGuardResult.kind -eq 'secure-transmission.systemd-dac-guard-result.v1') 'Systemd DAC guard evidence has an unexpected kind.'
Assert-True ([string]$systemdDacGuardResult.result -eq 'pass') 'Systemd DAC guard evidence did not pass.'
Assert-True (@($systemdDacGuardResult.checks).Count -ge 22) 'Systemd DAC guard evidence did not retain enough checks.'
foreach ($check in @($systemdDacGuardResult.checks)) {
    Assert-True ([bool]$check.passed) "Systemd DAC guard check failed: $($check.name)"
}

$linuxDataplaneCommissioningGuardResult = Read-JsonFile -Path $LinuxDataplaneCommissioningGuardEvidenceFile
Assert-True ([string]$linuxDataplaneCommissioningGuardResult.kind -eq 'secure-transmission.linux-dataplane-commissioning-guard-result.v1') 'Linux data-plane commissioning guard evidence has an unexpected kind.'
Assert-True ([string]$linuxDataplaneCommissioningGuardResult.result -eq 'pass') 'Linux data-plane commissioning guard evidence did not pass.'
Assert-True ([int]$linuxDataplaneCommissioningGuardResult.contract_summary.self_checks -ge 8) 'Linux data-plane commissioning guard did not retain all target-host self-checks.'
Assert-True ([int]$linuxDataplaneCommissioningGuardResult.contract_summary.required_self_checks -eq 8) 'Linux data-plane commissioning guard required self-check count changed.'
Assert-True ([int]$linuxDataplaneCommissioningGuardResult.contract_summary.systemd_evidence_requirements -ge 8) 'Linux data-plane commissioning guard did not retain enough systemd evidence requirements.'
Assert-True ([int]$linuxDataplaneCommissioningGuardResult.contract_summary.firewall_kernel_evidence_requirements -ge 9) 'Linux data-plane commissioning guard did not retain enough firewall/kernel evidence requirements.'
Assert-True ([int]$linuxDataplaneCommissioningGuardResult.contract_summary.tunnel_gateway_evidence_requirements -ge 8) 'Linux data-plane commissioning guard did not retain enough tunnel/gateway evidence requirements.'
Assert-True ([int]$linuxDataplaneCommissioningGuardResult.contract_summary.ha_no_bypass_evidence_requirements -ge 9) 'Linux data-plane commissioning guard did not retain enough HA/no-bypass evidence requirements.'
Assert-True ([int]$linuxDataplaneCommissioningGuardResult.contract_summary.package_evidence_requirements -ge 8) 'Linux data-plane commissioning guard did not retain enough package evidence requirements.'
Assert-True ([int]$linuxDataplaneCommissioningGuardResult.contract_summary.retained_evidence_artifacts -eq 8) 'Linux data-plane commissioning guard retained evidence artifact count changed.'
Assert-True ([int]$linuxDataplaneCommissioningGuardResult.contract_summary.unique_retained_evidence_artifacts -eq 8) 'Linux data-plane commissioning guard retained evidence artifact names are not unique.'
Assert-True ([int]$linuxDataplaneCommissioningGuardResult.contract_summary.forbidden_secret_material_evidence_artifacts -eq 0) 'Linux data-plane commissioning guard retained evidence artifact names imply secret material.'
Assert-True (@($linuxDataplaneCommissioningGuardResult.checks).Count -ge 42) 'Linux data-plane commissioning guard evidence did not retain enough checks.'
$linuxDataplaneCommissioningBoundaryChecks = @(
    'contract has expected kind',
    'contract top-level keys exactly match the Linux target-host commissioning contract',
    'target-host keys exactly match the commissioned node identity and posture contract',
    'commissioned path keys exactly match the node-resident data-plane file contract',
    'self-check row keys exactly match the non-mutating command contract',
    'systemd evidence keys exactly match the fail-closed ordering contract',
    'firewall kernel evidence keys exactly match the nftables and conntrack contract',
    'tunnel gateway evidence keys exactly match the strongSwan/IPsec and revocation contract',
    'HA no-bypass evidence keys exactly match the local-health withdrawal and no-direct-path contract',
    'package evidence keys exactly match the target-host package and rollback contract',
    'retained evidence keys exactly match the target-host artifact retention contract',
    'completed site contract contains no CHANGE_ME sentinels when required',
    'target host is a dedicated node-resident gateway/firewall worker',
    'target host requires taint, NTP, and persistent local firewall state',
    'commissioned paths include systemd units, strongSwan config, XFRM interface, ACK keys, policy inbox, ACK file, and durable state',
    'all required Linux target-host self-check names are present',
    'all Linux target-host self-checks are non-mutating and require exit code zero',
    'contract requires fail-closed systemd ordering and gateway withdrawal evidence',
    'contract requires nftables default-drop, tuple, conntrack, expiry, replay, crash, and tamper evidence',
    'contract requires reviewed strongSwan/IKEv2, XFRM, PQ/rekey, CRL, broker-address, assertion, and revocation evidence',
    'contract requires HA, local-health withdrawal, and no-bypass evidence',
    'contract requires pinned package, permissions, unique ACK key, rollback, rotation, and monitoring evidence',
    'retained target-host evidence exactly names systemd, nftables, conntrack, XFRM/IPsec, load-balancer withdrawal, no-bypass, failover, and soak artifacts',
    'retained target-host evidence artifact names are unique',
    'retained target-host evidence artifact names do not imply retained secret material, ACK keys, tunnel profiles, or client bundles',
    'firewall unit starts before strongSwan and gateway agent',
    'firewall unit enforces default-drop baseline before watch',
    'firewall unit exposes ACK private key only through systemd credential',
    'firewall unit has only CAP_NET_ADMIN and protected write paths',
    'gateway agent requires and binds to firewall and strongSwan',
    'gateway agent runs unprivileged without Linux capabilities',
    'strongSwan drop-in cannot outlive authorization agent or firewall',
    'strongSwan drop-in starts after firewall and before gateway agent',
    'firewall drop-in watches gateway-owned policy inbox',
    'firewall operations require deny-all before VPN accepts clients',
    'firewall operations require unique per-gateway ACK private key',
    'firewall operations require 300-tunnel N-1 workload and soak evidence',
    'firewall operations require CNI, kube-proxy, load-balancer/BGP, and physical no-bypass composition',
    'Kubernetes runbook prefers node-resident systemd data plane for production',
    'Kubernetes runbook warns NetworkPolicy cannot isolate host-network traffic',
    'end-to-end guide requires node-resident data-plane services in first release',
    'end-to-end guide requires direct VIP/backend denial acceptance'
)
foreach ($requiredCheckName in $linuxDataplaneCommissioningBoundaryChecks) {
    Assert-True (@($linuxDataplaneCommissioningGuardResult.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "Linux data-plane commissioning guard evidence missing boundary check: $requiredCheckName"
}
foreach ($check in @($linuxDataplaneCommissioningGuardResult.checks)) {
    Assert-True ([bool]$check.passed) "Linux data-plane commissioning guard check failed: $($check.name)"
}

$targetPacketPathAcceptanceGuardResult = Read-JsonFile -Path $TargetPacketPathAcceptanceGuardEvidenceFile
Assert-True ([string]$targetPacketPathAcceptanceGuardResult.kind -eq 'secure-transmission.target-packet-path-acceptance-guard-result.v1') 'Target packet-path acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$targetPacketPathAcceptanceGuardResult.result -eq 'pass') 'Target packet-path acceptance guard evidence did not pass.'
Assert-True ([int]$targetPacketPathAcceptanceGuardResult.contract_summary.gateway_firewall_target_requirements -ge 8) 'Target packet-path acceptance guard did not retain enough gateway/firewall target requirements.'
Assert-True ([int]$targetPacketPathAcceptanceGuardResult.contract_summary.windows_client_target_requirements -ge 8) 'Target packet-path acceptance guard did not retain enough Windows client target requirements.'
Assert-True ([int]$targetPacketPathAcceptanceGuardResult.contract_summary.traffic_matrix_requirements -ge 10) 'Target packet-path acceptance guard did not retain enough traffic matrix requirements.'
Assert-True ([int]$targetPacketPathAcceptanceGuardResult.contract_summary.resilience_matrix_requirements -ge 10) 'Target packet-path acceptance guard did not retain enough resilience matrix requirements.'
Assert-True ([int]$targetPacketPathAcceptanceGuardResult.contract_summary.minimum_concurrent_users -ge 300) 'Target packet-path acceptance guard did not retain 300 concurrent users.'
Assert-True ([int]$targetPacketPathAcceptanceGuardResult.contract_summary.retained_evidence_artifacts -ge 23) 'Target packet-path acceptance guard did not retain enough evidence artifact names.'
Assert-True ([int]$targetPacketPathAcceptanceGuardResult.contract_summary.unique_retained_evidence_artifacts -eq [int]$targetPacketPathAcceptanceGuardResult.contract_summary.retained_evidence_artifacts) 'Target packet-path acceptance guard retained evidence artifact names are not unique.'
Assert-True ([int]$targetPacketPathAcceptanceGuardResult.contract_summary.forbidden_secret_material_evidence_artifacts -eq 0) 'Target packet-path acceptance guard retained evidence artifact names imply secret material.'
Assert-True (@($targetPacketPathAcceptanceGuardResult.checks).Count -ge 30) 'Target packet-path acceptance guard evidence did not retain enough checks.'
foreach ($check in @($targetPacketPathAcceptanceGuardResult.checks)) {
    Assert-True ([bool]$check.passed) "Target packet-path acceptance guard check failed: $($check.name)"
}

$vpnHaTrafficAcceptanceGuardResult = Read-JsonFile -Path $VpnHaTrafficAcceptanceGuardEvidenceFile
Assert-True ([string]$vpnHaTrafficAcceptanceGuardResult.kind -eq 'secure-transmission.vpn-ha-traffic-acceptance-guard-result.v1') 'VPN HA traffic acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$vpnHaTrafficAcceptanceGuardResult.result -eq 'pass') 'VPN HA traffic acceptance guard evidence did not pass.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuardResult.contract_summary.gateway_firewall_workers -ge 4) 'VPN HA traffic acceptance guard did not retain four gateway/firewall workers.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuardResult.contract_summary.failure_domains -ge 3) 'VPN HA traffic acceptance guard did not retain three failure domains.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuardResult.contract_summary.required_sessions_before_failure -ge 300) 'VPN HA traffic acceptance guard did not retain 300 sessions before failure.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuardResult.contract_summary.required_sessions_after_failure -ge 300) 'VPN HA traffic acceptance guard did not retain 300 sessions after failure.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuardResult.contract_summary.acceptance_evidence_requirements -ge 13) 'VPN HA traffic acceptance guard did not retain enough acceptance evidence requirements.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuardResult.contract_summary.retained_evidence_artifacts -ge 15) 'VPN HA traffic acceptance guard did not retain enough evidence artifacts.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuardResult.contract_summary.unique_retained_evidence_artifacts -eq [int]$vpnHaTrafficAcceptanceGuardResult.contract_summary.retained_evidence_artifacts) 'VPN HA traffic acceptance guard retained evidence artifact names are not unique.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuardResult.contract_summary.forbidden_secret_material_evidence_artifacts -eq 0) 'VPN HA traffic acceptance guard retained evidence artifact names imply secret material.'
Assert-True (@($vpnHaTrafficAcceptanceGuardResult.checks).Count -ge 27) 'VPN HA traffic acceptance guard evidence did not retain enough checks.'
$vpnHaTrafficBoundaryChecks = @(
    'topology requires four gateway/firewall workers across at least three failure domains',
    'topology requires 300 sessions before and after one gateway loss',
    'topology capacity math proves configured per-gateway session limits can carry the required pre-failure and post-failure loads',
    'topology forbids shared UDP VIP and requires immutable per-gateway endpoint mapping',
    'workload profile requires production-equivalent multi-application traffic',
    'workload profile requires rekey, reconnect storm, policy removal, and revocation under load',
    'performance thresholds include numeric latency, loss, throughput, reconnect, queue, and resource ceilings in completed site contracts',
    'firewall apply and revocation targets remain bounded to five seconds',
    'all required acceptance evidence switches are retained',
    'retained evidence exactly names load, traffic-profile, failover, reconnect, rekey, policy, revocation, performance, no-bypass, audit, soak, and signed acceptance artifacts',
    'retained evidence artifact names do not imply retained secret material, client bundles, or raw tunnel keys',
    'end-to-end guide requires 300 concurrent production-equivalent tunnels after one gateway loss',
    'status page records four-node N+1 and soak as production blockers',
    'Kubernetes runbook requires 300 sessions, loss of one gateway, and 24-72 hour soak before production',
    'firewall operations require 300-tunnel N-1 workload and soak thresholds'
)
foreach ($requiredCheckName in $vpnHaTrafficBoundaryChecks) {
    Assert-True (@($vpnHaTrafficAcceptanceGuardResult.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "VPN HA traffic acceptance guard evidence missing boundary check: $requiredCheckName"
}
foreach ($check in @($vpnHaTrafficAcceptanceGuardResult.checks)) {
    Assert-True ([bool]$check.passed) "VPN HA traffic acceptance guard check failed: $($check.name)"
}

$gatewayFleetLifecycleAcceptanceGuardResult = Read-JsonFile -Path $GatewayFleetLifecycleAcceptanceGuardEvidenceFile
Assert-True ([string]$gatewayFleetLifecycleAcceptanceGuardResult.kind -eq 'secure-transmission.gateway-fleet-lifecycle-acceptance-guard-result.v1') 'Gateway fleet lifecycle acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$gatewayFleetLifecycleAcceptanceGuardResult.result -eq 'pass') 'Gateway fleet lifecycle acceptance guard evidence did not pass.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuardResult.contract_summary.fleet_topology_requirements -ge 5) 'Gateway fleet lifecycle acceptance guard did not retain enough fleet topology requirements.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuardResult.contract_summary.admin_lifecycle_requirements -ge 8) 'Gateway fleet lifecycle acceptance guard did not retain enough admin lifecycle requirements.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuardResult.contract_summary.readiness_lease_capacity_requirements -ge 6) 'Gateway fleet lifecycle acceptance guard did not retain enough readiness/lease/capacity requirements.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuardResult.contract_summary.failover_policy_requirements -ge 7) 'Gateway fleet lifecycle acceptance guard did not retain enough failover policy requirements.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuardResult.contract_summary.retained_evidence_artifacts -ge 14) 'Gateway fleet lifecycle acceptance guard did not retain enough evidence artifact names.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuardResult.contract_summary.unique_retained_evidence_artifacts -eq [int]$gatewayFleetLifecycleAcceptanceGuardResult.contract_summary.retained_evidence_artifacts) 'Gateway fleet lifecycle acceptance guard retained evidence artifact names are not unique.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuardResult.contract_summary.forbidden_secret_material_evidence_artifacts -eq 0) 'Gateway fleet lifecycle acceptance guard retained evidence artifact names imply secret material.'
Assert-True (@($gatewayFleetLifecycleAcceptanceGuardResult.checks).Count -ge 29) 'Gateway fleet lifecycle acceptance guard evidence did not retain enough checks.'
$gatewayFleetLifecycleBoundaryChecks = @(
    'fleet topology requires four gateway/firewall workers, three failure domains, 100-session worker cap, per-gateway endpoints, and no shared UDP VIP',
    'admin lifecycle requires disabled-by-default gateways, activate/drain/disable, MFA admin, audit, optimistic conflict, and disabled redemption rejection',
    'readiness, lease, capacity, and ACK requirements have positive finite heartbeat/lease bounds and fail closed',
    'failover policy requires fresh gateway assertions, no arbitrary selection, token revocation, endpoint withdrawal, 300 surviving sessions, no bypass, and audit export',
    'retained evidence includes every required gateway inventory, pools, admin lifecycle, heartbeat, ACK, revocation, withdrawal, failover, capacity, no-bypass, audit, and signed owner key',
    'retained evidence exactly names gateway fleet lifecycle artifacts',
    'retained evidence artifact names do not imply retained secret material, gateway tokens, ACK keys, or client bundles',
    'server route code gates admission on active ready lease-current ACK-fresh below-capacity gateway state',
    'server route code implements admin drain/disable and clears stale readiness on disable',
    'server route code requires current MFA administrator evidence before gateway lifecycle mutation',
    'server tests retain gateway admission, runtime heartbeat, capacity, policy freshness, and MFA-gated lifecycle coverage',
    'gateway production config guard preserves heartbeat, SignedEnvelopeV2 ACK, policy, and revocation freshness bounds',
    'external access contract requires per-gateway endpoints and local firewall/IKEv2/NAT-T/XFRM/listener/lease/interface health',
    'VPN HA contract preserves N+1 300-session failover, endpoint withdrawal, fresh assertion, and no-bypass load evidence',
    'production dossier requires gateway fleet lifecycle static guard, live failover report, and retained evidence bundle',
    'Kubernetes README documents gateway fleet lifecycle acceptance before production',
    'end-to-end guide documents gateway fleet lifecycle acceptance and stop conditions'
)
foreach ($requiredCheckName in $gatewayFleetLifecycleBoundaryChecks) {
    Assert-True (@($gatewayFleetLifecycleAcceptanceGuardResult.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "Gateway fleet lifecycle acceptance guard evidence missing boundary check: $requiredCheckName"
}
foreach ($check in @($gatewayFleetLifecycleAcceptanceGuardResult.checks)) {
    Assert-True ([bool]$check.passed) "Gateway fleet lifecycle acceptance guard check failed: $($check.name)"
}

$kubeadmHaBootstrapGuardResult = Read-JsonFile -Path $KubeadmHaBootstrapGuardEvidenceFile
Assert-True ([string]$kubeadmHaBootstrapGuardResult.kind -eq 'secure-transmission.kubeadm-ha-bootstrap-guard-result.v1') 'kubeadm HA bootstrap guard evidence has an unexpected kind.'
Assert-True ([string]$kubeadmHaBootstrapGuardResult.result -eq 'pass') 'kubeadm HA bootstrap guard evidence did not pass.'
Assert-True ([int]$kubeadmHaBootstrapGuardResult.layout_counts.control_planes -eq 3) 'kubeadm HA bootstrap guard did not retain three control planes.'
Assert-True ([int]$kubeadmHaBootstrapGuardResult.layout_counts.control_workers -eq 3) 'kubeadm HA bootstrap guard did not retain three control workers.'
Assert-True ([int]$kubeadmHaBootstrapGuardResult.layout_counts.gateway_workers -eq 4) 'kubeadm HA bootstrap guard did not retain four gateway/firewall workers.'
Assert-True (@($kubeadmHaBootstrapGuardResult.checks).Count -ge 40) 'kubeadm HA bootstrap guard evidence did not retain enough checks.'
$kubeadmHaBootstrapBoundaryChecks = @(
    'checked file keys exactly match the kubeadm HA bootstrap source contract',
    'expected node-layout role keys exactly match control-plane, control-worker, and gateway/firewall groups',
    'cluster template uses external API load-balancer endpoint',
    'local stacked etcd data directory is configured',
    'control-plane join uses API LB endpoint',
    'control-plane join requires certificate key',
    'worker join uses API LB endpoint',
    'worker join cannot create a control plane',
    'node layout has three control planes',
    'node layout has three control workers',
    'node layout has four gateway/firewall workers',
    'node layout spans three topology zones',
    'cluster validator requires three failure domains',
    'cluster validator verifies gateway/firewall capacity after largest zone loss',
    'cluster validator rejects control-plane/workload overlap',
    'cluster validator rejects control-workload and gateway/firewall overlap',
    'cluster validator requires default-deny namespaces',
    'node layout exact role counts are 3 control planes, 3 control workers, 4 gateway workers',
    'node layout placeholders are exact and unique across control-plane, control-worker, and gateway/firewall role labels',
    'node layout pins the commissioned three-zone distribution for each role',
    'node layout taints match every dedicated control-worker and gateway/firewall node exactly once',
    'gateway/firewall workers retain at least two nodes after the largest single-zone loss'
)
foreach ($requiredCheckName in $kubeadmHaBootstrapBoundaryChecks) {
    Assert-True (@($kubeadmHaBootstrapGuardResult.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "kubeadm HA bootstrap guard evidence missing boundary check: $requiredCheckName"
}
foreach ($check in @($kubeadmHaBootstrapGuardResult.checks)) {
    Assert-True ([bool]$check.passed) "kubeadm HA bootstrap guard check failed: $($check.name)"
}

$onpremSiteWorkbookGuardResult = Read-JsonFile -Path $OnpremSiteWorkbookGuardEvidenceFile
Assert-True ([string]$onpremSiteWorkbookGuardResult.kind -eq 'secure-transmission.onprem-site-workbook-guard-result.v1') 'On-prem site workbook guard evidence has an unexpected kind.'
Assert-True ([string]$onpremSiteWorkbookGuardResult.result -eq 'pass') 'On-prem site workbook guard evidence did not pass.'
Assert-True ([string]$onpremSiteWorkbookGuardResult.contract_summary.availability_mode -eq 'external_failure_domains') 'On-prem site workbook guard did not require external failure domains.'
Assert-True ([int]$onpremSiteWorkbookGuardResult.contract_summary.failure_domains -ge 3) 'On-prem site workbook guard retained too few failure domains.'
Assert-True ([string]$onpremSiteWorkbookGuardResult.contract_summary.database_mode -eq 'external_ha_postgresql') 'On-prem site workbook guard did not require external HA PostgreSQL.'
Assert-True ([string]$onpremSiteWorkbookGuardResult.contract_summary.database_tls_mode -eq 'verify-full') 'On-prem site workbook guard did not require verify-full database TLS identity validation.'
Assert-True ([int]$onpremSiteWorkbookGuardResult.contract_summary.dns_authoritative_servers -ge 2) 'On-prem site workbook guard retained too few authoritative DNS servers.'
Assert-True ([int]$onpremSiteWorkbookGuardResult.contract_summary.dns_resolvers -ge 2) 'On-prem site workbook guard retained too few DNS resolvers.'
Assert-True ([int]$onpremSiteWorkbookGuardResult.contract_summary.ntp_servers -ge 2) 'On-prem site workbook guard retained too few NTP servers.'
Assert-True ([int]$onpremSiteWorkbookGuardResult.contract_summary.vpn_gateway_instances -ge 4) 'On-prem site workbook guard retained too few VPN gateway instances.'
Assert-True ([int]$onpremSiteWorkbookGuardResult.contract_summary.firewall_instances -ge 4) 'On-prem site workbook guard retained too few firewall instances.'
Assert-True ([int]$onpremSiteWorkbookGuardResult.contract_summary.vpn_surviving_capacity_after_one_loss -ge 300) 'On-prem site workbook guard did not retain N+1 300-session surviving capacity.'
Assert-True ([int]$onpremSiteWorkbookGuardResult.contract_summary.forbidden_secret_material_names -eq 0) 'On-prem site workbook guard retained secret-material-looking names.'
Assert-True (@($onpremSiteWorkbookGuardResult.checks).Count -ge 39) 'On-prem site workbook guard evidence did not retain enough checks.'
foreach ($check in @($onpremSiteWorkbookGuardResult.checks)) {
    Assert-True ([bool]$check.passed) "On-prem site workbook guard check failed: $($check.name)"
}

$onpremDependenciesCommissioningGuardResult = Read-JsonFile -Path $OnpremDependenciesCommissioningGuardEvidenceFile
Assert-True ([string]$onpremDependenciesCommissioningGuardResult.kind -eq 'secure-transmission.onprem-dependencies-commissioning-guard-result.v1') 'On-prem dependency commissioning guard evidence has an unexpected kind.'
Assert-True ([string]$onpremDependenciesCommissioningGuardResult.result -eq 'pass') 'On-prem dependency commissioning guard evidence did not pass.'
Assert-True ([int]$onpremDependenciesCommissioningGuardResult.contract_summary.site_prerequisites -eq 8) 'On-prem dependency commissioning guard prerequisite count changed.'
Assert-True ([int]$onpremDependenciesCommissioningGuardResult.contract_summary.postgres_ha_evidence_requirements -ge 7) 'On-prem dependency commissioning guard did not retain enough PostgreSQL HA evidence requirements.'
Assert-True ([int]$onpremDependenciesCommissioningGuardResult.contract_summary.ca_revocation_evidence_requirements -ge 7) 'On-prem dependency commissioning guard did not retain enough CA/revocation evidence requirements.'
Assert-True ([int]$onpremDependenciesCommissioningGuardResult.contract_summary.idp_mfa_evidence_requirements -ge 7) 'On-prem dependency commissioning guard did not retain enough IdP/MFA evidence requirements.'
Assert-True ([int]$onpremDependenciesCommissioningGuardResult.contract_summary.dns_ntp_evidence_requirements -ge 7) 'On-prem dependency commissioning guard did not retain enough DNS/NTP evidence requirements.'
Assert-True ([int]$onpremDependenciesCommissioningGuardResult.contract_summary.offline_registry_evidence_requirements -ge 6) 'On-prem dependency commissioning guard did not retain enough offline registry evidence requirements.'
Assert-True ([int]$onpremDependenciesCommissioningGuardResult.contract_summary.monitoring_audit_evidence_requirements -ge 6) 'On-prem dependency commissioning guard did not retain enough monitoring/audit evidence requirements.'
Assert-True ([int]$onpremDependenciesCommissioningGuardResult.contract_summary.network_no_bypass_evidence_requirements -ge 7) 'On-prem dependency commissioning guard did not retain enough network no-bypass evidence requirements.'
Assert-True ([int]$onpremDependenciesCommissioningGuardResult.contract_summary.retained_evidence_artifacts -ge 10) 'On-prem dependency commissioning guard did not retain enough evidence artifact names.'
Assert-True ([int]$onpremDependenciesCommissioningGuardResult.contract_summary.unique_retained_evidence_artifacts -eq [int]$onpremDependenciesCommissioningGuardResult.contract_summary.retained_evidence_artifacts) 'On-prem dependency commissioning guard retained evidence artifact names are not unique.'
Assert-True ([int]$onpremDependenciesCommissioningGuardResult.contract_summary.forbidden_secret_material_retained_artifacts -eq 0) 'On-prem dependency commissioning guard retained evidence artifact names imply secret material.'
Assert-True (@($onpremDependenciesCommissioningGuardResult.checks).Count -ge 32) 'On-prem dependency commissioning guard evidence did not retain enough checks.'
$onpremDependenciesCommissioningBoundaryChecks = @(
    'contract has expected kind',
    'completed site contract contains no CHANGE_ME sentinels when required',
    'contract requires every chart site prerequisite',
    'site prerequisite keys exactly match the on-prem dependency contract',
    'PostgreSQL HA evidence covers TLS, migrations through 015, failover, restore, capacity, and RPO/RTO',
    'PostgreSQL HA evidence keys exactly match the on-prem dependency contract',
    'CA/revocation evidence covers offline root, issuing HA, lifecycle CA, CRL, monitoring, key protection, and compromise runbook',
    'CA/revocation evidence keys exactly match the on-prem dependency contract',
    'IdP/MFA evidence covers production IdP, token contract, MFA freshness, admin MFA, mappings, fail-closed, and break-glass',
    'IdP/MFA evidence keys exactly match the on-prem dependency contract',
    'DNS/NTP evidence covers redundancy, controlled VIP names, AXFR/recursion denial, NTP redundancy, and clock skew',
    'DNS/NTP evidence keys exactly match the on-prem dependency contract',
    'offline registry evidence covers image digests, tool pins, bundle verification, chain of custody, no Internet pulls, and SBOM review',
    'offline registry evidence keys exactly match the on-prem dependency contract',
    'monitoring/audit evidence covers SIEM/WORM, gateway/firewall logs, dependency health, time/cert alerts, retention, and support bundles',
    'monitoring/audit evidence keys exactly match the on-prem dependency contract',
    'network no-bypass evidence covers API LB, TLS pass-through, per-gateway endpoints, VIP/backend denies, ACLs, and CNI default deny',
    'network no-bypass evidence keys exactly match the on-prem dependency contract',
    'retained evidence names every PostgreSQL, CA/CRL, IdP/MFA, DNS/NTP, offline bundle, SIEM/WORM, no-bypass, and signed approval artifact exactly once',
    'retained evidence keys exactly match the on-prem dependency contract',
    'retained on-prem dependency evidence does not name PFX, password, private-key, raw-secret, database-dump, CA private-key, IdP secret, or registry credential artifacts',
    'site-values example lists all prerequisites as evidence-backed booleans',
    'chart values lists all prerequisites',
    'schema requires all prerequisite keys',
    'chart helper fails render on any unmet prerequisite',
    'root README states production requires HA PostgreSQL, DNS, CA, gateway, proxy, firewall, logging, and backup services',
    'Kubernetes README says production nodes must not download during install',
    'Kubernetes README requires completing site prerequisite evidence before production values',
    'end-to-end guide requires proof pack after LAN acceptance, packet-path, and capacity proofs',
    'end-to-end guide keeps production boundary for HA database, CA, IdP, DNS, load-balancer, strongSwan/IPsec, and no-bypass evidence',
    'acceptance doc requires DNS and HA acceptance',
    'operations doc monitors DNS, CA, database, SIEM, and certificate expiry'
)
foreach ($requiredCheckName in $onpremDependenciesCommissioningBoundaryChecks) {
    Assert-True (@($onpremDependenciesCommissioningGuardResult.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "On-prem dependency commissioning guard evidence missing boundary check: $requiredCheckName"
}
foreach ($check in @($onpremDependenciesCommissioningGuardResult.checks)) {
    Assert-True ([bool]$check.passed) "On-prem dependency commissioning guard check failed: $($check.name)"
}

$externalHaServicesAcceptanceGuardResult = Read-JsonFile -Path $ExternalHaServicesAcceptanceGuardEvidenceFile
Assert-True ([string]$externalHaServicesAcceptanceGuardResult.kind -eq 'secure-transmission.external-ha-services-acceptance-guard-result.v1') 'External HA services acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$externalHaServicesAcceptanceGuardResult.result -eq 'pass') 'External HA services acceptance guard evidence did not pass.'
Assert-True ([int]$externalHaServicesAcceptanceGuardResult.contract_summary.postgres_requirements -ge 8) 'External HA services acceptance guard did not retain enough PostgreSQL requirements.'
Assert-True ([int]$externalHaServicesAcceptanceGuardResult.contract_summary.identity_pki_requirements -ge 8) 'External HA services acceptance guard did not retain enough identity/PKI requirements.'
Assert-True ([int]$externalHaServicesAcceptanceGuardResult.contract_summary.dns_ntp_requirements -ge 6) 'External HA services acceptance guard did not retain enough DNS/NTP requirements.'
Assert-True ([int]$externalHaServicesAcceptanceGuardResult.contract_summary.kubernetes_network_requirements -ge 8) 'External HA services acceptance guard did not retain enough Kubernetes/network requirements.'
Assert-True ([int]$externalHaServicesAcceptanceGuardResult.contract_summary.registry_monitoring_backup_requirements -ge 8) 'External HA services acceptance guard did not retain enough registry/monitoring/backup requirements.'
Assert-True ([int]$externalHaServicesAcceptanceGuardResult.contract_summary.target_matrix_requirements -ge 5) 'External HA services acceptance guard did not retain enough target matrix requirements.'
Assert-True ([int]$externalHaServicesAcceptanceGuardResult.contract_summary.retained_evidence_artifacts -ge 14) 'External HA services acceptance guard did not retain enough evidence artifact names.'
Assert-True ([int]$externalHaServicesAcceptanceGuardResult.contract_summary.unique_retained_evidence_artifacts -eq [int]$externalHaServicesAcceptanceGuardResult.contract_summary.retained_evidence_artifacts) 'External HA services acceptance guard retained evidence artifact names are not unique.'
Assert-True ([int]$externalHaServicesAcceptanceGuardResult.contract_summary.forbidden_secret_bundle_retained_artifacts -eq 0) 'External HA services acceptance guard retained evidence artifact names imply secret bundles.'
Assert-True (@($externalHaServicesAcceptanceGuardResult.checks).Count -ge 27) 'External HA services acceptance guard evidence did not retain enough checks.'
$externalHaServicesBoundaryChecks = @(
    'contract has expected kind',
    'completed site contract contains no CHANGE_ME sentinels when required',
    'PostgreSQL external HA acceptance retains topology, TLS, failover, readiness withdrawal, restore, PITR, capacity, and RPO/RTO requirements',
    'PostgreSQL external HA keys exactly match the external services contract',
    'identity/PKI acceptance retains production IdP/MFA, OIDC/JWKS claim behavior, MFA/admin freshness, fail-closed outage, CA key protection, TPM/RA, CRL/OCSP, and broker denial requirements',
    'identity/PKI keys exactly match the external services contract',
    'DNS/NTP acceptance retains authoritative and resolver failover, controlled VIP answers, AXFR/recursion denial, NTP failover, and clock-skew requirements',
    'DNS/NTP keys exactly match the external services contract',
    'Kubernetes/network acceptance retains API/etcd, CNI, load-balancer SNI/client IP, broker mTLS passthrough, per-gateway endpoint health, admin CIDR, no-bypass, and physical ACL requirements',
    'Kubernetes/network keys exactly match the external services contract',
    'offline registry/monitoring/backup acceptance retains registry HA, chain of custody, dashboards, SIEM/WORM, support bundle, backup/rollback/break-glass, alert firing, and signed acceptance requirements',
    'offline registry/monitoring/backup keys exactly match the external services contract',
    'target matrix covers failure domains, normal/failover/disaster modes, reconnect storm under dependency failover, negative fail-closed behavior, and owner signatures',
    'target matrix keys exactly match the external services contract',
    'retained evidence names every external dependency report, negative matrix, and signed acceptance artifact exactly once',
    'retained evidence keys exactly match the external services contract',
    'retained external HA services evidence does not name PFX, password, or private-key bundle artifacts',
    'on-prem dependency gate remains linked to HA PostgreSQL, CA, IdP, DNS/NTP, registry, monitoring, and no-bypass prerequisites',
    'operations and identity/PKI guards already require backup/restore, SIEM/WORM, IdP/MFA, RA/TPM, CRL/OCSP, and broker revoked-certificate denial evidence',
    'broker edge and external access guards already require per-replica CRL behavior, SNI pass-through, source IP preservation, endpoint health withdrawal, and physical no-bypass reports',
    'site values keeps production prerequisites false until evidence is attached',
    'production dossier requires external HA services static guard, live external service reports, and retained evidence bundle',
    'Kubernetes README documents the external HA services acceptance gate and its production boundary',
    'end-to-end guide documents the external HA services acceptance gate before production',
    'status page records external HA services proof and production blocker boundary',
    'local proof pack runs and summarizes external HA services acceptance before production dossier',
    'manifest writer and verifier retain external HA services artifact hashes'
)
foreach ($requiredCheckName in $externalHaServicesBoundaryChecks) {
    Assert-True (@($externalHaServicesAcceptanceGuardResult.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "External HA services acceptance guard evidence missing boundary check: $requiredCheckName"
}
foreach ($check in @($externalHaServicesAcceptanceGuardResult.checks)) {
    Assert-True ([bool]$check.passed) "External HA services acceptance guard check failed: $($check.name)"
}

$operationsResilienceAcceptanceGuardResult = Read-JsonFile -Path $OperationsResilienceAcceptanceGuardEvidenceFile
Assert-True ([string]$operationsResilienceAcceptanceGuardResult.kind -eq 'secure-transmission.operations-resilience-acceptance-guard-result.v1') 'Operations resilience acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$operationsResilienceAcceptanceGuardResult.result -eq 'pass') 'Operations resilience acceptance guard evidence did not pass.'
Assert-True ([int]$operationsResilienceAcceptanceGuardResult.contract_summary.observability_audit_requirements -ge 8) 'Operations resilience acceptance guard did not retain enough observability/audit requirements.'
Assert-True ([int]$operationsResilienceAcceptanceGuardResult.contract_summary.backup_restore_requirements -ge 8) 'Operations resilience acceptance guard did not retain enough backup/restore requirements.'
Assert-True ([int]$operationsResilienceAcceptanceGuardResult.contract_summary.rollback_break_glass_requirements -ge 8) 'Operations resilience acceptance guard did not retain enough rollback/break-glass requirements.'
Assert-True ([int]$operationsResilienceAcceptanceGuardResult.contract_summary.support_incident_requirements -ge 6) 'Operations resilience acceptance guard did not retain enough support/incident requirements.'
Assert-True ([int]$operationsResilienceAcceptanceGuardResult.contract_summary.retained_evidence_artifacts -ge 11) 'Operations resilience acceptance guard did not retain enough evidence artifact names.'
Assert-True ([int]$operationsResilienceAcceptanceGuardResult.contract_summary.unique_retained_evidence_artifacts -eq [int]$operationsResilienceAcceptanceGuardResult.contract_summary.retained_evidence_artifacts) 'Operations resilience acceptance guard retained evidence artifact names are not unique.'
Assert-True ([int]$operationsResilienceAcceptanceGuardResult.contract_summary.forbidden_secret_bundle_retained_artifacts -eq 0) 'Operations resilience acceptance guard retained evidence artifact names imply secret bundles.'
Assert-True (@($operationsResilienceAcceptanceGuardResult.checks).Count -ge 27) 'Operations resilience acceptance guard evidence did not retain enough checks.'
$operationsResilienceBoundaryChecks = @(
    'contract has expected kind',
    'completed site contract contains no CHANGE_ME sentinels when required',
    'observability/audit acceptance retains dashboard, alert, audit-chain, SIEM/WORM, dropped-event, time-sync, certificate, CRL, and OCSP requirements',
    'observability/audit keys exactly match the operations resilience contract',
    'backup/restore acceptance retains PostgreSQL, isolated restore, etcd, release media, CA/HSM, DNS, RPO/RTO, and audit continuity requirements',
    'backup/restore keys exactly match the operations resilience contract',
    'rollback/break-glass acceptance retains offline bundle, Helm values, database restore, high-water, retired key, dual-control, cleanup, and handover requirements',
    'rollback/break-glass keys exactly match the operations resilience contract',
    'support/incident acceptance retains encrypted bundle, secret exclusion, redaction, incident identifiers, approved channel, and post-incident retention requirements',
    'support/incident keys exactly match the operations resilience contract',
    'retained evidence names every dashboard, alert, SIEM/WORM, audit anchor, restore, RPO/RTO, rollback, high-water, support bundle, handover, and signed acceptance artifact exactly once',
    'retained evidence keys exactly match the operations resilience contract',
    'retained operations evidence does not name PFX, password, or private-key bundle artifacts',
    'on-prem dependency contract already requires monitoring/audit, support bundle, PostgreSQL restore, DNS/NTP, and network no-bypass evidence',
    'security assurance contract requires database restore, rollback, break-glass, backup escrow, and monitoring retention acceptance',
    'VPN HA contract requires monitoring/audit export for injected failures',
    'support bundle script encrypts to age recipient, writes manifest, redacts sensitive headers/fields, and excludes secret/private-key/database material',
    'operations guide defines daily/weekly/monthly monitoring, restore, rollback, break-glass, and backup requirements',
    'FDE manual requires no secrets in support tickets, external HA backup evidence, isolated restore, RPO/RTO, recovery gates, and SIEM missing-log response',
    'handover checklist requires backup/restore guide, high-water backup/disable procedure, SIEM/WORM audit-chain anchor, and operational failover tests',
    'production dossier requires operations resilience static guard and existing live SIEM/backup/security drill reports',
    'production dossier retains operations resilience site contract and drill evidence bundle',
    'Kubernetes README documents operations resilience acceptance before production',
    'end-to-end guide documents operations resilience acceptance and production evidence',
    'status page records operations resilience proof and production blocker boundary',
    'local proof pack runs and summarizes operations resilience acceptance before production dossier',
    'manifest writer and verifier retain operations resilience artifact hashes'
)
foreach ($requiredCheckName in $operationsResilienceBoundaryChecks) {
    Assert-True (@($operationsResilienceAcceptanceGuardResult.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "Operations resilience acceptance guard evidence missing boundary check: $requiredCheckName"
}
foreach ($check in @($operationsResilienceAcceptanceGuardResult.checks)) {
    Assert-True ([bool]$check.passed) "Operations resilience acceptance guard check failed: $($check.name)"
}

$entropyKeyRotationAcceptanceGuardResult = Read-JsonFile -Path $EntropyKeyRotationAcceptanceGuardEvidenceFile
Assert-True ([string]$entropyKeyRotationAcceptanceGuardResult.kind -eq 'secure-transmission.entropy-key-rotation-acceptance-guard-result.v1') 'Entropy/key-rotation acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$entropyKeyRotationAcceptanceGuardResult.result -eq 'pass') 'Entropy/key-rotation acceptance guard evidence did not pass.'
Assert-True ([int]$entropyKeyRotationAcceptanceGuardResult.contract_summary.crypto_claim_requirements -ge 8) 'Entropy/key-rotation acceptance guard did not retain enough crypto-claim requirements.'
Assert-True ([int]$entropyKeyRotationAcceptanceGuardResult.contract_summary.entropy_source_requirements -ge 9) 'Entropy/key-rotation acceptance guard did not retain enough entropy-source requirements.'
Assert-True ([int]$entropyKeyRotationAcceptanceGuardResult.contract_summary.rotation_rekey_requirements -ge 10) 'Entropy/key-rotation acceptance guard did not retain enough rotation/rekey requirements.'
Assert-True ([int]$entropyKeyRotationAcceptanceGuardResult.contract_summary.retained_evidence_artifacts -ge 18) 'Entropy/key-rotation acceptance guard did not retain enough evidence artifact names.'
Assert-True ([int]$entropyKeyRotationAcceptanceGuardResult.contract_summary.unique_retained_evidence_artifacts -eq [int]$entropyKeyRotationAcceptanceGuardResult.contract_summary.retained_evidence_artifacts) 'Entropy/key-rotation acceptance guard retained evidence artifact names are not unique.'
Assert-True ([int]$entropyKeyRotationAcceptanceGuardResult.contract_summary.forbidden_key_material_retained_artifacts -eq 0) 'Entropy/key-rotation acceptance guard retained evidence artifact names imply key material.'
Assert-True (@($entropyKeyRotationAcceptanceGuardResult.checks).Count -ge 25) 'Entropy/key-rotation acceptance guard evidence did not retain enough checks.'
$entropyKeyRotationExactContractChecks = @(
    'checked file keys exactly match the entropy/key-rotation source contract',
    'contract top-level keys exactly match the entropy/key-rotation contract',
    'crypto claim keys exactly match the entropy/key-rotation contract',
    'entropy source keys exactly match the entropy/key-rotation contract',
    'rotation and rekey keys exactly match the entropy/key-rotation contract'
)
foreach ($requiredCheckName in $entropyKeyRotationExactContractChecks) {
    Assert-True (@($entropyKeyRotationAcceptanceGuardResult.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "Entropy/key-rotation acceptance guard evidence missing exact contract check: $requiredCheckName"
}
$entropyKeyRotationProductionBoundaryChecks = @(
    'all entropy source requirements are retained',
    'all rotation and rekey requirements are retained',
    'retained entropy/key-rotation evidence does not name raw QRNG key/seed, dummy-seed use, PFX, password, or private-key bundle artifacts',
    'product charter forbids quantum-encrypted marketing and defines the approved claim',
    'ACK rotation gates prove overlap and retired-key rejection'
)
foreach ($requiredCheckName in $entropyKeyRotationProductionBoundaryChecks) {
    Assert-True (@($entropyKeyRotationAcceptanceGuardResult.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "Entropy/key-rotation acceptance guard evidence missing production-boundary check: $requiredCheckName"
}
foreach ($check in @($entropyKeyRotationAcceptanceGuardResult.checks)) {
    Assert-True ([bool]$check.passed) "Entropy/key-rotation acceptance guard check failed: $($check.name)"
}

$securityAssuranceAcceptanceGuardResult = Read-JsonFile -Path $SecurityAssuranceAcceptanceGuardEvidenceFile
Assert-True ([string]$securityAssuranceAcceptanceGuardResult.kind -eq 'secure-transmission.security-assurance-acceptance-guard-result.v1') 'Security assurance acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$securityAssuranceAcceptanceGuardResult.result -eq 'pass') 'Security assurance acceptance guard evidence did not pass.'
Assert-True ([int]$securityAssuranceAcceptanceGuardResult.contract_summary.assurance_review_requirements -ge 8) 'Security assurance acceptance guard did not retain enough assurance review requirements.'
Assert-True ([int]$securityAssuranceAcceptanceGuardResult.contract_summary.penetration_testing_requirements -ge 7) 'Security assurance acceptance guard did not retain enough penetration testing requirements.'
Assert-True ([int]$securityAssuranceAcceptanceGuardResult.contract_summary.key_ceremony_secret_requirements -ge 7) 'Security assurance acceptance guard did not retain enough key ceremony/secret requirements.'
Assert-True ([int]$securityAssuranceAcceptanceGuardResult.contract_summary.failure_rollback_drill_requirements -ge 8) 'Security assurance acceptance guard did not retain enough failure/rollback drill requirements.'
Assert-True ([int]$securityAssuranceAcceptanceGuardResult.contract_summary.risk_customer_acceptance_requirements -ge 6) 'Security assurance acceptance guard did not retain enough risk/customer acceptance requirements.'
Assert-True ([int]$securityAssuranceAcceptanceGuardResult.contract_summary.retained_evidence_artifacts -ge 20) 'Security assurance acceptance guard did not retain enough evidence artifact names.'
Assert-True ([int]$securityAssuranceAcceptanceGuardResult.contract_summary.unique_retained_evidence_artifacts -eq [int]$securityAssuranceAcceptanceGuardResult.contract_summary.retained_evidence_artifacts) 'Security assurance acceptance guard retained evidence artifact names are not unique.'
Assert-True ([int]$securityAssuranceAcceptanceGuardResult.contract_summary.forbidden_secret_material_retained_artifacts -eq 0) 'Security assurance acceptance guard retained evidence artifact names imply secret material.'
Assert-True (@($securityAssuranceAcceptanceGuardResult.checks).Count -ge 27) 'Security assurance acceptance guard evidence did not retain enough checks.'
$securityAssuranceExactContractChecks = @(
    'checked file keys exactly match the security-assurance source contract',
    'contract top-level keys exactly match the security-assurance contract',
    'site keys exactly match the security-assurance contract',
    'assurance review keys exactly match the security-assurance contract',
    'penetration-test keys exactly match the security-assurance contract',
    'key-ceremony and secrets keys exactly match the security-assurance contract',
    'failure and rollback drill keys exactly match the security-assurance contract',
    'risk and customer acceptance keys exactly match the security-assurance contract'
)
foreach ($requiredCheckName in $securityAssuranceExactContractChecks) {
    Assert-True (@($securityAssuranceAcceptanceGuardResult.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "Security assurance acceptance guard evidence missing exact contract check: $requiredCheckName"
}
$securityAssuranceBoundaryChecks = @(
    'contract has expected kind',
    'completed site contract contains no CHANGE_ME sentinels when required',
    'checked file keys exactly match the security-assurance source contract',
    'contract top-level keys exactly match the security-assurance contract',
    'site keys exactly match the security-assurance contract',
    'assurance review keys exactly match the security-assurance contract',
    'penetration-test keys exactly match the security-assurance contract',
    'key-ceremony and secrets keys exactly match the security-assurance contract',
    'failure and rollback drill keys exactly match the security-assurance contract',
    'risk and customer acceptance keys exactly match the security-assurance contract',
    'all assurance review requirements are retained',
    'all penetration-test requirements are retained',
    'all key-ceremony and secrets requirements are retained',
    'all failure and rollback drill requirements are retained',
    'all risk and customer acceptance requirements are retained',
    'retained artifacts name every threat model, review, pentest/retest, key ceremony, backup escrow, emergency rotation, failure drill, risk, handover, and signed acceptance artifact exactly once',
    'retained security-assurance evidence does not name PFX, password, private-key, raw-secret, database-dump, or unencrypted-key artifacts',
    'production dossier requires entropy/key-rotation and security-assurance static guard evidence',
    'production dossier requires signed security assurance live evidence',
    'production dossier retains entropy and security-assurance artifacts',
    'Kubernetes README documents security assurance gate and signed live evidence',
    'end-to-end guide documents security assurance gate and signed live evidence',
    'acceptance guide requires evidence records and exception governance',
    'operations guide retains recurring drills and emergency security procedures',
    'risk register requires owner, scope, compensating controls, residual risk, expiry, and approvers',
    'proof pack and manifest retain the security assurance guard',
    'status page keeps final assurance stop condition explicit'
)
foreach ($requiredCheckName in $securityAssuranceBoundaryChecks) {
    Assert-True (@($securityAssuranceAcceptanceGuardResult.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "Security assurance acceptance guard evidence missing boundary check: $requiredCheckName"
}
foreach ($check in @($securityAssuranceAcceptanceGuardResult.checks)) {
    Assert-True ([bool]$check.passed) "Security assurance acceptance guard check failed: $($check.name)"
}

$productionIdentityPkiAcceptanceGuardResult = Read-JsonFile -Path $ProductionIdentityPkiAcceptanceGuardEvidenceFile
Assert-True ([string]$productionIdentityPkiAcceptanceGuardResult.kind -eq 'secure-transmission.production-identity-pki-acceptance-guard-result.v1') 'Production identity/PKI acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$productionIdentityPkiAcceptanceGuardResult.result -eq 'pass') 'Production identity/PKI acceptance guard evidence did not pass.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuardResult.contract_summary.identity_mfa_requirements -ge 12) 'Production identity/PKI acceptance guard did not retain enough identity/MFA requirements.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuardResult.contract_summary.device_certificate_requirements -ge 14) 'Production identity/PKI acceptance guard did not retain enough device certificate requirements.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuardResult.contract_summary.admin_user_access_requirements -ge 10) 'Production identity/PKI acceptance guard did not retain enough admin/user access requirements.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuardResult.contract_summary.pki_revocation_monitoring_requirements -ge 8) 'Production identity/PKI acceptance guard did not retain enough PKI revocation monitoring requirements.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuardResult.contract_summary.retained_evidence_artifacts -ge 18) 'Production identity/PKI acceptance guard did not retain enough evidence artifact names.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuardResult.contract_summary.unique_retained_evidence_artifacts -eq [int]$productionIdentityPkiAcceptanceGuardResult.contract_summary.retained_evidence_artifacts) 'Production identity/PKI acceptance guard retained evidence artifact names are not unique.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuardResult.contract_summary.forbidden_secret_bundle_retained_artifacts -eq 0) 'Production identity/PKI acceptance guard retained evidence artifact names imply secret bundles.'
Assert-True (@($productionIdentityPkiAcceptanceGuardResult.checks).Count -ge 45) 'Production identity/PKI acceptance guard evidence did not retain enough checks.'
foreach ($check in @($productionIdentityPkiAcceptanceGuardResult.checks)) {
    Assert-True ([bool]$check.passed) "Production identity/PKI acceptance guard check failed: $($check.name)"
}

$brokerEdgeMtlsCrlAcceptanceGuardResult = Read-JsonFile -Path $BrokerEdgeMtlsCrlAcceptanceGuardEvidenceFile
Assert-True ([string]$brokerEdgeMtlsCrlAcceptanceGuardResult.kind -eq 'secure-transmission.broker-edge-mtls-crl-acceptance-guard-result.v1') 'Broker edge mTLS/CRL acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$brokerEdgeMtlsCrlAcceptanceGuardResult.result -eq 'pass') 'Broker edge mTLS/CRL acceptance guard evidence did not pass.'
Assert-True ([int]$brokerEdgeMtlsCrlAcceptanceGuardResult.contract_summary.sni_load_balancer_requirements -ge 8) 'Broker edge mTLS/CRL acceptance guard did not retain enough SNI/load-balancer requirements.'
Assert-True ([int]$brokerEdgeMtlsCrlAcceptanceGuardResult.contract_summary.nginx_mtls_requirements -ge 9) 'Broker edge mTLS/CRL acceptance guard did not retain enough NGINX mTLS requirements.'
Assert-True ([int]$brokerEdgeMtlsCrlAcceptanceGuardResult.contract_summary.revocation_rollover_requirements -ge 8) 'Broker edge mTLS/CRL acceptance guard did not retain enough revocation/rollover requirements.'
Assert-True ([int]$brokerEdgeMtlsCrlAcceptanceGuardResult.contract_summary.retained_evidence_artifacts -ge 16) 'Broker edge mTLS/CRL acceptance guard did not retain enough evidence artifact names.'
Assert-True ([int]$brokerEdgeMtlsCrlAcceptanceGuardResult.contract_summary.unique_retained_evidence_artifacts -eq [int]$brokerEdgeMtlsCrlAcceptanceGuardResult.contract_summary.retained_evidence_artifacts) 'Broker edge mTLS/CRL acceptance guard retained evidence artifact names are not unique.'
Assert-True ([int]$brokerEdgeMtlsCrlAcceptanceGuardResult.contract_summary.forbidden_secret_bundle_retained_artifacts -eq 0) 'Broker edge mTLS/CRL acceptance guard retained evidence artifact names imply secret bundles.'
Assert-True (@($brokerEdgeMtlsCrlAcceptanceGuardResult.checks).Count -ge 31) 'Broker edge mTLS/CRL acceptance guard evidence did not retain enough checks.'
foreach ($check in @($brokerEdgeMtlsCrlAcceptanceGuardResult.checks)) {
    Assert-True ([bool]$check.passed) "Broker edge mTLS/CRL acceptance guard check failed: $($check.name)"
}

$adminControlPlaneAcceptanceGuardResult = Read-JsonFile -Path $AdminControlPlaneAcceptanceGuardEvidenceFile
Assert-True ([string]$adminControlPlaneAcceptanceGuardResult.kind -eq 'secure-transmission.admin-control-plane-acceptance-guard-result.v1') 'Admin control-plane acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$adminControlPlaneAcceptanceGuardResult.result -eq 'pass') 'Admin control-plane acceptance guard evidence did not pass.'
Assert-True ([int]$adminControlPlaneAcceptanceGuardResult.contract_summary.administrator_access_requirements -ge 12) 'Admin control-plane acceptance guard did not retain enough administrator access requirements.'
Assert-True ([int]$adminControlPlaneAcceptanceGuardResult.contract_summary.commissioned_admin_source_cidrs -ge 1) 'Admin control-plane acceptance guard did not retain commissioned admin source CIDRs.'
Assert-True ([int]$adminControlPlaneAcceptanceGuardResult.contract_summary.commissioned_admin_jump_hosts -ge 1) 'Admin control-plane acceptance guard did not retain commissioned admin jump hosts.'
Assert-True ([int]$adminControlPlaneAcceptanceGuardResult.contract_summary.commissioned_administrator_devices -ge 2) 'Admin control-plane acceptance guard did not retain commissioned administrator devices.'
$commissionedAdminSourceCidrValues = @(Assert-StringArray -Value (Get-OptionalProperty -Object $adminControlPlaneAcceptanceGuardResult.contract_summary -Name 'commissioned_admin_source_cidr_values') -ExpectedCount ([int]$adminControlPlaneAcceptanceGuardResult.contract_summary.commissioned_admin_source_cidrs) -Label 'Admin control-plane acceptance guard commissioned admin source CIDR values')
$commissionedAdminJumpHostIds = @(Assert-StringArray -Value (Get-OptionalProperty -Object $adminControlPlaneAcceptanceGuardResult.contract_summary -Name 'commissioned_admin_jump_host_ids') -ExpectedCount ([int]$adminControlPlaneAcceptanceGuardResult.contract_summary.commissioned_admin_jump_hosts) -Label 'Admin control-plane acceptance guard commissioned admin jump-host IDs')
$commissionedAdministratorDeviceIds = @(Assert-StringArray -Value (Get-OptionalProperty -Object $adminControlPlaneAcceptanceGuardResult.contract_summary -Name 'commissioned_administrator_device_ids') -ExpectedCount ([int]$adminControlPlaneAcceptanceGuardResult.contract_summary.commissioned_administrator_devices) -Label 'Admin control-plane acceptance guard commissioned administrator-device IDs')
Assert-True ([int]$adminControlPlaneAcceptanceGuardResult.contract_summary.kubernetes_ingress_requirements -ge 10) 'Admin control-plane acceptance guard did not retain enough Kubernetes ingress requirements.'
Assert-True ([int]$adminControlPlaneAcceptanceGuardResult.contract_summary.administrator_device_requirements -ge 8) 'Admin control-plane acceptance guard did not retain enough administrator device requirements.'
Assert-True ([int]$adminControlPlaneAcceptanceGuardResult.contract_summary.retained_evidence_artifacts -ge 16) 'Admin control-plane acceptance guard did not retain enough evidence artifact names.'
Assert-True ([int]$adminControlPlaneAcceptanceGuardResult.contract_summary.unique_retained_evidence_artifacts -eq [int]$adminControlPlaneAcceptanceGuardResult.contract_summary.retained_evidence_artifacts) 'Admin control-plane acceptance guard retained evidence artifact names are not unique.'
Assert-True ([int]$adminControlPlaneAcceptanceGuardResult.contract_summary.forbidden_secret_bundle_retained_artifacts -eq 0) 'Admin control-plane acceptance guard retained evidence artifact names imply secret bundles.'
Assert-True (@($adminControlPlaneAcceptanceGuardResult.checks).Count -ge 36) 'Admin control-plane acceptance guard evidence did not retain enough checks.'
foreach ($check in @($adminControlPlaneAcceptanceGuardResult.checks)) {
    Assert-True ([bool]$check.passed) "Admin control-plane acceptance guard check failed: $($check.name)"
}
$adminControlPlaneExactContractChecks = @(
    'contract top-level keys exactly match the admin control-plane contract',
    'site acceptance keys exactly match the admin control-plane contract'
)
foreach ($requiredCheckName in $adminControlPlaneExactContractChecks) {
    $matchedCheck = @($adminControlPlaneAcceptanceGuardResult.checks | Where-Object { [string]$_.name -eq $requiredCheckName })
    Assert-True ($matchedCheck.Count -eq 1) "Admin control-plane acceptance guard evidence did not retain exact contract check: $requiredCheckName"
    Assert-True ([bool]$matchedCheck[0].passed) "Admin control-plane acceptance guard exact contract check did not pass: $requiredCheckName"
}

$offlineSupplyChainAcceptanceGuardResult = Read-JsonFile -Path $OfflineSupplyChainAcceptanceGuardEvidenceFile
Assert-True ([string]$offlineSupplyChainAcceptanceGuardResult.kind -eq 'secure-transmission.offline-supply-chain-acceptance-guard-result.v1') 'Offline supply-chain acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$offlineSupplyChainAcceptanceGuardResult.result -eq 'pass') 'Offline supply-chain acceptance guard evidence did not pass.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuardResult.contract_summary.workload_images -eq 4) 'Offline supply-chain acceptance guard did not retain four workload images.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuardResult.contract_summary.offline_bundle_evidence_requirements -ge 12) 'Offline supply-chain acceptance guard did not retain enough offline bundle evidence requirements.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuardResult.contract_summary.signature_sbom_provenance_requirements -ge 10) 'Offline supply-chain acceptance guard did not retain enough signature/SBOM/provenance evidence requirements.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuardResult.contract_summary.node_runtime_baseline_requirements -ge 8) 'Offline supply-chain acceptance guard did not retain enough Node runtime evidence requirements.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuardResult.contract_summary.install_runtime_evidence_requirements -ge 8) 'Offline supply-chain acceptance guard did not retain enough install/runtime evidence requirements.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuardResult.contract_summary.retained_evidence_artifacts -ge 16) 'Offline supply-chain acceptance guard did not retain enough evidence artifact names.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuardResult.contract_summary.unique_retained_evidence_artifacts -eq [int]$offlineSupplyChainAcceptanceGuardResult.contract_summary.retained_evidence_artifacts) 'Offline supply-chain acceptance guard retained evidence artifact names are not unique.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuardResult.contract_summary.forbidden_secret_material_retained_artifacts -eq 0) 'Offline supply-chain acceptance guard retained evidence artifact names imply secret material.'
Assert-True (@($offlineSupplyChainAcceptanceGuardResult.checks).Count -ge 35) 'Offline supply-chain acceptance guard evidence did not retain enough checks.'
foreach ($check in @($offlineSupplyChainAcceptanceGuardResult.checks)) {
    Assert-True ([bool]$check.passed) "Offline supply-chain acceptance guard check failed: $($check.name)"
}
$offlineSupplyChainExactContractChecks = @(
    'checked file keys exactly match the offline supply-chain source contract',
    'contract top-level keys exactly match the offline supply-chain contract',
    'release candidate keys exactly match the offline supply-chain contract',
    'workload image rows contain only the exact offline supply-chain image contract keys',
    'offline bundle evidence keys exactly match the locked offline bundle contract',
    'signature/SBOM/provenance evidence keys exactly match the release-integrity contract',
    'Node runtime baseline evidence keys exactly match the approved runtime contract',
    'install runtime evidence keys exactly match the offline install contract'
)
foreach ($requiredCheckName in $offlineSupplyChainExactContractChecks) {
    $matchedCheck = @($offlineSupplyChainAcceptanceGuardResult.checks | Where-Object { [string]$_.name -eq $requiredCheckName })
    Assert-True ($matchedCheck.Count -eq 1) "Offline supply-chain acceptance guard evidence did not retain exact contract check: $requiredCheckName"
    Assert-True ([bool]$matchedCheck[0].passed) "Offline supply-chain acceptance guard exact contract check did not pass: $requiredCheckName"
}
$offlineSupplyChainBoundaryChecks = @(
    'checked file keys exactly match the offline supply-chain source contract',
    'contract top-level keys exactly match the offline supply-chain contract',
    'release candidate keys exactly match the offline supply-chain contract',
    'workload image rows contain only the exact offline supply-chain image contract keys',
    'workload image names exactly match the four project workloads',
    'offline bundle evidence keys exactly match the locked offline bundle contract',
    'signature/SBOM/provenance evidence keys exactly match the release-integrity contract',
    'Node runtime baseline evidence keys exactly match the approved runtime contract',
    'install runtime evidence keys exactly match the offline install contract',
    'contract has expected kind',
    'completed site contract contains no CHANGE_ME sentinels when required',
    'release candidate records version, source revision, evidence ID, bundle ID, registry, and Node runtime baseline',
    'contract lists the four project workload images with digest, signature, SBOM, provenance, and vulnerability requirements',
    'offline bundle evidence requires locked artifacts, local import/install, no Internet pulls, and chain of custody',
    'signature, SBOM, provenance, vulnerability, and release-approval evidence are required',
    'Node runtime baseline evidence covers host and container runtime pins plus scans',
    'install runtime evidence covers Helm/Kubernetes/containerd pins, Never pulls, digest schema, and production evidence ID',
    'retained evidence names every lock, signature, release approval, custody, SBOM, provenance, vuln, Node runtime, import, install, render, and version-pin artifact exactly once',
    'retained offline supply-chain evidence does not name PFX, password, private-key, raw-secret, signing-key, registry credential, Docker password, or npm token artifacts',
    'offline lock template has expected columns and project image rows',
    'offline lock template includes Kubernetes, containerd, chart, project image, kubeadm image, and CNI rows',
    'offline verifier rejects sentinels, unsafe paths, duplicate/missing required rows, symlink payloads, malformed SHA-256, missing artifacts, and checksum mismatch',
    'offline verifier requires image runtime references and canonical sha256 digests',
    'offline image importer verifies bundle, requires root, imports with ctr, and readbacks locked digest',
    'offline chart installer verifies bundle, binds site image references to the lock, and uses locked Helm/chart with atomic wait',
    'Dockerfile pins Node and NGINX base images by digest',
    'server, gateway, and firewall packages declare Node 22 or newer',
    'Dockerfile uses npm ci lockfile installs',
    'chart values default to imagePullPolicy Never and digest placeholders',
    'chart schema requires workload images by @sha256 digest and pullPolicy Never',
    'chart production guard requires commissioned evidence ID and rejects pending evidence',
    'Kubernetes README requires offline bundle build, scan, sign, SBOM/provenance, signature verification, and no Internet pulls',
    'end-to-end guide requires scan/SBOM/provenance/signing and Node 22 target runtime',
    'status page keeps offline bundle, signatures, SBOM, provenance, vulnerability policy, and Node runtime as stop condition',
    'version pins forbid stable/latest substitution and require new reviewed lock manifest for patches'
)
foreach ($requiredCheckName in $offlineSupplyChainBoundaryChecks) {
    Assert-True (@($offlineSupplyChainAcceptanceGuardResult.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "Offline supply-chain acceptance guard evidence missing boundary check: $requiredCheckName"
}

$externalAccessContractGuardResult = Read-JsonFile -Path $ExternalAccessContractGuardEvidenceFile
Assert-True ([string]$externalAccessContractGuardResult.kind -eq 'secure-transmission.external-access-contract-guard-result.v1') 'External access contract guard evidence has an unexpected kind.'
Assert-True ([string]$externalAccessContractGuardResult.result -eq 'pass') 'External access contract guard evidence did not pass.'
Assert-True ([int]$externalAccessContractGuardResult.contract_summary.api_control_plane_backends -eq 3) 'External access contract guard did not retain three API load-balancer backends.'
Assert-True ([int]$externalAccessContractGuardResult.contract_summary.gateway_endpoints -ge 4) 'External access contract guard did not retain four gateway endpoints.'
Assert-True ([int]$externalAccessContractGuardResult.contract_summary.gateway_zones -ge 3) 'External access contract guard did not retain three gateway zones.'
Assert-True ([int]$externalAccessContractGuardResult.contract_summary.allowed_source_cidrs -ge 1) 'External access contract guard did not retain portal/broker allowed source CIDRs.'
Assert-True ([int]$externalAccessContractGuardResult.contract_summary.site_values_admin_source_cidrs -ge 1) 'External access contract guard did not retain Kubernetes site-values admin source CIDRs.'
Assert-True ([int]$externalAccessContractGuardResult.contract_summary.denied_direct_network_classes -ge 7) 'External access contract guard did not retain all direct-denial network classes.'
Assert-True ([int]$externalAccessContractGuardResult.contract_summary.direct_denial_matrix_entries -ge 14) 'External access contract guard did not retain the full direct-denial source/destination matrix.'
Assert-True ([int]$externalAccessContractGuardResult.contract_summary.retained_no_bypass_artifacts -ge 10) 'External access contract guard did not retain enough no-bypass artifact names.'
Assert-True ([int]$externalAccessContractGuardResult.contract_summary.unique_direct_denial_matrix_entries -eq [int]$externalAccessContractGuardResult.contract_summary.direct_denial_matrix_entries) 'External access contract guard direct-denial matrix entries are not unique.'
Assert-True ([int]$externalAccessContractGuardResult.contract_summary.unique_retained_no_bypass_artifacts -eq [int]$externalAccessContractGuardResult.contract_summary.retained_no_bypass_artifacts) 'External access contract guard retained no-bypass artifact names are not unique.'
Assert-True ([int]$externalAccessContractGuardResult.contract_summary.forbidden_secret_material_evidence_artifacts -eq 0) 'External access contract guard retained evidence artifact names imply secret material.'
Assert-True ([string]$externalAccessContractGuardResult.contract_summary.portal_broker_mode -eq 'l4-tcp-tls-passthrough') 'External access contract guard did not retain L4 TLS pass-through.'
Assert-True ([string]$externalAccessContractGuardResult.contract_summary.gateway_advertisement_mode -eq 'per-gateway-endpoints') 'External access contract guard did not retain per-gateway endpoint advertisement.'
Assert-True (@($externalAccessContractGuardResult.checks).Count -ge 56) 'External access contract guard evidence did not retain enough checks.'
foreach ($check in @($externalAccessContractGuardResult.checks)) {
    Assert-True ([bool]$check.passed) "External access contract guard check failed: $($check.name)"
}

$kubernetesDataplaneAcceptanceGuardResult = Read-JsonFile -Path $KubernetesDataplaneAcceptanceGuardEvidenceFile
Assert-True ([string]$kubernetesDataplaneAcceptanceGuardResult.kind -eq 'secure-transmission.kubernetes-dataplane-acceptance-guard-result.v1') 'Kubernetes data-plane acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$kubernetesDataplaneAcceptanceGuardResult.result -eq 'pass') 'Kubernetes data-plane acceptance guard evidence did not pass.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuardResult.contract_summary.daemonsets -eq 2) 'Kubernetes data-plane acceptance guard did not retain two DaemonSets.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuardResult.contract_summary.host_network_pods -eq 2) 'Kubernetes data-plane acceptance guard did not retain two host-network data-plane pods.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuardResult.contract_summary.service_account_automount_allowed -eq 0) 'Kubernetes data-plane acceptance guard allowed service-account token automount.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuardResult.contract_summary.values_data_plane_keys -eq 9) 'Kubernetes data-plane acceptance guard did not retain exact values dataPlane keys.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuardResult.contract_summary.values_firewall_keys -eq 5) 'Kubernetes data-plane acceptance guard did not retain exact values firewall keys.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuardResult.contract_summary.values_gateway_keys -eq 10) 'Kubernetes data-plane acceptance guard did not retain exact values gateway keys.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuardResult.contract_summary.schema_data_plane_keys -eq 9) 'Kubernetes data-plane acceptance guard did not retain exact schema dataPlane keys.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuardResult.contract_summary.schema_firewall_keys -eq 5) 'Kubernetes data-plane acceptance guard did not retain exact schema firewall keys.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuardResult.contract_summary.schema_gateway_keys -eq 10) 'Kubernetes data-plane acceptance guard did not retain exact schema gateway keys.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuardResult.contract_summary.maximum_unavailable_per_daemonset -eq 1) 'Kubernetes data-plane acceptance guard did not retain maxUnavailable=1.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuardResult.contract_summary.stale_firewall_readiness_limit_seconds -le 15) 'Kubernetes data-plane acceptance guard allowed stale firewall readiness.'
Assert-True ([string]$kubernetesDataplaneAcceptanceGuardResult.contract_summary.production_kubernetes_managed_dataplane -eq 'rejected') 'Kubernetes data-plane acceptance guard did not retain production rejection.'
Assert-True (@($kubernetesDataplaneAcceptanceGuardResult.checks).Count -ge 29) 'Kubernetes data-plane acceptance guard evidence did not retain enough checks.'
$kubernetesDataplaneExactContractChecks = @(
    'checked file keys exactly match the Kubernetes data-plane source contract',
    'values dataPlane keys exactly match the Kubernetes data-plane contract',
    'values dataPlane toleration keys exactly match the Kubernetes data-plane contract',
    'values dataPlane firewall keys exactly match the Kubernetes data-plane contract',
    'values dataPlane gateway keys exactly match the Kubernetes data-plane contract',
    'schema dataPlane keys exactly match the Kubernetes data-plane contract',
    'schema dataPlane firewall keys exactly match the Kubernetes data-plane contract',
    'schema dataPlane gateway keys exactly match the Kubernetes data-plane contract'
)
foreach ($requiredCheckName in $kubernetesDataplaneExactContractChecks) {
    Assert-True (@($kubernetesDataplaneAcceptanceGuardResult.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "Kubernetes data-plane acceptance guard evidence missing exact contract check: $requiredCheckName"
}
foreach ($check in @($kubernetesDataplaneAcceptanceGuardResult.checks)) {
    Assert-True ([bool]$check.passed) "Kubernetes data-plane acceptance guard check failed: $($check.name)"
}

$windowsClientCommissioningGuardResult = Read-JsonFile -Path $WindowsClientCommissioningGuardEvidenceFile
Assert-True ([string]$windowsClientCommissioningGuardResult.kind -eq 'secure-transmission.windows-client-commissioning-guard-result.v1') 'Windows client commissioning guard evidence has an unexpected kind.'
Assert-True ([string]$windowsClientCommissioningGuardResult.result -eq 'pass') 'Windows client commissioning guard evidence did not pass.'
Assert-True ([int]$windowsClientCommissioningGuardResult.contract_summary.self_checks -ge 7) 'Windows client commissioning guard did not retain all target-host self-checks.'
Assert-True ([int]$windowsClientCommissioningGuardResult.contract_summary.required_self_checks -eq 7) 'Windows client commissioning guard required self-check count changed.'
Assert-True ([int]$windowsClientCommissioningGuardResult.contract_summary.wfp_evidence_requirements -ge 9) 'Windows client commissioning guard did not retain enough WFP evidence requirements.'
Assert-True ([int]$windowsClientCommissioningGuardResult.contract_summary.certificate_identity_requirements -ge 7) 'Windows client commissioning guard did not retain enough certificate/identity evidence requirements.'
Assert-True ([int]$windowsClientCommissioningGuardResult.contract_summary.tunnel_evidence_requirements -ge 6) 'Windows client commissioning guard did not retain enough tunnel evidence requirements.'
Assert-True ([int]$windowsClientCommissioningGuardResult.contract_summary.installer_evidence_requirements -ge 7) 'Windows client commissioning guard did not retain enough installer evidence requirements.'
Assert-True (@($windowsClientCommissioningGuardResult.checks).Count -ge 51) 'Windows client commissioning guard evidence did not retain enough checks.'
foreach ($check in @($windowsClientCommissioningGuardResult.checks)) {
    Assert-True ([bool]$check.passed) "Windows client commissioning guard check failed: $($check.name)"
}
$windowsClientExactContractChecks = @(
    'checked file keys exactly match the Windows client commissioning source contract',
    'contract top-level keys exactly match the Windows client commissioning contract',
    'self-check names exactly match the required Windows client self-check set',
    'WFP evidence keys exactly match the Windows no-bypass evidence contract',
    'certificate and identity evidence keys exactly match the no-PFX TPM identity contract',
    'tunnel evidence keys exactly match the IKEv2/IPsec and protected-DNS contract',
    'installer evidence keys exactly match the signed fail-closed package contract'
)
foreach ($requiredCheckName in $windowsClientExactContractChecks) {
    $matchedCheck = @($windowsClientCommissioningGuardResult.checks | Where-Object { [string]$_.name -eq $requiredCheckName })
    Assert-True ($matchedCheck.Count -eq 1) "Windows client commissioning guard evidence did not retain exact contract check: $requiredCheckName"
    Assert-True ([bool]$matchedCheck[0].passed) "Windows client commissioning guard exact contract check did not pass: $requiredCheckName"
}

$windowsClientDotnetAcceptanceResult = Read-JsonFile -Path $WindowsClientDotnetAcceptanceEvidenceFile
Assert-True ([string]$windowsClientDotnetAcceptanceResult.kind -eq 'secure-transmission.windows-client-dotnet-acceptance-result.v1') 'Windows client dotnet acceptance evidence has an unexpected kind.'
Assert-True ([string]$windowsClientDotnetAcceptanceResult.result -eq 'pass') 'Windows client dotnet acceptance evidence did not pass.'
Assert-True ([string]$windowsClientDotnetAcceptanceResult.dotnet.sdk_version -eq '10.0.302') 'Windows client dotnet acceptance did not retain the pinned SDK version.'
Assert-True ([int]$windowsClientDotnetAcceptanceResult.test_summary.total -ge 204) 'Windows client dotnet acceptance retained too few tests.'
Assert-True ([int]$windowsClientDotnetAcceptanceResult.test_summary.passed -eq [int]$windowsClientDotnetAcceptanceResult.test_summary.total) 'Windows client dotnet acceptance did not pass all retained tests.'
Assert-True ([int]$windowsClientDotnetAcceptanceResult.test_summary.failed -eq 0) 'Windows client dotnet acceptance retained failed tests.'
Assert-True (Test-Path -LiteralPath ([string]$windowsClientDotnetAcceptanceResult.retained_trx.path) -PathType Leaf) 'Windows client dotnet acceptance retained TRX is missing.'
Assert-True (@($windowsClientDotnetAcceptanceResult.command_logs).Count -ge 6) 'Windows client dotnet acceptance did not retain all command logs.'
Assert-True (@($windowsClientDotnetAcceptanceResult.checks).Count -ge 7) 'Windows client dotnet acceptance did not retain all checks.'
$windowsClientDotnetAllTestsPolicyCheck = @($windowsClientDotnetAcceptanceResult.checks | Where-Object {
        [string]$_.name -eq 'Release test TRX retained and all tests pass'
    })
Assert-True ($windowsClientDotnetAllTestsPolicyCheck.Count -eq 1) 'Windows client dotnet acceptance did not retain the all-tests-pass TRX policy check.'
Assert-True ([bool]$windowsClientDotnetAllTestsPolicyCheck[0].passed) 'Windows client dotnet acceptance all-tests-pass TRX policy check did not pass.'
foreach ($command in @($windowsClientDotnetAcceptanceResult.command_logs)) {
    Assert-True ([int]$command.exit_code -eq 0) "Windows client dotnet command failed: $($command.name)"
    Assert-True (Test-Path -LiteralPath ([string]$command.log) -PathType Leaf) "Windows client dotnet command log is missing: $($command.name)"
    Assert-True ((Get-FileHash -Algorithm SHA256 -LiteralPath ([string]$command.log)).Hash.ToLowerInvariant() -eq [string]$command.log_sha256) "Windows client dotnet command log hash mismatch: $($command.name)"
}
foreach ($check in @($windowsClientDotnetAcceptanceResult.checks)) {
    Assert-True ([bool]$check.passed) "Windows client dotnet acceptance check failed: $($check.name)"
}

$windowsClientReleaseAcceptanceGuardResult = Read-JsonFile -Path $WindowsClientReleaseAcceptanceGuardEvidenceFile
Assert-True ([string]$windowsClientReleaseAcceptanceGuardResult.kind -eq 'secure-transmission.windows-client-release-acceptance-guard-result.v1') 'Windows client release acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$windowsClientReleaseAcceptanceGuardResult.result -eq 'pass') 'Windows client release acceptance guard evidence did not pass.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuardResult.contract_summary.package_acceptance_requirements -ge 10) 'Windows client release acceptance guard did not retain enough package evidence requirements.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuardResult.contract_summary.identity_certificate_acceptance_requirements -ge 8) 'Windows client release acceptance guard did not retain enough identity/certificate evidence requirements.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuardResult.contract_summary.network_bypass_acceptance_requirements -ge 8) 'Windows client release acceptance guard did not retain enough network bypass evidence requirements.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuardResult.contract_summary.tunnel_acceptance_requirements -ge 8) 'Windows client release acceptance guard did not retain enough tunnel evidence requirements.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuardResult.contract_summary.retained_evidence_artifacts -ge 12) 'Windows client release acceptance guard did not retain enough evidence artifact names.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuardResult.contract_summary.unique_retained_evidence_artifacts -eq [int]$windowsClientReleaseAcceptanceGuardResult.contract_summary.retained_evidence_artifacts) 'Windows client release acceptance guard retained evidence artifact names are not unique.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuardResult.contract_summary.forbidden_secret_bundle_retained_artifacts -eq 0) 'Windows client release acceptance guard retained evidence artifact names imply secret bundles.'
Assert-True (@($windowsClientReleaseAcceptanceGuardResult.checks).Count -ge 24) 'Windows client release acceptance guard evidence did not retain enough checks.'
$windowsClientReleaseBoundaryChecks = @(
    'contract has expected kind',
    'completed site contract contains no CHANGE_ME sentinels when required',
    'target baseline requires TPM, Microsoft Platform Crypto Provider, BFE boot coverage, LocalSystem service, and signed drivers',
    'package acceptance requires signed install/update/rollback/repair/uninstall and SBOM evidence',
    'package acceptance keys exactly match the Windows client release contract',
    'identity acceptance forbids PFX/password prompts and requires TPM/RA, lifecycle, CRL/OCSP, OIDC/MFA, and broker bridge evidence',
    'identity/certificate acceptance keys exactly match the Windows client release contract',
    'network bypass acceptance requires WFP pre-readiness, early boot, ACL, leak, churn, local-admin, protected DNS, and disconnect evidence',
    'network bypass acceptance keys exactly match the Windows client release contract',
    'tunnel acceptance requires reviewed IKEv2/IPsec, exact gateway binding, failover assertion, packet path, XFRM/rekey/reconnect/revocation evidence',
    'tunnel acceptance keys exactly match the Windows client release contract',
    'retained evidence names signed package, WFP, TPM, certificate, IdP, tunnel, reconnect, and release approval reports',
    'retained Windows release evidence artifact names are unique',
    'retained Windows release evidence artifact names do not imply PFX, PKCS#12, private keys, client bundles, passwords, secrets, raw keys, or seeds',
    'client README states MSI signing and install remain blocked',
    'client README states no PFX importer or bundle password exists',
    'strongSwan architecture keeps IKEv2/IPsec and TPM-backed device key boundaries explicit',
    'PQC architecture requires TPM/device proof, protected DNS, WFP no-bypass, strongSwan gateway binding, and revocation',
    'strongSwan architecture keeps Windows client production architecture in scope',
    'status page records no Windows MSI is approved for deployment',
    'status page keeps Windows client production boundaries explicit',
    'installer manifest source enforces signed update, rollback fail-closed, and signed elevated uninstall evidence'
)
foreach ($requiredCheckName in $windowsClientReleaseBoundaryChecks) {
    Assert-True (@($windowsClientReleaseAcceptanceGuardResult.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "Windows client release acceptance guard evidence missing boundary check: $requiredCheckName"
}
foreach ($check in @($windowsClientReleaseAcceptanceGuardResult.checks)) {
    Assert-True ([bool]$check.passed) "Windows client release acceptance guard check failed: $($check.name)"
}

$windowsClientInstallerEnrollmentAcceptanceGuardResult = Read-JsonFile -Path $WindowsClientInstallerEnrollmentAcceptanceGuardEvidenceFile
Assert-True ([string]$windowsClientInstallerEnrollmentAcceptanceGuardResult.kind -eq 'secure-transmission.windows-client-installer-enrollment-acceptance-guard-result.v1') 'Windows client installer/enrollment acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$windowsClientInstallerEnrollmentAcceptanceGuardResult.result -eq 'pass') 'Windows client installer/enrollment acceptance guard evidence did not pass.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuardResult.contract_summary.installer_trust_anchor_requirements -ge 8) 'Windows client installer/enrollment acceptance guard did not retain enough installer trust-anchor requirements.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuardResult.contract_summary.tpm_enrollment_requirements -ge 8) 'Windows client installer/enrollment acceptance guard did not retain enough TPM enrollment requirements.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuardResult.contract_summary.certificate_lifecycle_requirements -ge 8) 'Windows client installer/enrollment acceptance guard did not retain enough certificate lifecycle requirements.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuardResult.contract_summary.package_lifecycle_requirements -ge 8) 'Windows client installer/enrollment acceptance guard did not retain enough package lifecycle requirements.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuardResult.contract_summary.target_matrix_requirements -ge 6) 'Windows client installer/enrollment acceptance guard did not retain enough target matrix requirements.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuardResult.contract_summary.retained_evidence_artifacts -ge 14) 'Windows client installer/enrollment acceptance guard did not retain enough evidence artifact names.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuardResult.contract_summary.unique_retained_evidence_artifacts -eq [int]$windowsClientInstallerEnrollmentAcceptanceGuardResult.contract_summary.retained_evidence_artifacts) 'Windows client installer/enrollment acceptance guard retained evidence artifact names are not unique.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuardResult.contract_summary.forbidden_secret_bundle_retained_artifacts -eq 0) 'Windows client installer/enrollment acceptance guard retained evidence artifact names imply secret bundles.'
Assert-True (@($windowsClientInstallerEnrollmentAcceptanceGuardResult.checks).Count -ge 32) 'Windows client installer/enrollment acceptance guard evidence did not retain enough checks.'
$windowsClientInstallerEnrollmentBoundaryChecks = @(
    'installer trust-anchor requirements forbid PFX/password bundles and require prompt-free public trust anchors, ACL evidence, manifest validation, and audit',
    'TPM enrollment requirements retain Microsoft Platform Crypto Provider, non-exportable LocalMachine key, public CSR, RA attestation, cleanup, exact selector, and no prompt evidence',
    'certificate lifecycle requirements retain pinned endpoints, returned-chain validation, client-auth profile, mTLS renewal, 204 revocation, broker denial, CRL/OCSP, and SIEM evidence',
    'package lifecycle requirements retain signatures, publisher allow-list, SBOM/vulnerability, install/update/repair/rollback/uninstall, credential removal, and post-uninstall denial',
    'retained Windows installer/enrollment evidence artifact names do not imply PFX, PKCS#12, private keys, client bundles, passwords, secrets, raw keys, or seeds',
    'Windows release contract already forbids PFX/password prompts and requires TPM/RA, lifecycle, signed package, rollback, and uninstall evidence',
    'Windows bypass contract already requires no-PFX enrollment, TPM key proof, certificate revocation, signed installer operations, and customer acceptance',
    'production dossier requires installer/enrollment static guard, live signed installer and TPM/WFP reports, and retained installer/enrollment evidence bundle',
    'core enrollment API permits only non-exportable TPM-backed public CSR/attestation enrollment and cleans temporary keys on failed enrollment',
    'installer manifest source enforces signature, protected ACL, rollback fail-closed, signed elevated uninstall, and no partial-failure success',
    'certificate lifecycle client sends only public CSR/attestation material and accepts revocation only as HTTP 204',
    'TPM key store uses non-exportable Microsoft Platform Crypto Provider LocalMachine key material',
    'TPM key store validates issued LocalMachine leaf certificate profile before install',
    'broker certificate selector binds LocalMachine certificate, exact thumbprint, CNG key, and non-exportable key policy',
    'Windows client UI tells users passwords and authenticator codes stay in the system browser and no certificate bundle password is requested',
    'client README documents no PFX/password, installer trust anchors, TPM enrollment lifecycle, signed package lifecycle, and target evidence blockers',
    'end-to-end guide documents no bundle password, no production PFX, TPM/RA attestation, trust-anchor delivery, and signed installer evidence',
    'status page records installer/enrollment proof and release blocker boundary',
    'local proof pack runs and summarizes Windows installer/enrollment acceptance before production dossier',
    'manifest writer and verifier retain Windows installer/enrollment acceptance artifact hashes'
)
foreach ($requiredCheckName in $windowsClientInstallerEnrollmentBoundaryChecks) {
    Assert-True (@($windowsClientInstallerEnrollmentAcceptanceGuardResult.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "Windows client installer/enrollment acceptance guard evidence missing boundary check: $requiredCheckName"
}
foreach ($check in @($windowsClientInstallerEnrollmentAcceptanceGuardResult.checks)) {
    Assert-True ([bool]$check.passed) "Windows client installer/enrollment acceptance guard check failed: $($check.name)"
}

$windowsClientAppGuardDnsAcceptanceGuardResult = Read-JsonFile -Path $WindowsClientAppGuardDnsAcceptanceGuardEvidenceFile
Assert-True ([string]$windowsClientAppGuardDnsAcceptanceGuardResult.kind -eq 'secure-transmission.windows-client-app-guard-dns-acceptance-guard-result.v1') 'Windows client application guard/protected-DNS acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$windowsClientAppGuardDnsAcceptanceGuardResult.result -eq 'pass') 'Windows client application guard/protected-DNS acceptance guard evidence did not pass.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuardResult.contract_summary.final_executable_inventory_requirements -ge 8) 'Windows client application guard/protected-DNS acceptance guard did not retain enough final executable inventory requirements.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuardResult.contract_summary.wfp_ale_application_guard_requirements -ge 8) 'Windows client application guard/protected-DNS acceptance guard did not retain enough WFP ALE application guard requirements.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuardResult.contract_summary.user_scope_session_requirements -ge 8) 'Windows client application guard/protected-DNS acceptance guard did not retain enough user-scope/session requirements.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuardResult.contract_summary.protected_dns_transition_requirements -ge 8) 'Windows client application guard/protected-DNS acceptance guard did not retain enough protected-DNS transition requirements.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuardResult.contract_summary.dns_abuse_negative_matrix_requirements -ge 8) 'Windows client application guard/protected-DNS acceptance guard did not retain enough DNS abuse negative-matrix requirements.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuardResult.contract_summary.retained_evidence_artifacts -ge 16) 'Windows client application guard/protected-DNS acceptance guard did not retain enough evidence artifact names.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuardResult.contract_summary.unique_retained_evidence_artifacts -eq [int]$windowsClientAppGuardDnsAcceptanceGuardResult.contract_summary.retained_evidence_artifacts) 'Windows client application guard/protected-DNS acceptance guard retained evidence artifact names are not unique.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuardResult.contract_summary.forbidden_secret_bundle_retained_artifacts -eq 0) 'Windows client application guard/protected-DNS acceptance guard retained evidence artifact names imply secret bundles.'
Assert-True (@($windowsClientAppGuardDnsAcceptanceGuardResult.checks).Count -ge 27) 'Windows client application guard/protected-DNS acceptance guard evidence did not retain enough checks.'
$windowsClientAppGuardDnsBoundaryChecks = @(
    'final executable inventory requires signed installer-maintained inventory, roles, SHA-256, Authenticode publisher approval, runtime recheck, fail-closed inventory change, manifest parity, and WFP parity evidence',
    'WFP ALE application guard requires ALE_AUTH_CONNECT v4/v6, exact native application IDs, fingerprints, endpoint-bound permits, all-process block, shape readback, DACL repair/readback, and rollback rejection',
    'user scope requires any-authenticated and selected-identity modes, unauthorized-user denial, WTS multi-session isolation, SID/session/logon-LUID OIDC binding, protected IPC, epoch advancement, and audit correlation',
    'protected DNS transition requires exact signed bootstrap resolvers, only port 53, tunnel/gateway proof before protected DNS, bootstrap permit removal, signed protected resolver IPs, commissioned interface alias, rollback, and fail-closed disable behavior',
    'DNS abuse negative matrix covers spoofing, resolver exfiltration, DoH/DoT/DoQ/QUIC, resolver failover, IPv4/IPv6 DNS leaks, route/adapter tamper, executable swap, and local-admin bypass attempts',
    'retained Windows app-guard/DNS evidence artifact names do not imply PFX, PKCS#12, private keys, client bundles, passwords, secrets, raw keys, or seeds',
    'target/release/installer/bypass contracts already require executable inventory, WFP parity, protected DNS, user scope, signed installer, and DNS bypass evidence',
    'WFP compiler source enforces literal endpoint IPs, exact bootstrap DNS, one network role per executable path, active DNS phase switch, encrypted DNS/QUIC blocks, and no unconditional permits',
    'native WFP source resolves and fingerprints exact application IDs on ALE_AUTH_CONNECT v4/v6 and rejects rollback',
    'native WFP source creates protected DACLs, repairs managed ACLs, and reads back provider/sublayer/filter security descriptors',
    'runtime source applies WFP before readiness, requires healthy endpoint matching WFP policy, uses commissioned protected DNS, validates DNS interface/server inputs, and leaves WFP active on cleanup failure',
    'installer manifest and program source bind final inventory to commissioned executable inventory and runtime digest/publisher checks',
    'client README and end-to-end guide keep app guard, protected DNS, spoofing/exfiltration, final inventory, and user-scope evidence as production blockers',
    'status page records ALE exact-executable and protected-DNS spoofing/exfiltration stop condition',
    'production dossier requires app-guard/DNS static guard, live signed report, and retained evidence bundle',
    'local proof pack runs and summarizes Windows app-guard/DNS acceptance before production dossier',
    'manifest writer and verifier retain Windows app-guard/DNS acceptance artifact hashes'
)
foreach ($requiredCheckName in $windowsClientAppGuardDnsBoundaryChecks) {
    Assert-True (@($windowsClientAppGuardDnsAcceptanceGuardResult.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "Windows client application guard/protected-DNS acceptance guard evidence missing boundary check: $requiredCheckName"
}
foreach ($check in @($windowsClientAppGuardDnsAcceptanceGuardResult.checks)) {
    Assert-True ([bool]$check.passed) "Windows client application guard/protected-DNS acceptance guard check failed: $($check.name)"
}

$windowsClientBypassAcceptanceGuardResult = Read-JsonFile -Path $WindowsClientBypassAcceptanceGuardEvidenceFile
Assert-True ([string]$windowsClientBypassAcceptanceGuardResult.kind -eq 'secure-transmission.windows-client-bypass-acceptance-guard-result.v1') 'Windows client bypass acceptance guard evidence has an unexpected kind.'
Assert-True ([string]$windowsClientBypassAcceptanceGuardResult.result -eq 'pass') 'Windows client bypass acceptance guard evidence did not pass.'
Assert-True ([int]$windowsClientBypassAcceptanceGuardResult.contract_summary.target_matrix_requirements -ge 6) 'Windows client bypass acceptance guard did not retain enough target matrix requirements.'
Assert-True ([int]$windowsClientBypassAcceptanceGuardResult.contract_summary.wfp_network_bypass_requirements -ge 12) 'Windows client bypass acceptance guard did not retain enough WFP/network bypass requirements.'
Assert-True ([int]$windowsClientBypassAcceptanceGuardResult.contract_summary.identity_certificate_tunnel_requirements -ge 6) 'Windows client bypass acceptance guard did not retain enough identity/certificate/tunnel requirements.'
Assert-True ([int]$windowsClientBypassAcceptanceGuardResult.contract_summary.installer_operations_requirements -ge 6) 'Windows client bypass acceptance guard did not retain enough installer/operations requirements.'
Assert-True ([int]$windowsClientBypassAcceptanceGuardResult.contract_summary.retained_evidence_artifacts -ge 18) 'Windows client bypass acceptance guard did not retain enough evidence artifact names.'
Assert-True ([int]$windowsClientBypassAcceptanceGuardResult.contract_summary.unique_retained_evidence_artifacts -eq [int]$windowsClientBypassAcceptanceGuardResult.contract_summary.retained_evidence_artifacts) 'Windows client bypass acceptance guard retained evidence artifact names are not unique.'
Assert-True ([int]$windowsClientBypassAcceptanceGuardResult.contract_summary.forbidden_secret_bundle_retained_artifacts -eq 0) 'Windows client bypass acceptance guard retained evidence artifact names imply secret bundles.'
Assert-True (@($windowsClientBypassAcceptanceGuardResult.checks).Count -ge 22) 'Windows client bypass acceptance guard evidence did not retain enough checks.'
$windowsClientBypassBoundaryChecks = @(
    'target matrix requires Windows builds, hardware models, TPM/Secure Boot, user profiles, WTS, and adapter profiles',
    'target matrix keys exactly match the Windows client bypass contract',
    'WFP and network bypass matrix covers early boot, IPv4, IPv6, route, adapter, DNS transition, encrypted DNS/QUIC, sleep, process kill, local admin, hostile driver, and failover',
    'WFP and network bypass keys exactly match the Windows client bypass contract',
    'identity, certificate, and tunnel matrix forbids PFX/password enrollment and requires TPM, MFA, IKEv2/IPsec binding, revocation, and protected DNS evidence',
    'identity, certificate, and tunnel keys exactly match the Windows client bypass contract',
    'installer and operations matrix requires signed package, executable inventory/WFP parity, rollback/uninstall, SIEM/WORM, health containment, and signed customer acceptance',
    'installer and operations keys exactly match the Windows client bypass contract',
    'retained evidence names every target hardware, bypass, identity, tunnel, installer, audit, and signed acceptance artifact',
    'retained evidence keys exactly match the Windows client bypass contract',
    'retained Windows bypass evidence artifact names are unique',
    'retained Windows bypass evidence artifact names do not imply PFX, PKCS#12, private keys, client bundles, passwords, secrets, raw keys, or seeds',
    'release contract already keeps broad WFP, protected DNS, local-admin, IKEv2/IPsec, and no-PFX acceptance requirements',
    'strongSwan architecture keeps no-bypass, WFP, IPsec gateway binding, TPM, and target packet path explicit',
    'PQC architecture keeps no-PFX, protected DNS, Windows Filtering Platform, strongSwan gateway binding, and revocation explicit',
    'end-to-end guide names target hardware stop conditions and Windows bypass evidence',
    'status page keeps Windows target hardware bypass evidence as a production blocker',
    'production dossier requires Windows bypass static guard, live hardware/bypass report, and retained evidence bundle',
    'local proof pack runs and summarizes Windows client bypass acceptance before production dossier',
    'manifest writer and verifier retain Windows client bypass acceptance artifact hashes'
)
foreach ($requiredCheckName in $windowsClientBypassBoundaryChecks) {
    Assert-True (@($windowsClientBypassAcceptanceGuardResult.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "Windows client bypass acceptance guard evidence missing boundary check: $requiredCheckName"
}
foreach ($check in @($windowsClientBypassAcceptanceGuardResult.checks)) {
    Assert-True ([bool]$check.passed) "Windows client bypass acceptance guard check failed: $($check.name)"
}

$windowsClientProductionPromotionGuardResult = Read-JsonFile -Path $WindowsClientProductionPromotionGuardEvidenceFile
Assert-True ([string]$windowsClientProductionPromotionGuardResult.kind -eq 'secure-transmission.windows-client-production-promotion-guard-result.v1') 'Windows client production promotion guard evidence has an unexpected kind.'
Assert-True ([string]$windowsClientProductionPromotionGuardResult.result -eq 'pass') 'Windows client production promotion guard evidence did not pass.'
Assert-True ([int]$windowsClientProductionPromotionGuardResult.contract_summary.identity_enrollment_requirements -ge 8) 'Windows client production promotion guard did not retain enough identity/enrollment requirements.'
Assert-True ([int]$windowsClientProductionPromotionGuardResult.contract_summary.tunnel_ipsec_requirements -ge 8) 'Windows client production promotion guard did not retain enough tunnel/IPsec requirements.'
Assert-True ([int]$windowsClientProductionPromotionGuardResult.contract_summary.wfp_dns_no_bypass_requirements -ge 9) 'Windows client production promotion guard did not retain enough WFP/DNS/no-bypass requirements.'
Assert-True ([int]$windowsClientProductionPromotionGuardResult.contract_summary.package_lifecycle_requirements -ge 8) 'Windows client production promotion guard did not retain enough package lifecycle requirements.'
Assert-True ([int]$windowsClientProductionPromotionGuardResult.contract_summary.operator_acceptance_requirements -ge 6) 'Windows client production promotion guard did not retain enough operator acceptance requirements.'
Assert-True ([int]$windowsClientProductionPromotionGuardResult.contract_summary.retained_evidence_artifacts -ge 12) 'Windows client production promotion guard did not retain enough evidence artifact names.'
Assert-True ([int]$windowsClientProductionPromotionGuardResult.contract_summary.unique_retained_evidence_artifacts -eq [int]$windowsClientProductionPromotionGuardResult.contract_summary.retained_evidence_artifacts) 'Windows client production promotion guard retained evidence artifact names are not unique.'
Assert-True ([int]$windowsClientProductionPromotionGuardResult.contract_summary.forbidden_secret_bundle_retained_artifacts -eq 0) 'Windows client production promotion guard retained evidence artifact names imply secret bundles.'
Assert-True ([int]$windowsClientProductionPromotionGuardResult.contract_summary.forbidden_certificate_import_api_hits -eq 0) 'Windows client production promotion guard found forbidden PFX/PKCS#12 certificate import APIs.'
Assert-True (@($windowsClientProductionPromotionGuardResult.checks).Count -ge 36) 'Windows client production promotion guard evidence did not retain enough checks.'
foreach ($requiredCheckName in @(
    'tunnel coordinator verifies the applied fail-closed WFP inventory before tunnel startup and refuses inactive or wrong-generation protection health',
    'tunnel coordinator tests assert inactive WFP health stops before tunnel startup and successful startup orders apply, inspect, tunnel, then DNS'
)) {
    Assert-True (@($windowsClientProductionPromotionGuardResult.checks | Where-Object { [string]$_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "Windows client production promotion guard evidence did not retain required tunnel-coordinator check: $requiredCheckName"
}
foreach ($check in @($windowsClientProductionPromotionGuardResult.checks)) {
    Assert-True ([bool]$check.passed) "Windows client production promotion guard check failed: $($check.name)"
}

$productionAcceptanceDossierGuardResult = Read-JsonFile -Path $ProductionAcceptanceDossierGuardEvidenceFile
Assert-True ([string]$productionAcceptanceDossierGuardResult.kind -eq 'secure-transmission.production-acceptance-dossier-guard-result.v1') 'Production acceptance dossier guard evidence has an unexpected kind.'
Assert-True ([string]$productionAcceptanceDossierGuardResult.result -eq 'pass') 'Production acceptance dossier guard evidence did not pass.'
Assert-True ([int]$productionAcceptanceDossierGuardResult.contract_summary.owner_approvals -ge 8) 'Production acceptance dossier guard did not retain enough owner approvals.'
Assert-True ([int]$productionAcceptanceDossierGuardResult.contract_summary.static_guard_evidence_requirements -ge 26) 'Production acceptance dossier guard did not retain enough static guard evidence requirements.'
Assert-True ([int]$productionAcceptanceDossierGuardResult.contract_summary.live_acceptance_evidence_requirements -ge 24) 'Production acceptance dossier guard did not retain enough live acceptance evidence requirements.'
Assert-True ([int]$productionAcceptanceDossierGuardResult.contract_summary.production_invariants -ge 13) 'Production acceptance dossier guard did not retain enough production invariants.'
Assert-True ([int]$productionAcceptanceDossierGuardResult.contract_summary.production_stop_conditions -eq 10) 'Production acceptance dossier guard did not retain all ten production stop conditions.'
Assert-True ([int]$productionAcceptanceDossierGuardResult.contract_summary.unmapped_production_stop_conditions -eq 0) 'Production acceptance dossier guard retained unmapped production stop conditions.'
Assert-True ([int]$productionAcceptanceDossierGuardResult.contract_summary.duplicate_production_stop_condition_numbers -eq 0) 'Production acceptance dossier guard retained duplicate production stop-condition numbers.'
Assert-True ([int]$productionAcceptanceDossierGuardResult.contract_summary.stop_condition_live_evidence_links -ge 36) 'Production acceptance dossier guard retained too few stop-condition live evidence links.'
Assert-True ([int]$productionAcceptanceDossierGuardResult.contract_summary.stop_condition_static_guard_links -ge 31) 'Production acceptance dossier guard retained too few stop-condition static guard links.'
Assert-True ([int]$productionAcceptanceDossierGuardResult.contract_summary.stop_condition_invariant_links -ge 19) 'Production acceptance dossier guard retained too few stop-condition invariant links.'
Assert-True ([int]$productionAcceptanceDossierGuardResult.contract_summary.stop_condition_retained_artifact_links -ge 26) 'Production acceptance dossier guard retained too few stop-condition retained artifact links.'
Assert-True ([int]$productionAcceptanceDossierGuardResult.contract_summary.product_requirements -eq 8) 'Production acceptance dossier guard did not retain the eight product-requirement traceability rows.'
Assert-True ([int]$productionAcceptanceDossierGuardResult.contract_summary.product_requirement_stop_condition_links -ge 30) 'Production acceptance dossier guard retained too few product-requirement stop-condition links.'
Assert-True ([int]$productionAcceptanceDossierGuardResult.contract_summary.product_requirement_static_guard_links -ge 40) 'Production acceptance dossier guard retained too few product-requirement static guard links.'
Assert-True ([int]$productionAcceptanceDossierGuardResult.contract_summary.product_requirement_live_evidence_links -ge 33) 'Production acceptance dossier guard retained too few product-requirement live evidence links.'
Assert-True ([int]$productionAcceptanceDossierGuardResult.contract_summary.product_requirement_invariant_links -ge 21) 'Production acceptance dossier guard retained too few product-requirement invariant links.'
Assert-True ([int]$productionAcceptanceDossierGuardResult.contract_summary.product_requirement_retained_artifact_links -ge 27) 'Production acceptance dossier guard retained too few product-requirement retained artifact links.'
Assert-True ([int]$productionAcceptanceDossierGuardResult.contract_summary.retained_dossier_artifacts -ge 52) 'Production acceptance dossier guard did not retain enough dossier artifact names.'
Assert-True ([int]$productionAcceptanceDossierGuardResult.contract_summary.unique_retained_dossier_artifacts -eq [int]$productionAcceptanceDossierGuardResult.contract_summary.retained_dossier_artifacts) 'Production acceptance dossier guard retained dossier artifact names are not unique.'
Assert-True ([int]$productionAcceptanceDossierGuardResult.contract_summary.forbidden_secret_bundle_retained_dossier_artifacts -eq 0) 'Production acceptance dossier guard retained dossier artifact names imply secret bundles.'
Assert-True (@($productionAcceptanceDossierGuardResult.product_requirement_traceability).Count -eq 8) 'Production acceptance dossier guard evidence did not retain the eight product-requirement traceability rows.'
Assert-True (@($productionAcceptanceDossierGuardResult.checks).Count -ge 60) 'Production acceptance dossier guard evidence did not retain the 60-check static, stop-condition, product-requirement, live-readiness, suite-proof, signer-policy, and shared-map source lock.'
Assert-True (@($productionAcceptanceDossierGuardResult.checks | Where-Object { [string]$_.name -eq 'production stop-condition coverage maps exactly the ten status blockers with no duplicate or unmapped blocker numbers' }).Count -eq 1) 'Production acceptance dossier guard evidence did not retain the stop-condition coverage source lock.'
Assert-True (@($productionAcceptanceDossierGuardResult.checks | Where-Object { [string]$_.name -eq 'product requirement traceability maps admin/device/user/application control, no-direct-access, no-PFX enrollment, MFA, encrypted tunnel rotation, 300-user HA, on-prem HA, and offline custody promises' }).Count -eq 1) 'Production acceptance dossier guard evidence did not retain the product-requirement traceability source lock.'
Assert-True (@($productionAcceptanceDossierGuardResult.checks | Where-Object { [string]$_.name -eq 'product requirement traceability references only known stop conditions, static guards, live evidence, approvals, invariants, and retained artifacts' }).Count -eq 1) 'Production acceptance dossier guard evidence did not retain the product-requirement reference source lock.'
Assert-True (@($productionAcceptanceDossierGuardResult.checks | Where-Object { [string]$_.name -match 'separated from static/demo/proof-pack/test evidence' }).Count -eq 1) 'Production acceptance dossier guard evidence did not retain the live/static evidence separation source lock.'
Assert-True (@($productionAcceptanceDossierGuardResult.checks | Where-Object { [string]$_.name -match 'signer policy verifier proves' -and [string]$_.name -match 'no static/demo/proof-pack/test live artifacts' }).Count -eq 1) 'Production acceptance dossier guard evidence did not retain signer-policy live/static evidence separation source lock.'
Assert-True (@($productionAcceptanceDossierGuardResult.checks | Where-Object { [string]$_.name -match 'signature report set writer' -and [string]$_.name -match 'verifier-path, or verifier-argument material before writing reports' }).Count -eq 1) 'Production acceptance dossier guard evidence did not retain signature-report batch verifier-input preflight source lock.'
Assert-True (@($productionAcceptanceDossierGuardResult.checks | Where-Object { [string]$_.name -match 'unique live IDs/artifact/report/signature paths' -and [string]$_.name -match 'no static/demo/proof-pack/test live/report/signature/verifier material' }).Count -eq 1) 'Production acceptance dossier guard evidence did not retain signature-report unique-path and retained verifier-input separation source lock.'
Assert-True ($null -ne $productionAcceptanceDossierGuardResult.checked_files.PSObject.Properties['staticGuardEvidenceVerifier']) 'Production acceptance dossier guard evidence did not retain the staticGuardEvidenceVerifier checked file.'
Assert-True ([string]$productionAcceptanceDossierGuardResult.checked_files.staticGuardEvidenceVerifier -match 'verify-production-dossier-static-guard-evidence\.ps1$') 'Production acceptance dossier guard evidence retained the wrong staticGuardEvidenceVerifier checked file.'
foreach ($check in @($productionAcceptanceDossierGuardResult.checks)) {
    Assert-True ([bool]$check.passed) "Production acceptance dossier guard check failed: $($check.name)"
}

$productionPromotionPreflightGuardResult = Read-JsonFile -Path $ProductionPromotionPreflightGuardEvidenceFile
Assert-True ([string]$productionPromotionPreflightGuardResult.kind -eq 'secure-transmission.production-promotion-preflight-guard-result.v1') 'Production promotion preflight guard evidence has an unexpected kind.'
Assert-True ([string]$productionPromotionPreflightGuardResult.result -eq 'pass') 'Production promotion preflight guard evidence did not pass.'
Assert-True ([int]$productionPromotionPreflightGuardResult.contract_summary.source_requirements -ge 21) 'Production promotion preflight guard did not retain enough source requirements.'
Assert-True ([int]$productionPromotionPreflightGuardResult.contract_summary.synthetic_binding_checks -ge 28) 'Production promotion preflight guard did not retain enough synthetic binding checks.'
Assert-True ([int]$productionPromotionPreflightGuardResult.contract_summary.synthetic_negative_cases -ge 10) 'Production promotion preflight guard did not retain enough synthetic negative cases.'
Assert-True (@($productionPromotionPreflightGuardResult.checks).Count -ge 31) 'Production promotion preflight guard evidence did not retain enough checks.'
$productionPromotionPreflightExactContractChecks = @(
    'checked source-file keys exactly match the production-promotion preflight source contract',
    'emitted checked_files keys exactly match the production-promotion preflight evidence contract',
    'contract summary keys exactly match the production-promotion preflight evidence contract'
)
foreach ($requiredCheckName in $productionPromotionPreflightExactContractChecks) {
    Assert-True (@($productionPromotionPreflightGuardResult.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "Production promotion preflight guard evidence missing exact contract check: $requiredCheckName"
}
foreach ($check in @($productionPromotionPreflightGuardResult.checks)) {
    Assert-True ([bool]$check.passed) "Production promotion preflight guard check failed: $($check.name)"
}

$productionDossierVerificationSuiteProofResult = Read-JsonFile -Path $ProductionDossierVerificationSuiteProofEvidenceFile
Assert-True ([string]$productionDossierVerificationSuiteProofResult.kind -eq 'secure-transmission.production-dossier-verification-suite-proof.v1') 'Production dossier verification suite proof evidence has an unexpected kind.'
Assert-True ([string]$productionDossierVerificationSuiteProofResult.result -eq 'pass') 'Production dossier verification suite proof evidence did not pass.'
Assert-True ([int]$productionDossierVerificationSuiteProofResult.test_exit_code -eq 0) 'Production dossier verification suite proof test run did not exit successfully.'
Assert-True ([int]$productionDossierVerificationSuiteProofResult.check_count -ge 23) 'Production dossier verification suite proof retained too few source checks.'
Assert-True (@($productionDossierVerificationSuiteProofResult.source_checks).Count -eq [int]$productionDossierVerificationSuiteProofResult.check_count) 'Production dossier verification suite proof source check count does not match check_count.'
$requiredProductionDossierVerificationSuiteProofCheckedFiles = @(
    'productionDossierVerificationSuite',
    'productionDossierVerificationSuiteTest',
    'localProofPack',
    'localProofPackSummaryVerifier',
    'manifestWriter',
    'manifestVerifier',
    'artifactSetAssembler',
    'staticGuardEvidenceVerifier',
    'signatureReportSetWriter',
    'liveEvidenceReadinessWriter',
    'artifactCustodyVerifier',
    'signerPolicyVerifier',
    'signatureReportsVerifier'
)
foreach ($checkedFileName in $requiredProductionDossierVerificationSuiteProofCheckedFiles) {
    Assert-True ($null -ne $productionDossierVerificationSuiteProofResult.checked_files.PSObject.Properties[$checkedFileName]) "Production dossier verification suite proof did not retain the $checkedFileName checked file."
}
$hardenedVerifierSourceLockCheck = @($productionDossierVerificationSuiteProofResult.source_checks | Where-Object { [string]$_.name -eq 'suite invokes hardened exact-contract dossier verifiers and retains their source locks' })
Assert-True ($hardenedVerifierSourceLockCheck.Count -eq 1) 'Production dossier verification suite proof did not retain the hardened exact-contract verifier source-lock check.'
Assert-True ([bool]$hardenedVerifierSourceLockCheck[0].passed) 'Production dossier verification suite proof hardened exact-contract verifier source-lock check did not pass.'
$firewallSummaryVerifierSourceLockCheck = @($productionDossierVerificationSuiteProofResult.source_checks | Where-Object { [string]$_.name -eq 'suite proof binds proof-pack summary verifier to firewall reserved-state retained-policy source check' })
Assert-True ($firewallSummaryVerifierSourceLockCheck.Count -eq 1) 'Production dossier verification suite proof did not retain the firewall reserved-state summary-verifier source-lock check.'
Assert-True ([bool]$firewallSummaryVerifierSourceLockCheck[0].passed) 'Production dossier verification suite proof firewall reserved-state summary-verifier source-lock check did not pass.'
$haAdmissionCapSummaryVerifierSourceLockCheck = @($productionDossierVerificationSuiteProofResult.source_checks | Where-Object { [string]$_.name -eq 'suite proof binds proof-pack summary verifier to HA CONNECT admission-cap overcommit source check' })
Assert-True ($haAdmissionCapSummaryVerifierSourceLockCheck.Count -eq 1) 'Production dossier verification suite proof did not retain the HA CONNECT admission-cap summary-verifier source-lock check.'
Assert-True ([bool]$haAdmissionCapSummaryVerifierSourceLockCheck[0].passed) 'Production dossier verification suite proof HA CONNECT admission-cap summary-verifier source-lock check did not pass.'
foreach ($check in @($productionDossierVerificationSuiteProofResult.source_checks)) {
    Assert-True ([bool]$check.passed) "Production dossier verification suite proof source check failed: $($check.name)"
}

$productionDossierLiveEvidenceReadinessWriterPath = Join-Path $root 'scripts\assurance\write-production-dossier-live-evidence-readiness.mjs'
$productionDossierLiveEvidenceReadinessWriterSource = Get-Content -Raw -LiteralPath $productionDossierLiveEvidenceReadinessWriterPath
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'productionProductRequirementTraceability') 'Production dossier live-evidence readiness writer no longer imports product-requirement traceability.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'product_requirement_live_evidence_readiness') 'Production dossier live-evidence readiness writer no longer emits product-requirement readiness rows.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'product_requirements_ready') 'Production dossier live-evidence readiness writer no longer emits product-requirement ready counts.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'per-product-requirement live-evidence readiness') 'Production dossier live-evidence readiness writer no longer preserves its product-requirement proof boundary.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'semanticLiveEvidenceRequirements') 'Production dossier live-evidence readiness writer no longer declares semantic live-evidence requirements.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'addSemanticLiveEvidenceChecks') 'Production dossier live-evidence readiness writer no longer applies semantic live-evidence checks.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'semantic live-evidence artifact has exact expected secure-transmission kind') 'Production dossier live-evidence readiness writer no longer requires exact semantic live-evidence report kinds.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'semantic live-evidence artifact records required production booleans') 'Production dossier live-evidence readiness writer no longer records required semantic production booleans.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'semantic live-evidence artifact records required production thresholds') 'Production dossier live-evidence readiness writer no longer records required semantic production thresholds.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'requiredEvidenceArtifacts') 'Production dossier live-evidence readiness writer no longer declares required semantic evidence artifact references.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'inspectSemanticEvidenceArtifactRefs') 'Production dossier live-evidence readiness writer no longer inspects semantic evidence artifact references.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'semantic live-evidence artifact has evidenceArtifacts map') 'Production dossier live-evidence readiness writer no longer requires semantic evidence artifact maps.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'semantic live-evidence artifact has evidenceArtifactSha256 map') 'Production dossier live-evidence readiness writer no longer requires semantic evidence artifact hash maps.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'evidenceArtifacts keys exactly match required evidence artifacts') 'Production dossier live-evidence readiness writer no longer requires exact semantic evidence artifact keys.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'semantic evidence artifact \${evidenceArtifactName} has SHA-256 binding') 'Production dossier live-evidence readiness writer no longer requires SHA-256-bound semantic evidence artifact references.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'semantic live-evidence artifact retained evidence artifact paths are unique') 'Production dossier live-evidence readiness writer no longer requires unique retained semantic evidence artifact paths.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'is not the live report artifact itself') 'Production dossier live-evidence readiness writer no longer rejects self-referential semantic evidence artifacts.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'semantic live-evidence artifact retains required evidence artifacts') 'Production dossier live-evidence readiness writer no longer requires retained semantic evidence artifacts.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'signature verification report matches dossier site') 'Production dossier live-evidence readiness writer no longer binds signature verification reports to the dossier site.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'signature verification report keyId is accepted for signer') 'Production dossier live-evidence readiness writer no longer binds signature verification report key IDs to accepted signer keys.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'kubeadmHaBootstrapBoundaryChecks') 'Production dossier live-evidence readiness writer no longer declares kubeadm HA bootstrap boundary checks.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'cluster template uses external API load-balancer endpoint') 'Production dossier live-evidence readiness writer no longer source-locks kubeadm external API load-balancer evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'worker join cannot create a control plane') 'Production dossier live-evidence readiness writer no longer source-locks kubeadm worker/control-plane separation evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'cluster validator verifies gateway/firewall capacity after largest zone loss') 'Production dossier live-evidence readiness writer no longer source-locks kubeadm gateway/firewall surviving-capacity evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'gateway/firewall workers retain at least two nodes after the largest single-zone loss') 'Production dossier live-evidence readiness writer no longer source-locks kubeadm N+1 gateway/firewall topology evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'retains kubeadm HA bootstrap guard check') 'Production dossier live-evidence readiness writer no longer requires named kubeadm HA bootstrap guard checks.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'onpremDependenciesCommissioningBoundaryChecks') 'Production dossier live-evidence readiness writer no longer declares on-prem dependency boundary checks.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'PostgreSQL HA evidence covers TLS, migrations through 015, failover, restore, capacity, and RPO/RTO') 'Production dossier live-evidence readiness writer no longer source-locks PostgreSQL HA prerequisite evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'CA/revocation evidence covers offline root, issuing HA, lifecycle CA, CRL') 'Production dossier live-evidence readiness writer no longer source-locks CA/revocation prerequisite evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'IdP/MFA evidence covers production IdP, token contract, MFA freshness') 'Production dossier live-evidence readiness writer no longer source-locks IdP/MFA prerequisite evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'network no-bypass evidence covers API LB, TLS pass-through, per-gateway endpoints') 'Production dossier live-evidence readiness writer no longer source-locks on-prem network no-bypass prerequisite evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'retains on-prem dependencies commissioning guard check') 'Production dossier live-evidence readiness writer no longer requires named on-prem dependency commissioning guard checks.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'productionIdentityPkiBoundaryChecks') 'Production dossier live-evidence readiness writer no longer declares production identity/PKI boundary checks.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'identity/MFA acceptance requires production IdP') 'Production dossier live-evidence readiness writer no longer source-locks production IdP/MFA evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'device certificate acceptance requires no-PFX CSR lifecycle') 'Production dossier live-evidence readiness writer no longer source-locks no-PFX CSR lifecycle evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'RA attestation binds device id, CSR SHA-256, and public-key SPKI SHA-256') 'Production dossier live-evidence readiness writer no longer source-locks RA attestation binding evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'tunnel route requires current MFA and verified device certificate for tunnel assertions') 'Production dossier live-evidence readiness writer no longer source-locks MFA/device-bound tunnel assertion evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'retains production identity/PKI guard check') 'Production dossier live-evidence readiness writer no longer requires named production identity/PKI guard checks.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'adminControlPlaneBoundaryChecks') 'Production dossier live-evidence readiness writer no longer declares admin control-plane boundary checks.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'administrator access acceptance requires jump host, CIDR, negative tests, MFA, reauth, CSRF, and audit evidence') 'Production dossier live-evidence readiness writer no longer source-locks admin MFA/reauth/audit evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'contract records exact commissioned admin portal source CIDRs that are canonical, unique, and narrow') 'Production dossier live-evidence readiness writer no longer source-locks commissioned admin CIDR evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'contract records exact commissioned admin jump hosts and administrator devices') 'Production dossier live-evidence readiness writer no longer source-locks commissioned admin device inventory evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'server binds production OIDC administrator sessions to commissioned administrator-device IDs and rejects password-admin bypass') 'Production dossier live-evidence readiness writer no longer source-locks admin-device-bound OIDC session evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'retains admin control-plane guard check') 'Production dossier live-evidence readiness writer no longer requires named admin control-plane guard checks.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'brokerEdgeMtlsCrlBoundaryChecks') 'Production dossier live-evidence readiness writer no longer declares broker edge mTLS/CRL boundary checks.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'SNI/load-balancer acceptance requires dedicated broker SNI') 'Production dossier live-evidence readiness writer no longer source-locks broker SNI/L4 pass-through evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'NGINX mTLS acceptance requires client CA/CRL') 'Production dossier live-evidence readiness writer no longer source-locks broker mTLS CA/CRL evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'revocation rollout acceptance requires current/no/revoked/expired certificate tests') 'Production dossier live-evidence readiness writer no longer source-locks broker revocation-rollout evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'tunnel broker routes require the verified mTLS peer thumbprint for assertions and gateway operations') 'Production dossier live-evidence readiness writer no longer source-locks broker mTLS peer thumbprint evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'retains broker edge mTLS/CRL guard check') 'Production dossier live-evidence readiness writer no longer requires named broker edge mTLS/CRL guard checks.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'vpnHaTrafficBoundaryChecks') 'Production dossier live-evidence readiness writer no longer declares VPN HA traffic boundary checks.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'topology requires four gateway/firewall workers across at least three failure domains') 'Production dossier live-evidence readiness writer no longer source-locks four-gateway/failure-domain HA evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'topology requires 300 sessions before and after one gateway loss') 'Production dossier live-evidence readiness writer no longer source-locks 300-session N+1 HA evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'topology capacity math proves configured per-gateway session limits') 'Production dossier live-evidence readiness writer no longer source-locks per-gateway capacity math evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'workload profile requires rekey, reconnect storm, policy removal, and revocation under load') 'Production dossier live-evidence readiness writer no longer source-locks HA load/failure workload evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'retained evidence exactly names load, traffic-profile, failover') 'Production dossier live-evidence readiness writer no longer source-locks retained VPN HA evidence artifact names.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'retains VPN HA traffic guard check') 'Production dossier live-evidence readiness writer no longer requires named VPN HA traffic guard checks.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'gatewayFleetLifecycleBoundaryChecks') 'Production dossier live-evidence readiness writer no longer declares gateway fleet lifecycle boundary checks.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'fleet topology requires four gateway/firewall workers, three failure domains') 'Production dossier live-evidence readiness writer no longer source-locks gateway fleet topology evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'admin lifecycle requires disabled-by-default gateways, activate/drain/disable') 'Production dossier live-evidence readiness writer no longer source-locks gateway admin lifecycle evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'readiness, lease, capacity, and ACK requirements have positive finite heartbeat/lease bounds') 'Production dossier live-evidence readiness writer no longer source-locks gateway readiness lease/ACK evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'failover policy requires fresh gateway assertions, no arbitrary selection, token revocation') 'Production dossier live-evidence readiness writer no longer source-locks gateway failover policy evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'server route code gates admission on active ready lease-current ACK-fresh below-capacity gateway state') 'Production dossier live-evidence readiness writer no longer source-locks gateway admission gate evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'retains gateway fleet lifecycle guard check') 'Production dossier live-evidence readiness writer no longer requires named gateway fleet lifecycle guard checks.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'externalAccessNoBypassBoundaryChecks') 'Production dossier live-evidence readiness writer no longer declares external-access no-bypass boundary checks.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'portal/broker load balancer uses L4 TLS pass-through') 'Production dossier live-evidence readiness writer no longer source-locks portal/broker L4 TLS pass-through evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'shared UDP VIP is explicitly forbidden') 'Production dossier live-evidence readiness writer no longer source-locks shared UDP VIP rejection evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'protected application VIPs route only behind gateway/firewall') 'Production dossier live-evidence readiness writer no longer source-locks protected application VIP routing evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'direct access is denied from all non-tunnel and infrastructure network classes') 'Production dossier live-evidence readiness writer no longer source-locks direct-denial no-bypass evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'product charter requires protected applications only through tunnel/firewall') 'Production dossier live-evidence readiness writer no longer source-locks tunnel-only application access charter evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'retains external-access no-bypass guard check') 'Production dossier live-evidence readiness writer no longer requires named external-access no-bypass guard checks.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'strongSwanIpsecTargetPacketPathReport') 'Production dossier live-evidence readiness writer no longer source-locks strongSwan/IPsec target packet-path evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'vpnHa300UserFailoverSoakReport') 'Production dossier live-evidence readiness writer no longer source-locks 300-user HA failover soak evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'windowsClientReleaseBoundaryChecks') 'Production dossier live-evidence readiness writer no longer declares Windows release boundary checks.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'package acceptance requires signed install/update/rollback/repair/uninstall and SBOM evidence') 'Production dossier live-evidence readiness writer no longer source-locks Windows signed package release evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'identity acceptance forbids PFX/password prompts and requires TPM/RA') 'Production dossier live-evidence readiness writer no longer source-locks Windows no-PFX identity release evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'network bypass acceptance requires WFP pre-readiness, early boot, ACL') 'Production dossier live-evidence readiness writer no longer source-locks Windows WFP bypass release evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'tunnel acceptance requires reviewed IKEv2/IPsec, exact gateway binding') 'Production dossier live-evidence readiness writer no longer source-locks Windows IKEv2/IPsec release evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'retains Windows release guard check') 'Production dossier live-evidence readiness writer no longer requires named Windows release guard checks.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'windowsClientInstallerEnrollmentReport') 'Production dossier live-evidence readiness writer no longer source-locks Windows client installer/enrollment evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'windowsClientInstallerEnrollmentBoundaryChecks') 'Production dossier live-evidence readiness writer no longer declares Windows installer/enrollment boundary checks.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'installer trust-anchor requirements forbid PFX/password bundles and require prompt-free public trust anchors') 'Production dossier live-evidence readiness writer no longer source-locks prompt-free no-PFX trust-anchor evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'TPM enrollment requirements retain Microsoft Platform Crypto Provider, non-exportable LocalMachine key') 'Production dossier live-evidence readiness writer no longer source-locks TPM non-exportable enrollment evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'certificate lifecycle client sends only public CSR/attestation material and accepts revocation only as HTTP 204') 'Production dossier live-evidence readiness writer no longer source-locks CSR-only/204-only certificate lifecycle evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'Windows client UI tells users passwords and authenticator codes stay in the system browser and no certificate bundle password is requested') 'Production dossier live-evidence readiness writer no longer source-locks no certificate bundle password client UX evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'retains Windows installer/enrollment guard check') 'Production dossier live-evidence readiness writer no longer requires named Windows installer/enrollment guard checks.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'windowsClientAppGuardDnsBoundaryChecks') 'Production dossier live-evidence readiness writer no longer declares Windows app-guard/DNS boundary checks.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'WFP ALE application guard requires ALE_AUTH_CONNECT v4/v6') 'Production dossier live-evidence readiness writer no longer source-locks Windows WFP ALE app-guard evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'protected DNS transition requires exact signed bootstrap resolvers') 'Production dossier live-evidence readiness writer no longer source-locks protected-DNS transition evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'DNS abuse negative matrix covers spoofing, resolver exfiltration, DoH/DoT/DoQ/QUIC') 'Production dossier live-evidence readiness writer no longer source-locks DNS abuse negative-matrix evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'runtime source applies WFP before readiness, requires healthy endpoint matching WFP policy') 'Production dossier live-evidence readiness writer no longer source-locks WFP-before-readiness evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'retains Windows app-guard/DNS guard check') 'Production dossier live-evidence readiness writer no longer requires named Windows app-guard/DNS guard checks.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'windowsClientBypassBoundaryChecks') 'Production dossier live-evidence readiness writer no longer declares Windows bypass boundary checks.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'WFP and network bypass matrix covers early boot, IPv4, IPv6, route, adapter, DNS transition') 'Production dossier live-evidence readiness writer no longer source-locks Windows WFP/network bypass matrix evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'identity, certificate, and tunnel matrix forbids PFX/password enrollment') 'Production dossier live-evidence readiness writer no longer source-locks no-PFX TPM/MFA/IKEv2-IPsec bypass evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'installer and operations matrix requires signed package, executable inventory/WFP parity') 'Production dossier live-evidence readiness writer no longer source-locks signed installer/WFP parity bypass evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'status page keeps Windows target hardware bypass evidence as a production blocker') 'Production dossier live-evidence readiness writer no longer source-locks Windows hardware bypass blocker evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'retains Windows bypass guard check') 'Production dossier live-evidence readiness writer no longer requires named Windows bypass guard checks.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'windowsClientProductionPromotionReport') 'Production dossier live-evidence readiness writer no longer source-locks Windows client production-promotion evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'noPfxNoPasswordProduction') 'Production dossier live-evidence readiness writer no longer source-locks no-PFX/no-password production evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'windowsClientProductionPromotionBoundaryChecks') 'Production dossier live-evidence readiness writer no longer declares Windows production-promotion boundary checks.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'no PFX/password distribution') 'Production dossier live-evidence readiness writer no longer source-locks no-PFX/no-password boundary evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'tunnel and IPsec promotion requires approved IKEv2/IPsec') 'Production dossier live-evidence readiness writer no longer source-locks IKEv2/IPsec tunnel promotion evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'WFP, DNS, and no-bypass promotion requires early boot fail-closed') 'Production dossier live-evidence readiness writer no longer source-locks Windows WFP/DNS no-bypass evidence.'
Assert-True ($productionDossierLiveEvidenceReadinessWriterSource -match 'retains Windows client production-promotion guard check') 'Production dossier live-evidence readiness writer no longer requires named Windows production-promotion guard checks.'

$haRender = $null
$haRenderLog = $null
$productionGuard = $null
$productionGuardLog = $null
if (-not $SkipHaRender) {
    $haRenderLog = Join-Path $OutputDirectory 'ha-render.log'
    $haScript = Join-Path $root 'deploy\kubernetes\validation\validate-ha-render.ps1'
    $haArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $haScript)
    if ($UseDockerHelm) {
        $haArgs += '-UseDockerHelm'
    }
    else {
        $haArgs += @('-HelmBin', $HelmBin)
    }
    $haOutput = @(& powershell.exe @haArgs 2>&1)
    [System.IO.File]::WriteAllLines($haRenderLog, [string[]]$haOutput, (New-Object System.Text.UTF8Encoding($false)))
    if ($LASTEXITCODE -ne 0) {
        throw "HA render validation failed. See $haRenderLog"
    }
    $haJsonLine = @($haOutput | Where-Object { $_ -match '^\s*\{' } | Select-Object -Last 1)
    Assert-True ($haJsonLine.Count -eq 1) 'HA render validation did not emit JSON.'
    $haRender = $haJsonLine[0] | ConvertFrom-Json
    Assert-True ([int]$haRender.sessions_per_gateway_node -eq 100) 'HA render evidence did not prove the 100-session per-gateway cap.'
    Assert-True ([int]$haRender.max_concurrent_authorizations_per_gateway -ge 1) 'HA render evidence did not retain a positive per-gateway CONNECT authorization cap.'
    Assert-True ([int]$haRender.max_concurrent_authorizations_per_gateway -le [int]$haRender.sessions_per_gateway_node) 'HA render evidence allowed per-gateway CONNECT authorization overcommit.'
    Assert-True ([int]$haRender.n_plus_one_surviving_gateway_nodes -eq 3) 'HA render evidence did not prove three surviving gateway/firewall workers after one-node loss.'
    Assert-True ([int]$haRender.n_plus_one_surviving_capacity -ge 300) 'HA render evidence did not preserve 300 sessions after one gateway/firewall node loss.'

    $productionGuardLog = Join-Path $OutputDirectory 'production-guard.log'
    $productionGuardScript = Join-Path $root 'deploy\kubernetes\validation\validate-production-guard.ps1'
    $productionGuardArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $productionGuardScript)
    if ($UseDockerHelm) {
        $productionGuardArgs += '-UseDockerHelm'
    }
    else {
        $productionGuardArgs += @('-HelmBin', $HelmBin)
    }
    $productionGuardOutput = @(& powershell.exe @productionGuardArgs 2>&1)
    [System.IO.File]::WriteAllLines($productionGuardLog, [string[]]$productionGuardOutput, (New-Object System.Text.UTF8Encoding($false)))
    if ($LASTEXITCODE -ne 0) {
        throw "Kubernetes production guard validation failed. See $productionGuardLog"
    }
    $productionGuardJsonLine = @($productionGuardOutput | Where-Object { $_ -match '^\s*\{' } | Select-Object -Last 1)
    Assert-True ($productionGuardJsonLine.Count -eq 1) 'Kubernetes production guard validation did not emit JSON.'
    $productionGuard = $productionGuardJsonLine[0] | ConvertFrom-Json
}

$manifest = [pscustomobject]@{
    kind = 'secure-transmission.demo-evidence-manifest.v1'
    generated_at_utc = (Get-Date).ToUniversalTime().ToString('o')
    output_directory = $OutputDirectory
    demo_acceptance = [pscustomobject]@{
        summary = Get-ArtifactRecord -Path $demoSummaryPath
        checked_bundles = [int]$verifyAll[0].parsed_json.checked_bundles
        diagnosed_bundles = [int]$diagnoseBundles[0].parsed_json.checked_bundles
        integrity_manifest_verified_all_bundles = [bool]$diagnoseBundles[0].parsed_json.integrity_manifest_verified_all_bundles
        pfx_password_matches_all_bundles = [bool]$diagnoseBundles[0].parsed_json.pfx_password_matches_all_bundles
        required_demo_tcp_reachability_present_all_bundles = [bool]$diagnoseBundles[0].parsed_json.required_demo_tcp_reachability_present_all_bundles
        require_prompt_free_demo_root = [bool](Get-OptionalProperty -Object $diagnoseBundles[0].parsed_json -Name 'require_prompt_free_demo_root' -Default $false)
        prompt_free_demo_root_ready_all_bundles = [bool]$promptFreeDemoRootReadyAllBundles
        ready_for_browser_demo_all_bundles = [bool]$diagnoseBundles[0].parsed_json.ready_for_browser_demo_all_bundles
        client_bundle_diagnosis_import_attempted = [bool]$diagnoseBundles[0].parsed_json.certificate_import_attempted
        production_enrollment_guard_rejected_all_bundles = [bool]$diagnoseBundles[0].parsed_json.production_enrollment_guard_rejected_all_bundles
        production_enrollment_guard_certificate_import_attempted = [bool]$diagnoseBundles[0].parsed_json.production_enrollment_guard_certificate_import_attempted
        direct_denial = [string]$verifyAll[0].parsed_json.direct_denial
        state_changing_steps_requested = [bool]$demoSummary.state_changing_steps_requested
        tunnel_login_proof_requested = $tunnelLoginProofRequested
        tunnel_login_proof = $tunnelLoginProof
    }
    packet_path_ipsec = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $TargetPacketPathAcceptanceGuardEvidenceFile
        status = [string]$targetPacketPathAcceptanceGuardResult.result
        packet_path = 'linux-xfrm-ipsec-stxfrm0'
        strongswan_required = $true
        xfrm_ready = $true
        ikev2_udp500_and_4500_required = $true
        rekey_under_load_required = $true
        minimum_concurrent_users = [int]$targetPacketPathAcceptanceGuardResult.contract_summary.minimum_concurrent_users
    }
    control_plane_capacity = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $CapacityEvidenceFile
        sessions = [int]$capacityResult.sessions
        rejected_at_capacity = [int]$capacityResult.rejectedAtCapacity
        redeem_per_second = [double]$capacityResult.redeemPerSecond
        heartbeat_per_second = [double]$capacityResult.heartbeatPerSecond
    }
    server_gateway_policy_materialization = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $ServerGatewayPolicyMaterializationEvidenceFile
        target_sessions = [int]$serverGatewayPolicyMaterializationResult.target_sessions
        expected_tuple_count = [int]$serverGatewayPolicyMaterializationResult.expected_tuple_count
        expected_first_source_ip = [string]$serverGatewayPolicyMaterializationResult.expected_first_source_ip
        expected_last_source_ip = [string]$serverGatewayPolicyMaterializationResult.expected_last_source_ip
        expected_destination_ip = [string]$serverGatewayPolicyMaterializationResult.expected_destination_ip
        expected_protocol = [string]$serverGatewayPolicyMaterializationResult.expected_protocol
        expected_destination_port = [int]$serverGatewayPolicyMaterializationResult.expected_destination_port
        demo_device_access_check_count = @($serverGatewayPolicyMaterializationResult.demo_device_access_checks).Count
        demo_device_access_test_exit = [int]$serverGatewayPolicyMaterializationResult.demo_device_access_test_exit
    }
    gateway_revocation_latency = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $GatewayRevocationEvidenceFile
        target_sessions = [int]$gatewayRevocationResult.target_sessions
        threshold_ms = [int]$gatewayRevocationResult.threshold_ms
        duration_ms = [double]$gatewayRevocationResult.duration_ms
        killed_sessions = [int]$gatewayRevocationResult.killed_sessions
        policy_refreshes_after_revocation = [int]$gatewayRevocationResult.policy_refreshes_after_revocation
    }
    firewall_tuple_removal = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $FirewallTupleRemovalEvidenceFile
        target_sessions = [int]$firewallTupleRemovalResult.target_sessions
        threshold_ms = [int]$firewallTupleRemovalResult.threshold_ms
        duration_ms = [double]$firewallTupleRemovalResult.duration_ms
        initial_tuple_count = [int]$firewallTupleRemovalResult.initial_tuple_count
        retained_tuple_count = [int]$firewallTupleRemovalResult.retained_tuple_count
        removed_tuple_count = [int]$firewallTupleRemovalResult.removed_tuple_count
        conntrack_deletes = [int]$firewallTupleRemovalResult.conntrack_deletes
        final_generation = [int]$firewallTupleRemovalResult.final_generation
    }
    revoke_to_firewall_policy = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $RevokeToFirewallPolicyEvidenceFile
        target_sessions = [int]$revokeToFirewallPolicyResult.target_sessions
        threshold_ms = [int]$revokeToFirewallPolicyResult.threshold_ms
        duration_ms = [double]$revokeToFirewallPolicyResult.duration_ms
        admin_operation = [string]$revokeToFirewallPolicyResult.admin_operation
        initial_generation = [int]$revokeToFirewallPolicyResult.initial_generation
        post_revoke_generation = [int]$revokeToFirewallPolicyResult.post_revoke_generation
        initial_policy_epoch = [int]$revokeToFirewallPolicyResult.initial_policy_epoch
        post_revoke_policy_epoch = [int]$revokeToFirewallPolicyResult.post_revoke_policy_epoch
        removed_tuple_count = [int]$revokeToFirewallPolicyResult.removed_tuple_count
        conntrack_deletes = [int]$revokeToFirewallPolicyResult.conntrack_deletes
        stale_policy_replay_code = [string]$revokeToFirewallPolicyResult.stale_policy_replay_code
        stale_policy_epoch_code = [string]$revokeToFirewallPolicyResult.stale_policy_epoch_code
    }
    firewall_production_config_guard = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $FirewallProductionConfigGuardEvidenceFile
        mode = [string]$firewallProductionConfigGuardResult.mode
        accepted_gateway_id = [string]$firewallProductionConfigGuardResult.accepted.gateway_id
        accepted_watchdog_interval_ms = [int]$firewallProductionConfigGuardResult.accepted.watchdog_interval_ms
        minimum_policy_epoch = [int]$firewallProductionConfigGuardResult.accepted.minimum_policy_epoch
        allow_ipv6_tuples = [bool]$firewallProductionConfigGuardResult.accepted.allow_ipv6_tuples
        acknowledgement_signature_algorithm = [string]$firewallProductionConfigGuardResult.accepted.acknowledgement_signature_algorithm
        acknowledgement_key_id = [string]$firewallProductionConfigGuardResult.accepted.acknowledgement_key_id
        acknowledgement_ml_dsa65_key_id = [string]$firewallProductionConfigGuardResult.accepted.acknowledgement_ml_dsa65_key_id
        acknowledgement_previous_generation = $firewallProductionConfigGuardResult.accepted.acknowledgement_previous_generation
        rejected_codes = @($rejectedFirewallConfigChecks | ForEach-Object { [string]$_.actual_code })
        source_checks = $firewallProductionConfigSourceChecks.Count
    }
    gateway_production_config_guard = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $GatewayProductionConfigGuardEvidenceFile
        mode = [string]$gatewayProductionConfigGuardResult.mode
        accepted_gateway_id = [string]$gatewayProductionConfigGuardResult.accepted.gateway_id
        policy_poll_interval_ms = [int]$gatewayProductionConfigGuardResult.accepted.policy_poll_interval_ms
        firewall_ack_signature_algorithm = [string]$gatewayProductionConfigGuardResult.accepted.firewall_ack_signature_algorithm
        firewall_ack_signed_envelope_v2_mode = [string]$gatewayProductionConfigGuardResult.accepted.firewall_ack_signed_envelope_v2_mode
        firewall_ack_accepted_ml_dsa65_key_ids = @($gatewayProductionConfigGuardResult.accepted.firewall_ack_accepted_ml_dsa65_key_ids)
        firewall_ack_minimum_generation_exclusive = [int]$gatewayProductionConfigGuardResult.accepted.firewall_ack_minimum_generation_exclusive
        firewall_ack_maximum_staleness_ms = [int]$gatewayProductionConfigGuardResult.accepted.firewall_ack_maximum_staleness_ms
        runtime_heartbeat_interval_ms = [int]$gatewayProductionConfigGuardResult.accepted.runtime_heartbeat_interval_ms
        runtime_heartbeat_maximum_lease_ms = [int]$gatewayProductionConfigGuardResult.accepted.runtime_heartbeat_maximum_lease_ms
        runtime_heartbeat_maximum_sessions = [int]$gatewayProductionConfigGuardResult.accepted.runtime_heartbeat_maximum_sessions
        max_concurrent_authorizations = [int]$gatewayProductionConfigGuardResult.accepted.max_concurrent_authorizations
        revocation_poll_interval_ms = [int]$gatewayProductionConfigGuardResult.accepted.revocation_poll_interval_ms
        revocation_max_staleness_ms = [int]$gatewayProductionConfigGuardResult.accepted.revocation_max_staleness_ms
        rejected_codes = @($rejectedGatewayConfigChecks | ForEach-Object { [string]$_.actual_code })
        source_checks = $gatewayProductionConfigSourceChecks.Count
    }
    gateway_ack_rotation = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $GatewayAckRotationEvidenceFile
        old_key_id = [string]$gatewayAckRotationResult.old_key_id
        new_key_id = [string]$gatewayAckRotationResult.new_key_id
        overlap_not_before_utc = [string]$gatewayAckRotationResult.overlap_not_before_utc
        overlap_not_after_utc = [string]$gatewayAckRotationResult.overlap_not_after_utc
        retired_key_status = [string]$gatewayAckRotationResult.retired_key_status
        retired_key_error = [string]$gatewayAckRotationResult.retired_key_error
        fail_closed_generation_coverage_status = [string]$gatewayAckRotationResult.fail_closed_generation_coverage_status
        fail_closed_generation_coverage_error = [string]$gatewayAckRotationResult.fail_closed_generation_coverage_error
        fail_closed_runtime_heartbeat_status = [string]$gatewayAckRotationResult.fail_closed_runtime_heartbeat_status
        fail_closed_runtime_firewall_generation = [int]$gatewayAckRotationResult.fail_closed_runtime_firewall_generation
        runtime_heartbeat_policy_epoch_status = [string]$gatewayAckRotationResult.runtime_heartbeat_policy_epoch_status
        misbound_acknowledgement_reader_status = [string]$gatewayAckRotationResult.misbound_acknowledgement_reader_status
        misbound_acknowledgement_reader_error = [string]$gatewayAckRotationResult.misbound_acknowledgement_reader_error
        fail_closed_runtime_admission_status = [string]$gatewayAckRotationResult.fail_closed_runtime_admission_status
        fail_closed_runtime_admission_reason = [string]$gatewayAckRotationResult.fail_closed_runtime_admission_reason
    }
    firewall_gateway_ack_rotation = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $FirewallGatewayAckRotationEvidenceFile
        old_key_id = [string]$firewallGatewayAckRotationResult.old_key_id
        new_key_id = [string]$firewallGatewayAckRotationResult.new_key_id
        policy_epoch = [int]$firewallGatewayAckRotationResult.policy_epoch
        overlap_not_before_utc = [string]$firewallGatewayAckRotationResult.overlap_not_before_utc
        overlap_not_after_utc = [string]$firewallGatewayAckRotationResult.overlap_not_after_utc
        old_key_overlap_status = [string]$firewallGatewayAckRotationResult.old_key_overlap_status
        new_key_overlap_status = [string]$firewallGatewayAckRotationResult.new_key_overlap_status
        retired_old_key_status = [string]$firewallGatewayAckRotationResult.retired_old_key_status
        retired_old_key_code = [string]$firewallGatewayAckRotationResult.retired_old_key_code
    }
    systemd_dac_guard = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $SystemdDacGuardEvidenceFile
        check_count = @($systemdDacGuardResult.checks).Count
        checked_files = $systemdDacGuardResult.checked_files
    }
    linux_dataplane_commissioning_guard = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $LinuxDataplaneCommissioningGuardEvidenceFile
        check_count = @($linuxDataplaneCommissioningGuardResult.checks).Count
        self_checks = [int]$linuxDataplaneCommissioningGuardResult.contract_summary.self_checks
        required_self_checks = [int]$linuxDataplaneCommissioningGuardResult.contract_summary.required_self_checks
        systemd_evidence_requirements = [int]$linuxDataplaneCommissioningGuardResult.contract_summary.systemd_evidence_requirements
        firewall_kernel_evidence_requirements = [int]$linuxDataplaneCommissioningGuardResult.contract_summary.firewall_kernel_evidence_requirements
        tunnel_gateway_evidence_requirements = [int]$linuxDataplaneCommissioningGuardResult.contract_summary.tunnel_gateway_evidence_requirements
        ha_no_bypass_evidence_requirements = [int]$linuxDataplaneCommissioningGuardResult.contract_summary.ha_no_bypass_evidence_requirements
        package_evidence_requirements = [int]$linuxDataplaneCommissioningGuardResult.contract_summary.package_evidence_requirements
        retained_evidence_artifacts = [int]$linuxDataplaneCommissioningGuardResult.contract_summary.retained_evidence_artifacts
        unique_retained_evidence_artifacts = [int]$linuxDataplaneCommissioningGuardResult.contract_summary.unique_retained_evidence_artifacts
        forbidden_secret_material_evidence_artifacts = [int]$linuxDataplaneCommissioningGuardResult.contract_summary.forbidden_secret_material_evidence_artifacts
        checked_files = $linuxDataplaneCommissioningGuardResult.checked_files
    }
    vpn_ha_traffic_acceptance_guard = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $VpnHaTrafficAcceptanceGuardEvidenceFile
        check_count = @($vpnHaTrafficAcceptanceGuardResult.checks).Count
        gateway_firewall_workers = [int]$vpnHaTrafficAcceptanceGuardResult.contract_summary.gateway_firewall_workers
        failure_domains = [int]$vpnHaTrafficAcceptanceGuardResult.contract_summary.failure_domains
        required_sessions_before_failure = [int]$vpnHaTrafficAcceptanceGuardResult.contract_summary.required_sessions_before_failure
        failed_gateway_workers = [int]$vpnHaTrafficAcceptanceGuardResult.contract_summary.failed_gateway_workers
        required_sessions_after_failure = [int]$vpnHaTrafficAcceptanceGuardResult.contract_summary.required_sessions_after_failure
        minimum_protected_applications = [int]$vpnHaTrafficAcceptanceGuardResult.contract_summary.minimum_protected_applications
        minimum_application_flows_per_session = [int]$vpnHaTrafficAcceptanceGuardResult.contract_summary.minimum_application_flows_per_session
        soak_duration_hours = [int]$vpnHaTrafficAcceptanceGuardResult.contract_summary.soak_duration_hours
        acceptance_evidence_requirements = [int]$vpnHaTrafficAcceptanceGuardResult.contract_summary.acceptance_evidence_requirements
        retained_evidence_artifacts = [int]$vpnHaTrafficAcceptanceGuardResult.contract_summary.retained_evidence_artifacts
        unique_retained_evidence_artifacts = [int]$vpnHaTrafficAcceptanceGuardResult.contract_summary.unique_retained_evidence_artifacts
        forbidden_secret_material_evidence_artifacts = [int]$vpnHaTrafficAcceptanceGuardResult.contract_summary.forbidden_secret_material_evidence_artifacts
        checked_files = $vpnHaTrafficAcceptanceGuardResult.checked_files
    }
    target_packet_path_acceptance_guard = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $TargetPacketPathAcceptanceGuardEvidenceFile
        check_count = @($targetPacketPathAcceptanceGuardResult.checks).Count
        gateway_firewall_target_requirements = [int]$targetPacketPathAcceptanceGuardResult.contract_summary.gateway_firewall_target_requirements
        windows_client_target_requirements = [int]$targetPacketPathAcceptanceGuardResult.contract_summary.windows_client_target_requirements
        traffic_matrix_requirements = [int]$targetPacketPathAcceptanceGuardResult.contract_summary.traffic_matrix_requirements
        resilience_matrix_requirements = [int]$targetPacketPathAcceptanceGuardResult.contract_summary.resilience_matrix_requirements
        minimum_concurrent_users = [int]$targetPacketPathAcceptanceGuardResult.contract_summary.minimum_concurrent_users
        retained_evidence_artifacts = [int]$targetPacketPathAcceptanceGuardResult.contract_summary.retained_evidence_artifacts
        unique_retained_evidence_artifacts = [int]$targetPacketPathAcceptanceGuardResult.contract_summary.unique_retained_evidence_artifacts
        forbidden_secret_material_evidence_artifacts = [int]$targetPacketPathAcceptanceGuardResult.contract_summary.forbidden_secret_material_evidence_artifacts
        checked_files = $targetPacketPathAcceptanceGuardResult.checked_files
    }
    gateway_fleet_lifecycle_acceptance_guard = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $GatewayFleetLifecycleAcceptanceGuardEvidenceFile
        check_count = @($gatewayFleetLifecycleAcceptanceGuardResult.checks).Count
        fleet_topology_requirements = [int]$gatewayFleetLifecycleAcceptanceGuardResult.contract_summary.fleet_topology_requirements
        admin_lifecycle_requirements = [int]$gatewayFleetLifecycleAcceptanceGuardResult.contract_summary.admin_lifecycle_requirements
        readiness_lease_capacity_requirements = [int]$gatewayFleetLifecycleAcceptanceGuardResult.contract_summary.readiness_lease_capacity_requirements
        failover_policy_requirements = [int]$gatewayFleetLifecycleAcceptanceGuardResult.contract_summary.failover_policy_requirements
        retained_evidence_artifacts = [int]$gatewayFleetLifecycleAcceptanceGuardResult.contract_summary.retained_evidence_artifacts
        unique_retained_evidence_artifacts = [int]$gatewayFleetLifecycleAcceptanceGuardResult.contract_summary.unique_retained_evidence_artifacts
        forbidden_secret_material_evidence_artifacts = [int]$gatewayFleetLifecycleAcceptanceGuardResult.contract_summary.forbidden_secret_material_evidence_artifacts
        checked_files = $gatewayFleetLifecycleAcceptanceGuardResult.checked_files
    }
    kubeadm_ha_bootstrap_guard = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $KubeadmHaBootstrapGuardEvidenceFile
        check_count = @($kubeadmHaBootstrapGuardResult.checks).Count
        control_planes = [int]$kubeadmHaBootstrapGuardResult.layout_counts.control_planes
        control_workers = [int]$kubeadmHaBootstrapGuardResult.layout_counts.control_workers
        gateway_workers = [int]$kubeadmHaBootstrapGuardResult.layout_counts.gateway_workers
        checked_files = $kubeadmHaBootstrapGuardResult.checked_files
    }
    onprem_site_workbook_guard = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $OnpremSiteWorkbookGuardEvidenceFile
        check_count = @($onpremSiteWorkbookGuardResult.checks).Count
        availability_mode = [string]$onpremSiteWorkbookGuardResult.contract_summary.availability_mode
        failure_domains = [int]$onpremSiteWorkbookGuardResult.contract_summary.failure_domains
        database_mode = [string]$onpremSiteWorkbookGuardResult.contract_summary.database_mode
        database_tls_mode = [string]$onpremSiteWorkbookGuardResult.contract_summary.database_tls_mode
        database_tls_server_name = [string]$onpremSiteWorkbookGuardResult.contract_summary.database_tls_server_name
        dns_authoritative_servers = [int]$onpremSiteWorkbookGuardResult.contract_summary.dns_authoritative_servers
        dns_resolvers = [int]$onpremSiteWorkbookGuardResult.contract_summary.dns_resolvers
        ntp_servers = [int]$onpremSiteWorkbookGuardResult.contract_summary.ntp_servers
        vpn_gateway_instances = [int]$onpremSiteWorkbookGuardResult.contract_summary.vpn_gateway_instances
        firewall_instances = [int]$onpremSiteWorkbookGuardResult.contract_summary.firewall_instances
        vpn_surviving_capacity_after_one_loss = [int]$onpremSiteWorkbookGuardResult.contract_summary.vpn_surviving_capacity_after_one_loss
        forbidden_secret_material_names = [int]$onpremSiteWorkbookGuardResult.contract_summary.forbidden_secret_material_names
        checked_files = $onpremSiteWorkbookGuardResult.checked_files
    }
    onprem_dependencies_commissioning_guard = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $OnpremDependenciesCommissioningGuardEvidenceFile
        check_count = @($onpremDependenciesCommissioningGuardResult.checks).Count
        site_prerequisites = [int]$onpremDependenciesCommissioningGuardResult.contract_summary.site_prerequisites
        postgres_ha_evidence_requirements = [int]$onpremDependenciesCommissioningGuardResult.contract_summary.postgres_ha_evidence_requirements
        ca_revocation_evidence_requirements = [int]$onpremDependenciesCommissioningGuardResult.contract_summary.ca_revocation_evidence_requirements
        idp_mfa_evidence_requirements = [int]$onpremDependenciesCommissioningGuardResult.contract_summary.idp_mfa_evidence_requirements
        dns_ntp_evidence_requirements = [int]$onpremDependenciesCommissioningGuardResult.contract_summary.dns_ntp_evidence_requirements
        offline_registry_evidence_requirements = [int]$onpremDependenciesCommissioningGuardResult.contract_summary.offline_registry_evidence_requirements
        monitoring_audit_evidence_requirements = [int]$onpremDependenciesCommissioningGuardResult.contract_summary.monitoring_audit_evidence_requirements
        network_no_bypass_evidence_requirements = [int]$onpremDependenciesCommissioningGuardResult.contract_summary.network_no_bypass_evidence_requirements
        retained_evidence_artifacts = [int]$onpremDependenciesCommissioningGuardResult.contract_summary.retained_evidence_artifacts
        unique_retained_evidence_artifacts = [int]$onpremDependenciesCommissioningGuardResult.contract_summary.unique_retained_evidence_artifacts
        forbidden_secret_material_retained_artifacts = [int]$onpremDependenciesCommissioningGuardResult.contract_summary.forbidden_secret_material_retained_artifacts
        checked_files = $onpremDependenciesCommissioningGuardResult.checked_files
    }
    external_ha_services_acceptance_guard = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $ExternalHaServicesAcceptanceGuardEvidenceFile
        check_count = @($externalHaServicesAcceptanceGuardResult.checks).Count
        postgres_requirements = [int]$externalHaServicesAcceptanceGuardResult.contract_summary.postgres_requirements
        identity_pki_requirements = [int]$externalHaServicesAcceptanceGuardResult.contract_summary.identity_pki_requirements
        dns_ntp_requirements = [int]$externalHaServicesAcceptanceGuardResult.contract_summary.dns_ntp_requirements
        kubernetes_network_requirements = [int]$externalHaServicesAcceptanceGuardResult.contract_summary.kubernetes_network_requirements
        registry_monitoring_backup_requirements = [int]$externalHaServicesAcceptanceGuardResult.contract_summary.registry_monitoring_backup_requirements
        target_matrix_requirements = [int]$externalHaServicesAcceptanceGuardResult.contract_summary.target_matrix_requirements
        retained_evidence_artifacts = [int]$externalHaServicesAcceptanceGuardResult.contract_summary.retained_evidence_artifacts
        unique_retained_evidence_artifacts = [int]$externalHaServicesAcceptanceGuardResult.contract_summary.unique_retained_evidence_artifacts
        forbidden_secret_bundle_retained_artifacts = [int]$externalHaServicesAcceptanceGuardResult.contract_summary.forbidden_secret_bundle_retained_artifacts
        checked_files = $externalHaServicesAcceptanceGuardResult.checked_files
    }
    operations_resilience_acceptance_guard = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $OperationsResilienceAcceptanceGuardEvidenceFile
        check_count = @($operationsResilienceAcceptanceGuardResult.checks).Count
        observability_audit_requirements = [int]$operationsResilienceAcceptanceGuardResult.contract_summary.observability_audit_requirements
        backup_restore_requirements = [int]$operationsResilienceAcceptanceGuardResult.contract_summary.backup_restore_requirements
        rollback_break_glass_requirements = [int]$operationsResilienceAcceptanceGuardResult.contract_summary.rollback_break_glass_requirements
        support_incident_requirements = [int]$operationsResilienceAcceptanceGuardResult.contract_summary.support_incident_requirements
        retained_evidence_artifacts = [int]$operationsResilienceAcceptanceGuardResult.contract_summary.retained_evidence_artifacts
        unique_retained_evidence_artifacts = [int]$operationsResilienceAcceptanceGuardResult.contract_summary.unique_retained_evidence_artifacts
        forbidden_secret_bundle_retained_artifacts = [int]$operationsResilienceAcceptanceGuardResult.contract_summary.forbidden_secret_bundle_retained_artifacts
        checked_files = $operationsResilienceAcceptanceGuardResult.checked_files
    }
    entropy_key_rotation_acceptance_guard = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $EntropyKeyRotationAcceptanceGuardEvidenceFile
        check_count = @($entropyKeyRotationAcceptanceGuardResult.checks).Count
        crypto_claim_requirements = [int]$entropyKeyRotationAcceptanceGuardResult.contract_summary.crypto_claim_requirements
        entropy_source_requirements = [int]$entropyKeyRotationAcceptanceGuardResult.contract_summary.entropy_source_requirements
        rotation_rekey_requirements = [int]$entropyKeyRotationAcceptanceGuardResult.contract_summary.rotation_rekey_requirements
        retained_evidence_artifacts = [int]$entropyKeyRotationAcceptanceGuardResult.contract_summary.retained_evidence_artifacts
        unique_retained_evidence_artifacts = [int]$entropyKeyRotationAcceptanceGuardResult.contract_summary.unique_retained_evidence_artifacts
        forbidden_key_material_retained_artifacts = [int]$entropyKeyRotationAcceptanceGuardResult.contract_summary.forbidden_key_material_retained_artifacts
        checked_files = $entropyKeyRotationAcceptanceGuardResult.checked_files
    }
    security_assurance_acceptance_guard = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $SecurityAssuranceAcceptanceGuardEvidenceFile
        check_count = @($securityAssuranceAcceptanceGuardResult.checks).Count
        assurance_review_requirements = [int]$securityAssuranceAcceptanceGuardResult.contract_summary.assurance_review_requirements
        penetration_testing_requirements = [int]$securityAssuranceAcceptanceGuardResult.contract_summary.penetration_testing_requirements
        key_ceremony_secret_requirements = [int]$securityAssuranceAcceptanceGuardResult.contract_summary.key_ceremony_secret_requirements
        failure_rollback_drill_requirements = [int]$securityAssuranceAcceptanceGuardResult.contract_summary.failure_rollback_drill_requirements
        risk_customer_acceptance_requirements = [int]$securityAssuranceAcceptanceGuardResult.contract_summary.risk_customer_acceptance_requirements
        retained_evidence_artifacts = [int]$securityAssuranceAcceptanceGuardResult.contract_summary.retained_evidence_artifacts
        unique_retained_evidence_artifacts = [int]$securityAssuranceAcceptanceGuardResult.contract_summary.unique_retained_evidence_artifacts
        forbidden_secret_material_retained_artifacts = [int]$securityAssuranceAcceptanceGuardResult.contract_summary.forbidden_secret_material_retained_artifacts
        checked_files = $securityAssuranceAcceptanceGuardResult.checked_files
    }
    production_identity_pki_acceptance_guard = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $ProductionIdentityPkiAcceptanceGuardEvidenceFile
        check_count = @($productionIdentityPkiAcceptanceGuardResult.checks).Count
        identity_mfa_requirements = [int]$productionIdentityPkiAcceptanceGuardResult.contract_summary.identity_mfa_requirements
        device_certificate_requirements = [int]$productionIdentityPkiAcceptanceGuardResult.contract_summary.device_certificate_requirements
        admin_user_access_requirements = [int]$productionIdentityPkiAcceptanceGuardResult.contract_summary.admin_user_access_requirements
        pki_revocation_monitoring_requirements = [int]$productionIdentityPkiAcceptanceGuardResult.contract_summary.pki_revocation_monitoring_requirements
        retained_evidence_artifacts = [int]$productionIdentityPkiAcceptanceGuardResult.contract_summary.retained_evidence_artifacts
        unique_retained_evidence_artifacts = [int]$productionIdentityPkiAcceptanceGuardResult.contract_summary.unique_retained_evidence_artifacts
        forbidden_secret_bundle_retained_artifacts = [int]$productionIdentityPkiAcceptanceGuardResult.contract_summary.forbidden_secret_bundle_retained_artifacts
        checked_files = $productionIdentityPkiAcceptanceGuardResult.checked_files
    }
    broker_edge_mtls_crl_acceptance_guard = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $BrokerEdgeMtlsCrlAcceptanceGuardEvidenceFile
        check_count = @($brokerEdgeMtlsCrlAcceptanceGuardResult.checks).Count
        sni_load_balancer_requirements = [int]$brokerEdgeMtlsCrlAcceptanceGuardResult.contract_summary.sni_load_balancer_requirements
        nginx_mtls_requirements = [int]$brokerEdgeMtlsCrlAcceptanceGuardResult.contract_summary.nginx_mtls_requirements
        revocation_rollover_requirements = [int]$brokerEdgeMtlsCrlAcceptanceGuardResult.contract_summary.revocation_rollover_requirements
        retained_evidence_artifacts = [int]$brokerEdgeMtlsCrlAcceptanceGuardResult.contract_summary.retained_evidence_artifacts
        unique_retained_evidence_artifacts = [int]$brokerEdgeMtlsCrlAcceptanceGuardResult.contract_summary.unique_retained_evidence_artifacts
        forbidden_secret_bundle_retained_artifacts = [int]$brokerEdgeMtlsCrlAcceptanceGuardResult.contract_summary.forbidden_secret_bundle_retained_artifacts
        checked_files = $brokerEdgeMtlsCrlAcceptanceGuardResult.checked_files
    }
    admin_control_plane_acceptance_guard = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $AdminControlPlaneAcceptanceGuardEvidenceFile
        check_count = @($adminControlPlaneAcceptanceGuardResult.checks).Count
        administrator_access_requirements = [int]$adminControlPlaneAcceptanceGuardResult.contract_summary.administrator_access_requirements
        commissioned_admin_source_cidrs = [int]$adminControlPlaneAcceptanceGuardResult.contract_summary.commissioned_admin_source_cidrs
        commissioned_admin_source_cidr_values = @($commissionedAdminSourceCidrValues | ForEach-Object { [string]$_ })
        commissioned_admin_jump_hosts = [int]$adminControlPlaneAcceptanceGuardResult.contract_summary.commissioned_admin_jump_hosts
        commissioned_admin_jump_host_ids = @($commissionedAdminJumpHostIds | ForEach-Object { [string]$_ })
        commissioned_administrator_devices = [int]$adminControlPlaneAcceptanceGuardResult.contract_summary.commissioned_administrator_devices
        commissioned_administrator_device_ids = @($commissionedAdministratorDeviceIds | ForEach-Object { [string]$_ })
        kubernetes_ingress_requirements = [int]$adminControlPlaneAcceptanceGuardResult.contract_summary.kubernetes_ingress_requirements
        administrator_device_requirements = [int]$adminControlPlaneAcceptanceGuardResult.contract_summary.administrator_device_requirements
        retained_evidence_artifacts = [int]$adminControlPlaneAcceptanceGuardResult.contract_summary.retained_evidence_artifacts
        unique_retained_evidence_artifacts = [int]$adminControlPlaneAcceptanceGuardResult.contract_summary.unique_retained_evidence_artifacts
        forbidden_secret_bundle_retained_artifacts = [int]$adminControlPlaneAcceptanceGuardResult.contract_summary.forbidden_secret_bundle_retained_artifacts
        checked_files = $adminControlPlaneAcceptanceGuardResult.checked_files
    }
    offline_supply_chain_acceptance_guard = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $OfflineSupplyChainAcceptanceGuardEvidenceFile
        check_count = @($offlineSupplyChainAcceptanceGuardResult.checks).Count
        workload_images = [int]$offlineSupplyChainAcceptanceGuardResult.contract_summary.workload_images
        offline_bundle_evidence_requirements = [int]$offlineSupplyChainAcceptanceGuardResult.contract_summary.offline_bundle_evidence_requirements
        signature_sbom_provenance_requirements = [int]$offlineSupplyChainAcceptanceGuardResult.contract_summary.signature_sbom_provenance_requirements
        node_runtime_baseline_requirements = [int]$offlineSupplyChainAcceptanceGuardResult.contract_summary.node_runtime_baseline_requirements
        install_runtime_evidence_requirements = [int]$offlineSupplyChainAcceptanceGuardResult.contract_summary.install_runtime_evidence_requirements
        retained_evidence_artifacts = [int]$offlineSupplyChainAcceptanceGuardResult.contract_summary.retained_evidence_artifacts
        unique_retained_evidence_artifacts = [int]$offlineSupplyChainAcceptanceGuardResult.contract_summary.unique_retained_evidence_artifacts
        forbidden_secret_material_retained_artifacts = [int]$offlineSupplyChainAcceptanceGuardResult.contract_summary.forbidden_secret_material_retained_artifacts
        checked_files = $offlineSupplyChainAcceptanceGuardResult.checked_files
    }
    external_access_contract_guard = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $ExternalAccessContractGuardEvidenceFile
        check_count = @($externalAccessContractGuardResult.checks).Count
        api_control_plane_backends = [int]$externalAccessContractGuardResult.contract_summary.api_control_plane_backends
        gateway_endpoints = [int]$externalAccessContractGuardResult.contract_summary.gateway_endpoints
        gateway_zones = [int]$externalAccessContractGuardResult.contract_summary.gateway_zones
        allowed_source_cidrs = [int]$externalAccessContractGuardResult.contract_summary.allowed_source_cidrs
        site_values_admin_source_cidrs = [int]$externalAccessContractGuardResult.contract_summary.site_values_admin_source_cidrs
        denied_direct_network_classes = [int]$externalAccessContractGuardResult.contract_summary.denied_direct_network_classes
        direct_denial_matrix_entries = [int]$externalAccessContractGuardResult.contract_summary.direct_denial_matrix_entries
        retained_no_bypass_artifacts = [int]$externalAccessContractGuardResult.contract_summary.retained_no_bypass_artifacts
        unique_direct_denial_matrix_entries = [int]$externalAccessContractGuardResult.contract_summary.unique_direct_denial_matrix_entries
        unique_retained_no_bypass_artifacts = [int]$externalAccessContractGuardResult.contract_summary.unique_retained_no_bypass_artifacts
        forbidden_secret_material_evidence_artifacts = [int]$externalAccessContractGuardResult.contract_summary.forbidden_secret_material_evidence_artifacts
        portal_broker_mode = [string]$externalAccessContractGuardResult.contract_summary.portal_broker_mode
        gateway_advertisement_mode = [string]$externalAccessContractGuardResult.contract_summary.gateway_advertisement_mode
        checked_files = $externalAccessContractGuardResult.checked_files
    }
    kubernetes_dataplane_acceptance_guard = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $KubernetesDataplaneAcceptanceGuardEvidenceFile
        check_count = @($kubernetesDataplaneAcceptanceGuardResult.checks).Count
        daemonsets = [int]$kubernetesDataplaneAcceptanceGuardResult.contract_summary.daemonsets
        host_network_pods = [int]$kubernetesDataplaneAcceptanceGuardResult.contract_summary.host_network_pods
        service_account_automount_allowed = [int]$kubernetesDataplaneAcceptanceGuardResult.contract_summary.service_account_automount_allowed
        values_data_plane_keys = [int]$kubernetesDataplaneAcceptanceGuardResult.contract_summary.values_data_plane_keys
        values_firewall_keys = [int]$kubernetesDataplaneAcceptanceGuardResult.contract_summary.values_firewall_keys
        values_gateway_keys = [int]$kubernetesDataplaneAcceptanceGuardResult.contract_summary.values_gateway_keys
        schema_data_plane_keys = [int]$kubernetesDataplaneAcceptanceGuardResult.contract_summary.schema_data_plane_keys
        schema_firewall_keys = [int]$kubernetesDataplaneAcceptanceGuardResult.contract_summary.schema_firewall_keys
        schema_gateway_keys = [int]$kubernetesDataplaneAcceptanceGuardResult.contract_summary.schema_gateway_keys
        maximum_unavailable_per_daemonset = [int]$kubernetesDataplaneAcceptanceGuardResult.contract_summary.maximum_unavailable_per_daemonset
        stale_firewall_readiness_limit_seconds = [int]$kubernetesDataplaneAcceptanceGuardResult.contract_summary.stale_firewall_readiness_limit_seconds
        production_kubernetes_managed_dataplane = [string]$kubernetesDataplaneAcceptanceGuardResult.contract_summary.production_kubernetes_managed_dataplane
        checked_files = $kubernetesDataplaneAcceptanceGuardResult.checked_files
    }
    windows_client_commissioning_guard = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $WindowsClientCommissioningGuardEvidenceFile
        check_count = @($windowsClientCommissioningGuardResult.checks).Count
        self_checks = [int]$windowsClientCommissioningGuardResult.contract_summary.self_checks
        required_self_checks = [int]$windowsClientCommissioningGuardResult.contract_summary.required_self_checks
        wfp_evidence_requirements = [int]$windowsClientCommissioningGuardResult.contract_summary.wfp_evidence_requirements
        certificate_identity_requirements = [int]$windowsClientCommissioningGuardResult.contract_summary.certificate_identity_requirements
        tunnel_evidence_requirements = [int]$windowsClientCommissioningGuardResult.contract_summary.tunnel_evidence_requirements
        installer_evidence_requirements = [int]$windowsClientCommissioningGuardResult.contract_summary.installer_evidence_requirements
        checked_files = $windowsClientCommissioningGuardResult.checked_files
    }
    windows_client_dotnet_acceptance = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $WindowsClientDotnetAcceptanceEvidenceFile
        retained_trx = Get-ArtifactRecord -Path ([string]$windowsClientDotnetAcceptanceResult.retained_trx.path)
        sdk_version = [string]$windowsClientDotnetAcceptanceResult.dotnet.sdk_version
        total_tests = [int]$windowsClientDotnetAcceptanceResult.test_summary.total
        passed_tests = [int]$windowsClientDotnetAcceptanceResult.test_summary.passed
        failed_tests = [int]$windowsClientDotnetAcceptanceResult.test_summary.failed
        command_log_count = @($windowsClientDotnetAcceptanceResult.command_logs).Count
        check_count = @($windowsClientDotnetAcceptanceResult.checks).Count
        checked_files = $windowsClientDotnetAcceptanceResult.checked_files
    }
    windows_client_release_acceptance_guard = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $WindowsClientReleaseAcceptanceGuardEvidenceFile
        check_count = @($windowsClientReleaseAcceptanceGuardResult.checks).Count
        package_acceptance_requirements = [int]$windowsClientReleaseAcceptanceGuardResult.contract_summary.package_acceptance_requirements
        identity_certificate_acceptance_requirements = [int]$windowsClientReleaseAcceptanceGuardResult.contract_summary.identity_certificate_acceptance_requirements
        network_bypass_acceptance_requirements = [int]$windowsClientReleaseAcceptanceGuardResult.contract_summary.network_bypass_acceptance_requirements
        tunnel_acceptance_requirements = [int]$windowsClientReleaseAcceptanceGuardResult.contract_summary.tunnel_acceptance_requirements
        retained_evidence_artifacts = [int]$windowsClientReleaseAcceptanceGuardResult.contract_summary.retained_evidence_artifacts
        unique_retained_evidence_artifacts = [int]$windowsClientReleaseAcceptanceGuardResult.contract_summary.unique_retained_evidence_artifacts
        forbidden_secret_bundle_retained_artifacts = [int]$windowsClientReleaseAcceptanceGuardResult.contract_summary.forbidden_secret_bundle_retained_artifacts
        checked_files = $windowsClientReleaseAcceptanceGuardResult.checked_files
    }
    windows_client_installer_enrollment_acceptance_guard = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $WindowsClientInstallerEnrollmentAcceptanceGuardEvidenceFile
        check_count = @($windowsClientInstallerEnrollmentAcceptanceGuardResult.checks).Count
        installer_trust_anchor_requirements = [int]$windowsClientInstallerEnrollmentAcceptanceGuardResult.contract_summary.installer_trust_anchor_requirements
        tpm_enrollment_requirements = [int]$windowsClientInstallerEnrollmentAcceptanceGuardResult.contract_summary.tpm_enrollment_requirements
        certificate_lifecycle_requirements = [int]$windowsClientInstallerEnrollmentAcceptanceGuardResult.contract_summary.certificate_lifecycle_requirements
        package_lifecycle_requirements = [int]$windowsClientInstallerEnrollmentAcceptanceGuardResult.contract_summary.package_lifecycle_requirements
        target_matrix_requirements = [int]$windowsClientInstallerEnrollmentAcceptanceGuardResult.contract_summary.target_matrix_requirements
        retained_evidence_artifacts = [int]$windowsClientInstallerEnrollmentAcceptanceGuardResult.contract_summary.retained_evidence_artifacts
        unique_retained_evidence_artifacts = [int]$windowsClientInstallerEnrollmentAcceptanceGuardResult.contract_summary.unique_retained_evidence_artifacts
        forbidden_secret_bundle_retained_artifacts = [int]$windowsClientInstallerEnrollmentAcceptanceGuardResult.contract_summary.forbidden_secret_bundle_retained_artifacts
        checked_files = $windowsClientInstallerEnrollmentAcceptanceGuardResult.checked_files
    }
    windows_client_app_guard_dns_acceptance_guard = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $WindowsClientAppGuardDnsAcceptanceGuardEvidenceFile
        check_count = @($windowsClientAppGuardDnsAcceptanceGuardResult.checks).Count
        final_executable_inventory_requirements = [int]$windowsClientAppGuardDnsAcceptanceGuardResult.contract_summary.final_executable_inventory_requirements
        wfp_ale_application_guard_requirements = [int]$windowsClientAppGuardDnsAcceptanceGuardResult.contract_summary.wfp_ale_application_guard_requirements
        user_scope_session_requirements = [int]$windowsClientAppGuardDnsAcceptanceGuardResult.contract_summary.user_scope_session_requirements
        protected_dns_transition_requirements = [int]$windowsClientAppGuardDnsAcceptanceGuardResult.contract_summary.protected_dns_transition_requirements
        dns_abuse_negative_matrix_requirements = [int]$windowsClientAppGuardDnsAcceptanceGuardResult.contract_summary.dns_abuse_negative_matrix_requirements
        retained_evidence_artifacts = [int]$windowsClientAppGuardDnsAcceptanceGuardResult.contract_summary.retained_evidence_artifacts
        unique_retained_evidence_artifacts = [int]$windowsClientAppGuardDnsAcceptanceGuardResult.contract_summary.unique_retained_evidence_artifacts
        forbidden_secret_bundle_retained_artifacts = [int]$windowsClientAppGuardDnsAcceptanceGuardResult.contract_summary.forbidden_secret_bundle_retained_artifacts
        checked_files = $windowsClientAppGuardDnsAcceptanceGuardResult.checked_files
    }
    windows_client_bypass_acceptance_guard = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $WindowsClientBypassAcceptanceGuardEvidenceFile
        check_count = @($windowsClientBypassAcceptanceGuardResult.checks).Count
        target_matrix_requirements = [int]$windowsClientBypassAcceptanceGuardResult.contract_summary.target_matrix_requirements
        wfp_network_bypass_requirements = [int]$windowsClientBypassAcceptanceGuardResult.contract_summary.wfp_network_bypass_requirements
        identity_certificate_tunnel_requirements = [int]$windowsClientBypassAcceptanceGuardResult.contract_summary.identity_certificate_tunnel_requirements
        installer_operations_requirements = [int]$windowsClientBypassAcceptanceGuardResult.contract_summary.installer_operations_requirements
        retained_evidence_artifacts = [int]$windowsClientBypassAcceptanceGuardResult.contract_summary.retained_evidence_artifacts
        unique_retained_evidence_artifacts = [int]$windowsClientBypassAcceptanceGuardResult.contract_summary.unique_retained_evidence_artifacts
        forbidden_secret_bundle_retained_artifacts = [int]$windowsClientBypassAcceptanceGuardResult.contract_summary.forbidden_secret_bundle_retained_artifacts
        checked_files = $windowsClientBypassAcceptanceGuardResult.checked_files
    }
    windows_client_production_promotion_guard = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $WindowsClientProductionPromotionGuardEvidenceFile
        check_count = @($windowsClientProductionPromotionGuardResult.checks).Count
        identity_enrollment_requirements = [int]$windowsClientProductionPromotionGuardResult.contract_summary.identity_enrollment_requirements
        tunnel_ipsec_requirements = [int]$windowsClientProductionPromotionGuardResult.contract_summary.tunnel_ipsec_requirements
        wfp_dns_no_bypass_requirements = [int]$windowsClientProductionPromotionGuardResult.contract_summary.wfp_dns_no_bypass_requirements
        package_lifecycle_requirements = [int]$windowsClientProductionPromotionGuardResult.contract_summary.package_lifecycle_requirements
        operator_acceptance_requirements = [int]$windowsClientProductionPromotionGuardResult.contract_summary.operator_acceptance_requirements
        retained_evidence_artifacts = [int]$windowsClientProductionPromotionGuardResult.contract_summary.retained_evidence_artifacts
        unique_retained_evidence_artifacts = [int]$windowsClientProductionPromotionGuardResult.contract_summary.unique_retained_evidence_artifacts
        forbidden_secret_bundle_retained_artifacts = [int]$windowsClientProductionPromotionGuardResult.contract_summary.forbidden_secret_bundle_retained_artifacts
        forbidden_certificate_import_api_hits = [int]$windowsClientProductionPromotionGuardResult.contract_summary.forbidden_certificate_import_api_hits
        checked_files = $windowsClientProductionPromotionGuardResult.checked_files
    }
    production_acceptance_dossier_guard = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $ProductionAcceptanceDossierGuardEvidenceFile
        check_count = @($productionAcceptanceDossierGuardResult.checks).Count
        owner_approvals = [int]$productionAcceptanceDossierGuardResult.contract_summary.owner_approvals
        static_guard_evidence_requirements = [int]$productionAcceptanceDossierGuardResult.contract_summary.static_guard_evidence_requirements
        live_acceptance_evidence_requirements = [int]$productionAcceptanceDossierGuardResult.contract_summary.live_acceptance_evidence_requirements
        production_invariants = [int]$productionAcceptanceDossierGuardResult.contract_summary.production_invariants
        production_stop_conditions = [int]$productionAcceptanceDossierGuardResult.contract_summary.production_stop_conditions
        unmapped_production_stop_conditions = [int]$productionAcceptanceDossierGuardResult.contract_summary.unmapped_production_stop_conditions
        duplicate_production_stop_condition_numbers = [int]$productionAcceptanceDossierGuardResult.contract_summary.duplicate_production_stop_condition_numbers
        stop_condition_live_evidence_links = [int]$productionAcceptanceDossierGuardResult.contract_summary.stop_condition_live_evidence_links
        stop_condition_static_guard_links = [int]$productionAcceptanceDossierGuardResult.contract_summary.stop_condition_static_guard_links
        stop_condition_invariant_links = [int]$productionAcceptanceDossierGuardResult.contract_summary.stop_condition_invariant_links
        stop_condition_retained_artifact_links = [int]$productionAcceptanceDossierGuardResult.contract_summary.stop_condition_retained_artifact_links
        product_requirements = [int]$productionAcceptanceDossierGuardResult.contract_summary.product_requirements
        product_requirement_stop_condition_links = [int]$productionAcceptanceDossierGuardResult.contract_summary.product_requirement_stop_condition_links
        product_requirement_static_guard_links = [int]$productionAcceptanceDossierGuardResult.contract_summary.product_requirement_static_guard_links
        product_requirement_live_evidence_links = [int]$productionAcceptanceDossierGuardResult.contract_summary.product_requirement_live_evidence_links
        product_requirement_invariant_links = [int]$productionAcceptanceDossierGuardResult.contract_summary.product_requirement_invariant_links
        product_requirement_retained_artifact_links = [int]$productionAcceptanceDossierGuardResult.contract_summary.product_requirement_retained_artifact_links
        retained_dossier_artifacts = [int]$productionAcceptanceDossierGuardResult.contract_summary.retained_dossier_artifacts
        unique_retained_dossier_artifacts = [int]$productionAcceptanceDossierGuardResult.contract_summary.unique_retained_dossier_artifacts
        forbidden_secret_bundle_retained_dossier_artifacts = [int]$productionAcceptanceDossierGuardResult.contract_summary.forbidden_secret_bundle_retained_dossier_artifacts
        acceptance_evidence_id = [string]$productionAcceptanceDossierGuardResult.contract_summary.acceptance_evidence_id
        acceptance_evidence_manifest_sha256 = [string]$productionAcceptanceDossierGuardResult.contract_summary.acceptance_evidence_manifest_sha256
        checked_files = $productionAcceptanceDossierGuardResult.checked_files
    }
    production_promotion_preflight_guard = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $ProductionPromotionPreflightGuardEvidenceFile
        check_count = @($productionPromotionPreflightGuardResult.checks).Count
        source_requirements = [int]$productionPromotionPreflightGuardResult.contract_summary.source_requirements
        synthetic_binding_checks = [int]$productionPromotionPreflightGuardResult.contract_summary.synthetic_binding_checks
        synthetic_negative_cases = [int]$productionPromotionPreflightGuardResult.contract_summary.synthetic_negative_cases
        site_mode_enabled = [bool]$productionPromotionPreflightGuardResult.contract_summary.site_mode_enabled
        site_mode_checks = [int]$productionPromotionPreflightGuardResult.contract_summary.site_mode_checks
        checked_files = $productionPromotionPreflightGuardResult.checked_files
    }
    production_dossier_verification_suite_proof = [pscustomobject]@{
        evidence = Get-ArtifactRecord -Path $ProductionDossierVerificationSuiteProofEvidenceFile
        check_count = [int]$productionDossierVerificationSuiteProofResult.check_count
        test_exit_code = [int]$productionDossierVerificationSuiteProofResult.test_exit_code
        stdout_line_count = [int]$productionDossierVerificationSuiteProofResult.stdout_line_count
        checked_files = $productionDossierVerificationSuiteProofResult.checked_files
    }
    production_dossier_live_evidence_readiness = [pscustomobject]@{
        writer_source = Get-ArtifactRecord -Path $productionDossierLiveEvidenceReadinessWriterPath
        product_requirements = 8
        required_source_locks = @(
            'productionProductRequirementTraceability',
            'product_requirement_live_evidence_readiness',
            'product_requirements_ready',
            'per-product-requirement live-evidence readiness',
            'semanticLiveEvidenceRequirements',
            'addSemanticLiveEvidenceChecks',
            'semantic live-evidence artifact has exact expected secure-transmission kind',
            'semantic live-evidence artifact records required production booleans',
            'semantic live-evidence artifact records required production thresholds',
            'requiredEvidenceArtifacts',
            'inspectSemanticEvidenceArtifactRefs',
            'semantic live-evidence artifact has evidenceArtifacts map',
            'semantic live-evidence artifact has evidenceArtifactSha256 map',
            'evidenceArtifacts keys exactly match required evidence artifacts',
            'semantic evidence artifact ${evidenceArtifactName} has SHA-256 binding',
            'semantic live-evidence artifact retained evidence artifact paths are unique',
            'is not the live report artifact itself',
            'semantic live-evidence artifact retains required evidence artifacts',
            'signature verification report matches dossier site',
            'signature verification report keyId is accepted for signer',
            'linuxDataplaneCommissioningBoundaryChecks',
            'target host is a dedicated node-resident gateway/firewall worker',
            'contract requires fail-closed systemd ordering and gateway withdrawal evidence',
            'contract requires nftables default-drop, tuple, conntrack, expiry, replay, crash, and tamper evidence',
            'contract requires reviewed strongSwan/IKEv2, XFRM, PQ/rekey, CRL, broker-address, assertion, and revocation evidence',
            'contract requires HA, local-health withdrawal, and no-bypass evidence',
            'firewall operations require 300-tunnel N-1 workload and soak evidence',
            'retains Linux dataplane commissioning guard check',
            'kubeadmHaBootstrapBoundaryChecks',
            'cluster template uses external API load-balancer endpoint',
            'worker join cannot create a control plane',
            'cluster validator verifies gateway/firewall capacity after largest zone loss',
            'gateway/firewall workers retain at least two nodes after the largest single-zone loss',
            'retains kubeadm HA bootstrap guard check',
            'onpremDependenciesCommissioningBoundaryChecks',
            'PostgreSQL HA evidence covers TLS, migrations through 015, failover, restore, capacity, and RPO/RTO',
            'CA/revocation evidence covers offline root, issuing HA, lifecycle CA, CRL',
            'IdP/MFA evidence covers production IdP, token contract, MFA freshness',
            'network no-bypass evidence covers API LB, TLS pass-through, per-gateway endpoints',
            'retains on-prem dependencies commissioning guard check',
            'externalHaServicesBoundaryChecks',
            'PostgreSQL external HA acceptance retains topology, TLS, failover',
            'identity/PKI acceptance retains production IdP/MFA, OIDC/JWKS claim behavior',
            'DNS/NTP acceptance retains authoritative and resolver failover',
            'Kubernetes/network acceptance retains API/etcd, CNI, load-balancer SNI/client IP',
            'offline registry/monitoring/backup acceptance retains registry HA',
            'target matrix covers failure domains, normal/failover/disaster modes',
            'retains external HA services guard check',
            'operationsResilienceBoundaryChecks',
            'observability/audit acceptance retains dashboard, alert, audit-chain, SIEM/WORM',
            'backup/restore acceptance retains PostgreSQL, isolated restore, etcd',
            'rollback/break-glass acceptance retains offline bundle, Helm values, database restore',
            'support bundle script encrypts to age recipient, writes manifest, redacts sensitive headers/fields',
            'retains operations resilience guard check',
            'securityAssuranceBoundaryChecks',
            'all assurance review requirements are retained',
            'all penetration-test requirements are retained',
            'all key-ceremony and secrets requirements are retained',
            'risk register requires owner, scope, compensating controls',
            'retains security assurance guard check',
            'offlineSupplyChainBoundaryChecks',
            'workload image names exactly match the four project workloads',
            'offline verifier rejects sentinels, unsafe paths, duplicate/missing required rows',
            'Dockerfile pins Node and NGINX base images by digest',
            'version pins forbid stable/latest substitution',
            'retains offline supply-chain guard check',
            'productionIdentityPkiBoundaryChecks',
            'identity/MFA acceptance requires production IdP',
            'device certificate acceptance requires no-PFX CSR lifecycle',
            'certificate renewal requires RA-attested rotated CSR keys before CA issuance',
            'RA attestation binds device id, CSR SHA-256, and public-key SPKI SHA-256',
            'tunnel route requires current MFA and verified device certificate for tunnel assertions',
            'retains production identity/PKI guard check',
            'adminControlPlaneBoundaryChecks',
            'administrator access acceptance requires jump host, CIDR, negative tests, MFA, reauth, CSRF, and audit evidence',
            'contract records exact commissioned admin portal source CIDRs that are canonical, unique, and narrow',
            'contract records exact commissioned admin jump hosts and administrator devices',
            'server binds production OIDC administrator sessions to commissioned administrator-device IDs and rejects password-admin bypass',
            'retains admin control-plane guard check',
            'brokerEdgeMtlsCrlBoundaryChecks',
            'SNI/load-balancer acceptance requires dedicated broker SNI',
            'NGINX mTLS acceptance requires client CA/CRL',
            'revocation rollout acceptance requires current/no/revoked/expired certificate tests',
            'tunnel broker routes require the verified mTLS peer thumbprint for assertions and gateway operations',
            'retains broker edge mTLS/CRL guard check',
            'vpnHaTrafficBoundaryChecks',
            'topology requires four gateway/firewall workers across at least three failure domains',
            'topology requires 300 sessions before and after one gateway loss',
            'topology capacity math proves configured per-gateway session limits',
            'workload profile requires rekey, reconnect storm, policy removal, and revocation under load',
            'retained evidence exactly names load, traffic-profile, failover',
            'retains VPN HA traffic guard check',
            'gatewayFleetLifecycleBoundaryChecks',
            'fleet topology requires four gateway/firewall workers, three failure domains',
            'admin lifecycle requires disabled-by-default gateways, activate/drain/disable',
            'readiness, lease, capacity, and ACK requirements have positive finite heartbeat/lease bounds',
            'failover policy requires fresh gateway assertions, no arbitrary selection, token revocation',
            'server route code gates admission on active ready lease-current ACK-fresh below-capacity gateway state',
            'retains gateway fleet lifecycle guard check',
            'externalAccessNoBypassBoundaryChecks',
            'portal/broker load balancer uses L4 TLS pass-through',
            'shared UDP VIP is explicitly forbidden',
            'protected application VIPs route only behind gateway/firewall',
            'direct access is denied from all non-tunnel and infrastructure network classes',
            'product charter requires protected applications only through tunnel/firewall',
            'retains external-access no-bypass guard check',
            'strongSwanIpsecTargetPacketPathReport',
            'vpnHa300UserFailoverSoakReport',
            'windowsClientReleaseBoundaryChecks',
            'package acceptance requires signed install/update/rollback/repair/uninstall and SBOM evidence',
            'identity acceptance forbids PFX/password prompts and requires TPM/RA',
            'network bypass acceptance requires WFP pre-readiness, early boot, ACL',
            'tunnel acceptance requires reviewed IKEv2/IPsec, exact gateway binding',
            'retains Windows release guard check',
            'windowsClientInstallerEnrollmentReport',
            'windowsClientInstallerEnrollmentBoundaryChecks',
            'installer trust-anchor requirements forbid PFX/password bundles and require prompt-free public trust anchors',
            'TPM enrollment requirements retain Microsoft Platform Crypto Provider, non-exportable LocalMachine key',
            'certificate lifecycle client sends only public CSR/attestation material and accepts revocation only as HTTP 204',
            'Windows client UI tells users passwords and authenticator codes stay in the system browser and no certificate bundle password is requested',
            'retains Windows installer/enrollment guard check',
            'windowsClientAppGuardDnsBoundaryChecks',
            'WFP ALE application guard requires ALE_AUTH_CONNECT v4/v6',
            'protected DNS transition requires exact signed bootstrap resolvers',
            'DNS abuse negative matrix covers spoofing, resolver exfiltration, DoH/DoT/DoQ/QUIC',
            'runtime source applies WFP before readiness, requires healthy endpoint matching WFP policy',
            'retains Windows app-guard/DNS guard check',
            'windowsClientBypassBoundaryChecks',
            'WFP and network bypass matrix covers early boot, IPv4, IPv6, route, adapter, DNS transition',
            'identity, certificate, and tunnel matrix forbids PFX/password enrollment',
            'installer and operations matrix requires signed package, executable inventory/WFP parity',
            'status page keeps Windows target hardware bypass evidence as a production blocker',
            'retains Windows bypass guard check',
            'windowsClientProductionPromotionReport',
            'noPfxNoPasswordProduction',
            'windowsClientProductionPromotionBoundaryChecks',
            'no PFX/password distribution',
            'tunnel and IPsec promotion requires approved IKEv2/IPsec, negotiated IKE profile, target packet path, no non-IPsec fallback, gateway binding, rekey, failover, and capacity evidence',
            'WFP, DNS, and no-bypass promotion requires early boot fail-closed',
            'retains Windows client production-promotion guard check'
        )
        proof_boundary = 'Retains and hash-binds the production live-evidence readiness writer source in the handoff manifest. It proves the checklist source still maps live evidence to the eight product requirements and semantically validates critical JSON live reports with SHA-256-bound, distinct, non-self-referential retained semantic evidence; it is not itself completed live on-prem evidence.'
    }
    kubernetes_ha_render = if ($SkipHaRender) {
        [pscustomobject]@{ skipped = $true; reason = 'SkipHaRender was supplied' }
    } else {
        [pscustomobject]@{
            skipped = $false
            verifier_log = Get-ArtifactRecord -Path $haRenderLog
            result = $haRender
        }
    }
    kubernetes_production_guard = if ($SkipHaRender) {
        [pscustomobject]@{ skipped = $true; reason = 'SkipHaRender was supplied' }
    } else {
        [pscustomobject]@{
            skipped = $false
            verifier_log = Get-ArtifactRecord -Path $productionGuardLog
            result = $productionGuard
        }
    }
    proof_boundary = 'Demo and packaging evidence only. Production still requires commissioned on-prem cluster, CNI, load balancer, HA database/CA/IdP/DNS, strongSwan/IPsec target hardware, physical no-bypass, and signed release acceptance.'
}

$artifactCount = Get-ManifestArtifactRecordCount -Value $manifest
$minimumArtifactCount = if ($SkipHaRender) { 37 } else { 38 }
Assert-True ($artifactCount -ge $minimumArtifactCount) "Evidence manifest retained only $artifactCount artifact records; expected at least $minimumArtifactCount."
$manifest | Add-Member -NotePropertyName artifact_count -NotePropertyValue $artifactCount

$manifestPath = Join-Path $OutputDirectory 'manifest.json'
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($manifestPath, (($manifest | ConvertTo-Json -Depth 12) + "`n"), $utf8NoBom)
Write-Host "Evidence manifest written to $manifestPath"
$manifest | ConvertTo-Json -Compress -Depth 12
