[CmdletBinding()]
param(
    [string]$ManifestPath
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)

function Resolve-LatestManifest {
    $parent = Join-Path $root 'deploy\runtime\tunnel\evidence'
    $standaloneManifests = @(Get-ChildItem -LiteralPath $parent -Directory -Filter 'demo-evidence-manifest-*' -ErrorAction SilentlyContinue |
        ForEach-Object {
            [pscustomobject]@{
                path = Join-Path $_.FullName 'manifest.json'
                proof_pack_root = $null
            }
        } |
        Where-Object { Test-Path -LiteralPath $_.path -PathType Leaf })
    $proofPackManifests = @(Get-ChildItem -LiteralPath $parent -Directory -Filter 'local-proof-pack-*' -ErrorAction SilentlyContinue |
        ForEach-Object {
            [pscustomobject]@{
                path = Join-Path $_.FullName 'demo-evidence-manifest\manifest.json'
                proof_pack_root = $_.FullName
            }
        } |
        Where-Object { Test-Path -LiteralPath $_.path -PathType Leaf })
    $candidates = @($standaloneManifests + $proofPackManifests | ForEach-Object {
        $candidate = $_
        $item = Get-Item -LiteralPath $candidate.path
        $manifest = $null
        $proofPackSummary = $null
        try {
            $manifest = Read-JsonFile -Path $item.FullName
        }
        catch {
            $manifest = $null
        }
        if ($null -ne $candidate.proof_pack_root) {
            $summaryPath = Join-Path ([string]$candidate.proof_pack_root) 'summary.json'
            if (Test-Path -LiteralPath $summaryPath -PathType Leaf) {
                try {
                    $proofPackSummary = Read-JsonFile -Path $summaryPath
                }
                catch {
                    $proofPackSummary = $null
                }
            }
        }
        [pscustomobject]@{
            path = $item.FullName
            last_write_time_utc = $item.LastWriteTimeUtc
            manifest = $manifest
            proof_pack_root = $candidate.proof_pack_root
            proof_pack_summary = $proofPackSummary
        }
    } | Where-Object {
        $null -ne $_.manifest -and
        [string]$_.manifest.kind -eq 'secure-transmission.demo-evidence-manifest.v1' -and
        (
            $null -eq $_.proof_pack_root -or
            (
                $null -ne $_.proof_pack_summary -and
                [string]$_.proof_pack_summary.kind -eq 'secure-transmission.local-proof-pack.v1' -and
                [string]$_.proof_pack_summary.result -eq 'success'
            )
        )
    } | Sort-Object last_write_time_utc -Descending)

    if ($candidates.Count -eq 0) {
        throw "No demo evidence manifest was found under $parent."
    }

    # Pick the newest successful manifest by default. Do not prefer an older
    # "full" Helm-render proof pack over a fresher successful SkipHaRender pack:
    # doing so can resurrect stale source-lock evidence after verifier hardening.
    return [string]$candidates[0].path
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

function Assert-StringArrayMatches {
    param(
        [AllowNull()]
        [object]$Actual,
        [AllowNull()]
        [object]$Expected,
        [Parameter(Mandatory)]
        [string]$Label
    )

    $expectedItems = @(Assert-StringArray -Value $Expected -ExpectedCount @($Expected).Count -Label "$Label manifest values")
    $actualItems = @(Assert-StringArray -Value $Actual -ExpectedCount $expectedItems.Count -Label "$Label evidence values")
    for ($index = 0; $index -lt $actualItems.Count; $index += 1) {
        Assert-True ([string]$actualItems[$index] -eq [string]$expectedItems[$index]) "$Label value mismatch."
    }
}

function Assert-ArtifactHash {
    param(
        [Parameter(Mandatory)]
        [object]$Artifact,
        [Parameter(Mandatory)]
        [string]$Label
    )

    Assert-True ($null -ne $Artifact.path) "$Label lacks an artifact path."
    Assert-True ($null -ne $Artifact.sha256) "$Label lacks a SHA-256 digest."
    Assert-True ([string]$Artifact.sha256 -match '^[a-f0-9]{64}$') "$Label has an invalid SHA-256 digest."
    Assert-True (Test-Path -LiteralPath ([string]$Artifact.path) -PathType Leaf) "$Label artifact file is missing."
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath ([string]$Artifact.path)).Hash.ToLowerInvariant()
    Assert-True ($actual -eq [string]$Artifact.sha256) "$Label artifact hash mismatch."
    return [string]$Artifact.path
}

if (-not $ManifestPath) {
    $ManifestPath = Resolve-LatestManifest
}
elseif (Test-Path -LiteralPath $ManifestPath -PathType Container) {
    $directManifestPath = Join-Path $ManifestPath 'manifest.json'
    $proofPackManifestPath = Join-Path $ManifestPath 'demo-evidence-manifest\manifest.json'
    if (Test-Path -LiteralPath $directManifestPath -PathType Leaf) {
        $ManifestPath = $directManifestPath
    }
    elseif (Test-Path -LiteralPath $proofPackManifestPath -PathType Leaf) {
        $ManifestPath = $proofPackManifestPath
    }
    else {
        $ManifestPath = $directManifestPath
    }
}

$ManifestPath = (Resolve-Path -LiteralPath $ManifestPath).Path
$manifest = Read-JsonFile -Path $ManifestPath
Assert-True ([string]$manifest.kind -eq 'secure-transmission.demo-evidence-manifest.v1') 'Manifest has an unexpected kind.'
Assert-True ($null -ne $manifest.artifact_count) 'Manifest lacks a self-recorded artifact_count.'

$artifactCount = 0

$demoSummaryPath = Assert-ArtifactHash -Artifact $manifest.demo_acceptance.summary -Label 'demo acceptance summary'
$artifactCount += 1
$demoSummary = Read-JsonFile -Path $demoSummaryPath
Assert-True ([string]$demoSummary.kind -eq 'secure-transmission.demo-acceptance-evidence.v1') 'Demo acceptance summary has an unexpected kind.'
Assert-True ([string]$demoSummary.result -eq 'success') 'Demo acceptance summary did not pass.'
$verifyAll = @($demoSummary.steps | Where-Object { $_.name -eq 'verify-all-bundles' } | Select-Object -Last 1)
Assert-True ($verifyAll.Count -eq 1) 'Demo acceptance summary lacks verify-all-bundles.'
Assert-True ([int]$verifyAll[0].exit_code -eq 0) 'verify-all-bundles did not pass.'
Assert-True ([int]$manifest.demo_acceptance.checked_bundles -eq [int]$verifyAll[0].parsed_json.checked_bundles) 'Manifest checked_bundles does not match demo summary.'
Assert-True ([string]$manifest.demo_acceptance.direct_denial -eq [string]$verifyAll[0].parsed_json.direct_denial) 'Manifest direct_denial does not match demo summary.'
Assert-True ([string]$manifest.demo_acceptance.direct_denial -eq 'verified') 'Manifest lacks direct-denial proof.'
$diagnoseBundles = @($demoSummary.steps | Where-Object { $_.name -eq 'diagnose-client-bundles' } | Select-Object -Last 1)
Assert-True ($diagnoseBundles.Count -eq 1) 'Demo acceptance summary lacks diagnose-client-bundles.'
Assert-True ([int]$diagnoseBundles[0].exit_code -eq 0) 'diagnose-client-bundles did not pass.'
Assert-True ([int]$manifest.demo_acceptance.diagnosed_bundles -eq [int]$diagnoseBundles[0].parsed_json.checked_bundles) 'Manifest diagnosed_bundles does not match demo summary.'
Assert-True ([int]$manifest.demo_acceptance.diagnosed_bundles -eq [int]$manifest.demo_acceptance.checked_bundles) 'Manifest diagnosed_bundles does not match checked_bundles.'
Assert-True ([bool]$manifest.demo_acceptance.integrity_manifest_verified_all_bundles) 'Manifest lacks client-bundle integrity-manifest verification proof.'
Assert-True ([bool]$diagnoseBundles[0].parsed_json.integrity_manifest_verified_all_bundles) 'Demo acceptance summary lacks client-bundle integrity-manifest verification proof.'
Assert-True ([bool]$manifest.demo_acceptance.pfx_password_matches_all_bundles) 'Manifest lacks PFX/password/private-key diagnosis proof.'
Assert-True ([bool]$diagnoseBundles[0].parsed_json.pfx_password_matches_all_bundles) 'Demo acceptance summary lacks PFX/password/private-key diagnosis proof.'
Assert-True ([bool](Get-OptionalProperty -Object $manifest.demo_acceptance -Name 'required_demo_tcp_reachability_present_all_bundles' -Default $false)) 'Manifest lacks TCP 8443/9443 reachability proof for every copied client bundle.'
Assert-True ([bool](Get-OptionalProperty -Object $diagnoseBundles[0].parsed_json -Name 'required_demo_tcp_reachability_present_all_bundles' -Default $false)) 'Demo acceptance summary did not prove TCP 8443/9443 reachability for every copied client bundle.'
$manifestRequirePromptFreeDemoRoot = Get-OptionalProperty -Object $manifest.demo_acceptance -Name 'require_prompt_free_demo_root' -Default $null
$summaryRequirePromptFreeDemoRoot = Get-OptionalProperty -Object $diagnoseBundles[0].parsed_json -Name 'require_prompt_free_demo_root' -Default $false
Assert-True ($null -ne $manifestRequirePromptFreeDemoRoot -and $manifestRequirePromptFreeDemoRoot -is [bool]) 'Manifest lacks the prompt-free demo root requirement flag.'
Assert-True ([bool]$manifestRequirePromptFreeDemoRoot -eq [bool]$summaryRequirePromptFreeDemoRoot) 'Manifest prompt-free demo root requirement flag does not match demo summary.'
$manifestPromptFreeDemoRootReadyAllBundles = Get-OptionalProperty -Object $manifest.demo_acceptance -Name 'prompt_free_demo_root_ready_all_bundles' -Default $null
$summaryPromptFreeDemoRootReadyAllBundles = Get-OptionalProperty -Object $diagnoseBundles[0].parsed_json -Name 'prompt_free_demo_root_ready_all_bundles' -Default $null
Assert-True ($null -ne $manifestPromptFreeDemoRootReadyAllBundles -and $manifestPromptFreeDemoRootReadyAllBundles -is [bool]) 'Manifest lacks prompt-free demo root trust readiness status for every copied client bundle.'
Assert-True ($null -ne $summaryPromptFreeDemoRootReadyAllBundles -and $summaryPromptFreeDemoRootReadyAllBundles -is [bool]) 'Demo acceptance summary did not retain prompt-free demo root trust readiness status for every copied client bundle.'
Assert-True ([bool](Get-OptionalProperty -Object $manifest.demo_acceptance -Name 'ready_for_browser_demo_all_bundles' -Default $false)) 'Manifest lacks proof that every copied client bundle is ready for browser demo.'
Assert-True ([bool](Get-OptionalProperty -Object $diagnoseBundles[0].parsed_json -Name 'ready_for_browser_demo_all_bundles' -Default $false)) 'Demo acceptance summary did not prove every copied client bundle is ready for browser demo.'
Assert-True (-not [bool]$manifest.demo_acceptance.client_bundle_diagnosis_import_attempted) 'Manifest says client-bundle diagnosis attempted certificate import.'
Assert-True (-not [bool]$diagnoseBundles[0].parsed_json.certificate_import_attempted) 'Demo acceptance summary says client-bundle diagnosis attempted certificate import.'
Assert-True ([bool]$manifest.demo_acceptance.production_enrollment_guard_rejected_all_bundles) 'Manifest lacks proof that the production enrollment guard rejects every demo PFX bundle.'
Assert-True ([bool]$diagnoseBundles[0].parsed_json.production_enrollment_guard_rejected_all_bundles) 'Demo acceptance summary lacks proof that the production enrollment guard rejects every demo PFX bundle.'
Assert-True (-not [bool]$manifest.demo_acceptance.production_enrollment_guard_certificate_import_attempted) 'Manifest says production enrollment guard attempted certificate import.'
Assert-True (-not [bool]$diagnoseBundles[0].parsed_json.production_enrollment_guard_certificate_import_attempted) 'Demo acceptance summary says production enrollment guard attempted certificate import.'
$diagnosedBundleResults = @(Get-OptionalProperty -Object $diagnoseBundles[0].parsed_json -Name 'results' -Default @())
Assert-True ($diagnosedBundleResults.Count -eq [int]$diagnoseBundles[0].parsed_json.checked_bundles) 'Demo acceptance summary diagnose-client-bundles result count does not match checked_bundles.'
foreach ($bundleResult in $diagnosedBundleResults) {
    Assert-True ([string](Get-OptionalProperty -Object $bundleResult -Name 'bundle_directory') -ne '') 'Demo acceptance summary retained a bundle result without a bundle directory.'
    $bundleDiagnosisRecord = Get-OptionalProperty -Object $bundleResult -Name 'parsed_json'
    Assert-True ([string](Get-OptionalProperty -Object $bundleDiagnosisRecord -Name 'action') -eq 'diagnose-client-bundle') 'Demo acceptance summary retained a bundle result that did not come from diagnose-client-bundle.'
    Assert-True ([bool](Get-OptionalProperty -Object $bundleDiagnosisRecord -Name 'required_evidence_present' -Default $false)) 'Demo acceptance summary retained a bundle result without required_evidence_present.'
    Assert-True ([bool](Get-OptionalProperty -Object $bundleDiagnosisRecord -Name 'required_demo_tcp_reachability_present' -Default $false)) 'Demo acceptance summary retained a bundle result without TCP 8443/9443 reachability proof.'
    $bundlePromptFreeDemoRootReady = Get-OptionalProperty -Object $bundleDiagnosisRecord -Name 'prompt_free_demo_root_ready' -Default $null
    Assert-True ($null -ne $bundlePromptFreeDemoRootReady -and $bundlePromptFreeDemoRootReady -is [bool]) 'Demo acceptance summary retained a bundle result without prompt-free demo root trust readiness status.'
    Assert-True ([bool](Get-OptionalProperty -Object $bundleDiagnosisRecord -Name 'ready_for_browser_demo' -Default $false)) 'Demo acceptance summary retained a bundle result that is not ready for browser demo.'
    Assert-True ([string](Get-OptionalProperty -Object $bundleDiagnosisRecord -Name 'browser_400_guidance') -match 'browser 400') 'Demo acceptance summary retained a bundle result without browser 400 guidance.'
    $innerBundleDiagnosis = Get-OptionalProperty -Object $bundleDiagnosisRecord -Name 'diagnosis'
    Assert-True (-not [bool](Get-OptionalProperty -Object $innerBundleDiagnosis -Name 'certificate_import_attempted' -Default $true)) 'Demo acceptance summary retained a helper diagnosis that attempted certificate import.'
    $innerPromptFreeDemoRootReady = Get-OptionalProperty -Object $innerBundleDiagnosis -Name 'prompt_free_demo_root_ready' -Default $null
    Assert-True ($null -ne $innerPromptFreeDemoRootReady -and $innerPromptFreeDemoRootReady -is [bool]) 'Demo acceptance summary retained an inner diagnosis without prompt-free demo root trust readiness status.'
    Assert-True ([bool](Get-OptionalProperty -Object $innerBundleDiagnosis -Name 'admin_portal_tcp_reachable' -Default $false)) 'Demo acceptance summary retained an inner diagnosis without admin portal TCP reachability.'
    Assert-True ([bool](Get-OptionalProperty -Object $innerBundleDiagnosis -Name 'protected_application_tcp_reachable' -Default $false)) 'Demo acceptance summary retained an inner diagnosis without protected application TCP reachability.'
    Assert-True ([int](Get-OptionalProperty -Object $bundleResult -Name 'production_enrollment_guard_exit_code' -Default 0) -ne 0) 'Demo acceptance summary retained a production enrollment guard result that did not fail closed.'
    Assert-True ([bool](Get-OptionalProperty -Object $bundleResult -Name 'production_enrollment_guard_rejected_demo_bundle' -Default $false)) 'Demo acceptance summary retained a bundle result without per-bundle production enrollment guard rejection.'
    Assert-True (-not [bool](Get-OptionalProperty -Object $bundleResult -Name 'production_enrollment_guard_certificate_import_attempted' -Default $false)) 'Demo acceptance summary retained a production enrollment guard result that attempted certificate import.'
}
$verifyTunnelLogin = @($demoSummary.steps | Where-Object { $_.name -eq 'verify-tunnel-login' } | Select-Object -Last 1)
$summaryTunnelLoginRequested = [bool](Get-OptionalProperty -Object $demoSummary -Name 'tunnel_login_proof_requested' -Default $false)
$manifestTunnelLoginRequested = [bool](Get-OptionalProperty -Object $manifest.demo_acceptance -Name 'tunnel_login_proof_requested' -Default $false)
$manifestTunnelLoginProof = Get-OptionalProperty -Object $manifest.demo_acceptance -Name 'tunnel_login_proof' -Default $null
Assert-True ($manifestTunnelLoginRequested -eq $summaryTunnelLoginRequested) 'Manifest tunnel-login proof request flag does not match demo summary.'
Assert-True ((-not $summaryTunnelLoginRequested) -or $verifyTunnelLogin.Count -eq 1) 'Demo acceptance summary requested tunnel-login proof but lacks verify-tunnel-login.'
$manifestTunnelLoginRetained = [bool](Get-OptionalProperty -Object $manifestTunnelLoginProof -Name 'retained' -Default $false)
Assert-True ($manifestTunnelLoginRetained -eq ($verifyTunnelLogin.Count -gt 0)) 'Manifest tunnel-login retained flag does not match demo summary.'
if ($verifyTunnelLogin.Count -gt 0) {
    Assert-True ([int]$verifyTunnelLogin[0].exit_code -eq 0) 'verify-tunnel-login did not pass.'
    Assert-True ([string]$verifyTunnelLogin[0].parsed_json.identity_source -eq 'demo-login') 'verify-tunnel-login did not prove demo-login identity source.'
    Assert-True ([string](Get-OptionalProperty -Object $manifestTunnelLoginProof -Name 'identity_source') -eq [string]$verifyTunnelLogin[0].parsed_json.identity_source) 'Manifest tunnel-login identity_source does not match demo summary.'
    Assert-True ([string](Get-OptionalProperty -Object $manifestTunnelLoginProof -Name 'identity_id') -eq [string]$verifyTunnelLogin[0].parsed_json.identity_id) 'Manifest tunnel-login identity_id does not match demo summary.'
    Assert-True ([string](Get-OptionalProperty -Object $manifestTunnelLoginProof -Name 'identity_id') -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$') 'Manifest tunnel-login identity_id is invalid.'
    Assert-True ([string](Get-OptionalProperty -Object $manifestTunnelLoginProof -Name 'decision') -eq [string]$verifyTunnelLogin[0].parsed_json.decision) 'Manifest tunnel-login decision does not match demo summary.'
    Assert-True ([long](Get-OptionalProperty -Object $manifestTunnelLoginProof -Name 'gateway_policy_epoch' -Default 0) -eq [long]$verifyTunnelLogin[0].parsed_json.gateway_policy_epoch) 'Manifest tunnel-login policy epoch does not match demo summary.'
    Assert-True ([string](Get-OptionalProperty -Object $manifestTunnelLoginProof -Name 'tls_protocol') -eq 'TLSv1.3') 'Manifest tunnel-login proof lacks client-to-gateway TLS 1.3.'
    if ([string](Get-OptionalProperty -Object $manifestTunnelLoginProof -Name 'decision') -eq 'allow') {
        Assert-True ([string](Get-OptionalProperty -Object $manifestTunnelLoginProof -Name 'backend_tls_protocol') -eq 'TLSv1.3') 'Manifest tunnel-login allow proof lacks gateway-to-backend TLS 1.3.'
    }
}

$packetPathGuardPath = Assert-ArtifactHash -Artifact $manifest.packet_path_ipsec.evidence -Label 'packet-path IPsec acceptance evidence'
$artifactCount += 1
$packetPathGuard = Read-JsonFile -Path $packetPathGuardPath
Assert-True ([string]$packetPathGuard.kind -eq 'secure-transmission.target-packet-path-acceptance-guard-result.v1') 'Packet-path IPsec acceptance evidence kind mismatch.'
Assert-True ([string]$packetPathGuard.result -eq [string]$manifest.packet_path_ipsec.status) 'Packet-path IPsec acceptance status mismatch.'
Assert-True ([string]$manifest.packet_path_ipsec.packet_path -eq 'linux-xfrm-ipsec-stxfrm0') 'Packet-path manifest does not bind the strongSwan XFRM target path.'
Assert-True ([bool]$manifest.packet_path_ipsec.strongswan_required) 'Packet-path manifest does not require strongSwan.'
Assert-True ([bool]$manifest.packet_path_ipsec.xfrm_ready) 'Packet-path manifest does not require XFRM readiness.'
Assert-True ([bool]$manifest.packet_path_ipsec.ikev2_udp500_and_4500_required) 'Packet-path manifest does not require IKEv2 UDP 500/4500 exposure.'
Assert-True ([bool]$manifest.packet_path_ipsec.rekey_under_load_required) 'Packet-path manifest does not require rekey-under-load evidence.'
Assert-True ([int]$packetPathGuard.contract_summary.minimum_concurrent_users -eq [int]$manifest.packet_path_ipsec.minimum_concurrent_users) 'Packet-path IPsec minimum concurrent user count mismatch.'

$capacityPath = Assert-ArtifactHash -Artifact $manifest.control_plane_capacity.evidence -Label 'control-plane capacity evidence'
$artifactCount += 1
$capacityText = Get-Content -Raw -LiteralPath $capacityPath
$capacityMatch = [regex]::Match($capacityText, '\{"kind":"secure-transmission\.software-capacity-result\.v1".*?\}')
Assert-True ($capacityMatch.Success) 'Capacity evidence lacks software-capacity JSON.'
$capacityResult = $capacityMatch.Value | ConvertFrom-Json
Assert-True ([int]$capacityResult.sessions -eq [int]$manifest.control_plane_capacity.sessions) 'Capacity sessions mismatch.'
Assert-True ([int]$capacityResult.sessions -ge 300) 'Capacity evidence is below 300 sessions.'
Assert-True ([int]$capacityResult.rejectedAtCapacity -eq [int]$manifest.control_plane_capacity.rejected_at_capacity) 'Capacity rejectedAtCapacity mismatch.'
Assert-True ([int]$manifest.control_plane_capacity.rejected_at_capacity -eq 1) 'Capacity evidence did not reject exactly one over-capacity candidate.'

$serverGatewayPolicyMaterializationPath = Assert-ArtifactHash -Artifact $manifest.server_gateway_policy_materialization.evidence -Label 'server gateway policy materialization evidence'
$artifactCount += 1
$serverGatewayPolicyMaterialization = Read-JsonFile -Path $serverGatewayPolicyMaterializationPath
Assert-True ([string]$serverGatewayPolicyMaterialization.kind -eq 'secure-transmission.server-gateway-policy-materialization-result.v1') 'Server gateway policy materialization evidence kind mismatch.'
Assert-True ([string]$serverGatewayPolicyMaterialization.result -eq 'pass') 'Server gateway policy materialization evidence did not pass.'
Assert-True ([int]$serverGatewayPolicyMaterialization.target_sessions -eq [int]$manifest.server_gateway_policy_materialization.target_sessions) 'Server gateway policy materialization target_sessions mismatch.'
Assert-True ([int]$serverGatewayPolicyMaterialization.target_sessions -ge 300) 'Server gateway policy materialization evidence is below 300 sessions.'
Assert-True ([int]$serverGatewayPolicyMaterialization.expected_tuple_count -eq [int]$manifest.server_gateway_policy_materialization.expected_tuple_count) 'Server gateway policy materialization tuple count mismatch.'
Assert-True ([int]$serverGatewayPolicyMaterialization.expected_tuple_count -eq [int]$serverGatewayPolicyMaterialization.target_sessions) 'Server gateway policy materialization did not expect one tuple per session.'
Assert-True ([string]$serverGatewayPolicyMaterialization.expected_first_source_ip -eq [string]$manifest.server_gateway_policy_materialization.expected_first_source_ip) 'Server gateway policy materialization first source IP mismatch.'
Assert-True ([string]$serverGatewayPolicyMaterialization.expected_first_source_ip -eq '10.90.10.2') 'Server gateway policy materialization first source IP changed.'
Assert-True ([string]$serverGatewayPolicyMaterialization.expected_last_source_ip -eq [string]$manifest.server_gateway_policy_materialization.expected_last_source_ip) 'Server gateway policy materialization last source IP mismatch.'
Assert-True ([string]$serverGatewayPolicyMaterialization.expected_last_source_ip -eq '10.90.11.47') 'Server gateway policy materialization last source IP changed.'
Assert-True ([string]$serverGatewayPolicyMaterialization.expected_destination_ip -eq [string]$manifest.server_gateway_policy_materialization.expected_destination_ip) 'Server gateway policy materialization destination IP mismatch.'
Assert-True ([string]$serverGatewayPolicyMaterialization.expected_protocol -eq [string]$manifest.server_gateway_policy_materialization.expected_protocol) 'Server gateway policy materialization protocol mismatch.'
Assert-True ([string]$serverGatewayPolicyMaterialization.expected_protocol -eq 'tcp') 'Server gateway policy materialization protocol changed.'
Assert-True ([int]$serverGatewayPolicyMaterialization.expected_destination_port -eq [int]$manifest.server_gateway_policy_materialization.expected_destination_port) 'Server gateway policy materialization destination port mismatch.'
Assert-True ([int]$serverGatewayPolicyMaterialization.expected_destination_port -eq 8443) 'Server gateway policy materialization destination port changed.'
foreach ($check in @($serverGatewayPolicyMaterialization.source_checks)) {
    Assert-True ([bool]$check.passed) "Server gateway policy materialization source check failed: $($check.name)"
}
Assert-True ([string]$serverGatewayPolicyMaterialization.gateway_policy_snapshot_file -eq 'server/src/domain/gateway-policy-snapshot.ts') 'Server gateway policy materialization evidence did not bind the signed firewall snapshot source.'
Assert-True ([string]$serverGatewayPolicyMaterialization.tunnel_route_file -eq 'server/src/routes/tunnel.ts') 'Server gateway policy materialization evidence did not bind the tunnel route source.'
Assert-True (@($serverGatewayPolicyMaterialization.gateway_policy_snapshot_safety_checks).Count -ge 8) 'Server gateway policy materialization evidence did not retain signed firewall snapshot source checks.'
foreach ($check in @($serverGatewayPolicyMaterialization.gateway_policy_snapshot_safety_checks)) {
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
    $matchingCheck = @($serverGatewayPolicyMaterialization.gateway_policy_snapshot_safety_checks | Where-Object { [string]$_.name -eq $requiredCheckName -and [bool]$_.passed })
    Assert-True ($matchingCheck.Count -gt 0) "Server gateway policy materialization evidence is missing required signed firewall snapshot source check: $requiredCheckName"
}
Assert-True ([string]$serverGatewayPolicyMaterialization.demo_device_access_domain_file -eq 'server/src/domain/demo-device-access.ts') 'Server gateway policy materialization evidence did not bind the demo device-access domain source.'
Assert-True ([string]$serverGatewayPolicyMaterialization.demo_device_access_route_file -eq 'server/src/routes/demo-device-access.ts') 'Server gateway policy materialization evidence did not bind the demo device-access route source.'
Assert-True ([string]$serverGatewayPolicyMaterialization.demo_device_access_domain_test_file -eq 'server/test/demo-device-access.test.ts') 'Server gateway policy materialization evidence did not bind the demo device-access domain tests.'
Assert-True ([string]$serverGatewayPolicyMaterialization.demo_device_access_route_test_file -eq 'server/test/demo-device-access-routes.test.ts') 'Server gateway policy materialization evidence did not bind the demo device-access route tests.'
Assert-True ([int]$serverGatewayPolicyMaterialization.demo_device_access_test_exit -eq [int]$manifest.server_gateway_policy_materialization.demo_device_access_test_exit) 'Server gateway policy materialization demo device-access test exit mismatch.'
Assert-True ([int]$serverGatewayPolicyMaterialization.demo_device_access_test_exit -eq 0) 'Server gateway policy materialization evidence did not retain a passing demo device-access test exit.'
Assert-True (@($serverGatewayPolicyMaterialization.demo_device_access_checks).Count -eq [int]$manifest.server_gateway_policy_materialization.demo_device_access_check_count) 'Server gateway policy materialization demo device-access check count mismatch.'
Assert-True ([int]$manifest.server_gateway_policy_materialization.demo_device_access_check_count -ge 10) 'Server gateway policy materialization evidence retained too few demo device-access checks.'
foreach ($check in @($serverGatewayPolicyMaterialization.demo_device_access_checks)) {
    Assert-True ([bool]$check.passed) "Server gateway policy demo device-access source check failed: $($check.name)"
}

$gatewayRevocationPath = Assert-ArtifactHash -Artifact $manifest.gateway_revocation_latency.evidence -Label 'gateway revocation latency evidence'
$artifactCount += 1
$gatewayRevocation = Read-JsonFile -Path $gatewayRevocationPath
Assert-True ([string]$gatewayRevocation.kind -eq 'secure-transmission.gateway-revocation-latency-result.v1') 'Gateway revocation evidence kind mismatch.'
Assert-True ([string]$gatewayRevocation.result -eq 'pass') 'Gateway revocation evidence did not pass.'
Assert-True ([int]$gatewayRevocation.target_sessions -eq [int]$manifest.gateway_revocation_latency.target_sessions) 'Gateway revocation target_sessions mismatch.'
Assert-True ([int]$gatewayRevocation.target_sessions -ge 300) 'Gateway revocation evidence is below 300 sessions.'
Assert-True ([int]$gatewayRevocation.killed_sessions -eq [int]$manifest.gateway_revocation_latency.killed_sessions) 'Gateway revocation killed_sessions mismatch.'
Assert-True ([int]$gatewayRevocation.killed_sessions -eq [int]$gatewayRevocation.target_sessions) 'Gateway revocation did not kill every target session.'
Assert-True ([double]$gatewayRevocation.duration_ms -le [double]$gatewayRevocation.threshold_ms) 'Gateway revocation exceeded its threshold.'

$firewallTupleRemovalPath = Assert-ArtifactHash -Artifact $manifest.firewall_tuple_removal.evidence -Label 'firewall tuple-removal evidence'
$artifactCount += 1
$firewallTupleRemoval = Read-JsonFile -Path $firewallTupleRemovalPath
Assert-True ([string]$firewallTupleRemoval.kind -eq 'secure-transmission.firewall-tuple-removal-result.v1') 'Firewall tuple-removal evidence kind mismatch.'
Assert-True ([string]$firewallTupleRemoval.result -eq 'pass') 'Firewall tuple-removal evidence did not pass.'
Assert-True ([int]$firewallTupleRemoval.target_sessions -eq [int]$manifest.firewall_tuple_removal.target_sessions) 'Firewall tuple-removal target_sessions mismatch.'
Assert-True ([int]$firewallTupleRemoval.target_sessions -ge 300) 'Firewall tuple-removal evidence is below 300 sessions.'
Assert-True ([int]$firewallTupleRemoval.removed_tuple_count -eq [int]$manifest.firewall_tuple_removal.removed_tuple_count) 'Firewall tuple-removal removed_tuple_count mismatch.'
Assert-True ([int]$firewallTupleRemoval.conntrack_deletes -eq [int]$manifest.firewall_tuple_removal.conntrack_deletes) 'Firewall tuple-removal conntrack_deletes mismatch.'
Assert-True ([bool]$firewallTupleRemoval.deleted_only_removed_tuples) 'Firewall tuple-removal deleted unexpected conntrack tuples.'
Assert-True ([int]$firewallTupleRemoval.pending_conntrack_deletes -eq 0) 'Firewall tuple-removal left pending conntrack deletes.'
Assert-True ([double]$firewallTupleRemoval.duration_ms -le [double]$firewallTupleRemoval.threshold_ms) 'Firewall tuple-removal exceeded its threshold.'

$revokeToFirewallPolicyPath = Assert-ArtifactHash -Artifact $manifest.revoke_to_firewall_policy.evidence -Label 'revoke-to-firewall policy evidence'
$artifactCount += 1
$revokeToFirewallPolicy = Read-JsonFile -Path $revokeToFirewallPolicyPath
Assert-True ([string]$revokeToFirewallPolicy.kind -eq 'secure-transmission.revoke-to-firewall-policy-result.v1') 'Revoke-to-firewall policy evidence kind mismatch.'
Assert-True ([string]$revokeToFirewallPolicy.result -eq 'pass') 'Revoke-to-firewall policy evidence did not pass.'
Assert-True ([string]$revokeToFirewallPolicy.admin_operation -eq [string]$manifest.revoke_to_firewall_policy.admin_operation) 'Revoke-to-firewall admin operation mismatch.'
Assert-True ([string]$revokeToFirewallPolicy.admin_operation -eq 'application_policy_removed') 'Revoke-to-firewall admin operation was not application_policy_removed.'
Assert-True ([int]$revokeToFirewallPolicy.target_sessions -eq [int]$manifest.revoke_to_firewall_policy.target_sessions) 'Revoke-to-firewall target_sessions mismatch.'
Assert-True ([int]$revokeToFirewallPolicy.target_sessions -ge 300) 'Revoke-to-firewall evidence is below 300 sessions.'
Assert-True ([int]$revokeToFirewallPolicy.initial_generation -eq [int]$manifest.revoke_to_firewall_policy.initial_generation) 'Revoke-to-firewall initial_generation mismatch.'
Assert-True ([int]$revokeToFirewallPolicy.post_revoke_generation -eq [int]$manifest.revoke_to_firewall_policy.post_revoke_generation) 'Revoke-to-firewall post_revoke_generation mismatch.'
Assert-True ([int]$revokeToFirewallPolicy.post_revoke_generation -gt [int]$revokeToFirewallPolicy.initial_generation) 'Revoke-to-firewall generation did not advance.'
Assert-True ([int]$revokeToFirewallPolicy.initial_policy_epoch -eq [int]$manifest.revoke_to_firewall_policy.initial_policy_epoch) 'Revoke-to-firewall initial_policy_epoch mismatch.'
Assert-True ([int]$revokeToFirewallPolicy.post_revoke_policy_epoch -eq [int]$manifest.revoke_to_firewall_policy.post_revoke_policy_epoch) 'Revoke-to-firewall post_revoke_policy_epoch mismatch.'
Assert-True ([int]$revokeToFirewallPolicy.post_revoke_policy_epoch -gt [int]$revokeToFirewallPolicy.initial_policy_epoch) 'Revoke-to-firewall signed policy epoch did not advance.'
Assert-True ([string]$revokeToFirewallPolicy.initial_payload_sha256 -ne [string]$revokeToFirewallPolicy.post_revoke_payload_sha256) 'Revoke-to-firewall signed payload hash did not change.'
Assert-True ([string]$revokeToFirewallPolicy.applied_policy_payload_sha256 -eq [string]$revokeToFirewallPolicy.post_revoke_payload_sha256) 'Revoke-to-firewall applied state is not bound to the post-revoke payload.'
Assert-True ([int]$revokeToFirewallPolicy.removed_tuple_count -eq [int]$manifest.revoke_to_firewall_policy.removed_tuple_count) 'Revoke-to-firewall removed_tuple_count mismatch.'
Assert-True ([int]$revokeToFirewallPolicy.removed_tuple_count -eq [int]$revokeToFirewallPolicy.target_sessions) 'Revoke-to-firewall did not remove one tuple per target session.'
Assert-True ([int]$revokeToFirewallPolicy.conntrack_deletes -eq [int]$manifest.revoke_to_firewall_policy.conntrack_deletes) 'Revoke-to-firewall conntrack_deletes mismatch.'
Assert-True ([int]$revokeToFirewallPolicy.conntrack_deletes -eq [int]$revokeToFirewallPolicy.target_sessions) 'Revoke-to-firewall did not delete conntrack for every revoked tuple.'
Assert-True ([bool]$revokeToFirewallPolicy.deleted_only_revoked_tuples) 'Revoke-to-firewall deleted unexpected conntrack tuples.'
Assert-True ([string]$revokeToFirewallPolicy.stale_policy_replay_status -eq 'rejected') 'Revoke-to-firewall stale policy replay was not rejected.'
Assert-True ([string]$revokeToFirewallPolicy.stale_policy_replay_code -eq [string]$manifest.revoke_to_firewall_policy.stale_policy_replay_code) 'Revoke-to-firewall stale replay code mismatch.'
Assert-True ([string]$revokeToFirewallPolicy.stale_policy_replay_code -eq 'REPLAY_ERROR') 'Revoke-to-firewall stale replay was not rejected as a replay.'
Assert-True ([string]$revokeToFirewallPolicy.stale_policy_epoch_status -eq 'rejected') 'Revoke-to-firewall stale policy epoch was not rejected.'
Assert-True ([string]$revokeToFirewallPolicy.stale_policy_epoch_code -eq [string]$manifest.revoke_to_firewall_policy.stale_policy_epoch_code) 'Revoke-to-firewall stale policy epoch code mismatch.'
Assert-True ([string]$revokeToFirewallPolicy.stale_policy_epoch_code -eq 'VALIDATION_ERROR') 'Revoke-to-firewall stale policy epoch was not rejected as a validation failure.'
Assert-True ([int]$revokeToFirewallPolicy.pending_conntrack_deletes -eq 0) 'Revoke-to-firewall left pending conntrack deletes.'
Assert-True ([double]$revokeToFirewallPolicy.duration_ms -le [double]$revokeToFirewallPolicy.threshold_ms) 'Revoke-to-firewall exceeded its threshold.'

$firewallProductionConfigGuardPath = Assert-ArtifactHash -Artifact $manifest.firewall_production_config_guard.evidence -Label 'firewall production config guard evidence'
$artifactCount += 1
$firewallProductionConfigGuard = Read-JsonFile -Path $firewallProductionConfigGuardPath
Assert-True ([string]$firewallProductionConfigGuard.kind -eq 'secure-transmission.firewall-production-config-guard-result.v1') 'Firewall production config guard evidence kind mismatch.'
Assert-True ([string]$firewallProductionConfigGuard.result -eq 'pass') 'Firewall production config guard evidence did not pass.'
Assert-True ([string]$firewallProductionConfigGuard.mode -eq [string]$manifest.firewall_production_config_guard.mode) 'Firewall production config guard mode mismatch.'
Assert-True ([string]$firewallProductionConfigGuard.accepted.gateway_id -eq [string]$manifest.firewall_production_config_guard.accepted_gateway_id) 'Firewall production config guard gateway ID mismatch.'
Assert-True ([int]$firewallProductionConfigGuard.accepted.watchdog_interval_ms -eq [int]$manifest.firewall_production_config_guard.accepted_watchdog_interval_ms) 'Firewall production config guard watchdog interval mismatch.'
Assert-True ([int]$firewallProductionConfigGuard.accepted.watchdog_interval_ms -le 1000) 'Firewall production config guard accepted a slow watchdog interval.'
Assert-True ([int]$firewallProductionConfigGuard.accepted.minimum_policy_epoch -eq [int]$manifest.firewall_production_config_guard.minimum_policy_epoch) 'Firewall production config guard minimum policy epoch mismatch.'
Assert-True ([int]$firewallProductionConfigGuard.accepted.minimum_policy_epoch -ge 1) 'Firewall production config guard did not retain a minimum signed policy epoch.'
Assert-True ([bool]$firewallProductionConfigGuard.accepted.allow_ipv6_tuples -eq $false) 'Firewall production config guard accepted IPv6 tuple application before commissioning.'
Assert-True ([bool]$firewallProductionConfigGuard.accepted.allow_ipv6_tuples -eq [bool]$manifest.firewall_production_config_guard.allow_ipv6_tuples) 'Firewall production config guard IPv6 tuple setting mismatch.'
Assert-True ([string]$firewallProductionConfigGuard.accepted.acknowledgement_signature_algorithm -eq 'SignedEnvelopeV2') 'Firewall production config guard did not retain SignedEnvelopeV2 ACK publication.'
Assert-True ([string]$firewallProductionConfigGuard.accepted.acknowledgement_signature_algorithm -eq [string]$manifest.firewall_production_config_guard.acknowledgement_signature_algorithm) 'Firewall production config guard acknowledgement algorithm mismatch.'
Assert-True ([string]$firewallProductionConfigGuard.accepted.acknowledgement_key_id -eq [string]$manifest.firewall_production_config_guard.acknowledgement_key_id) 'Firewall production config guard acknowledgement key ID mismatch.'
Assert-True ([string]$firewallProductionConfigGuard.accepted.acknowledgement_key_id -ne 'policy-2026-a') 'Firewall production config guard reused the policy key ID.'
Assert-True ([string]$firewallProductionConfigGuard.accepted.acknowledgement_ml_dsa65_key_id -ne '') 'Firewall production config guard did not retain an ML-DSA-65 acknowledgement key ID.'
Assert-True ([string]$firewallProductionConfigGuard.accepted.acknowledgement_ml_dsa65_key_id -eq [string]$manifest.firewall_production_config_guard.acknowledgement_ml_dsa65_key_id) 'Firewall production config guard ML-DSA-65 acknowledgement key ID mismatch.'
$firewallConfigRejected = @($firewallProductionConfigGuard.rejected)
Assert-True ($firewallConfigRejected.Count -ge 9) 'Firewall production config guard did not retain every rejection proof.'
foreach ($check in $firewallConfigRejected) {
    Assert-True ([bool]$check.passed) "Firewall production config guard rejection failed: $($check.name)"
}
$firewallConfigRejectedCodes = @($firewallConfigRejected | ForEach-Object { [string]$_.actual_code })
Assert-True (@($firewallConfigRejectedCodes | Where-Object { $_ -eq 'ACKNOWLEDGEMENT_REQUIRED' }).Count -eq 1) 'Firewall production config guard lacks missing-ack rejection.'
Assert-True (@($firewallConfigRejectedCodes | Where-Object { $_ -eq 'ACK_KEY_ID_OVERLAPS_POLICY_KEYRING' }).Count -eq 1) 'Firewall production config guard lacks overlapping-key rejection.'
Assert-True (@($firewallConfigRejectedCodes | Where-Object { $_ -eq 'ACK_SIGNED_ENVELOPE_V2_REQUIRED' }).Count -eq 1) 'Firewall production config guard lacks missing-SignedEnvelopeV2 rejection.'
Assert-True (@($firewallConfigRejected | Where-Object { [string]$_.name -eq 'SignedEnvelopeV2 ML-DSA provider command is malformed' -and [string]$_.actual_code -eq 'VALIDATION_ERROR' }).Count -eq 1) 'Firewall production config guard lacks malformed-SignedEnvelopeV2-provider rejection.'
Assert-True (@($firewallConfigRejectedCodes | Where-Object { $_ -eq 'ACK_PRIVATE_KEY_PATH_REUSED' }).Count -eq 1) 'Firewall production config guard lacks reused-private-key-path rejection.'
Assert-True (@($firewallConfigRejectedCodes | Where-Object { $_ -eq 'WATCHDOG_TOO_SLOW' }).Count -eq 1) 'Firewall production config guard lacks slow-watchdog rejection.'
Assert-True (@($firewallConfigRejectedCodes | Where-Object { $_ -eq 'POLICY_EPOCH_FLOOR_REQUIRED' }).Count -eq 1) 'Firewall production config guard lacks minimum-policy-epoch rejection.'
Assert-True (@($firewallConfigRejectedCodes | Where-Object { $_ -eq 'IPV6_TUPLES_NOT_COMMISSIONED' }).Count -eq 1) 'Firewall production config guard lacks uncommissioned-IPv6 rejection.'
Assert-True (@($firewallConfigRejectedCodes | Where-Object { $_ -eq 'PRODUCTION_FIREWALL_CONFIG_KEYS_MISMATCH' }).Count -eq 1) 'Firewall production config guard lacks unknown-shortcut-key rejection.'
foreach ($code in @($manifest.firewall_production_config_guard.rejected_codes)) {
    Assert-True ($firewallConfigRejectedCodes -contains [string]$code) "Firewall production config guard manifest code is absent from evidence: $code"
}
$firewallProductionConfigSourceChecks = @($firewallProductionConfigGuard.source_checks)
Assert-True ($firewallProductionConfigSourceChecks.Count -eq [int]$manifest.firewall_production_config_guard.source_checks) 'Firewall production config guard source-check count mismatch.'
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

$gatewayProductionConfigGuardPath = Assert-ArtifactHash -Artifact $manifest.gateway_production_config_guard.evidence -Label 'gateway production config guard evidence'
$artifactCount += 1
$gatewayProductionConfigGuard = Read-JsonFile -Path $gatewayProductionConfigGuardPath
Assert-True ([string]$gatewayProductionConfigGuard.kind -eq 'secure-transmission.gateway-production-config-guard-result.v1') 'Gateway production config guard evidence kind mismatch.'
Assert-True ([string]$gatewayProductionConfigGuard.result -eq 'pass') 'Gateway production config guard evidence did not pass.'
Assert-True ([string]$gatewayProductionConfigGuard.mode -eq [string]$manifest.gateway_production_config_guard.mode) 'Gateway production config guard mode mismatch.'
Assert-True ([string]$gatewayProductionConfigGuard.accepted.gateway_id -eq [string]$manifest.gateway_production_config_guard.accepted_gateway_id) 'Gateway production config guard gateway ID mismatch.'
Assert-True ([int]$gatewayProductionConfigGuard.accepted.policy_poll_interval_ms -eq [int]$manifest.gateway_production_config_guard.policy_poll_interval_ms) 'Gateway production config guard policy poll interval mismatch.'
Assert-True ([int]$gatewayProductionConfigGuard.accepted.policy_poll_interval_ms -le 3000) 'Gateway production config guard accepted slow policy polling.'
Assert-True ([string]$gatewayProductionConfigGuard.accepted.firewall_ack_signature_algorithm -eq 'SignedEnvelopeV2') 'Gateway production config guard did not retain SignedEnvelopeV2 firewall ACK verification.'
Assert-True ([string]$gatewayProductionConfigGuard.accepted.firewall_ack_signature_algorithm -eq [string]$manifest.gateway_production_config_guard.firewall_ack_signature_algorithm) 'Gateway production config guard firewall ACK algorithm mismatch.'
Assert-True ([string]$gatewayProductionConfigGuard.accepted.firewall_ack_signed_envelope_v2_mode -eq 'ga') 'Gateway production config guard did not retain SignedEnvelopeV2 firewall ACK GA mode.'
Assert-True ([string]$gatewayProductionConfigGuard.accepted.firewall_ack_signed_envelope_v2_mode -eq [string]$manifest.gateway_production_config_guard.firewall_ack_signed_envelope_v2_mode) 'Gateway production config guard firewall ACK V2 mode mismatch.'
Assert-True (@($gatewayProductionConfigGuard.accepted.firewall_ack_accepted_ml_dsa65_key_ids).Count -ge 1) 'Gateway production config guard did not retain accepted ML-DSA-65 acknowledgement key IDs.'
Assert-True ([int]$gatewayProductionConfigGuard.accepted.firewall_ack_maximum_staleness_ms -eq [int]$manifest.gateway_production_config_guard.firewall_ack_maximum_staleness_ms) 'Gateway production config guard firewall ACK staleness mismatch.'
Assert-True ([int]$gatewayProductionConfigGuard.accepted.firewall_ack_maximum_staleness_ms -le 5000) 'Gateway production config guard accepted loose firewall ACK freshness.'
Assert-True ([int]$gatewayProductionConfigGuard.accepted.runtime_heartbeat_interval_ms -eq [int]$manifest.gateway_production_config_guard.runtime_heartbeat_interval_ms) 'Gateway production config guard runtime heartbeat interval mismatch.'
Assert-True ([int]$gatewayProductionConfigGuard.accepted.runtime_heartbeat_interval_ms -le 5000) 'Gateway production config guard accepted slow runtime heartbeat.'
Assert-True ([int]$gatewayProductionConfigGuard.accepted.runtime_heartbeat_maximum_lease_ms -eq [int]$manifest.gateway_production_config_guard.runtime_heartbeat_maximum_lease_ms) 'Gateway production config guard runtime heartbeat lease mismatch.'
Assert-True ([int]$gatewayProductionConfigGuard.accepted.runtime_heartbeat_maximum_sessions -eq [int]$manifest.gateway_production_config_guard.runtime_heartbeat_maximum_sessions) 'Gateway production config guard runtime maximum sessions mismatch.'
Assert-True ([int]$gatewayProductionConfigGuard.accepted.max_concurrent_authorizations -eq [int]$manifest.gateway_production_config_guard.max_concurrent_authorizations) 'Gateway production config guard max concurrent authorizations mismatch.'
Assert-True ([int]$gatewayProductionConfigGuard.accepted.max_concurrent_authorizations -le [int]$gatewayProductionConfigGuard.accepted.runtime_heartbeat_maximum_sessions) 'Gateway production config guard accepted overcommitted concurrent authorizations.'
Assert-True ([int]$gatewayProductionConfigGuard.accepted.revocation_poll_interval_ms -eq [int]$manifest.gateway_production_config_guard.revocation_poll_interval_ms) 'Gateway production config guard revocation poll interval mismatch.'
Assert-True ([int]$gatewayProductionConfigGuard.accepted.revocation_poll_interval_ms -le 3000) 'Gateway production config guard accepted slow revocation polling.'
Assert-True ([int]$gatewayProductionConfigGuard.accepted.runtime_heartbeat_maximum_lease_ms -le 20000) 'Gateway production config guard accepted loose runtime lease.'
Assert-True ([int]$gatewayProductionConfigGuard.accepted.revocation_max_staleness_ms -eq [int]$manifest.gateway_production_config_guard.revocation_max_staleness_ms) 'Gateway production config guard revocation staleness mismatch.'
Assert-True ([int]$gatewayProductionConfigGuard.accepted.revocation_max_staleness_ms -le 30000) 'Gateway production config guard accepted loose revocation freshness.'
$gatewayConfigRejected = @($gatewayProductionConfigGuard.rejected)
Assert-True ($gatewayConfigRejected.Count -ge 13) 'Gateway production config guard did not retain every rejection proof.'
foreach ($check in $gatewayConfigRejected) {
    Assert-True ([bool]$check.passed) "Gateway production config guard rejection failed: $($check.name)"
}
$gatewayConfigRejectedCodes = @($gatewayConfigRejected | ForEach-Object { [string]$_.actual_code })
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
    Assert-True (@($gatewayConfigRejectedCodes | Where-Object { $_ -eq $code }).Count -eq 1) "Gateway production config guard lacks $code rejection."
}
foreach ($code in @($manifest.gateway_production_config_guard.rejected_codes)) {
    Assert-True ($gatewayConfigRejectedCodes -contains [string]$code) "Gateway production config guard manifest code is absent from evidence: $code"
}
$gatewayProductionConfigSourceChecks = @($gatewayProductionConfigGuard.source_checks)
Assert-True ($gatewayProductionConfigSourceChecks.Count -eq [int]$manifest.gateway_production_config_guard.source_checks) 'Gateway production config guard source-check count mismatch.'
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

$gatewayAckRotationPath = Assert-ArtifactHash -Artifact $manifest.gateway_ack_rotation.evidence -Label 'gateway acknowledgement key rotation evidence'
$artifactCount += 1
$gatewayAckRotation = Read-JsonFile -Path $gatewayAckRotationPath
Assert-True ([string]$gatewayAckRotation.kind -eq 'secure-transmission.gateway-ack-rotation-result.v1') 'Gateway acknowledgement key rotation evidence kind mismatch.'
Assert-True ([string]$gatewayAckRotation.result -eq 'pass') 'Gateway acknowledgement key rotation evidence did not pass.'
Assert-True ([string]$gatewayAckRotation.old_key_id -eq [string]$manifest.gateway_ack_rotation.old_key_id) 'Gateway acknowledgement key rotation old key ID mismatch.'
Assert-True ([string]$gatewayAckRotation.new_key_id -eq [string]$manifest.gateway_ack_rotation.new_key_id) 'Gateway acknowledgement key rotation new key ID mismatch.'
Assert-True ([string]$gatewayAckRotation.old_key_id -ne [string]$gatewayAckRotation.new_key_id) 'Gateway acknowledgement key rotation reused the old key ID.'
Assert-True ([string]$gatewayAckRotation.retired_key_status -eq [string]$manifest.gateway_ack_rotation.retired_key_status) 'Gateway acknowledgement key rotation retired-key status mismatch.'
Assert-True ([string]$gatewayAckRotation.retired_key_status -eq 'rejected') 'Gateway acknowledgement key rotation did not reject the retired key.'
Assert-True ([string]$gatewayAckRotation.retired_key_error -eq [string]$manifest.gateway_ack_rotation.retired_key_error) 'Gateway acknowledgement key rotation retired-key error mismatch.'
Assert-True ([string]$gatewayAckRotation.retired_key_error -eq 'not currently trusted') 'Gateway acknowledgement key rotation rejected the retired key for the wrong reason.'
Assert-True ([string]$gatewayAckRotation.fail_closed_generation_coverage_status -eq [string]$manifest.gateway_ack_rotation.fail_closed_generation_coverage_status) 'Gateway acknowledgement fail-closed generation-coverage status mismatch.'
Assert-True ([string]$gatewayAckRotation.fail_closed_generation_coverage_status -eq 'rejected') 'Gateway acknowledgement evidence did not reject stale fail-closed generation coverage.'
Assert-True ([string]$gatewayAckRotation.fail_closed_generation_coverage_error -eq [string]$manifest.gateway_ack_rotation.fail_closed_generation_coverage_error) 'Gateway acknowledgement fail-closed generation-coverage error mismatch.'
Assert-True ([string]$gatewayAckRotation.fail_closed_generation_coverage_error -eq 'does not cover the delivered policy generation') 'Gateway acknowledgement evidence rejected stale fail-closed generation coverage for the wrong reason.'
Assert-True ([string]$gatewayAckRotation.fail_closed_runtime_heartbeat_status -eq [string]$manifest.gateway_ack_rotation.fail_closed_runtime_heartbeat_status) 'Gateway acknowledgement fail-closed runtime heartbeat status mismatch.'
Assert-True ([string]$gatewayAckRotation.fail_closed_runtime_heartbeat_status -eq 'unavailable') 'Gateway acknowledgement runtime evidence did not report fail-closed as unavailable.'
Assert-True ([int]$gatewayAckRotation.fail_closed_runtime_firewall_generation -eq [int]$manifest.gateway_ack_rotation.fail_closed_runtime_firewall_generation) 'Gateway acknowledgement fail-closed runtime firewall generation mismatch.'
Assert-True ([int]$gatewayAckRotation.fail_closed_runtime_firewall_generation -eq 0) 'Gateway acknowledgement runtime evidence did not withhold an applied firewall generation during fail-closed.'
Assert-True ([string]$gatewayAckRotation.runtime_heartbeat_policy_epoch_status -eq [string]$manifest.gateway_ack_rotation.runtime_heartbeat_policy_epoch_status) 'Gateway acknowledgement runtime policy epoch status mismatch.'
Assert-True ([string]$gatewayAckRotation.runtime_heartbeat_policy_epoch_status -eq 'reported') 'Gateway acknowledgement runtime evidence did not retain signed policy-epoch reporting.'
Assert-True ([string]$gatewayAckRotation.misbound_acknowledgement_reader_status -eq [string]$manifest.gateway_ack_rotation.misbound_acknowledgement_reader_status) 'Gateway acknowledgement misbound-reader rejection status mismatch.'
Assert-True ([string]$gatewayAckRotation.misbound_acknowledgement_reader_status -eq 'rejected') 'Gateway acknowledgement evidence did not reject misbound reader output.'
Assert-True ([string]$gatewayAckRotation.misbound_acknowledgement_reader_error -eq [string]$manifest.gateway_ack_rotation.misbound_acknowledgement_reader_error) 'Gateway acknowledgement misbound-reader rejection error mismatch.'
Assert-True ([string]$gatewayAckRotation.misbound_acknowledgement_reader_error -eq 'FIREWALL_POLICY_ACKNOWLEDGEMENT_MISMATCH') 'Gateway acknowledgement evidence rejected misbound reader output for the wrong reason.'
Assert-True ([string]$gatewayAckRotation.fail_closed_runtime_admission_status -eq [string]$manifest.gateway_ack_rotation.fail_closed_runtime_admission_status) 'Gateway acknowledgement fail-closed runtime admission status mismatch.'
Assert-True ([string]$gatewayAckRotation.fail_closed_runtime_admission_status -eq 'denied') 'Gateway acknowledgement runtime evidence did not deny admission during fail-closed.'
Assert-True ([string]$gatewayAckRotation.fail_closed_runtime_admission_reason -eq [string]$manifest.gateway_ack_rotation.fail_closed_runtime_admission_reason) 'Gateway acknowledgement fail-closed runtime admission reason mismatch.'
Assert-True ([string]$gatewayAckRotation.fail_closed_runtime_admission_reason -eq 'gateway_not_ready') 'Gateway acknowledgement runtime evidence denied fail-closed admission for the wrong reason.'
foreach ($check in @($gatewayAckRotation.source_checks)) {
    Assert-True ([bool]$check.passed) "Gateway acknowledgement key rotation source check failed: $($check.name)"
}

$firewallGatewayAckRotationPath = Assert-ArtifactHash -Artifact $manifest.firewall_gateway_ack_rotation.evidence -Label 'firewall-to-gateway acknowledgement key rotation evidence'
$artifactCount += 1
$firewallGatewayAckRotation = Read-JsonFile -Path $firewallGatewayAckRotationPath
Assert-True ([string]$firewallGatewayAckRotation.kind -eq 'secure-transmission.firewall-gateway-ack-rotation-result.v1') 'Firewall-to-gateway acknowledgement key rotation evidence kind mismatch.'
Assert-True ([string]$firewallGatewayAckRotation.result -eq 'pass') 'Firewall-to-gateway acknowledgement key rotation evidence did not pass.'
Assert-True ([string]$firewallGatewayAckRotation.old_key_id -eq [string]$manifest.firewall_gateway_ack_rotation.old_key_id) 'Firewall-to-gateway acknowledgement key rotation old key ID mismatch.'
Assert-True ([string]$firewallGatewayAckRotation.new_key_id -eq [string]$manifest.firewall_gateway_ack_rotation.new_key_id) 'Firewall-to-gateway acknowledgement key rotation new key ID mismatch.'
Assert-True ([string]$firewallGatewayAckRotation.old_key_id -ne [string]$firewallGatewayAckRotation.new_key_id) 'Firewall-to-gateway acknowledgement key rotation reused the old key ID.'
Assert-True ([int]$firewallGatewayAckRotation.policy_epoch -eq [int]$manifest.firewall_gateway_ack_rotation.policy_epoch) 'Firewall-to-gateway acknowledgement key rotation policy epoch mismatch.'
Assert-True ([int]$firewallGatewayAckRotation.policy_epoch -ge 1) 'Firewall-to-gateway acknowledgement key rotation did not retain an applied policy epoch.'
Assert-True ([string]$firewallGatewayAckRotation.old_key_overlap_status -eq [string]$manifest.firewall_gateway_ack_rotation.old_key_overlap_status) 'Firewall-to-gateway acknowledgement key rotation old overlap status mismatch.'
Assert-True ([string]$firewallGatewayAckRotation.old_key_overlap_status -eq 'applied') 'Firewall-to-gateway acknowledgement key rotation did not accept the old key during overlap.'
Assert-True ([string]$firewallGatewayAckRotation.new_key_overlap_status -eq [string]$manifest.firewall_gateway_ack_rotation.new_key_overlap_status) 'Firewall-to-gateway acknowledgement key rotation new overlap status mismatch.'
Assert-True ([string]$firewallGatewayAckRotation.new_key_overlap_status -eq 'applied') 'Firewall-to-gateway acknowledgement key rotation did not accept the new key during overlap.'
Assert-True ([string]$firewallGatewayAckRotation.retired_old_key_status -eq [string]$manifest.firewall_gateway_ack_rotation.retired_old_key_status) 'Firewall-to-gateway acknowledgement key rotation retired old-key status mismatch.'
Assert-True ([string]$firewallGatewayAckRotation.retired_old_key_status -eq 'rejected') 'Firewall-to-gateway acknowledgement key rotation did not reject retired old-key material.'
Assert-True ([string]$firewallGatewayAckRotation.retired_old_key_code -eq [string]$manifest.firewall_gateway_ack_rotation.retired_old_key_code) 'Firewall-to-gateway acknowledgement key rotation retired old-key code mismatch.'
Assert-True ([string]$firewallGatewayAckRotation.retired_old_key_code -eq 'INVALID_FIREWALL_APPLY_ACKNOWLEDGEMENT') 'Firewall-to-gateway acknowledgement key rotation rejected retired old-key material for the wrong code.'
Assert-True ([string]$firewallGatewayAckRotation.retired_old_key_message -match 'not currently trusted') 'Firewall-to-gateway acknowledgement key rotation rejected retired old-key material for the wrong reason.'

$systemdDacGuardPath = Assert-ArtifactHash -Artifact $manifest.systemd_dac_guard.evidence -Label 'systemd DAC guard evidence'
$artifactCount += 1
$systemdDacGuard = Read-JsonFile -Path $systemdDacGuardPath
Assert-True ([string]$systemdDacGuard.kind -eq 'secure-transmission.systemd-dac-guard-result.v1') 'Systemd DAC guard evidence kind mismatch.'
Assert-True ([string]$systemdDacGuard.result -eq 'pass') 'Systemd DAC guard evidence did not pass.'
Assert-True (@($systemdDacGuard.checks).Count -eq [int]$manifest.systemd_dac_guard.check_count) 'Systemd DAC guard check count mismatch.'
Assert-True ([int]$manifest.systemd_dac_guard.check_count -ge 22) 'Systemd DAC guard evidence retained too few checks.'
foreach ($check in @($systemdDacGuard.checks)) {
    Assert-True ([bool]$check.passed) "Systemd DAC guard check failed: $($check.name)"
}

$linuxDataplaneCommissioningGuardPath = Assert-ArtifactHash -Artifact $manifest.linux_dataplane_commissioning_guard.evidence -Label 'Linux data-plane commissioning guard evidence'
$artifactCount += 1
$linuxDataplaneCommissioningGuard = Read-JsonFile -Path $linuxDataplaneCommissioningGuardPath
Assert-True ([string]$linuxDataplaneCommissioningGuard.kind -eq 'secure-transmission.linux-dataplane-commissioning-guard-result.v1') 'Linux data-plane commissioning guard evidence kind mismatch.'
Assert-True ([string]$linuxDataplaneCommissioningGuard.result -eq 'pass') 'Linux data-plane commissioning guard evidence did not pass.'
Assert-True (@($linuxDataplaneCommissioningGuard.checks).Count -eq [int]$manifest.linux_dataplane_commissioning_guard.check_count) 'Linux data-plane commissioning guard check count mismatch.'
Assert-True ([int]$manifest.linux_dataplane_commissioning_guard.check_count -ge 42) 'Linux data-plane commissioning guard evidence retained too few checks.'
Assert-True ([int]$linuxDataplaneCommissioningGuard.contract_summary.self_checks -eq [int]$manifest.linux_dataplane_commissioning_guard.self_checks) 'Linux data-plane commissioning guard self-check count mismatch.'
Assert-True ([int]$linuxDataplaneCommissioningGuard.contract_summary.self_checks -ge 8) 'Linux data-plane commissioning guard did not retain all target-host self-checks.'
Assert-True ([int]$linuxDataplaneCommissioningGuard.contract_summary.required_self_checks -eq [int]$manifest.linux_dataplane_commissioning_guard.required_self_checks) 'Linux data-plane commissioning guard required self-check count mismatch.'
Assert-True ([int]$linuxDataplaneCommissioningGuard.contract_summary.required_self_checks -eq 8) 'Linux data-plane commissioning guard required self-check count changed.'
Assert-True ([int]$linuxDataplaneCommissioningGuard.contract_summary.systemd_evidence_requirements -eq [int]$manifest.linux_dataplane_commissioning_guard.systemd_evidence_requirements) 'Linux data-plane commissioning guard systemd evidence requirement count mismatch.'
Assert-True ([int]$linuxDataplaneCommissioningGuard.contract_summary.systemd_evidence_requirements -ge 8) 'Linux data-plane commissioning guard retained too few systemd evidence requirements.'
Assert-True ([int]$linuxDataplaneCommissioningGuard.contract_summary.firewall_kernel_evidence_requirements -eq [int]$manifest.linux_dataplane_commissioning_guard.firewall_kernel_evidence_requirements) 'Linux data-plane commissioning guard firewall/kernel evidence requirement count mismatch.'
Assert-True ([int]$linuxDataplaneCommissioningGuard.contract_summary.firewall_kernel_evidence_requirements -ge 9) 'Linux data-plane commissioning guard retained too few firewall/kernel evidence requirements.'
Assert-True ([int]$linuxDataplaneCommissioningGuard.contract_summary.tunnel_gateway_evidence_requirements -eq [int]$manifest.linux_dataplane_commissioning_guard.tunnel_gateway_evidence_requirements) 'Linux data-plane commissioning guard tunnel/gateway evidence requirement count mismatch.'
Assert-True ([int]$linuxDataplaneCommissioningGuard.contract_summary.tunnel_gateway_evidence_requirements -ge 8) 'Linux data-plane commissioning guard retained too few tunnel/gateway evidence requirements.'
Assert-True ([int]$linuxDataplaneCommissioningGuard.contract_summary.ha_no_bypass_evidence_requirements -eq [int]$manifest.linux_dataplane_commissioning_guard.ha_no_bypass_evidence_requirements) 'Linux data-plane commissioning guard HA/no-bypass evidence requirement count mismatch.'
Assert-True ([int]$linuxDataplaneCommissioningGuard.contract_summary.ha_no_bypass_evidence_requirements -ge 9) 'Linux data-plane commissioning guard retained too few HA/no-bypass evidence requirements.'
Assert-True ([int]$linuxDataplaneCommissioningGuard.contract_summary.package_evidence_requirements -eq [int]$manifest.linux_dataplane_commissioning_guard.package_evidence_requirements) 'Linux data-plane commissioning guard package evidence requirement count mismatch.'
Assert-True ([int]$linuxDataplaneCommissioningGuard.contract_summary.package_evidence_requirements -ge 8) 'Linux data-plane commissioning guard retained too few package evidence requirements.'
Assert-True ([int]$linuxDataplaneCommissioningGuard.contract_summary.retained_evidence_artifacts -eq [int]$manifest.linux_dataplane_commissioning_guard.retained_evidence_artifacts) 'Linux data-plane commissioning guard retained evidence artifact count mismatch.'
Assert-True ([int]$linuxDataplaneCommissioningGuard.contract_summary.retained_evidence_artifacts -eq 8) 'Linux data-plane commissioning guard retained evidence artifact count changed.'
Assert-True ([int]$linuxDataplaneCommissioningGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$manifest.linux_dataplane_commissioning_guard.unique_retained_evidence_artifacts) 'Linux data-plane commissioning guard unique retained evidence artifact count mismatch.'
Assert-True ([int]$linuxDataplaneCommissioningGuard.contract_summary.unique_retained_evidence_artifacts -eq 8) 'Linux data-plane commissioning guard retained evidence artifact names are not unique.'
Assert-True ([int]$linuxDataplaneCommissioningGuard.contract_summary.forbidden_secret_material_evidence_artifacts -eq [int]$manifest.linux_dataplane_commissioning_guard.forbidden_secret_material_evidence_artifacts) 'Linux data-plane commissioning guard forbidden secret-material evidence artifact count mismatch.'
Assert-True ([int]$linuxDataplaneCommissioningGuard.contract_summary.forbidden_secret_material_evidence_artifacts -eq 0) 'Linux data-plane commissioning guard retained evidence artifact names imply secret material.'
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
    Assert-True (@($linuxDataplaneCommissioningGuard.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "Linux data-plane commissioning guard evidence missing boundary check: $requiredCheckName"
}
foreach ($check in @($linuxDataplaneCommissioningGuard.checks)) {
    Assert-True ([bool]$check.passed) "Linux data-plane commissioning guard check failed: $($check.name)"
}

$targetPacketPathAcceptanceGuardPath = Assert-ArtifactHash -Artifact $manifest.target_packet_path_acceptance_guard.evidence -Label 'target packet-path acceptance guard evidence'
$artifactCount += 1
$targetPacketPathAcceptanceGuard = Read-JsonFile -Path $targetPacketPathAcceptanceGuardPath
Assert-True ([string]$targetPacketPathAcceptanceGuard.kind -eq 'secure-transmission.target-packet-path-acceptance-guard-result.v1') 'Target packet-path acceptance guard evidence kind mismatch.'
Assert-True ([string]$targetPacketPathAcceptanceGuard.result -eq 'pass') 'Target packet-path acceptance guard evidence did not pass.'
Assert-True (@($targetPacketPathAcceptanceGuard.checks).Count -eq [int]$manifest.target_packet_path_acceptance_guard.check_count) 'Target packet-path acceptance guard check count mismatch.'
Assert-True ([int]$manifest.target_packet_path_acceptance_guard.check_count -ge 30) 'Target packet-path acceptance guard evidence retained too few checks.'
Assert-True ([int]$targetPacketPathAcceptanceGuard.contract_summary.gateway_firewall_target_requirements -eq [int]$manifest.target_packet_path_acceptance_guard.gateway_firewall_target_requirements) 'Target packet-path acceptance guard gateway/firewall target count mismatch.'
Assert-True ([int]$targetPacketPathAcceptanceGuard.contract_summary.gateway_firewall_target_requirements -ge 8) 'Target packet-path acceptance guard retained too few gateway/firewall target requirements.'
Assert-True ([int]$targetPacketPathAcceptanceGuard.contract_summary.windows_client_target_requirements -eq [int]$manifest.target_packet_path_acceptance_guard.windows_client_target_requirements) 'Target packet-path acceptance guard Windows client target count mismatch.'
Assert-True ([int]$targetPacketPathAcceptanceGuard.contract_summary.windows_client_target_requirements -ge 8) 'Target packet-path acceptance guard retained too few Windows client target requirements.'
Assert-True ([int]$targetPacketPathAcceptanceGuard.contract_summary.traffic_matrix_requirements -eq [int]$manifest.target_packet_path_acceptance_guard.traffic_matrix_requirements) 'Target packet-path acceptance guard traffic matrix count mismatch.'
Assert-True ([int]$targetPacketPathAcceptanceGuard.contract_summary.traffic_matrix_requirements -ge 10) 'Target packet-path acceptance guard retained too few traffic matrix requirements.'
Assert-True ([int]$targetPacketPathAcceptanceGuard.contract_summary.resilience_matrix_requirements -eq [int]$manifest.target_packet_path_acceptance_guard.resilience_matrix_requirements) 'Target packet-path acceptance guard resilience matrix count mismatch.'
Assert-True ([int]$targetPacketPathAcceptanceGuard.contract_summary.resilience_matrix_requirements -ge 10) 'Target packet-path acceptance guard retained too few resilience matrix requirements.'
Assert-True ([int]$targetPacketPathAcceptanceGuard.contract_summary.minimum_concurrent_users -eq [int]$manifest.target_packet_path_acceptance_guard.minimum_concurrent_users) 'Target packet-path acceptance guard minimum concurrent users mismatch.'
Assert-True ([int]$targetPacketPathAcceptanceGuard.contract_summary.minimum_concurrent_users -ge 300) 'Target packet-path acceptance guard retained fewer than 300 concurrent users.'
Assert-True ([int]$targetPacketPathAcceptanceGuard.contract_summary.retained_evidence_artifacts -eq [int]$manifest.target_packet_path_acceptance_guard.retained_evidence_artifacts) 'Target packet-path acceptance guard retained artifact count mismatch.'
Assert-True ([int]$targetPacketPathAcceptanceGuard.contract_summary.retained_evidence_artifacts -ge 23) 'Target packet-path acceptance guard retained too few evidence artifact names.'
Assert-True ([int]$targetPacketPathAcceptanceGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$manifest.target_packet_path_acceptance_guard.unique_retained_evidence_artifacts) 'Target packet-path acceptance guard unique retained artifact count mismatch.'
Assert-True ([int]$targetPacketPathAcceptanceGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$targetPacketPathAcceptanceGuard.contract_summary.retained_evidence_artifacts) 'Target packet-path acceptance guard retained evidence artifact names are not unique.'
Assert-True ([int]$targetPacketPathAcceptanceGuard.contract_summary.forbidden_secret_material_evidence_artifacts -eq [int]$manifest.target_packet_path_acceptance_guard.forbidden_secret_material_evidence_artifacts) 'Target packet-path acceptance guard forbidden secret-material evidence artifact count mismatch.'
Assert-True ([int]$targetPacketPathAcceptanceGuard.contract_summary.forbidden_secret_material_evidence_artifacts -eq 0) 'Target packet-path acceptance guard retained evidence artifact names imply secret material.'
foreach ($check in @($targetPacketPathAcceptanceGuard.checks)) {
    Assert-True ([bool]$check.passed) "Target packet-path acceptance guard check failed: $($check.name)"
}

$vpnHaTrafficAcceptanceGuardPath = Assert-ArtifactHash -Artifact $manifest.vpn_ha_traffic_acceptance_guard.evidence -Label 'VPN HA traffic acceptance guard evidence'
$artifactCount += 1
$vpnHaTrafficAcceptanceGuard = Read-JsonFile -Path $vpnHaTrafficAcceptanceGuardPath
Assert-True ([string]$vpnHaTrafficAcceptanceGuard.kind -eq 'secure-transmission.vpn-ha-traffic-acceptance-guard-result.v1') 'VPN HA traffic acceptance guard evidence kind mismatch.'
Assert-True ([string]$vpnHaTrafficAcceptanceGuard.result -eq 'pass') 'VPN HA traffic acceptance guard evidence did not pass.'
Assert-True (@($vpnHaTrafficAcceptanceGuard.checks).Count -eq [int]$manifest.vpn_ha_traffic_acceptance_guard.check_count) 'VPN HA traffic acceptance guard check count mismatch.'
Assert-True ([int]$manifest.vpn_ha_traffic_acceptance_guard.check_count -ge 27) 'VPN HA traffic acceptance guard evidence retained too few checks.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuard.contract_summary.gateway_firewall_workers -eq [int]$manifest.vpn_ha_traffic_acceptance_guard.gateway_firewall_workers) 'VPN HA traffic acceptance guard gateway worker count mismatch.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuard.contract_summary.gateway_firewall_workers -ge 4) 'VPN HA traffic acceptance guard did not retain four gateway/firewall workers.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuard.contract_summary.failure_domains -eq [int]$manifest.vpn_ha_traffic_acceptance_guard.failure_domains) 'VPN HA traffic acceptance guard failure-domain count mismatch.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuard.contract_summary.failure_domains -ge 3) 'VPN HA traffic acceptance guard did not retain three failure domains.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuard.contract_summary.required_sessions_before_failure -eq [int]$manifest.vpn_ha_traffic_acceptance_guard.required_sessions_before_failure) 'VPN HA traffic acceptance guard before-failure session count mismatch.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuard.contract_summary.required_sessions_before_failure -ge 300) 'VPN HA traffic acceptance guard did not retain 300 sessions before failure.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuard.contract_summary.failed_gateway_workers -eq [int]$manifest.vpn_ha_traffic_acceptance_guard.failed_gateway_workers) 'VPN HA traffic acceptance guard failed-gateway count mismatch.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuard.contract_summary.failed_gateway_workers -ge 1) 'VPN HA traffic acceptance guard did not retain a gateway-loss test.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuard.contract_summary.required_sessions_after_failure -eq [int]$manifest.vpn_ha_traffic_acceptance_guard.required_sessions_after_failure) 'VPN HA traffic acceptance guard after-failure session count mismatch.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuard.contract_summary.required_sessions_after_failure -ge 300) 'VPN HA traffic acceptance guard did not retain 300 sessions after failure.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuard.contract_summary.minimum_protected_applications -eq [int]$manifest.vpn_ha_traffic_acceptance_guard.minimum_protected_applications) 'VPN HA traffic acceptance guard protected-application count mismatch.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuard.contract_summary.minimum_protected_applications -ge 2) 'VPN HA traffic acceptance guard did not retain multi-application load.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuard.contract_summary.minimum_application_flows_per_session -eq [int]$manifest.vpn_ha_traffic_acceptance_guard.minimum_application_flows_per_session) 'VPN HA traffic acceptance guard flow count mismatch.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuard.contract_summary.minimum_application_flows_per_session -ge 2) 'VPN HA traffic acceptance guard did not retain multi-flow load.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuard.contract_summary.soak_duration_hours -eq [int]$manifest.vpn_ha_traffic_acceptance_guard.soak_duration_hours) 'VPN HA traffic acceptance guard soak duration mismatch.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuard.contract_summary.soak_duration_hours -ge 24) 'VPN HA traffic acceptance guard did not retain a 24-hour minimum soak.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuard.contract_summary.acceptance_evidence_requirements -eq [int]$manifest.vpn_ha_traffic_acceptance_guard.acceptance_evidence_requirements) 'VPN HA traffic acceptance guard evidence requirement count mismatch.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuard.contract_summary.acceptance_evidence_requirements -ge 13) 'VPN HA traffic acceptance guard retained too few acceptance evidence requirements.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuard.contract_summary.retained_evidence_artifacts -eq [int]$manifest.vpn_ha_traffic_acceptance_guard.retained_evidence_artifacts) 'VPN HA traffic acceptance guard retained artifact count mismatch.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuard.contract_summary.retained_evidence_artifacts -ge 15) 'VPN HA traffic acceptance guard retained too few evidence artifact names.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$manifest.vpn_ha_traffic_acceptance_guard.unique_retained_evidence_artifacts) 'VPN HA traffic acceptance guard unique retained artifact count mismatch.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$vpnHaTrafficAcceptanceGuard.contract_summary.retained_evidence_artifacts) 'VPN HA traffic acceptance guard retained evidence artifact names are not unique.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuard.contract_summary.forbidden_secret_material_evidence_artifacts -eq [int]$manifest.vpn_ha_traffic_acceptance_guard.forbidden_secret_material_evidence_artifacts) 'VPN HA traffic acceptance guard forbidden secret-material evidence artifact count mismatch.'
Assert-True ([int]$vpnHaTrafficAcceptanceGuard.contract_summary.forbidden_secret_material_evidence_artifacts -eq 0) 'VPN HA traffic acceptance guard retained evidence artifact names imply secret material.'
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
    Assert-True (@($vpnHaTrafficAcceptanceGuard.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "VPN HA traffic acceptance guard evidence missing boundary check: $requiredCheckName"
}
foreach ($check in @($vpnHaTrafficAcceptanceGuard.checks)) {
    Assert-True ([bool]$check.passed) "VPN HA traffic acceptance guard check failed: $($check.name)"
}

$gatewayFleetLifecycleAcceptanceGuardPath = Assert-ArtifactHash -Artifact $manifest.gateway_fleet_lifecycle_acceptance_guard.evidence -Label 'gateway fleet lifecycle acceptance guard evidence'
$artifactCount += 1
$gatewayFleetLifecycleAcceptanceGuard = Read-JsonFile -Path $gatewayFleetLifecycleAcceptanceGuardPath
Assert-True ([string]$gatewayFleetLifecycleAcceptanceGuard.kind -eq 'secure-transmission.gateway-fleet-lifecycle-acceptance-guard-result.v1') 'Gateway fleet lifecycle acceptance guard evidence kind mismatch.'
Assert-True ([string]$gatewayFleetLifecycleAcceptanceGuard.result -eq 'pass') 'Gateway fleet lifecycle acceptance guard evidence did not pass.'
Assert-True (@($gatewayFleetLifecycleAcceptanceGuard.checks).Count -eq [int]$manifest.gateway_fleet_lifecycle_acceptance_guard.check_count) 'Gateway fleet lifecycle acceptance guard check count mismatch.'
Assert-True ([int]$manifest.gateway_fleet_lifecycle_acceptance_guard.check_count -ge 29) 'Gateway fleet lifecycle acceptance guard evidence retained too few checks.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuard.contract_summary.fleet_topology_requirements -eq [int]$manifest.gateway_fleet_lifecycle_acceptance_guard.fleet_topology_requirements) 'Gateway fleet lifecycle acceptance guard fleet topology count mismatch.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuard.contract_summary.fleet_topology_requirements -ge 5) 'Gateway fleet lifecycle acceptance guard retained too few fleet topology requirements.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuard.contract_summary.admin_lifecycle_requirements -eq [int]$manifest.gateway_fleet_lifecycle_acceptance_guard.admin_lifecycle_requirements) 'Gateway fleet lifecycle acceptance guard admin lifecycle count mismatch.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuard.contract_summary.admin_lifecycle_requirements -ge 8) 'Gateway fleet lifecycle acceptance guard retained too few admin lifecycle requirements.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuard.contract_summary.readiness_lease_capacity_requirements -eq [int]$manifest.gateway_fleet_lifecycle_acceptance_guard.readiness_lease_capacity_requirements) 'Gateway fleet lifecycle acceptance guard readiness/lease/capacity count mismatch.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuard.contract_summary.readiness_lease_capacity_requirements -ge 6) 'Gateway fleet lifecycle acceptance guard retained too few readiness/lease/capacity requirements.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuard.contract_summary.failover_policy_requirements -eq [int]$manifest.gateway_fleet_lifecycle_acceptance_guard.failover_policy_requirements) 'Gateway fleet lifecycle acceptance guard failover policy count mismatch.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuard.contract_summary.failover_policy_requirements -ge 7) 'Gateway fleet lifecycle acceptance guard retained too few failover policy requirements.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuard.contract_summary.retained_evidence_artifacts -eq [int]$manifest.gateway_fleet_lifecycle_acceptance_guard.retained_evidence_artifacts) 'Gateway fleet lifecycle acceptance guard retained artifact count mismatch.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuard.contract_summary.retained_evidence_artifacts -ge 14) 'Gateway fleet lifecycle acceptance guard retained too few evidence artifact names.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$manifest.gateway_fleet_lifecycle_acceptance_guard.unique_retained_evidence_artifacts) 'Gateway fleet lifecycle acceptance guard unique retained artifact count mismatch.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$gatewayFleetLifecycleAcceptanceGuard.contract_summary.retained_evidence_artifacts) 'Gateway fleet lifecycle acceptance guard retained evidence artifact names are not unique.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuard.contract_summary.forbidden_secret_material_evidence_artifacts -eq [int]$manifest.gateway_fleet_lifecycle_acceptance_guard.forbidden_secret_material_evidence_artifacts) 'Gateway fleet lifecycle acceptance guard forbidden secret-material evidence artifact count mismatch.'
Assert-True ([int]$gatewayFleetLifecycleAcceptanceGuard.contract_summary.forbidden_secret_material_evidence_artifacts -eq 0) 'Gateway fleet lifecycle acceptance guard retained evidence artifact names imply secret material.'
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
    Assert-True (@($gatewayFleetLifecycleAcceptanceGuard.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "Gateway fleet lifecycle acceptance guard evidence missing boundary check: $requiredCheckName"
}
foreach ($check in @($gatewayFleetLifecycleAcceptanceGuard.checks)) {
    Assert-True ([bool]$check.passed) "Gateway fleet lifecycle acceptance guard check failed: $($check.name)"
}

$kubeadmHaBootstrapGuardPath = Assert-ArtifactHash -Artifact $manifest.kubeadm_ha_bootstrap_guard.evidence -Label 'kubeadm HA bootstrap guard evidence'
$artifactCount += 1
$kubeadmHaBootstrapGuard = Read-JsonFile -Path $kubeadmHaBootstrapGuardPath
Assert-True ([string]$kubeadmHaBootstrapGuard.kind -eq 'secure-transmission.kubeadm-ha-bootstrap-guard-result.v1') 'kubeadm HA bootstrap guard evidence kind mismatch.'
Assert-True ([string]$kubeadmHaBootstrapGuard.result -eq 'pass') 'kubeadm HA bootstrap guard evidence did not pass.'
Assert-True (@($kubeadmHaBootstrapGuard.checks).Count -eq [int]$manifest.kubeadm_ha_bootstrap_guard.check_count) 'kubeadm HA bootstrap guard check count mismatch.'
Assert-True ([int]$manifest.kubeadm_ha_bootstrap_guard.check_count -ge 40) 'kubeadm HA bootstrap guard evidence retained too few checks.'
Assert-True ([int]$kubeadmHaBootstrapGuard.layout_counts.control_planes -eq [int]$manifest.kubeadm_ha_bootstrap_guard.control_planes) 'kubeadm HA bootstrap guard control plane count mismatch.'
Assert-True ([int]$kubeadmHaBootstrapGuard.layout_counts.control_planes -eq 3) 'kubeadm HA bootstrap guard did not retain three control planes.'
Assert-True ([int]$kubeadmHaBootstrapGuard.layout_counts.control_workers -eq [int]$manifest.kubeadm_ha_bootstrap_guard.control_workers) 'kubeadm HA bootstrap guard control worker count mismatch.'
Assert-True ([int]$kubeadmHaBootstrapGuard.layout_counts.control_workers -eq 3) 'kubeadm HA bootstrap guard did not retain three control workers.'
Assert-True ([int]$kubeadmHaBootstrapGuard.layout_counts.gateway_workers -eq [int]$manifest.kubeadm_ha_bootstrap_guard.gateway_workers) 'kubeadm HA bootstrap guard gateway worker count mismatch.'
Assert-True ([int]$kubeadmHaBootstrapGuard.layout_counts.gateway_workers -eq 4) 'kubeadm HA bootstrap guard did not retain four gateway/firewall workers.'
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
    Assert-True (@($kubeadmHaBootstrapGuard.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "kubeadm HA bootstrap guard evidence missing boundary check: $requiredCheckName"
}
foreach ($check in @($kubeadmHaBootstrapGuard.checks)) {
    Assert-True ([bool]$check.passed) "kubeadm HA bootstrap guard check failed: $($check.name)"
}

$onpremSiteWorkbookGuardPath = Assert-ArtifactHash -Artifact $manifest.onprem_site_workbook_guard.evidence -Label 'on-prem site workbook guard evidence'
$artifactCount += 1
$onpremSiteWorkbookGuard = Read-JsonFile -Path $onpremSiteWorkbookGuardPath
Assert-True ([string]$onpremSiteWorkbookGuard.kind -eq 'secure-transmission.onprem-site-workbook-guard-result.v1') 'On-prem site workbook guard evidence kind mismatch.'
Assert-True ([string]$onpremSiteWorkbookGuard.result -eq 'pass') 'On-prem site workbook guard evidence did not pass.'
Assert-True (@($onpremSiteWorkbookGuard.checks).Count -eq [int]$manifest.onprem_site_workbook_guard.check_count) 'On-prem site workbook guard check count mismatch.'
Assert-True ([int]$manifest.onprem_site_workbook_guard.check_count -ge 39) 'On-prem site workbook guard evidence retained too few checks.'
Assert-True ([string]$onpremSiteWorkbookGuard.contract_summary.availability_mode -eq [string]$manifest.onprem_site_workbook_guard.availability_mode) 'On-prem site workbook guard availability mode mismatch.'
Assert-True ([string]$onpremSiteWorkbookGuard.contract_summary.availability_mode -eq 'external_failure_domains') 'On-prem site workbook guard did not require external failure domains.'
Assert-True ([int]$onpremSiteWorkbookGuard.contract_summary.failure_domains -eq [int]$manifest.onprem_site_workbook_guard.failure_domains) 'On-prem site workbook guard failure-domain count mismatch.'
Assert-True ([int]$onpremSiteWorkbookGuard.contract_summary.failure_domains -ge 3) 'On-prem site workbook guard retained too few failure domains.'
Assert-True ([string]$onpremSiteWorkbookGuard.contract_summary.database_mode -eq [string]$manifest.onprem_site_workbook_guard.database_mode) 'On-prem site workbook guard database mode mismatch.'
Assert-True ([string]$onpremSiteWorkbookGuard.contract_summary.database_mode -eq 'external_ha_postgresql') 'On-prem site workbook guard did not require external HA PostgreSQL.'
Assert-True ([string]$onpremSiteWorkbookGuard.contract_summary.database_tls_mode -eq [string]$manifest.onprem_site_workbook_guard.database_tls_mode) 'On-prem site workbook guard database TLS mode mismatch.'
Assert-True ([string]$onpremSiteWorkbookGuard.contract_summary.database_tls_mode -eq 'verify-full') 'On-prem site workbook guard did not require verify-full database TLS identity validation.'
Assert-True ([string]$onpremSiteWorkbookGuard.contract_summary.database_tls_server_name -eq [string]$manifest.onprem_site_workbook_guard.database_tls_server_name) 'On-prem site workbook guard database TLS server-name mismatch.'
Assert-True (-not [string]::IsNullOrWhiteSpace([string]$manifest.onprem_site_workbook_guard.database_tls_server_name)) 'On-prem site workbook guard lost the pinned database TLS server name.'
Assert-True ([int]$onpremSiteWorkbookGuard.contract_summary.dns_authoritative_servers -eq [int]$manifest.onprem_site_workbook_guard.dns_authoritative_servers) 'On-prem site workbook guard authoritative DNS count mismatch.'
Assert-True ([int]$onpremSiteWorkbookGuard.contract_summary.dns_authoritative_servers -ge 2) 'On-prem site workbook guard retained too few authoritative DNS servers.'
Assert-True ([int]$onpremSiteWorkbookGuard.contract_summary.dns_resolvers -eq [int]$manifest.onprem_site_workbook_guard.dns_resolvers) 'On-prem site workbook guard DNS resolver count mismatch.'
Assert-True ([int]$onpremSiteWorkbookGuard.contract_summary.dns_resolvers -ge 2) 'On-prem site workbook guard retained too few DNS resolvers.'
Assert-True ([int]$onpremSiteWorkbookGuard.contract_summary.ntp_servers -eq [int]$manifest.onprem_site_workbook_guard.ntp_servers) 'On-prem site workbook guard NTP count mismatch.'
Assert-True ([int]$onpremSiteWorkbookGuard.contract_summary.ntp_servers -ge 2) 'On-prem site workbook guard retained too few NTP servers.'
Assert-True ([int]$onpremSiteWorkbookGuard.contract_summary.vpn_gateway_instances -eq [int]$manifest.onprem_site_workbook_guard.vpn_gateway_instances) 'On-prem site workbook guard VPN gateway instance count mismatch.'
Assert-True ([int]$onpremSiteWorkbookGuard.contract_summary.vpn_gateway_instances -ge 4) 'On-prem site workbook guard retained too few VPN gateway instances.'
Assert-True ([int]$onpremSiteWorkbookGuard.contract_summary.firewall_instances -eq [int]$manifest.onprem_site_workbook_guard.firewall_instances) 'On-prem site workbook guard firewall instance count mismatch.'
Assert-True ([int]$onpremSiteWorkbookGuard.contract_summary.firewall_instances -ge 4) 'On-prem site workbook guard retained too few firewall instances.'
Assert-True ([int]$onpremSiteWorkbookGuard.contract_summary.vpn_surviving_capacity_after_one_loss -eq [int]$manifest.onprem_site_workbook_guard.vpn_surviving_capacity_after_one_loss) 'On-prem site workbook guard surviving capacity mismatch.'
Assert-True ([int]$onpremSiteWorkbookGuard.contract_summary.vpn_surviving_capacity_after_one_loss -ge 300) 'On-prem site workbook guard did not retain N+1 300-session surviving capacity.'
Assert-True ([int]$onpremSiteWorkbookGuard.contract_summary.forbidden_secret_material_names -eq [int]$manifest.onprem_site_workbook_guard.forbidden_secret_material_names) 'On-prem site workbook guard forbidden name count mismatch.'
Assert-True ([int]$onpremSiteWorkbookGuard.contract_summary.forbidden_secret_material_names -eq 0) 'On-prem site workbook guard retained secret-material-looking names.'
foreach ($check in @($onpremSiteWorkbookGuard.checks)) {
    Assert-True ([bool]$check.passed) "On-prem site workbook guard check failed: $($check.name)"
}

$onpremDependenciesCommissioningGuardPath = Assert-ArtifactHash -Artifact $manifest.onprem_dependencies_commissioning_guard.evidence -Label 'on-prem dependency commissioning guard evidence'
$artifactCount += 1
$onpremDependenciesCommissioningGuard = Read-JsonFile -Path $onpremDependenciesCommissioningGuardPath
Assert-True ([string]$onpremDependenciesCommissioningGuard.kind -eq 'secure-transmission.onprem-dependencies-commissioning-guard-result.v1') 'On-prem dependency commissioning guard evidence kind mismatch.'
Assert-True ([string]$onpremDependenciesCommissioningGuard.result -eq 'pass') 'On-prem dependency commissioning guard evidence did not pass.'
Assert-True (@($onpremDependenciesCommissioningGuard.checks).Count -eq [int]$manifest.onprem_dependencies_commissioning_guard.check_count) 'On-prem dependency commissioning guard check count mismatch.'
Assert-True ([int]$manifest.onprem_dependencies_commissioning_guard.check_count -ge 32) 'On-prem dependency commissioning guard evidence retained too few checks.'
Assert-True ([int]$onpremDependenciesCommissioningGuard.contract_summary.site_prerequisites -eq [int]$manifest.onprem_dependencies_commissioning_guard.site_prerequisites) 'On-prem dependency commissioning guard prerequisite count mismatch.'
Assert-True ([int]$onpremDependenciesCommissioningGuard.contract_summary.site_prerequisites -eq 8) 'On-prem dependency commissioning guard prerequisite count changed.'
Assert-True ([int]$onpremDependenciesCommissioningGuard.contract_summary.postgres_ha_evidence_requirements -eq [int]$manifest.onprem_dependencies_commissioning_guard.postgres_ha_evidence_requirements) 'On-prem dependency commissioning guard PostgreSQL HA evidence count mismatch.'
Assert-True ([int]$onpremDependenciesCommissioningGuard.contract_summary.postgres_ha_evidence_requirements -ge 7) 'On-prem dependency commissioning guard retained too few PostgreSQL HA evidence requirements.'
Assert-True ([int]$onpremDependenciesCommissioningGuard.contract_summary.ca_revocation_evidence_requirements -eq [int]$manifest.onprem_dependencies_commissioning_guard.ca_revocation_evidence_requirements) 'On-prem dependency commissioning guard CA/revocation evidence count mismatch.'
Assert-True ([int]$onpremDependenciesCommissioningGuard.contract_summary.ca_revocation_evidence_requirements -ge 7) 'On-prem dependency commissioning guard retained too few CA/revocation evidence requirements.'
Assert-True ([int]$onpremDependenciesCommissioningGuard.contract_summary.idp_mfa_evidence_requirements -eq [int]$manifest.onprem_dependencies_commissioning_guard.idp_mfa_evidence_requirements) 'On-prem dependency commissioning guard IdP/MFA evidence count mismatch.'
Assert-True ([int]$onpremDependenciesCommissioningGuard.contract_summary.idp_mfa_evidence_requirements -ge 7) 'On-prem dependency commissioning guard retained too few IdP/MFA evidence requirements.'
Assert-True ([int]$onpremDependenciesCommissioningGuard.contract_summary.dns_ntp_evidence_requirements -eq [int]$manifest.onprem_dependencies_commissioning_guard.dns_ntp_evidence_requirements) 'On-prem dependency commissioning guard DNS/NTP evidence count mismatch.'
Assert-True ([int]$onpremDependenciesCommissioningGuard.contract_summary.dns_ntp_evidence_requirements -ge 7) 'On-prem dependency commissioning guard retained too few DNS/NTP evidence requirements.'
Assert-True ([int]$onpremDependenciesCommissioningGuard.contract_summary.offline_registry_evidence_requirements -eq [int]$manifest.onprem_dependencies_commissioning_guard.offline_registry_evidence_requirements) 'On-prem dependency commissioning guard offline registry evidence count mismatch.'
Assert-True ([int]$onpremDependenciesCommissioningGuard.contract_summary.offline_registry_evidence_requirements -ge 6) 'On-prem dependency commissioning guard retained too few offline registry evidence requirements.'
Assert-True ([int]$onpremDependenciesCommissioningGuard.contract_summary.monitoring_audit_evidence_requirements -eq [int]$manifest.onprem_dependencies_commissioning_guard.monitoring_audit_evidence_requirements) 'On-prem dependency commissioning guard monitoring/audit evidence count mismatch.'
Assert-True ([int]$onpremDependenciesCommissioningGuard.contract_summary.monitoring_audit_evidence_requirements -ge 6) 'On-prem dependency commissioning guard retained too few monitoring/audit evidence requirements.'
Assert-True ([int]$onpremDependenciesCommissioningGuard.contract_summary.network_no_bypass_evidence_requirements -eq [int]$manifest.onprem_dependencies_commissioning_guard.network_no_bypass_evidence_requirements) 'On-prem dependency commissioning guard network no-bypass evidence count mismatch.'
Assert-True ([int]$onpremDependenciesCommissioningGuard.contract_summary.network_no_bypass_evidence_requirements -ge 7) 'On-prem dependency commissioning guard retained too few network no-bypass evidence requirements.'
Assert-True ([int]$onpremDependenciesCommissioningGuard.contract_summary.retained_evidence_artifacts -eq [int]$manifest.onprem_dependencies_commissioning_guard.retained_evidence_artifacts) 'On-prem dependency commissioning guard retained artifact count mismatch.'
Assert-True ([int]$onpremDependenciesCommissioningGuard.contract_summary.retained_evidence_artifacts -ge 10) 'On-prem dependency commissioning guard retained too few evidence artifact names.'
Assert-True ([int]$onpremDependenciesCommissioningGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$manifest.onprem_dependencies_commissioning_guard.unique_retained_evidence_artifacts) 'On-prem dependency commissioning guard unique retained artifact count mismatch.'
Assert-True ([int]$onpremDependenciesCommissioningGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$onpremDependenciesCommissioningGuard.contract_summary.retained_evidence_artifacts) 'On-prem dependency commissioning guard retained evidence artifact names are not unique.'
Assert-True ([int]$onpremDependenciesCommissioningGuard.contract_summary.forbidden_secret_material_retained_artifacts -eq [int]$manifest.onprem_dependencies_commissioning_guard.forbidden_secret_material_retained_artifacts) 'On-prem dependency commissioning guard forbidden secret-material retained artifact count mismatch.'
Assert-True ([int]$onpremDependenciesCommissioningGuard.contract_summary.forbidden_secret_material_retained_artifacts -eq 0) 'On-prem dependency commissioning guard retained evidence artifact names imply secret material.'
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
    Assert-True (@($onpremDependenciesCommissioningGuard.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "On-prem dependency commissioning guard evidence missing boundary check: $requiredCheckName"
}
foreach ($check in @($onpremDependenciesCommissioningGuard.checks)) {
    Assert-True ([bool]$check.passed) "On-prem dependency commissioning guard check failed: $($check.name)"
}

$externalHaServicesAcceptanceGuardPath = Assert-ArtifactHash -Artifact $manifest.external_ha_services_acceptance_guard.evidence -Label 'external HA services acceptance guard evidence'
$artifactCount += 1
$externalHaServicesAcceptanceGuard = Read-JsonFile -Path $externalHaServicesAcceptanceGuardPath
Assert-True ([string]$externalHaServicesAcceptanceGuard.kind -eq 'secure-transmission.external-ha-services-acceptance-guard-result.v1') 'External HA services acceptance guard evidence kind mismatch.'
Assert-True ([string]$externalHaServicesAcceptanceGuard.result -eq 'pass') 'External HA services acceptance guard evidence did not pass.'
Assert-True (@($externalHaServicesAcceptanceGuard.checks).Count -eq [int]$manifest.external_ha_services_acceptance_guard.check_count) 'External HA services acceptance guard check count mismatch.'
Assert-True ([int]$manifest.external_ha_services_acceptance_guard.check_count -ge 27) 'External HA services acceptance guard evidence retained too few checks.'
Assert-True ([int]$externalHaServicesAcceptanceGuard.contract_summary.postgres_requirements -eq [int]$manifest.external_ha_services_acceptance_guard.postgres_requirements) 'External HA services acceptance guard PostgreSQL count mismatch.'
Assert-True ([int]$externalHaServicesAcceptanceGuard.contract_summary.postgres_requirements -ge 8) 'External HA services acceptance guard retained too few PostgreSQL requirements.'
Assert-True ([int]$externalHaServicesAcceptanceGuard.contract_summary.identity_pki_requirements -eq [int]$manifest.external_ha_services_acceptance_guard.identity_pki_requirements) 'External HA services acceptance guard identity/PKI count mismatch.'
Assert-True ([int]$externalHaServicesAcceptanceGuard.contract_summary.identity_pki_requirements -ge 8) 'External HA services acceptance guard retained too few identity/PKI requirements.'
Assert-True ([int]$externalHaServicesAcceptanceGuard.contract_summary.dns_ntp_requirements -eq [int]$manifest.external_ha_services_acceptance_guard.dns_ntp_requirements) 'External HA services acceptance guard DNS/NTP count mismatch.'
Assert-True ([int]$externalHaServicesAcceptanceGuard.contract_summary.dns_ntp_requirements -ge 6) 'External HA services acceptance guard retained too few DNS/NTP requirements.'
Assert-True ([int]$externalHaServicesAcceptanceGuard.contract_summary.kubernetes_network_requirements -eq [int]$manifest.external_ha_services_acceptance_guard.kubernetes_network_requirements) 'External HA services acceptance guard Kubernetes/network count mismatch.'
Assert-True ([int]$externalHaServicesAcceptanceGuard.contract_summary.kubernetes_network_requirements -ge 8) 'External HA services acceptance guard retained too few Kubernetes/network requirements.'
Assert-True ([int]$externalHaServicesAcceptanceGuard.contract_summary.registry_monitoring_backup_requirements -eq [int]$manifest.external_ha_services_acceptance_guard.registry_monitoring_backup_requirements) 'External HA services acceptance guard registry/monitoring/backup count mismatch.'
Assert-True ([int]$externalHaServicesAcceptanceGuard.contract_summary.registry_monitoring_backup_requirements -ge 8) 'External HA services acceptance guard retained too few registry/monitoring/backup requirements.'
Assert-True ([int]$externalHaServicesAcceptanceGuard.contract_summary.target_matrix_requirements -eq [int]$manifest.external_ha_services_acceptance_guard.target_matrix_requirements) 'External HA services acceptance guard target-matrix count mismatch.'
Assert-True ([int]$externalHaServicesAcceptanceGuard.contract_summary.target_matrix_requirements -ge 5) 'External HA services acceptance guard retained too few target-matrix requirements.'
Assert-True ([int]$externalHaServicesAcceptanceGuard.contract_summary.retained_evidence_artifacts -eq [int]$manifest.external_ha_services_acceptance_guard.retained_evidence_artifacts) 'External HA services acceptance guard retained artifact count mismatch.'
Assert-True ([int]$externalHaServicesAcceptanceGuard.contract_summary.retained_evidence_artifacts -ge 14) 'External HA services acceptance guard retained too few evidence artifact names.'
Assert-True ([int]$externalHaServicesAcceptanceGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$manifest.external_ha_services_acceptance_guard.unique_retained_evidence_artifacts) 'External HA services acceptance guard unique retained artifact count mismatch.'
Assert-True ([int]$externalHaServicesAcceptanceGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$externalHaServicesAcceptanceGuard.contract_summary.retained_evidence_artifacts) 'External HA services acceptance guard retained evidence artifact names are not unique.'
Assert-True ([int]$externalHaServicesAcceptanceGuard.contract_summary.forbidden_secret_bundle_retained_artifacts -eq [int]$manifest.external_ha_services_acceptance_guard.forbidden_secret_bundle_retained_artifacts) 'External HA services acceptance guard forbidden secret-bundle retained artifact count mismatch.'
Assert-True ([int]$externalHaServicesAcceptanceGuard.contract_summary.forbidden_secret_bundle_retained_artifacts -eq 0) 'External HA services acceptance guard retained evidence artifact names imply secret bundles.'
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
    Assert-True (@($externalHaServicesAcceptanceGuard.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "External HA services acceptance guard evidence missing boundary check: $requiredCheckName"
}
foreach ($check in @($externalHaServicesAcceptanceGuard.checks)) {
    Assert-True ([bool]$check.passed) "External HA services acceptance guard check failed: $($check.name)"
}

$operationsResilienceAcceptanceGuardPath = Assert-ArtifactHash -Artifact $manifest.operations_resilience_acceptance_guard.evidence -Label 'operations resilience acceptance guard evidence'
$artifactCount += 1
$operationsResilienceAcceptanceGuard = Read-JsonFile -Path $operationsResilienceAcceptanceGuardPath
Assert-True ([string]$operationsResilienceAcceptanceGuard.kind -eq 'secure-transmission.operations-resilience-acceptance-guard-result.v1') 'Operations resilience acceptance guard evidence kind mismatch.'
Assert-True ([string]$operationsResilienceAcceptanceGuard.result -eq 'pass') 'Operations resilience acceptance guard evidence did not pass.'
Assert-True (@($operationsResilienceAcceptanceGuard.checks).Count -eq [int]$manifest.operations_resilience_acceptance_guard.check_count) 'Operations resilience acceptance guard check count mismatch.'
Assert-True ([int]$manifest.operations_resilience_acceptance_guard.check_count -ge 27) 'Operations resilience acceptance guard evidence retained too few checks.'
Assert-True ([int]$operationsResilienceAcceptanceGuard.contract_summary.observability_audit_requirements -eq [int]$manifest.operations_resilience_acceptance_guard.observability_audit_requirements) 'Operations resilience acceptance guard observability/audit count mismatch.'
Assert-True ([int]$operationsResilienceAcceptanceGuard.contract_summary.observability_audit_requirements -ge 8) 'Operations resilience acceptance guard retained too few observability/audit requirements.'
Assert-True ([int]$operationsResilienceAcceptanceGuard.contract_summary.backup_restore_requirements -eq [int]$manifest.operations_resilience_acceptance_guard.backup_restore_requirements) 'Operations resilience acceptance guard backup/restore count mismatch.'
Assert-True ([int]$operationsResilienceAcceptanceGuard.contract_summary.backup_restore_requirements -ge 8) 'Operations resilience acceptance guard retained too few backup/restore requirements.'
Assert-True ([int]$operationsResilienceAcceptanceGuard.contract_summary.rollback_break_glass_requirements -eq [int]$manifest.operations_resilience_acceptance_guard.rollback_break_glass_requirements) 'Operations resilience acceptance guard rollback/break-glass count mismatch.'
Assert-True ([int]$operationsResilienceAcceptanceGuard.contract_summary.rollback_break_glass_requirements -ge 8) 'Operations resilience acceptance guard retained too few rollback/break-glass requirements.'
Assert-True ([int]$operationsResilienceAcceptanceGuard.contract_summary.support_incident_requirements -eq [int]$manifest.operations_resilience_acceptance_guard.support_incident_requirements) 'Operations resilience acceptance guard support/incident count mismatch.'
Assert-True ([int]$operationsResilienceAcceptanceGuard.contract_summary.support_incident_requirements -ge 6) 'Operations resilience acceptance guard retained too few support/incident requirements.'
Assert-True ([int]$operationsResilienceAcceptanceGuard.contract_summary.retained_evidence_artifacts -eq [int]$manifest.operations_resilience_acceptance_guard.retained_evidence_artifacts) 'Operations resilience acceptance guard retained artifact count mismatch.'
Assert-True ([int]$operationsResilienceAcceptanceGuard.contract_summary.retained_evidence_artifacts -ge 11) 'Operations resilience acceptance guard retained too few evidence artifact names.'
Assert-True ([int]$operationsResilienceAcceptanceGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$manifest.operations_resilience_acceptance_guard.unique_retained_evidence_artifacts) 'Operations resilience acceptance guard unique retained artifact count mismatch.'
Assert-True ([int]$operationsResilienceAcceptanceGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$operationsResilienceAcceptanceGuard.contract_summary.retained_evidence_artifacts) 'Operations resilience acceptance guard retained evidence artifact names are not unique.'
Assert-True ([int]$operationsResilienceAcceptanceGuard.contract_summary.forbidden_secret_bundle_retained_artifacts -eq [int]$manifest.operations_resilience_acceptance_guard.forbidden_secret_bundle_retained_artifacts) 'Operations resilience acceptance guard forbidden secret-bundle retained artifact count mismatch.'
Assert-True ([int]$operationsResilienceAcceptanceGuard.contract_summary.forbidden_secret_bundle_retained_artifacts -eq 0) 'Operations resilience acceptance guard retained evidence artifact names imply secret bundles.'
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
    Assert-True (@($operationsResilienceAcceptanceGuard.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "Operations resilience acceptance guard evidence missing boundary check: $requiredCheckName"
}
foreach ($check in @($operationsResilienceAcceptanceGuard.checks)) {
    Assert-True ([bool]$check.passed) "Operations resilience acceptance guard check failed: $($check.name)"
}

$entropyKeyRotationAcceptanceGuardPath = Assert-ArtifactHash -Artifact $manifest.entropy_key_rotation_acceptance_guard.evidence -Label 'entropy/key-rotation acceptance guard evidence'
$artifactCount += 1
$entropyKeyRotationAcceptanceGuard = Read-JsonFile -Path $entropyKeyRotationAcceptanceGuardPath
Assert-True ([string]$entropyKeyRotationAcceptanceGuard.kind -eq 'secure-transmission.entropy-key-rotation-acceptance-guard-result.v1') 'Entropy/key-rotation acceptance guard evidence kind mismatch.'
Assert-True ([string]$entropyKeyRotationAcceptanceGuard.result -eq 'pass') 'Entropy/key-rotation acceptance guard evidence did not pass.'
Assert-True (@($entropyKeyRotationAcceptanceGuard.checks).Count -eq [int]$manifest.entropy_key_rotation_acceptance_guard.check_count) 'Entropy/key-rotation acceptance guard check count mismatch.'
Assert-True ([int]$manifest.entropy_key_rotation_acceptance_guard.check_count -ge 25) 'Entropy/key-rotation acceptance guard evidence retained too few checks.'
Assert-True ([int]$entropyKeyRotationAcceptanceGuard.contract_summary.crypto_claim_requirements -eq [int]$manifest.entropy_key_rotation_acceptance_guard.crypto_claim_requirements) 'Entropy/key-rotation acceptance guard crypto-claim requirement count mismatch.'
Assert-True ([int]$entropyKeyRotationAcceptanceGuard.contract_summary.crypto_claim_requirements -ge 8) 'Entropy/key-rotation acceptance guard retained too few crypto-claim requirements.'
Assert-True ([int]$entropyKeyRotationAcceptanceGuard.contract_summary.entropy_source_requirements -eq [int]$manifest.entropy_key_rotation_acceptance_guard.entropy_source_requirements) 'Entropy/key-rotation acceptance guard entropy-source requirement count mismatch.'
Assert-True ([int]$entropyKeyRotationAcceptanceGuard.contract_summary.entropy_source_requirements -ge 9) 'Entropy/key-rotation acceptance guard retained too few entropy-source requirements.'
Assert-True ([int]$entropyKeyRotationAcceptanceGuard.contract_summary.rotation_rekey_requirements -eq [int]$manifest.entropy_key_rotation_acceptance_guard.rotation_rekey_requirements) 'Entropy/key-rotation acceptance guard rotation/rekey requirement count mismatch.'
Assert-True ([int]$entropyKeyRotationAcceptanceGuard.contract_summary.rotation_rekey_requirements -ge 10) 'Entropy/key-rotation acceptance guard retained too few rotation/rekey requirements.'
Assert-True ([int]$entropyKeyRotationAcceptanceGuard.contract_summary.retained_evidence_artifacts -eq [int]$manifest.entropy_key_rotation_acceptance_guard.retained_evidence_artifacts) 'Entropy/key-rotation acceptance guard retained artifact count mismatch.'
Assert-True ([int]$entropyKeyRotationAcceptanceGuard.contract_summary.retained_evidence_artifacts -ge 18) 'Entropy/key-rotation acceptance guard retained too few evidence artifact names.'
Assert-True ([int]$entropyKeyRotationAcceptanceGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$manifest.entropy_key_rotation_acceptance_guard.unique_retained_evidence_artifacts) 'Entropy/key-rotation acceptance guard unique retained artifact count mismatch.'
Assert-True ([int]$entropyKeyRotationAcceptanceGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$entropyKeyRotationAcceptanceGuard.contract_summary.retained_evidence_artifacts) 'Entropy/key-rotation acceptance guard retained evidence artifact names are not unique.'
Assert-True ([int]$entropyKeyRotationAcceptanceGuard.contract_summary.forbidden_key_material_retained_artifacts -eq [int]$manifest.entropy_key_rotation_acceptance_guard.forbidden_key_material_retained_artifacts) 'Entropy/key-rotation acceptance guard forbidden key-material retained artifact count mismatch.'
Assert-True ([int]$entropyKeyRotationAcceptanceGuard.contract_summary.forbidden_key_material_retained_artifacts -eq 0) 'Entropy/key-rotation acceptance guard retained evidence artifact names imply key material.'
$entropyKeyRotationExactContractChecks = @(
    'checked file keys exactly match the entropy/key-rotation source contract',
    'contract top-level keys exactly match the entropy/key-rotation contract',
    'crypto claim keys exactly match the entropy/key-rotation contract',
    'entropy source keys exactly match the entropy/key-rotation contract',
    'rotation and rekey keys exactly match the entropy/key-rotation contract'
)
foreach ($requiredCheckName in $entropyKeyRotationExactContractChecks) {
    Assert-True (@($entropyKeyRotationAcceptanceGuard.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "Entropy/key-rotation acceptance guard evidence missing exact contract check: $requiredCheckName"
}
$entropyKeyRotationProductionBoundaryChecks = @(
    'all entropy source requirements are retained',
    'all rotation and rekey requirements are retained',
    'retained entropy/key-rotation evidence does not name raw QRNG key/seed, dummy-seed use, PFX, password, or private-key bundle artifacts',
    'product charter forbids quantum-encrypted marketing and defines the approved claim',
    'ACK rotation gates prove overlap and retired-key rejection'
)
foreach ($requiredCheckName in $entropyKeyRotationProductionBoundaryChecks) {
    Assert-True (@($entropyKeyRotationAcceptanceGuard.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "Entropy/key-rotation acceptance guard evidence missing production-boundary check: $requiredCheckName"
}
foreach ($check in @($entropyKeyRotationAcceptanceGuard.checks)) {
    Assert-True ([bool]$check.passed) "Entropy/key-rotation acceptance guard check failed: $($check.name)"
}

$securityAssuranceAcceptanceGuardPath = Assert-ArtifactHash -Artifact $manifest.security_assurance_acceptance_guard.evidence -Label 'security assurance acceptance guard evidence'
$artifactCount += 1
$securityAssuranceAcceptanceGuard = Read-JsonFile -Path $securityAssuranceAcceptanceGuardPath
Assert-True ([string]$securityAssuranceAcceptanceGuard.kind -eq 'secure-transmission.security-assurance-acceptance-guard-result.v1') 'Security assurance acceptance guard evidence kind mismatch.'
Assert-True ([string]$securityAssuranceAcceptanceGuard.result -eq 'pass') 'Security assurance acceptance guard evidence did not pass.'
Assert-True (@($securityAssuranceAcceptanceGuard.checks).Count -eq [int]$manifest.security_assurance_acceptance_guard.check_count) 'Security assurance acceptance guard check count mismatch.'
Assert-True ([int]$manifest.security_assurance_acceptance_guard.check_count -ge 27) 'Security assurance acceptance guard evidence retained too few checks.'
Assert-True ([int]$securityAssuranceAcceptanceGuard.contract_summary.assurance_review_requirements -eq [int]$manifest.security_assurance_acceptance_guard.assurance_review_requirements) 'Security assurance acceptance guard assurance review count mismatch.'
Assert-True ([int]$securityAssuranceAcceptanceGuard.contract_summary.assurance_review_requirements -ge 8) 'Security assurance acceptance guard retained too few assurance review requirements.'
Assert-True ([int]$securityAssuranceAcceptanceGuard.contract_summary.penetration_testing_requirements -eq [int]$manifest.security_assurance_acceptance_guard.penetration_testing_requirements) 'Security assurance acceptance guard penetration testing count mismatch.'
Assert-True ([int]$securityAssuranceAcceptanceGuard.contract_summary.penetration_testing_requirements -ge 7) 'Security assurance acceptance guard retained too few penetration testing requirements.'
Assert-True ([int]$securityAssuranceAcceptanceGuard.contract_summary.key_ceremony_secret_requirements -eq [int]$manifest.security_assurance_acceptance_guard.key_ceremony_secret_requirements) 'Security assurance acceptance guard key ceremony/secret count mismatch.'
Assert-True ([int]$securityAssuranceAcceptanceGuard.contract_summary.key_ceremony_secret_requirements -ge 7) 'Security assurance acceptance guard retained too few key ceremony/secret requirements.'
Assert-True ([int]$securityAssuranceAcceptanceGuard.contract_summary.failure_rollback_drill_requirements -eq [int]$manifest.security_assurance_acceptance_guard.failure_rollback_drill_requirements) 'Security assurance acceptance guard failure/rollback drill count mismatch.'
Assert-True ([int]$securityAssuranceAcceptanceGuard.contract_summary.failure_rollback_drill_requirements -ge 8) 'Security assurance acceptance guard retained too few failure/rollback drill requirements.'
Assert-True ([int]$securityAssuranceAcceptanceGuard.contract_summary.risk_customer_acceptance_requirements -eq [int]$manifest.security_assurance_acceptance_guard.risk_customer_acceptance_requirements) 'Security assurance acceptance guard risk/customer acceptance count mismatch.'
Assert-True ([int]$securityAssuranceAcceptanceGuard.contract_summary.risk_customer_acceptance_requirements -ge 6) 'Security assurance acceptance guard retained too few risk/customer acceptance requirements.'
Assert-True ([int]$securityAssuranceAcceptanceGuard.contract_summary.retained_evidence_artifacts -eq [int]$manifest.security_assurance_acceptance_guard.retained_evidence_artifacts) 'Security assurance acceptance guard retained artifact count mismatch.'
Assert-True ([int]$securityAssuranceAcceptanceGuard.contract_summary.retained_evidence_artifacts -ge 20) 'Security assurance acceptance guard retained too few evidence artifact names.'
Assert-True ([int]$securityAssuranceAcceptanceGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$manifest.security_assurance_acceptance_guard.unique_retained_evidence_artifacts) 'Security assurance acceptance guard unique retained artifact count mismatch.'
Assert-True ([int]$securityAssuranceAcceptanceGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$securityAssuranceAcceptanceGuard.contract_summary.retained_evidence_artifacts) 'Security assurance acceptance guard retained evidence artifact names are not unique.'
Assert-True ([int]$securityAssuranceAcceptanceGuard.contract_summary.forbidden_secret_material_retained_artifacts -eq [int]$manifest.security_assurance_acceptance_guard.forbidden_secret_material_retained_artifacts) 'Security assurance acceptance guard forbidden secret-material retained artifact count mismatch.'
Assert-True ([int]$securityAssuranceAcceptanceGuard.contract_summary.forbidden_secret_material_retained_artifacts -eq 0) 'Security assurance acceptance guard retained evidence artifact names imply secret material.'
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
    Assert-True (@($securityAssuranceAcceptanceGuard.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "Security assurance acceptance guard evidence missing exact contract check: $requiredCheckName"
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
    Assert-True (@($securityAssuranceAcceptanceGuard.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "Security assurance acceptance guard evidence missing boundary check: $requiredCheckName"
}
foreach ($check in @($securityAssuranceAcceptanceGuard.checks)) {
    Assert-True ([bool]$check.passed) "Security assurance acceptance guard check failed: $($check.name)"
}

$productionIdentityPkiAcceptanceGuardPath = Assert-ArtifactHash -Artifact $manifest.production_identity_pki_acceptance_guard.evidence -Label 'production identity/PKI acceptance guard evidence'
$artifactCount += 1
$productionIdentityPkiAcceptanceGuard = Read-JsonFile -Path $productionIdentityPkiAcceptanceGuardPath
Assert-True ([string]$productionIdentityPkiAcceptanceGuard.kind -eq 'secure-transmission.production-identity-pki-acceptance-guard-result.v1') 'Production identity/PKI acceptance guard evidence kind mismatch.'
Assert-True ([string]$productionIdentityPkiAcceptanceGuard.result -eq 'pass') 'Production identity/PKI acceptance guard evidence did not pass.'
Assert-True (@($productionIdentityPkiAcceptanceGuard.checks).Count -eq [int]$manifest.production_identity_pki_acceptance_guard.check_count) 'Production identity/PKI acceptance guard check count mismatch.'
Assert-True ([int]$manifest.production_identity_pki_acceptance_guard.check_count -ge 45) 'Production identity/PKI acceptance guard evidence retained too few checks.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuard.contract_summary.identity_mfa_requirements -eq [int]$manifest.production_identity_pki_acceptance_guard.identity_mfa_requirements) 'Production identity/PKI acceptance guard identity/MFA requirement count mismatch.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuard.contract_summary.identity_mfa_requirements -ge 12) 'Production identity/PKI acceptance guard retained too few identity/MFA requirements.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuard.contract_summary.device_certificate_requirements -eq [int]$manifest.production_identity_pki_acceptance_guard.device_certificate_requirements) 'Production identity/PKI acceptance guard device certificate requirement count mismatch.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuard.contract_summary.device_certificate_requirements -ge 14) 'Production identity/PKI acceptance guard retained too few device certificate requirements.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuard.contract_summary.admin_user_access_requirements -eq [int]$manifest.production_identity_pki_acceptance_guard.admin_user_access_requirements) 'Production identity/PKI acceptance guard admin/user access requirement count mismatch.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuard.contract_summary.admin_user_access_requirements -ge 10) 'Production identity/PKI acceptance guard retained too few admin/user access requirements.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuard.contract_summary.pki_revocation_monitoring_requirements -eq [int]$manifest.production_identity_pki_acceptance_guard.pki_revocation_monitoring_requirements) 'Production identity/PKI acceptance guard PKI revocation monitoring requirement count mismatch.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuard.contract_summary.pki_revocation_monitoring_requirements -ge 8) 'Production identity/PKI acceptance guard retained too few PKI revocation monitoring requirements.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuard.contract_summary.retained_evidence_artifacts -eq [int]$manifest.production_identity_pki_acceptance_guard.retained_evidence_artifacts) 'Production identity/PKI acceptance guard retained artifact count mismatch.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuard.contract_summary.retained_evidence_artifacts -ge 18) 'Production identity/PKI acceptance guard retained too few evidence artifact names.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$manifest.production_identity_pki_acceptance_guard.unique_retained_evidence_artifacts) 'Production identity/PKI acceptance guard unique retained artifact count mismatch.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$productionIdentityPkiAcceptanceGuard.contract_summary.retained_evidence_artifacts) 'Production identity/PKI acceptance guard retained evidence artifact names are not unique.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuard.contract_summary.forbidden_secret_bundle_retained_artifacts -eq [int]$manifest.production_identity_pki_acceptance_guard.forbidden_secret_bundle_retained_artifacts) 'Production identity/PKI acceptance guard forbidden secret-bundle retained artifact count mismatch.'
Assert-True ([int]$productionIdentityPkiAcceptanceGuard.contract_summary.forbidden_secret_bundle_retained_artifacts -eq 0) 'Production identity/PKI acceptance guard retained evidence artifact names imply secret bundles.'
foreach ($check in @($productionIdentityPkiAcceptanceGuard.checks)) {
    Assert-True ([bool]$check.passed) "Production identity/PKI acceptance guard check failed: $($check.name)"
}

$brokerEdgeMtlsCrlAcceptanceGuardPath = Assert-ArtifactHash -Artifact $manifest.broker_edge_mtls_crl_acceptance_guard.evidence -Label 'broker edge mTLS/CRL acceptance guard evidence'
$artifactCount += 1
$brokerEdgeMtlsCrlAcceptanceGuard = Read-JsonFile -Path $brokerEdgeMtlsCrlAcceptanceGuardPath
Assert-True ([string]$brokerEdgeMtlsCrlAcceptanceGuard.kind -eq 'secure-transmission.broker-edge-mtls-crl-acceptance-guard-result.v1') 'Broker edge mTLS/CRL acceptance guard evidence kind mismatch.'
Assert-True ([string]$brokerEdgeMtlsCrlAcceptanceGuard.result -eq 'pass') 'Broker edge mTLS/CRL acceptance guard evidence did not pass.'
Assert-True (@($brokerEdgeMtlsCrlAcceptanceGuard.checks).Count -eq [int]$manifest.broker_edge_mtls_crl_acceptance_guard.check_count) 'Broker edge mTLS/CRL acceptance guard check count mismatch.'
Assert-True ([int]$manifest.broker_edge_mtls_crl_acceptance_guard.check_count -ge 31) 'Broker edge mTLS/CRL acceptance guard evidence retained too few checks.'
Assert-True ([int]$brokerEdgeMtlsCrlAcceptanceGuard.contract_summary.sni_load_balancer_requirements -eq [int]$manifest.broker_edge_mtls_crl_acceptance_guard.sni_load_balancer_requirements) 'Broker edge mTLS/CRL acceptance guard SNI/load-balancer count mismatch.'
Assert-True ([int]$brokerEdgeMtlsCrlAcceptanceGuard.contract_summary.sni_load_balancer_requirements -ge 8) 'Broker edge mTLS/CRL acceptance guard retained too few SNI/load-balancer requirements.'
Assert-True ([int]$brokerEdgeMtlsCrlAcceptanceGuard.contract_summary.nginx_mtls_requirements -eq [int]$manifest.broker_edge_mtls_crl_acceptance_guard.nginx_mtls_requirements) 'Broker edge mTLS/CRL acceptance guard NGINX mTLS count mismatch.'
Assert-True ([int]$brokerEdgeMtlsCrlAcceptanceGuard.contract_summary.nginx_mtls_requirements -ge 9) 'Broker edge mTLS/CRL acceptance guard retained too few NGINX mTLS requirements.'
Assert-True ([int]$brokerEdgeMtlsCrlAcceptanceGuard.contract_summary.revocation_rollover_requirements -eq [int]$manifest.broker_edge_mtls_crl_acceptance_guard.revocation_rollover_requirements) 'Broker edge mTLS/CRL acceptance guard revocation/rollover count mismatch.'
Assert-True ([int]$brokerEdgeMtlsCrlAcceptanceGuard.contract_summary.revocation_rollover_requirements -ge 8) 'Broker edge mTLS/CRL acceptance guard retained too few revocation/rollover requirements.'
Assert-True ([int]$brokerEdgeMtlsCrlAcceptanceGuard.contract_summary.retained_evidence_artifacts -eq [int]$manifest.broker_edge_mtls_crl_acceptance_guard.retained_evidence_artifacts) 'Broker edge mTLS/CRL acceptance guard retained artifact count mismatch.'
Assert-True ([int]$brokerEdgeMtlsCrlAcceptanceGuard.contract_summary.retained_evidence_artifacts -ge 16) 'Broker edge mTLS/CRL acceptance guard retained too few evidence artifact names.'
Assert-True ([int]$brokerEdgeMtlsCrlAcceptanceGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$manifest.broker_edge_mtls_crl_acceptance_guard.unique_retained_evidence_artifacts) 'Broker edge mTLS/CRL acceptance guard unique retained artifact count mismatch.'
Assert-True ([int]$brokerEdgeMtlsCrlAcceptanceGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$brokerEdgeMtlsCrlAcceptanceGuard.contract_summary.retained_evidence_artifacts) 'Broker edge mTLS/CRL acceptance guard retained evidence artifact names are not unique.'
Assert-True ([int]$brokerEdgeMtlsCrlAcceptanceGuard.contract_summary.forbidden_secret_bundle_retained_artifacts -eq [int]$manifest.broker_edge_mtls_crl_acceptance_guard.forbidden_secret_bundle_retained_artifacts) 'Broker edge mTLS/CRL acceptance guard forbidden secret-bundle retained artifact count mismatch.'
Assert-True ([int]$brokerEdgeMtlsCrlAcceptanceGuard.contract_summary.forbidden_secret_bundle_retained_artifacts -eq 0) 'Broker edge mTLS/CRL acceptance guard retained evidence artifact names imply secret bundles.'
foreach ($check in @($brokerEdgeMtlsCrlAcceptanceGuard.checks)) {
    Assert-True ([bool]$check.passed) "Broker edge mTLS/CRL acceptance guard check failed: $($check.name)"
}

$adminControlPlaneAcceptanceGuardPath = Assert-ArtifactHash -Artifact $manifest.admin_control_plane_acceptance_guard.evidence -Label 'admin control-plane acceptance guard evidence'
$artifactCount += 1
$adminControlPlaneAcceptanceGuard = Read-JsonFile -Path $adminControlPlaneAcceptanceGuardPath
Assert-True ([string]$adminControlPlaneAcceptanceGuard.kind -eq 'secure-transmission.admin-control-plane-acceptance-guard-result.v1') 'Admin control-plane acceptance guard evidence kind mismatch.'
Assert-True ([string]$adminControlPlaneAcceptanceGuard.result -eq 'pass') 'Admin control-plane acceptance guard evidence did not pass.'
Assert-True (@($adminControlPlaneAcceptanceGuard.checks).Count -eq [int]$manifest.admin_control_plane_acceptance_guard.check_count) 'Admin control-plane acceptance guard check count mismatch.'
Assert-True ([int]$manifest.admin_control_plane_acceptance_guard.check_count -ge 37) 'Admin control-plane acceptance guard evidence retained too few checks.'
Assert-True ([int]$adminControlPlaneAcceptanceGuard.contract_summary.administrator_access_requirements -eq [int]$manifest.admin_control_plane_acceptance_guard.administrator_access_requirements) 'Admin control-plane acceptance guard administrator access requirement count mismatch.'
Assert-True ([int]$adminControlPlaneAcceptanceGuard.contract_summary.administrator_access_requirements -ge 12) 'Admin control-plane acceptance guard retained too few administrator access requirements.'
Assert-True ([int]$adminControlPlaneAcceptanceGuard.contract_summary.commissioned_admin_source_cidrs -eq [int]$manifest.admin_control_plane_acceptance_guard.commissioned_admin_source_cidrs) 'Admin control-plane acceptance guard commissioned admin source CIDR count mismatch.'
Assert-True ([int]$adminControlPlaneAcceptanceGuard.contract_summary.commissioned_admin_source_cidrs -ge 1) 'Admin control-plane acceptance guard retained too few commissioned admin source CIDRs.'
Assert-True ([int]$adminControlPlaneAcceptanceGuard.contract_summary.commissioned_admin_jump_hosts -eq [int]$manifest.admin_control_plane_acceptance_guard.commissioned_admin_jump_hosts) 'Admin control-plane acceptance guard commissioned admin jump-host count mismatch.'
Assert-True ([int]$adminControlPlaneAcceptanceGuard.contract_summary.commissioned_admin_jump_hosts -ge 1) 'Admin control-plane acceptance guard retained too few commissioned admin jump hosts.'
Assert-True ([int]$adminControlPlaneAcceptanceGuard.contract_summary.commissioned_administrator_devices -eq [int]$manifest.admin_control_plane_acceptance_guard.commissioned_administrator_devices) 'Admin control-plane acceptance guard commissioned administrator device count mismatch.'
Assert-True ([int]$adminControlPlaneAcceptanceGuard.contract_summary.commissioned_administrator_devices -ge 2) 'Admin control-plane acceptance guard retained too few commissioned administrator devices.'
Assert-StringArrayMatches -Actual (Get-OptionalProperty -Object $adminControlPlaneAcceptanceGuard.contract_summary -Name 'commissioned_admin_source_cidr_values') -Expected (Get-OptionalProperty -Object $manifest.admin_control_plane_acceptance_guard -Name 'commissioned_admin_source_cidr_values') -Label 'Admin control-plane acceptance guard commissioned admin source CIDRs'
Assert-StringArrayMatches -Actual (Get-OptionalProperty -Object $adminControlPlaneAcceptanceGuard.contract_summary -Name 'commissioned_admin_jump_host_ids') -Expected (Get-OptionalProperty -Object $manifest.admin_control_plane_acceptance_guard -Name 'commissioned_admin_jump_host_ids') -Label 'Admin control-plane acceptance guard commissioned admin jump-host IDs'
Assert-StringArrayMatches -Actual (Get-OptionalProperty -Object $adminControlPlaneAcceptanceGuard.contract_summary -Name 'commissioned_administrator_device_ids') -Expected (Get-OptionalProperty -Object $manifest.admin_control_plane_acceptance_guard -Name 'commissioned_administrator_device_ids') -Label 'Admin control-plane acceptance guard commissioned administrator-device IDs'
Assert-True ([int]$adminControlPlaneAcceptanceGuard.contract_summary.kubernetes_ingress_requirements -eq [int]$manifest.admin_control_plane_acceptance_guard.kubernetes_ingress_requirements) 'Admin control-plane acceptance guard Kubernetes ingress requirement count mismatch.'
Assert-True ([int]$adminControlPlaneAcceptanceGuard.contract_summary.kubernetes_ingress_requirements -ge 10) 'Admin control-plane acceptance guard retained too few Kubernetes ingress requirements.'
Assert-True ([int]$adminControlPlaneAcceptanceGuard.contract_summary.administrator_device_requirements -eq [int]$manifest.admin_control_plane_acceptance_guard.administrator_device_requirements) 'Admin control-plane acceptance guard administrator device requirement count mismatch.'
Assert-True ([int]$adminControlPlaneAcceptanceGuard.contract_summary.administrator_device_requirements -ge 8) 'Admin control-plane acceptance guard retained too few administrator device requirements.'
Assert-True ([int]$adminControlPlaneAcceptanceGuard.contract_summary.retained_evidence_artifacts -eq [int]$manifest.admin_control_plane_acceptance_guard.retained_evidence_artifacts) 'Admin control-plane acceptance guard retained artifact count mismatch.'
Assert-True ([int]$adminControlPlaneAcceptanceGuard.contract_summary.retained_evidence_artifacts -ge 16) 'Admin control-plane acceptance guard retained too few evidence artifact names.'
Assert-True ([int]$adminControlPlaneAcceptanceGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$manifest.admin_control_plane_acceptance_guard.unique_retained_evidence_artifacts) 'Admin control-plane acceptance guard unique retained artifact count mismatch.'
Assert-True ([int]$adminControlPlaneAcceptanceGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$adminControlPlaneAcceptanceGuard.contract_summary.retained_evidence_artifacts) 'Admin control-plane acceptance guard retained evidence artifact names are not unique.'
Assert-True ([int]$adminControlPlaneAcceptanceGuard.contract_summary.forbidden_secret_bundle_retained_artifacts -eq [int]$manifest.admin_control_plane_acceptance_guard.forbidden_secret_bundle_retained_artifacts) 'Admin control-plane acceptance guard forbidden secret-bundle retained artifact count mismatch.'
Assert-True ([int]$adminControlPlaneAcceptanceGuard.contract_summary.forbidden_secret_bundle_retained_artifacts -eq 0) 'Admin control-plane acceptance guard retained evidence artifact names imply secret bundles.'
foreach ($check in @($adminControlPlaneAcceptanceGuard.checks)) {
    Assert-True ([bool]$check.passed) "Admin control-plane acceptance guard check failed: $($check.name)"
}
$adminControlPlaneExactContractChecks = @(
    'contract top-level keys exactly match the admin control-plane contract',
    'site acceptance keys exactly match the admin control-plane contract'
)
foreach ($requiredCheckName in $adminControlPlaneExactContractChecks) {
    $matchedCheck = @($adminControlPlaneAcceptanceGuard.checks | Where-Object { [string]$_.name -eq $requiredCheckName })
    Assert-True ($matchedCheck.Count -eq 1) "Admin control-plane acceptance guard evidence did not retain exact contract check: $requiredCheckName"
    Assert-True ([bool]$matchedCheck[0].passed) "Admin control-plane acceptance guard exact contract check did not pass: $requiredCheckName"
}

$offlineSupplyChainAcceptanceGuardPath = Assert-ArtifactHash -Artifact $manifest.offline_supply_chain_acceptance_guard.evidence -Label 'offline supply-chain acceptance guard evidence'
$artifactCount += 1
$offlineSupplyChainAcceptanceGuard = Read-JsonFile -Path $offlineSupplyChainAcceptanceGuardPath
Assert-True ([string]$offlineSupplyChainAcceptanceGuard.kind -eq 'secure-transmission.offline-supply-chain-acceptance-guard-result.v1') 'Offline supply-chain acceptance guard evidence kind mismatch.'
Assert-True ([string]$offlineSupplyChainAcceptanceGuard.result -eq 'pass') 'Offline supply-chain acceptance guard evidence did not pass.'
Assert-True (@($offlineSupplyChainAcceptanceGuard.checks).Count -eq [int]$manifest.offline_supply_chain_acceptance_guard.check_count) 'Offline supply-chain acceptance guard check count mismatch.'
Assert-True ([int]$manifest.offline_supply_chain_acceptance_guard.check_count -ge 35) 'Offline supply-chain acceptance guard evidence retained too few checks.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuard.contract_summary.workload_images -eq [int]$manifest.offline_supply_chain_acceptance_guard.workload_images) 'Offline supply-chain acceptance guard workload image count mismatch.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuard.contract_summary.workload_images -eq 4) 'Offline supply-chain acceptance guard did not retain four workload images.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuard.contract_summary.offline_bundle_evidence_requirements -eq [int]$manifest.offline_supply_chain_acceptance_guard.offline_bundle_evidence_requirements) 'Offline supply-chain acceptance guard offline bundle requirement count mismatch.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuard.contract_summary.offline_bundle_evidence_requirements -ge 12) 'Offline supply-chain acceptance guard retained too few offline bundle requirements.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuard.contract_summary.signature_sbom_provenance_requirements -eq [int]$manifest.offline_supply_chain_acceptance_guard.signature_sbom_provenance_requirements) 'Offline supply-chain acceptance guard signature/SBOM/provenance count mismatch.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuard.contract_summary.signature_sbom_provenance_requirements -ge 10) 'Offline supply-chain acceptance guard retained too few signature/SBOM/provenance requirements.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuard.contract_summary.node_runtime_baseline_requirements -eq [int]$manifest.offline_supply_chain_acceptance_guard.node_runtime_baseline_requirements) 'Offline supply-chain acceptance guard Node runtime baseline count mismatch.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuard.contract_summary.node_runtime_baseline_requirements -ge 8) 'Offline supply-chain acceptance guard retained too few Node runtime baseline requirements.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuard.contract_summary.install_runtime_evidence_requirements -eq [int]$manifest.offline_supply_chain_acceptance_guard.install_runtime_evidence_requirements) 'Offline supply-chain acceptance guard install/runtime count mismatch.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuard.contract_summary.install_runtime_evidence_requirements -ge 8) 'Offline supply-chain acceptance guard retained too few install/runtime requirements.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuard.contract_summary.retained_evidence_artifacts -eq [int]$manifest.offline_supply_chain_acceptance_guard.retained_evidence_artifacts) 'Offline supply-chain acceptance guard retained artifact count mismatch.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuard.contract_summary.retained_evidence_artifacts -ge 16) 'Offline supply-chain acceptance guard retained too few evidence artifact names.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$manifest.offline_supply_chain_acceptance_guard.unique_retained_evidence_artifacts) 'Offline supply-chain acceptance guard unique retained artifact count mismatch.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$offlineSupplyChainAcceptanceGuard.contract_summary.retained_evidence_artifacts) 'Offline supply-chain acceptance guard retained evidence artifact names are not unique.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuard.contract_summary.forbidden_secret_material_retained_artifacts -eq [int]$manifest.offline_supply_chain_acceptance_guard.forbidden_secret_material_retained_artifacts) 'Offline supply-chain acceptance guard forbidden secret-material retained artifact count mismatch.'
Assert-True ([int]$offlineSupplyChainAcceptanceGuard.contract_summary.forbidden_secret_material_retained_artifacts -eq 0) 'Offline supply-chain acceptance guard retained evidence artifact names imply secret material.'
foreach ($check in @($offlineSupplyChainAcceptanceGuard.checks)) {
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
    $matchedCheck = @($offlineSupplyChainAcceptanceGuard.checks | Where-Object { [string]$_.name -eq $requiredCheckName })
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
    Assert-True (@($offlineSupplyChainAcceptanceGuard.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "Offline supply-chain acceptance guard evidence missing boundary check: $requiredCheckName"
}

$externalAccessContractGuardPath = Assert-ArtifactHash -Artifact $manifest.external_access_contract_guard.evidence -Label 'external access contract guard evidence'
$artifactCount += 1
$externalAccessContractGuard = Read-JsonFile -Path $externalAccessContractGuardPath
Assert-True ([string]$externalAccessContractGuard.kind -eq 'secure-transmission.external-access-contract-guard-result.v1') 'External access contract guard evidence kind mismatch.'
Assert-True ([string]$externalAccessContractGuard.result -eq 'pass') 'External access contract guard evidence did not pass.'
Assert-True (@($externalAccessContractGuard.checks).Count -eq [int]$manifest.external_access_contract_guard.check_count) 'External access contract guard check count mismatch.'
Assert-True ([int]$manifest.external_access_contract_guard.check_count -ge 57) 'External access contract guard evidence retained too few checks.'
Assert-True ([int]$externalAccessContractGuard.contract_summary.api_control_plane_backends -eq [int]$manifest.external_access_contract_guard.api_control_plane_backends) 'External access contract guard API backend count mismatch.'
Assert-True ([int]$externalAccessContractGuard.contract_summary.api_control_plane_backends -eq 3) 'External access contract guard did not retain three API load-balancer backends.'
Assert-True ([int]$externalAccessContractGuard.contract_summary.gateway_endpoints -eq [int]$manifest.external_access_contract_guard.gateway_endpoints) 'External access contract guard gateway endpoint count mismatch.'
Assert-True ([int]$externalAccessContractGuard.contract_summary.gateway_endpoints -ge 4) 'External access contract guard did not retain four gateway endpoints.'
Assert-True ([int]$externalAccessContractGuard.contract_summary.gateway_zones -eq [int]$manifest.external_access_contract_guard.gateway_zones) 'External access contract guard gateway zone count mismatch.'
Assert-True ([int]$externalAccessContractGuard.contract_summary.gateway_zones -ge 3) 'External access contract guard did not retain three gateway zones.'
Assert-True ([int]$externalAccessContractGuard.contract_summary.allowed_source_cidrs -eq [int]$manifest.external_access_contract_guard.allowed_source_cidrs) 'External access contract guard allowed source CIDR count mismatch.'
Assert-True ([int]$externalAccessContractGuard.contract_summary.allowed_source_cidrs -ge 1) 'External access contract guard did not retain portal/broker allowed source CIDRs.'
Assert-True ([int]$externalAccessContractGuard.contract_summary.site_values_admin_source_cidrs -eq [int]$manifest.external_access_contract_guard.site_values_admin_source_cidrs) 'External access contract guard site-values admin source CIDR count mismatch.'
Assert-True ([int]$externalAccessContractGuard.contract_summary.site_values_admin_source_cidrs -ge 1) 'External access contract guard did not retain Kubernetes site-values admin source CIDRs.'
Assert-True ([int]$externalAccessContractGuard.contract_summary.denied_direct_network_classes -eq [int]$manifest.external_access_contract_guard.denied_direct_network_classes) 'External access contract guard direct-denial network class count mismatch.'
Assert-True ([int]$externalAccessContractGuard.contract_summary.denied_direct_network_classes -ge 7) 'External access contract guard did not retain all direct-denial network classes.'
Assert-True ([int]$externalAccessContractGuard.contract_summary.direct_denial_matrix_entries -eq [int]$manifest.external_access_contract_guard.direct_denial_matrix_entries) 'External access contract guard direct-denial matrix count mismatch.'
Assert-True ([int]$externalAccessContractGuard.contract_summary.direct_denial_matrix_entries -ge 14) 'External access contract guard did not retain the full direct-denial source/destination matrix.'
Assert-True ([int]$externalAccessContractGuard.contract_summary.unique_direct_denial_matrix_entries -eq [int]$manifest.external_access_contract_guard.unique_direct_denial_matrix_entries) 'External access contract guard unique direct-denial matrix count mismatch.'
Assert-True ([int]$externalAccessContractGuard.contract_summary.unique_direct_denial_matrix_entries -eq [int]$externalAccessContractGuard.contract_summary.direct_denial_matrix_entries) 'External access contract guard direct-denial matrix entries are not unique.'
Assert-True ([int]$externalAccessContractGuard.contract_summary.retained_no_bypass_artifacts -eq [int]$manifest.external_access_contract_guard.retained_no_bypass_artifacts) 'External access contract guard retained no-bypass artifact count mismatch.'
Assert-True ([int]$externalAccessContractGuard.contract_summary.retained_no_bypass_artifacts -ge 10) 'External access contract guard did not retain enough no-bypass artifact names.'
Assert-True ([int]$externalAccessContractGuard.contract_summary.unique_retained_no_bypass_artifacts -eq [int]$manifest.external_access_contract_guard.unique_retained_no_bypass_artifacts) 'External access contract guard unique retained no-bypass artifact count mismatch.'
Assert-True ([int]$externalAccessContractGuard.contract_summary.unique_retained_no_bypass_artifacts -eq [int]$externalAccessContractGuard.contract_summary.retained_no_bypass_artifacts) 'External access contract guard retained no-bypass artifact names are not unique.'
Assert-True ([int]$externalAccessContractGuard.contract_summary.forbidden_secret_material_evidence_artifacts -eq [int]$manifest.external_access_contract_guard.forbidden_secret_material_evidence_artifacts) 'External access contract guard forbidden secret-material evidence artifact count mismatch.'
Assert-True ([int]$externalAccessContractGuard.contract_summary.forbidden_secret_material_evidence_artifacts -eq 0) 'External access contract guard retained evidence artifact names imply secret material.'
Assert-True ([string]$externalAccessContractGuard.contract_summary.portal_broker_mode -eq [string]$manifest.external_access_contract_guard.portal_broker_mode) 'External access contract guard portal/broker mode mismatch.'
Assert-True ([string]$externalAccessContractGuard.contract_summary.portal_broker_mode -eq 'l4-tcp-tls-passthrough') 'External access contract guard did not retain L4 TLS pass-through.'
Assert-True ([string]$externalAccessContractGuard.contract_summary.gateway_advertisement_mode -eq [string]$manifest.external_access_contract_guard.gateway_advertisement_mode) 'External access contract guard gateway advertisement mode mismatch.'
Assert-True ([string]$externalAccessContractGuard.contract_summary.gateway_advertisement_mode -eq 'per-gateway-endpoints') 'External access contract guard did not retain per-gateway endpoint advertisement.'
foreach ($check in @($externalAccessContractGuard.checks)) {
    Assert-True ([bool]$check.passed) "External access contract guard check failed: $($check.name)"
}

$kubernetesDataplaneAcceptanceGuardPath = Assert-ArtifactHash -Artifact $manifest.kubernetes_dataplane_acceptance_guard.evidence -Label 'Kubernetes data-plane acceptance guard evidence'
$artifactCount += 1
$kubernetesDataplaneAcceptanceGuard = Read-JsonFile -Path $kubernetesDataplaneAcceptanceGuardPath
Assert-True ([string]$kubernetesDataplaneAcceptanceGuard.kind -eq 'secure-transmission.kubernetes-dataplane-acceptance-guard-result.v1') 'Kubernetes data-plane acceptance guard evidence kind mismatch.'
Assert-True ([string]$kubernetesDataplaneAcceptanceGuard.result -eq 'pass') 'Kubernetes data-plane acceptance guard evidence did not pass.'
Assert-True (@($kubernetesDataplaneAcceptanceGuard.checks).Count -eq [int]$manifest.kubernetes_dataplane_acceptance_guard.check_count) 'Kubernetes data-plane acceptance guard check count mismatch.'
Assert-True ([int]$manifest.kubernetes_dataplane_acceptance_guard.check_count -ge 29) 'Kubernetes data-plane acceptance guard evidence retained too few checks.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuard.contract_summary.daemonsets -eq [int]$manifest.kubernetes_dataplane_acceptance_guard.daemonsets) 'Kubernetes data-plane acceptance guard DaemonSet count mismatch.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuard.contract_summary.daemonsets -eq 2) 'Kubernetes data-plane acceptance guard did not retain two DaemonSets.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuard.contract_summary.host_network_pods -eq [int]$manifest.kubernetes_dataplane_acceptance_guard.host_network_pods) 'Kubernetes data-plane acceptance guard host-network count mismatch.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuard.contract_summary.host_network_pods -eq 2) 'Kubernetes data-plane acceptance guard did not retain two host-network data-plane pods.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuard.contract_summary.service_account_automount_allowed -eq [int]$manifest.kubernetes_dataplane_acceptance_guard.service_account_automount_allowed) 'Kubernetes data-plane acceptance guard service-account automount count mismatch.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuard.contract_summary.service_account_automount_allowed -eq 0) 'Kubernetes data-plane acceptance guard allowed service-account token automount.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuard.contract_summary.values_data_plane_keys -eq [int]$manifest.kubernetes_dataplane_acceptance_guard.values_data_plane_keys) 'Kubernetes data-plane acceptance guard values dataPlane key count mismatch.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuard.contract_summary.values_data_plane_keys -eq 9) 'Kubernetes data-plane acceptance guard did not retain exact values dataPlane keys.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuard.contract_summary.values_firewall_keys -eq [int]$manifest.kubernetes_dataplane_acceptance_guard.values_firewall_keys) 'Kubernetes data-plane acceptance guard values firewall key count mismatch.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuard.contract_summary.values_firewall_keys -eq 5) 'Kubernetes data-plane acceptance guard did not retain exact values firewall keys.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuard.contract_summary.values_gateway_keys -eq [int]$manifest.kubernetes_dataplane_acceptance_guard.values_gateway_keys) 'Kubernetes data-plane acceptance guard values gateway key count mismatch.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuard.contract_summary.values_gateway_keys -eq 10) 'Kubernetes data-plane acceptance guard did not retain exact values gateway keys.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuard.contract_summary.schema_data_plane_keys -eq [int]$manifest.kubernetes_dataplane_acceptance_guard.schema_data_plane_keys) 'Kubernetes data-plane acceptance guard schema dataPlane key count mismatch.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuard.contract_summary.schema_data_plane_keys -eq 9) 'Kubernetes data-plane acceptance guard did not retain exact schema dataPlane keys.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuard.contract_summary.schema_firewall_keys -eq [int]$manifest.kubernetes_dataplane_acceptance_guard.schema_firewall_keys) 'Kubernetes data-plane acceptance guard schema firewall key count mismatch.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuard.contract_summary.schema_firewall_keys -eq 5) 'Kubernetes data-plane acceptance guard did not retain exact schema firewall keys.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuard.contract_summary.schema_gateway_keys -eq [int]$manifest.kubernetes_dataplane_acceptance_guard.schema_gateway_keys) 'Kubernetes data-plane acceptance guard schema gateway key count mismatch.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuard.contract_summary.schema_gateway_keys -eq 10) 'Kubernetes data-plane acceptance guard did not retain exact schema gateway keys.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuard.contract_summary.maximum_unavailable_per_daemonset -eq [int]$manifest.kubernetes_dataplane_acceptance_guard.maximum_unavailable_per_daemonset) 'Kubernetes data-plane acceptance guard maximumUnavailable mismatch.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuard.contract_summary.maximum_unavailable_per_daemonset -eq 1) 'Kubernetes data-plane acceptance guard did not retain maxUnavailable=1.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuard.contract_summary.stale_firewall_readiness_limit_seconds -eq [int]$manifest.kubernetes_dataplane_acceptance_guard.stale_firewall_readiness_limit_seconds) 'Kubernetes data-plane acceptance guard stale-readiness bound mismatch.'
Assert-True ([int]$kubernetesDataplaneAcceptanceGuard.contract_summary.stale_firewall_readiness_limit_seconds -le 15) 'Kubernetes data-plane acceptance guard allowed stale firewall readiness.'
Assert-True ([string]$kubernetesDataplaneAcceptanceGuard.contract_summary.production_kubernetes_managed_dataplane -eq [string]$manifest.kubernetes_dataplane_acceptance_guard.production_kubernetes_managed_dataplane) 'Kubernetes data-plane acceptance guard production rejection mismatch.'
Assert-True ([string]$kubernetesDataplaneAcceptanceGuard.contract_summary.production_kubernetes_managed_dataplane -eq 'rejected') 'Kubernetes data-plane acceptance guard did not retain production rejection.'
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
    Assert-True (@($kubernetesDataplaneAcceptanceGuard.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "Kubernetes data-plane acceptance guard evidence missing exact contract check: $requiredCheckName"
}
foreach ($check in @($kubernetesDataplaneAcceptanceGuard.checks)) {
    Assert-True ([bool]$check.passed) "Kubernetes data-plane acceptance guard check failed: $($check.name)"
}

$windowsClientCommissioningGuardPath = Assert-ArtifactHash -Artifact $manifest.windows_client_commissioning_guard.evidence -Label 'Windows client commissioning guard evidence'
$artifactCount += 1
$windowsClientCommissioningGuard = Read-JsonFile -Path $windowsClientCommissioningGuardPath
Assert-True ([string]$windowsClientCommissioningGuard.kind -eq 'secure-transmission.windows-client-commissioning-guard-result.v1') 'Windows client commissioning guard evidence kind mismatch.'
Assert-True ([string]$windowsClientCommissioningGuard.result -eq 'pass') 'Windows client commissioning guard evidence did not pass.'
Assert-True (@($windowsClientCommissioningGuard.checks).Count -eq [int]$manifest.windows_client_commissioning_guard.check_count) 'Windows client commissioning guard check count mismatch.'
Assert-True ([int]$manifest.windows_client_commissioning_guard.check_count -ge 51) 'Windows client commissioning guard evidence retained too few checks.'
Assert-True ([int]$windowsClientCommissioningGuard.contract_summary.self_checks -eq [int]$manifest.windows_client_commissioning_guard.self_checks) 'Windows client commissioning guard self-check count mismatch.'
Assert-True ([int]$windowsClientCommissioningGuard.contract_summary.self_checks -ge 7) 'Windows client commissioning guard did not retain all target-host self-checks.'
Assert-True ([int]$windowsClientCommissioningGuard.contract_summary.required_self_checks -eq [int]$manifest.windows_client_commissioning_guard.required_self_checks) 'Windows client commissioning guard required self-check count mismatch.'
Assert-True ([int]$windowsClientCommissioningGuard.contract_summary.required_self_checks -eq 7) 'Windows client commissioning guard required self-check count changed.'
Assert-True ([int]$windowsClientCommissioningGuard.contract_summary.wfp_evidence_requirements -eq [int]$manifest.windows_client_commissioning_guard.wfp_evidence_requirements) 'Windows client commissioning guard WFP evidence requirement count mismatch.'
Assert-True ([int]$windowsClientCommissioningGuard.contract_summary.wfp_evidence_requirements -ge 9) 'Windows client commissioning guard retained too few WFP evidence requirements.'
Assert-True ([int]$windowsClientCommissioningGuard.contract_summary.certificate_identity_requirements -eq [int]$manifest.windows_client_commissioning_guard.certificate_identity_requirements) 'Windows client commissioning guard certificate/identity evidence requirement count mismatch.'
Assert-True ([int]$windowsClientCommissioningGuard.contract_summary.certificate_identity_requirements -ge 7) 'Windows client commissioning guard retained too few certificate/identity evidence requirements.'
Assert-True ([int]$windowsClientCommissioningGuard.contract_summary.tunnel_evidence_requirements -eq [int]$manifest.windows_client_commissioning_guard.tunnel_evidence_requirements) 'Windows client commissioning guard tunnel evidence requirement count mismatch.'
Assert-True ([int]$windowsClientCommissioningGuard.contract_summary.tunnel_evidence_requirements -ge 6) 'Windows client commissioning guard retained too few tunnel evidence requirements.'
Assert-True ([int]$windowsClientCommissioningGuard.contract_summary.installer_evidence_requirements -eq [int]$manifest.windows_client_commissioning_guard.installer_evidence_requirements) 'Windows client commissioning guard installer evidence requirement count mismatch.'
Assert-True ([int]$windowsClientCommissioningGuard.contract_summary.installer_evidence_requirements -ge 7) 'Windows client commissioning guard retained too few installer evidence requirements.'
foreach ($check in @($windowsClientCommissioningGuard.checks)) {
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
    $matchedCheck = @($windowsClientCommissioningGuard.checks | Where-Object { [string]$_.name -eq $requiredCheckName })
    Assert-True ($matchedCheck.Count -eq 1) "Windows client commissioning guard evidence did not retain exact contract check: $requiredCheckName"
    Assert-True ([bool]$matchedCheck[0].passed) "Windows client commissioning guard exact contract check did not pass: $requiredCheckName"
}

$windowsClientDotnetAcceptancePath = Assert-ArtifactHash -Artifact $manifest.windows_client_dotnet_acceptance.evidence -Label 'Windows client dotnet acceptance evidence'
$artifactCount += 1
$windowsClientDotnetAcceptance = Read-JsonFile -Path $windowsClientDotnetAcceptancePath
Assert-True ([string]$windowsClientDotnetAcceptance.kind -eq 'secure-transmission.windows-client-dotnet-acceptance-result.v1') 'Windows client dotnet acceptance evidence kind mismatch.'
Assert-True ([string]$windowsClientDotnetAcceptance.result -eq 'pass') 'Windows client dotnet acceptance evidence did not pass.'
Assert-True ([string]$windowsClientDotnetAcceptance.dotnet.sdk_version -eq [string]$manifest.windows_client_dotnet_acceptance.sdk_version) 'Windows client dotnet acceptance SDK version mismatch.'
Assert-True ([string]$manifest.windows_client_dotnet_acceptance.sdk_version -eq '10.0.302') 'Windows client dotnet acceptance did not retain the pinned SDK version.'
Assert-True ([int]$windowsClientDotnetAcceptance.test_summary.total -eq [int]$manifest.windows_client_dotnet_acceptance.total_tests) 'Windows client dotnet acceptance total test count mismatch.'
Assert-True ([int]$manifest.windows_client_dotnet_acceptance.total_tests -ge 204) 'Windows client dotnet acceptance retained too few tests.'
Assert-True ([int]$windowsClientDotnetAcceptance.test_summary.passed -eq [int]$manifest.windows_client_dotnet_acceptance.passed_tests) 'Windows client dotnet acceptance passed test count mismatch.'
Assert-True ([int]$manifest.windows_client_dotnet_acceptance.passed_tests -eq [int]$manifest.windows_client_dotnet_acceptance.total_tests) 'Windows client dotnet acceptance did not pass all tests.'
Assert-True ([int]$windowsClientDotnetAcceptance.test_summary.failed -eq [int]$manifest.windows_client_dotnet_acceptance.failed_tests) 'Windows client dotnet acceptance failed test count mismatch.'
Assert-True ([int]$manifest.windows_client_dotnet_acceptance.failed_tests -eq 0) 'Windows client dotnet acceptance retained failed tests.'
$windowsClientDotnetTrxPath = Assert-ArtifactHash -Artifact $manifest.windows_client_dotnet_acceptance.retained_trx -Label 'Windows client dotnet acceptance retained TRX'
$artifactCount += 1
Assert-True ([string]$windowsClientDotnetAcceptance.retained_trx.path -eq $windowsClientDotnetTrxPath) 'Windows client dotnet acceptance retained TRX path mismatch.'
Assert-True ([string]$windowsClientDotnetAcceptance.retained_trx.sha256 -eq [string]$manifest.windows_client_dotnet_acceptance.retained_trx.sha256) 'Windows client dotnet acceptance retained TRX SHA mismatch.'
Assert-True (@($windowsClientDotnetAcceptance.command_logs).Count -eq [int]$manifest.windows_client_dotnet_acceptance.command_log_count) 'Windows client dotnet acceptance command log count mismatch.'
Assert-True ([int]$manifest.windows_client_dotnet_acceptance.command_log_count -ge 6) 'Windows client dotnet acceptance did not retain all command logs.'
Assert-True (@($windowsClientDotnetAcceptance.checks).Count -eq [int]$manifest.windows_client_dotnet_acceptance.check_count) 'Windows client dotnet acceptance check count mismatch.'
Assert-True ([int]$manifest.windows_client_dotnet_acceptance.check_count -ge 7) 'Windows client dotnet acceptance retained too few checks.'
$windowsClientDotnetAllTestsPolicyCheck = @($windowsClientDotnetAcceptance.checks | Where-Object {
        [string]$_.name -eq 'Release test TRX retained and all tests pass'
    })
Assert-True ($windowsClientDotnetAllTestsPolicyCheck.Count -eq 1) 'Windows client dotnet acceptance did not retain the all-tests-pass TRX policy check.'
Assert-True ([bool]$windowsClientDotnetAllTestsPolicyCheck[0].passed) 'Windows client dotnet acceptance all-tests-pass TRX policy check did not pass.'
foreach ($command in @($windowsClientDotnetAcceptance.command_logs)) {
    Assert-True ([int]$command.exit_code -eq 0) "Windows client dotnet command failed: $($command.name)"
    Assert-True (Test-Path -LiteralPath ([string]$command.log) -PathType Leaf) "Windows client dotnet command log is missing: $($command.name)"
    Assert-True ((Get-FileHash -Algorithm SHA256 -LiteralPath ([string]$command.log)).Hash.ToLowerInvariant() -eq [string]$command.log_sha256) "Windows client dotnet command log hash mismatch: $($command.name)"
}
foreach ($check in @($windowsClientDotnetAcceptance.checks)) {
    Assert-True ([bool]$check.passed) "Windows client dotnet acceptance check failed: $($check.name)"
}

$windowsClientReleaseAcceptanceGuardPath = Assert-ArtifactHash -Artifact $manifest.windows_client_release_acceptance_guard.evidence -Label 'Windows client release acceptance guard evidence'
$artifactCount += 1
$windowsClientReleaseAcceptanceGuard = Read-JsonFile -Path $windowsClientReleaseAcceptanceGuardPath
Assert-True ([string]$windowsClientReleaseAcceptanceGuard.kind -eq 'secure-transmission.windows-client-release-acceptance-guard-result.v1') 'Windows client release acceptance guard evidence kind mismatch.'
Assert-True ([string]$windowsClientReleaseAcceptanceGuard.result -eq 'pass') 'Windows client release acceptance guard evidence did not pass.'
Assert-True (@($windowsClientReleaseAcceptanceGuard.checks).Count -eq [int]$manifest.windows_client_release_acceptance_guard.check_count) 'Windows client release acceptance guard check count mismatch.'
Assert-True ([int]$manifest.windows_client_release_acceptance_guard.check_count -ge 24) 'Windows client release acceptance guard evidence retained too few checks.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuard.contract_summary.package_acceptance_requirements -eq [int]$manifest.windows_client_release_acceptance_guard.package_acceptance_requirements) 'Windows client release acceptance guard package requirement count mismatch.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuard.contract_summary.package_acceptance_requirements -ge 10) 'Windows client release acceptance guard retained too few package requirements.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuard.contract_summary.identity_certificate_acceptance_requirements -eq [int]$manifest.windows_client_release_acceptance_guard.identity_certificate_acceptance_requirements) 'Windows client release acceptance guard identity/certificate requirement count mismatch.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuard.contract_summary.identity_certificate_acceptance_requirements -ge 8) 'Windows client release acceptance guard retained too few identity/certificate requirements.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuard.contract_summary.network_bypass_acceptance_requirements -eq [int]$manifest.windows_client_release_acceptance_guard.network_bypass_acceptance_requirements) 'Windows client release acceptance guard network bypass requirement count mismatch.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuard.contract_summary.network_bypass_acceptance_requirements -ge 8) 'Windows client release acceptance guard retained too few network bypass requirements.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuard.contract_summary.tunnel_acceptance_requirements -eq [int]$manifest.windows_client_release_acceptance_guard.tunnel_acceptance_requirements) 'Windows client release acceptance guard tunnel requirement count mismatch.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuard.contract_summary.tunnel_acceptance_requirements -ge 8) 'Windows client release acceptance guard retained too few tunnel requirements.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuard.contract_summary.retained_evidence_artifacts -eq [int]$manifest.windows_client_release_acceptance_guard.retained_evidence_artifacts) 'Windows client release acceptance guard retained artifact count mismatch.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuard.contract_summary.retained_evidence_artifacts -ge 12) 'Windows client release acceptance guard retained too few evidence artifact names.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$manifest.windows_client_release_acceptance_guard.unique_retained_evidence_artifacts) 'Windows client release acceptance guard unique retained artifact count mismatch.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$windowsClientReleaseAcceptanceGuard.contract_summary.retained_evidence_artifacts) 'Windows client release acceptance guard retained evidence artifact names are not unique.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuard.contract_summary.forbidden_secret_bundle_retained_artifacts -eq [int]$manifest.windows_client_release_acceptance_guard.forbidden_secret_bundle_retained_artifacts) 'Windows client release acceptance guard forbidden secret-bundle retained artifact count mismatch.'
Assert-True ([int]$windowsClientReleaseAcceptanceGuard.contract_summary.forbidden_secret_bundle_retained_artifacts -eq 0) 'Windows client release acceptance guard retained evidence artifact names imply secret bundles.'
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
    Assert-True (@($windowsClientReleaseAcceptanceGuard.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "Windows client release acceptance guard evidence missing boundary check: $requiredCheckName"
}
foreach ($check in @($windowsClientReleaseAcceptanceGuard.checks)) {
    Assert-True ([bool]$check.passed) "Windows client release acceptance guard check failed: $($check.name)"
}

$windowsClientInstallerEnrollmentAcceptanceGuardPath = Assert-ArtifactHash -Artifact $manifest.windows_client_installer_enrollment_acceptance_guard.evidence -Label 'Windows client installer/enrollment acceptance guard evidence'
$artifactCount += 1
$windowsClientInstallerEnrollmentAcceptanceGuard = Read-JsonFile -Path $windowsClientInstallerEnrollmentAcceptanceGuardPath
Assert-True ([string]$windowsClientInstallerEnrollmentAcceptanceGuard.kind -eq 'secure-transmission.windows-client-installer-enrollment-acceptance-guard-result.v1') 'Windows client installer/enrollment acceptance guard evidence kind mismatch.'
Assert-True ([string]$windowsClientInstallerEnrollmentAcceptanceGuard.result -eq 'pass') 'Windows client installer/enrollment acceptance guard evidence did not pass.'
Assert-True (@($windowsClientInstallerEnrollmentAcceptanceGuard.checks).Count -eq [int]$manifest.windows_client_installer_enrollment_acceptance_guard.check_count) 'Windows client installer/enrollment acceptance guard check count mismatch.'
Assert-True ([int]$manifest.windows_client_installer_enrollment_acceptance_guard.check_count -ge 32) 'Windows client installer/enrollment acceptance guard evidence retained too few checks.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuard.contract_summary.installer_trust_anchor_requirements -eq [int]$manifest.windows_client_installer_enrollment_acceptance_guard.installer_trust_anchor_requirements) 'Windows client installer/enrollment acceptance guard installer trust-anchor count mismatch.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuard.contract_summary.installer_trust_anchor_requirements -ge 8) 'Windows client installer/enrollment acceptance guard retained too few installer trust-anchor requirements.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuard.contract_summary.tpm_enrollment_requirements -eq [int]$manifest.windows_client_installer_enrollment_acceptance_guard.tpm_enrollment_requirements) 'Windows client installer/enrollment acceptance guard TPM enrollment count mismatch.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuard.contract_summary.tpm_enrollment_requirements -ge 8) 'Windows client installer/enrollment acceptance guard retained too few TPM enrollment requirements.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuard.contract_summary.certificate_lifecycle_requirements -eq [int]$manifest.windows_client_installer_enrollment_acceptance_guard.certificate_lifecycle_requirements) 'Windows client installer/enrollment acceptance guard certificate lifecycle count mismatch.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuard.contract_summary.certificate_lifecycle_requirements -ge 8) 'Windows client installer/enrollment acceptance guard retained too few certificate lifecycle requirements.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuard.contract_summary.package_lifecycle_requirements -eq [int]$manifest.windows_client_installer_enrollment_acceptance_guard.package_lifecycle_requirements) 'Windows client installer/enrollment acceptance guard package lifecycle count mismatch.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuard.contract_summary.package_lifecycle_requirements -ge 8) 'Windows client installer/enrollment acceptance guard retained too few package lifecycle requirements.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuard.contract_summary.target_matrix_requirements -eq [int]$manifest.windows_client_installer_enrollment_acceptance_guard.target_matrix_requirements) 'Windows client installer/enrollment acceptance guard target matrix count mismatch.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuard.contract_summary.target_matrix_requirements -ge 6) 'Windows client installer/enrollment acceptance guard retained too few target matrix requirements.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuard.contract_summary.retained_evidence_artifacts -eq [int]$manifest.windows_client_installer_enrollment_acceptance_guard.retained_evidence_artifacts) 'Windows client installer/enrollment acceptance guard retained artifact count mismatch.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuard.contract_summary.retained_evidence_artifacts -ge 14) 'Windows client installer/enrollment acceptance guard retained too few evidence artifact names.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$manifest.windows_client_installer_enrollment_acceptance_guard.unique_retained_evidence_artifacts) 'Windows client installer/enrollment acceptance guard unique retained artifact count mismatch.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$windowsClientInstallerEnrollmentAcceptanceGuard.contract_summary.retained_evidence_artifacts) 'Windows client installer/enrollment acceptance guard retained evidence artifact names are not unique.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuard.contract_summary.forbidden_secret_bundle_retained_artifacts -eq [int]$manifest.windows_client_installer_enrollment_acceptance_guard.forbidden_secret_bundle_retained_artifacts) 'Windows client installer/enrollment acceptance guard forbidden secret-bundle retained artifact count mismatch.'
Assert-True ([int]$windowsClientInstallerEnrollmentAcceptanceGuard.contract_summary.forbidden_secret_bundle_retained_artifacts -eq 0) 'Windows client installer/enrollment acceptance guard retained evidence artifact names imply secret bundles.'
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
    Assert-True (@($windowsClientInstallerEnrollmentAcceptanceGuard.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "Windows client installer/enrollment acceptance guard evidence missing boundary check: $requiredCheckName"
}
foreach ($check in @($windowsClientInstallerEnrollmentAcceptanceGuard.checks)) {
    Assert-True ([bool]$check.passed) "Windows client installer/enrollment acceptance guard check failed: $($check.name)"
}

$windowsClientAppGuardDnsAcceptanceGuardPath = Assert-ArtifactHash -Artifact $manifest.windows_client_app_guard_dns_acceptance_guard.evidence -Label 'Windows client application guard/protected-DNS acceptance guard evidence'
$artifactCount += 1
$windowsClientAppGuardDnsAcceptanceGuard = Read-JsonFile -Path $windowsClientAppGuardDnsAcceptanceGuardPath
Assert-True ([string]$windowsClientAppGuardDnsAcceptanceGuard.kind -eq 'secure-transmission.windows-client-app-guard-dns-acceptance-guard-result.v1') 'Windows client application guard/protected-DNS acceptance guard evidence kind mismatch.'
Assert-True ([string]$windowsClientAppGuardDnsAcceptanceGuard.result -eq 'pass') 'Windows client application guard/protected-DNS acceptance guard evidence did not pass.'
Assert-True (@($windowsClientAppGuardDnsAcceptanceGuard.checks).Count -eq [int]$manifest.windows_client_app_guard_dns_acceptance_guard.check_count) 'Windows client application guard/protected-DNS acceptance guard check count mismatch.'
Assert-True ([int]$manifest.windows_client_app_guard_dns_acceptance_guard.check_count -ge 27) 'Windows client application guard/protected-DNS acceptance guard retained too few checks.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuard.contract_summary.final_executable_inventory_requirements -eq [int]$manifest.windows_client_app_guard_dns_acceptance_guard.final_executable_inventory_requirements) 'Windows client application guard/protected-DNS final executable inventory count mismatch.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuard.contract_summary.final_executable_inventory_requirements -ge 8) 'Windows client application guard/protected-DNS retained too few final executable inventory requirements.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuard.contract_summary.wfp_ale_application_guard_requirements -eq [int]$manifest.windows_client_app_guard_dns_acceptance_guard.wfp_ale_application_guard_requirements) 'Windows client application guard/protected-DNS WFP ALE count mismatch.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuard.contract_summary.wfp_ale_application_guard_requirements -ge 8) 'Windows client application guard/protected-DNS retained too few WFP ALE requirements.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuard.contract_summary.user_scope_session_requirements -eq [int]$manifest.windows_client_app_guard_dns_acceptance_guard.user_scope_session_requirements) 'Windows client application guard/protected-DNS user-scope count mismatch.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuard.contract_summary.user_scope_session_requirements -ge 8) 'Windows client application guard/protected-DNS retained too few user-scope/session requirements.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuard.contract_summary.protected_dns_transition_requirements -eq [int]$manifest.windows_client_app_guard_dns_acceptance_guard.protected_dns_transition_requirements) 'Windows client application guard/protected-DNS transition count mismatch.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuard.contract_summary.protected_dns_transition_requirements -ge 8) 'Windows client application guard/protected-DNS retained too few protected-DNS transition requirements.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuard.contract_summary.dns_abuse_negative_matrix_requirements -eq [int]$manifest.windows_client_app_guard_dns_acceptance_guard.dns_abuse_negative_matrix_requirements) 'Windows client application guard/protected-DNS negative-matrix count mismatch.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuard.contract_summary.dns_abuse_negative_matrix_requirements -ge 8) 'Windows client application guard/protected-DNS retained too few DNS abuse negative-matrix requirements.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuard.contract_summary.retained_evidence_artifacts -eq [int]$manifest.windows_client_app_guard_dns_acceptance_guard.retained_evidence_artifacts) 'Windows client application guard/protected-DNS retained artifact count mismatch.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuard.contract_summary.retained_evidence_artifacts -ge 16) 'Windows client application guard/protected-DNS retained too few evidence artifact names.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$manifest.windows_client_app_guard_dns_acceptance_guard.unique_retained_evidence_artifacts) 'Windows client application guard/protected-DNS unique retained artifact count mismatch.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$windowsClientAppGuardDnsAcceptanceGuard.contract_summary.retained_evidence_artifacts) 'Windows client application guard/protected-DNS retained evidence artifact names are not unique.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuard.contract_summary.forbidden_secret_bundle_retained_artifacts -eq [int]$manifest.windows_client_app_guard_dns_acceptance_guard.forbidden_secret_bundle_retained_artifacts) 'Windows client application guard/protected-DNS forbidden secret-bundle retained artifact count mismatch.'
Assert-True ([int]$windowsClientAppGuardDnsAcceptanceGuard.contract_summary.forbidden_secret_bundle_retained_artifacts -eq 0) 'Windows client application guard/protected-DNS retained evidence artifact names imply secret bundles.'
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
    Assert-True (@($windowsClientAppGuardDnsAcceptanceGuard.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "Windows client application guard/protected-DNS acceptance guard evidence missing boundary check: $requiredCheckName"
}
foreach ($check in @($windowsClientAppGuardDnsAcceptanceGuard.checks)) {
    Assert-True ([bool]$check.passed) "Windows client application guard/protected-DNS acceptance guard check failed: $($check.name)"
}

$windowsClientBypassAcceptanceGuardPath = Assert-ArtifactHash -Artifact $manifest.windows_client_bypass_acceptance_guard.evidence -Label 'Windows client bypass acceptance guard evidence'
$artifactCount += 1
$windowsClientBypassAcceptanceGuard = Read-JsonFile -Path $windowsClientBypassAcceptanceGuardPath
Assert-True ([string]$windowsClientBypassAcceptanceGuard.kind -eq 'secure-transmission.windows-client-bypass-acceptance-guard-result.v1') 'Windows client bypass acceptance guard evidence kind mismatch.'
Assert-True ([string]$windowsClientBypassAcceptanceGuard.result -eq 'pass') 'Windows client bypass acceptance guard evidence did not pass.'
Assert-True (@($windowsClientBypassAcceptanceGuard.checks).Count -eq [int]$manifest.windows_client_bypass_acceptance_guard.check_count) 'Windows client bypass acceptance guard check count mismatch.'
Assert-True ([int]$manifest.windows_client_bypass_acceptance_guard.check_count -ge 22) 'Windows client bypass acceptance guard evidence retained too few checks.'
Assert-True ([int]$windowsClientBypassAcceptanceGuard.contract_summary.target_matrix_requirements -eq [int]$manifest.windows_client_bypass_acceptance_guard.target_matrix_requirements) 'Windows client bypass acceptance guard target matrix count mismatch.'
Assert-True ([int]$windowsClientBypassAcceptanceGuard.contract_summary.target_matrix_requirements -ge 6) 'Windows client bypass acceptance guard retained too few target matrix requirements.'
Assert-True ([int]$windowsClientBypassAcceptanceGuard.contract_summary.wfp_network_bypass_requirements -eq [int]$manifest.windows_client_bypass_acceptance_guard.wfp_network_bypass_requirements) 'Windows client bypass acceptance guard WFP/network bypass count mismatch.'
Assert-True ([int]$windowsClientBypassAcceptanceGuard.contract_summary.wfp_network_bypass_requirements -ge 12) 'Windows client bypass acceptance guard retained too few WFP/network bypass requirements.'
Assert-True ([int]$windowsClientBypassAcceptanceGuard.contract_summary.identity_certificate_tunnel_requirements -eq [int]$manifest.windows_client_bypass_acceptance_guard.identity_certificate_tunnel_requirements) 'Windows client bypass acceptance guard identity/certificate/tunnel count mismatch.'
Assert-True ([int]$windowsClientBypassAcceptanceGuard.contract_summary.identity_certificate_tunnel_requirements -ge 6) 'Windows client bypass acceptance guard retained too few identity/certificate/tunnel requirements.'
Assert-True ([int]$windowsClientBypassAcceptanceGuard.contract_summary.installer_operations_requirements -eq [int]$manifest.windows_client_bypass_acceptance_guard.installer_operations_requirements) 'Windows client bypass acceptance guard installer/operations count mismatch.'
Assert-True ([int]$windowsClientBypassAcceptanceGuard.contract_summary.installer_operations_requirements -ge 6) 'Windows client bypass acceptance guard retained too few installer/operations requirements.'
Assert-True ([int]$windowsClientBypassAcceptanceGuard.contract_summary.retained_evidence_artifacts -eq [int]$manifest.windows_client_bypass_acceptance_guard.retained_evidence_artifacts) 'Windows client bypass acceptance guard retained artifact count mismatch.'
Assert-True ([int]$windowsClientBypassAcceptanceGuard.contract_summary.retained_evidence_artifacts -ge 18) 'Windows client bypass acceptance guard retained too few evidence artifact names.'
Assert-True ([int]$windowsClientBypassAcceptanceGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$manifest.windows_client_bypass_acceptance_guard.unique_retained_evidence_artifacts) 'Windows client bypass acceptance guard unique retained artifact count mismatch.'
Assert-True ([int]$windowsClientBypassAcceptanceGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$windowsClientBypassAcceptanceGuard.contract_summary.retained_evidence_artifacts) 'Windows client bypass acceptance guard retained evidence artifact names are not unique.'
Assert-True ([int]$windowsClientBypassAcceptanceGuard.contract_summary.forbidden_secret_bundle_retained_artifacts -eq [int]$manifest.windows_client_bypass_acceptance_guard.forbidden_secret_bundle_retained_artifacts) 'Windows client bypass acceptance guard forbidden secret-bundle retained artifact count mismatch.'
Assert-True ([int]$windowsClientBypassAcceptanceGuard.contract_summary.forbidden_secret_bundle_retained_artifacts -eq 0) 'Windows client bypass acceptance guard retained evidence artifact names imply secret bundles.'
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
    Assert-True (@($windowsClientBypassAcceptanceGuard.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "Windows client bypass acceptance guard evidence missing boundary check: $requiredCheckName"
}
foreach ($check in @($windowsClientBypassAcceptanceGuard.checks)) {
    Assert-True ([bool]$check.passed) "Windows client bypass acceptance guard check failed: $($check.name)"
}

$windowsClientProductionPromotionGuardPath = Assert-ArtifactHash -Artifact $manifest.windows_client_production_promotion_guard.evidence -Label 'Windows client production promotion guard evidence'
$artifactCount += 1
$windowsClientProductionPromotionGuard = Read-JsonFile -Path $windowsClientProductionPromotionGuardPath
Assert-True ([string]$windowsClientProductionPromotionGuard.kind -eq 'secure-transmission.windows-client-production-promotion-guard-result.v1') 'Windows client production promotion guard evidence kind mismatch.'
Assert-True ([string]$windowsClientProductionPromotionGuard.result -eq 'pass') 'Windows client production promotion guard evidence did not pass.'
Assert-True (@($windowsClientProductionPromotionGuard.checks).Count -eq [int]$manifest.windows_client_production_promotion_guard.check_count) 'Windows client production promotion guard check count mismatch.'
Assert-True ([int]$manifest.windows_client_production_promotion_guard.check_count -ge 36) 'Windows client production promotion guard evidence retained too few checks.'
Assert-True ([int]$windowsClientProductionPromotionGuard.contract_summary.identity_enrollment_requirements -eq [int]$manifest.windows_client_production_promotion_guard.identity_enrollment_requirements) 'Windows client production promotion guard identity/enrollment count mismatch.'
Assert-True ([int]$windowsClientProductionPromotionGuard.contract_summary.identity_enrollment_requirements -ge 8) 'Windows client production promotion guard retained too few identity/enrollment requirements.'
Assert-True ([int]$windowsClientProductionPromotionGuard.contract_summary.tunnel_ipsec_requirements -eq [int]$manifest.windows_client_production_promotion_guard.tunnel_ipsec_requirements) 'Windows client production promotion guard tunnel/IPsec count mismatch.'
Assert-True ([int]$windowsClientProductionPromotionGuard.contract_summary.tunnel_ipsec_requirements -ge 8) 'Windows client production promotion guard retained too few tunnel/IPsec requirements.'
Assert-True ([int]$windowsClientProductionPromotionGuard.contract_summary.wfp_dns_no_bypass_requirements -eq [int]$manifest.windows_client_production_promotion_guard.wfp_dns_no_bypass_requirements) 'Windows client production promotion guard WFP/DNS/no-bypass count mismatch.'
Assert-True ([int]$windowsClientProductionPromotionGuard.contract_summary.wfp_dns_no_bypass_requirements -ge 9) 'Windows client production promotion guard retained too few WFP/DNS/no-bypass requirements.'
Assert-True ([int]$windowsClientProductionPromotionGuard.contract_summary.package_lifecycle_requirements -eq [int]$manifest.windows_client_production_promotion_guard.package_lifecycle_requirements) 'Windows client production promotion guard package lifecycle count mismatch.'
Assert-True ([int]$windowsClientProductionPromotionGuard.contract_summary.package_lifecycle_requirements -ge 8) 'Windows client production promotion guard retained too few package lifecycle requirements.'
Assert-True ([int]$windowsClientProductionPromotionGuard.contract_summary.operator_acceptance_requirements -eq [int]$manifest.windows_client_production_promotion_guard.operator_acceptance_requirements) 'Windows client production promotion guard operator acceptance count mismatch.'
Assert-True ([int]$windowsClientProductionPromotionGuard.contract_summary.operator_acceptance_requirements -ge 6) 'Windows client production promotion guard retained too few operator acceptance requirements.'
Assert-True ([int]$windowsClientProductionPromotionGuard.contract_summary.retained_evidence_artifacts -eq [int]$manifest.windows_client_production_promotion_guard.retained_evidence_artifacts) 'Windows client production promotion guard retained artifact count mismatch.'
Assert-True ([int]$windowsClientProductionPromotionGuard.contract_summary.retained_evidence_artifacts -ge 12) 'Windows client production promotion guard retained too few evidence artifact names.'
Assert-True ([int]$windowsClientProductionPromotionGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$manifest.windows_client_production_promotion_guard.unique_retained_evidence_artifacts) 'Windows client production promotion guard unique retained artifact count mismatch.'
Assert-True ([int]$windowsClientProductionPromotionGuard.contract_summary.unique_retained_evidence_artifacts -eq [int]$windowsClientProductionPromotionGuard.contract_summary.retained_evidence_artifacts) 'Windows client production promotion guard retained evidence artifact names are not unique.'
Assert-True ([int]$windowsClientProductionPromotionGuard.contract_summary.forbidden_secret_bundle_retained_artifacts -eq [int]$manifest.windows_client_production_promotion_guard.forbidden_secret_bundle_retained_artifacts) 'Windows client production promotion guard forbidden secret-bundle retained artifact count mismatch.'
Assert-True ([int]$windowsClientProductionPromotionGuard.contract_summary.forbidden_secret_bundle_retained_artifacts -eq 0) 'Windows client production promotion guard retained evidence artifact names imply secret bundles.'
Assert-True ([int]$windowsClientProductionPromotionGuard.contract_summary.forbidden_certificate_import_api_hits -eq [int]$manifest.windows_client_production_promotion_guard.forbidden_certificate_import_api_hits) 'Windows client production promotion guard forbidden certificate-import API count mismatch.'
Assert-True ([int]$windowsClientProductionPromotionGuard.contract_summary.forbidden_certificate_import_api_hits -eq 0) 'Windows client production promotion guard found forbidden PFX/PKCS#12 certificate import APIs.'
foreach ($requiredCheckName in @(
    'tunnel coordinator verifies the applied fail-closed WFP inventory before tunnel startup and refuses inactive or wrong-generation protection health',
    'tunnel coordinator tests assert inactive WFP health stops before tunnel startup and successful startup orders apply, inspect, tunnel, then DNS'
)) {
    Assert-True (@($windowsClientProductionPromotionGuard.checks | Where-Object { [string]$_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "Windows client production promotion guard evidence did not retain required tunnel-coordinator check: $requiredCheckName"
}
foreach ($check in @($windowsClientProductionPromotionGuard.checks)) {
    Assert-True ([bool]$check.passed) "Windows client production promotion guard check failed: $($check.name)"
}

$productionAcceptanceDossierGuardPath = Assert-ArtifactHash -Artifact $manifest.production_acceptance_dossier_guard.evidence -Label 'production acceptance dossier guard evidence'
$artifactCount += 1
$productionAcceptanceDossierGuard = Read-JsonFile -Path $productionAcceptanceDossierGuardPath
Assert-True ([string]$productionAcceptanceDossierGuard.kind -eq 'secure-transmission.production-acceptance-dossier-guard-result.v1') 'Production acceptance dossier guard evidence kind mismatch.'
Assert-True ([string]$productionAcceptanceDossierGuard.result -eq 'pass') 'Production acceptance dossier guard evidence did not pass.'
Assert-True (@($productionAcceptanceDossierGuard.checks).Count -eq [int]$manifest.production_acceptance_dossier_guard.check_count) 'Production acceptance dossier guard check count mismatch.'
Assert-True ([int]$manifest.production_acceptance_dossier_guard.check_count -ge 60) 'Production acceptance dossier guard evidence did not retain the 60-check static, stop-condition, product-requirement, live-readiness, suite-proof, signer-policy, and shared-map source lock.'
Assert-True (@($productionAcceptanceDossierGuard.checks | Where-Object { [string]$_.name -eq 'production stop-condition coverage maps exactly the ten status blockers with no duplicate or unmapped blocker numbers' }).Count -eq 1) 'Production acceptance dossier guard evidence did not retain the stop-condition coverage source lock.'
Assert-True (@($productionAcceptanceDossierGuard.checks | Where-Object { [string]$_.name -eq 'product requirement traceability maps admin/device/user/application control, no-direct-access, no-PFX enrollment, MFA, encrypted tunnel rotation, 300-user HA, on-prem HA, and offline custody promises' }).Count -eq 1) 'Production acceptance dossier guard evidence did not retain the product-requirement traceability source lock.'
Assert-True (@($productionAcceptanceDossierGuard.checks | Where-Object { [string]$_.name -eq 'product requirement traceability references only known stop conditions, static guards, live evidence, approvals, invariants, and retained artifacts' }).Count -eq 1) 'Production acceptance dossier guard evidence did not retain the product-requirement reference source lock.'
Assert-True (@($productionAcceptanceDossierGuard.checks | Where-Object { [string]$_.name -match 'separated from static/demo/proof-pack/test evidence' }).Count -eq 1) 'Production acceptance dossier guard evidence did not retain the live/static evidence separation source lock.'
Assert-True (@($productionAcceptanceDossierGuard.checks | Where-Object { [string]$_.name -match 'signer policy verifier proves' -and [string]$_.name -match 'no static/demo/proof-pack/test live artifacts' }).Count -eq 1) 'Production acceptance dossier guard evidence did not retain signer-policy live/static evidence separation source lock.'
Assert-True (@($productionAcceptanceDossierGuard.checks | Where-Object { [string]$_.name -match 'signature report set writer' -and [string]$_.name -match 'verifier-path, or verifier-argument material before writing reports' }).Count -eq 1) 'Production acceptance dossier guard evidence did not retain signature-report batch verifier-input preflight source lock.'
Assert-True (@($productionAcceptanceDossierGuard.checks | Where-Object { [string]$_.name -match 'unique live IDs/artifact/report/signature paths' -and [string]$_.name -match 'no static/demo/proof-pack/test live/report/signature/verifier material' }).Count -eq 1) 'Production acceptance dossier guard evidence did not retain signature-report unique-path and retained verifier-input separation source lock.'
Assert-True ([int]$productionAcceptanceDossierGuard.contract_summary.owner_approvals -eq [int]$manifest.production_acceptance_dossier_guard.owner_approvals) 'Production acceptance dossier guard owner approval count mismatch.'
Assert-True ([int]$productionAcceptanceDossierGuard.contract_summary.owner_approvals -ge 8) 'Production acceptance dossier guard retained too few owner approvals.'
Assert-True ([int]$productionAcceptanceDossierGuard.contract_summary.static_guard_evidence_requirements -eq [int]$manifest.production_acceptance_dossier_guard.static_guard_evidence_requirements) 'Production acceptance dossier guard static evidence count mismatch.'
Assert-True ([int]$productionAcceptanceDossierGuard.contract_summary.static_guard_evidence_requirements -ge 26) 'Production acceptance dossier guard retained too few static guard evidence requirements.'
Assert-True ([int]$productionAcceptanceDossierGuard.contract_summary.live_acceptance_evidence_requirements -eq [int]$manifest.production_acceptance_dossier_guard.live_acceptance_evidence_requirements) 'Production acceptance dossier guard live evidence count mismatch.'
Assert-True ([int]$productionAcceptanceDossierGuard.contract_summary.live_acceptance_evidence_requirements -ge 24) 'Production acceptance dossier guard retained too few live evidence requirements.'
Assert-True ([int]$productionAcceptanceDossierGuard.contract_summary.production_invariants -eq [int]$manifest.production_acceptance_dossier_guard.production_invariants) 'Production acceptance dossier guard production invariant count mismatch.'
Assert-True ([int]$productionAcceptanceDossierGuard.contract_summary.production_invariants -ge 13) 'Production acceptance dossier guard retained too few production invariants.'
Assert-True ([int]$productionAcceptanceDossierGuard.contract_summary.production_stop_conditions -eq [int]$manifest.production_acceptance_dossier_guard.production_stop_conditions) 'Production acceptance dossier guard production stop-condition count mismatch.'
Assert-True ([int]$manifest.production_acceptance_dossier_guard.production_stop_conditions -eq 10) 'Production acceptance dossier guard manifest did not retain all ten production stop conditions.'
Assert-True ([int]$productionAcceptanceDossierGuard.contract_summary.unmapped_production_stop_conditions -eq [int]$manifest.production_acceptance_dossier_guard.unmapped_production_stop_conditions) 'Production acceptance dossier guard unmapped stop-condition count mismatch.'
Assert-True ([int]$manifest.production_acceptance_dossier_guard.unmapped_production_stop_conditions -eq 0) 'Production acceptance dossier guard manifest retained unmapped production stop conditions.'
Assert-True ([int]$productionAcceptanceDossierGuard.contract_summary.duplicate_production_stop_condition_numbers -eq [int]$manifest.production_acceptance_dossier_guard.duplicate_production_stop_condition_numbers) 'Production acceptance dossier guard duplicate stop-condition count mismatch.'
Assert-True ([int]$manifest.production_acceptance_dossier_guard.duplicate_production_stop_condition_numbers -eq 0) 'Production acceptance dossier guard manifest retained duplicate production stop-condition numbers.'
Assert-True ([int]$productionAcceptanceDossierGuard.contract_summary.stop_condition_live_evidence_links -eq [int]$manifest.production_acceptance_dossier_guard.stop_condition_live_evidence_links) 'Production acceptance dossier guard live evidence link count mismatch.'
Assert-True ([int]$manifest.production_acceptance_dossier_guard.stop_condition_live_evidence_links -ge 36) 'Production acceptance dossier guard manifest retained too few stop-condition live evidence links.'
Assert-True ([int]$productionAcceptanceDossierGuard.contract_summary.stop_condition_static_guard_links -eq [int]$manifest.production_acceptance_dossier_guard.stop_condition_static_guard_links) 'Production acceptance dossier guard static guard link count mismatch.'
Assert-True ([int]$manifest.production_acceptance_dossier_guard.stop_condition_static_guard_links -ge 31) 'Production acceptance dossier guard manifest retained too few stop-condition static guard links.'
Assert-True ([int]$productionAcceptanceDossierGuard.contract_summary.stop_condition_invariant_links -eq [int]$manifest.production_acceptance_dossier_guard.stop_condition_invariant_links) 'Production acceptance dossier guard invariant link count mismatch.'
Assert-True ([int]$manifest.production_acceptance_dossier_guard.stop_condition_invariant_links -ge 19) 'Production acceptance dossier guard manifest retained too few stop-condition invariant links.'
Assert-True ([int]$productionAcceptanceDossierGuard.contract_summary.stop_condition_retained_artifact_links -eq [int]$manifest.production_acceptance_dossier_guard.stop_condition_retained_artifact_links) 'Production acceptance dossier guard retained artifact link count mismatch.'
Assert-True ([int]$manifest.production_acceptance_dossier_guard.stop_condition_retained_artifact_links -ge 26) 'Production acceptance dossier guard manifest retained too few stop-condition retained artifact links.'
Assert-True ([int]$productionAcceptanceDossierGuard.contract_summary.product_requirements -eq [int]$manifest.production_acceptance_dossier_guard.product_requirements) 'Production acceptance dossier guard product-requirement count mismatch.'
Assert-True ([int]$manifest.production_acceptance_dossier_guard.product_requirements -eq 8) 'Production acceptance dossier guard manifest did not retain the eight product-requirement traceability rows.'
Assert-True ([int]$productionAcceptanceDossierGuard.contract_summary.product_requirement_stop_condition_links -eq [int]$manifest.production_acceptance_dossier_guard.product_requirement_stop_condition_links) 'Production acceptance dossier guard product-requirement stop-condition link count mismatch.'
Assert-True ([int]$manifest.production_acceptance_dossier_guard.product_requirement_stop_condition_links -ge 30) 'Production acceptance dossier guard manifest retained too few product-requirement stop-condition links.'
Assert-True ([int]$productionAcceptanceDossierGuard.contract_summary.product_requirement_static_guard_links -eq [int]$manifest.production_acceptance_dossier_guard.product_requirement_static_guard_links) 'Production acceptance dossier guard product-requirement static guard link count mismatch.'
Assert-True ([int]$manifest.production_acceptance_dossier_guard.product_requirement_static_guard_links -ge 40) 'Production acceptance dossier guard manifest retained too few product-requirement static guard links.'
Assert-True ([int]$productionAcceptanceDossierGuard.contract_summary.product_requirement_live_evidence_links -eq [int]$manifest.production_acceptance_dossier_guard.product_requirement_live_evidence_links) 'Production acceptance dossier guard product-requirement live evidence link count mismatch.'
Assert-True ([int]$manifest.production_acceptance_dossier_guard.product_requirement_live_evidence_links -ge 33) 'Production acceptance dossier guard manifest retained too few product-requirement live evidence links.'
Assert-True ([int]$productionAcceptanceDossierGuard.contract_summary.product_requirement_invariant_links -eq [int]$manifest.production_acceptance_dossier_guard.product_requirement_invariant_links) 'Production acceptance dossier guard product-requirement invariant link count mismatch.'
Assert-True ([int]$manifest.production_acceptance_dossier_guard.product_requirement_invariant_links -ge 21) 'Production acceptance dossier guard manifest retained too few product-requirement invariant links.'
Assert-True ([int]$productionAcceptanceDossierGuard.contract_summary.product_requirement_retained_artifact_links -eq [int]$manifest.production_acceptance_dossier_guard.product_requirement_retained_artifact_links) 'Production acceptance dossier guard product-requirement retained artifact link count mismatch.'
Assert-True ([int]$manifest.production_acceptance_dossier_guard.product_requirement_retained_artifact_links -ge 27) 'Production acceptance dossier guard manifest retained too few product-requirement retained artifact links.'
Assert-True (@($productionAcceptanceDossierGuard.product_requirement_traceability).Count -eq 8) 'Production acceptance dossier guard evidence did not retain the eight product-requirement traceability rows.'
Assert-True ([int]$productionAcceptanceDossierGuard.contract_summary.retained_dossier_artifacts -eq [int]$manifest.production_acceptance_dossier_guard.retained_dossier_artifacts) 'Production acceptance dossier guard retained artifact count mismatch.'
Assert-True ([int]$productionAcceptanceDossierGuard.contract_summary.retained_dossier_artifacts -ge 52) 'Production acceptance dossier guard retained too few dossier artifacts.'
Assert-True ([int]$productionAcceptanceDossierGuard.contract_summary.unique_retained_dossier_artifacts -eq [int]$manifest.production_acceptance_dossier_guard.unique_retained_dossier_artifacts) 'Production acceptance dossier guard unique retained dossier artifact count mismatch.'
Assert-True ([int]$productionAcceptanceDossierGuard.contract_summary.unique_retained_dossier_artifacts -eq [int]$productionAcceptanceDossierGuard.contract_summary.retained_dossier_artifacts) 'Production acceptance dossier guard retained dossier artifact names are not unique.'
Assert-True ([int]$productionAcceptanceDossierGuard.contract_summary.forbidden_secret_bundle_retained_dossier_artifacts -eq [int]$manifest.production_acceptance_dossier_guard.forbidden_secret_bundle_retained_dossier_artifacts) 'Production acceptance dossier guard forbidden secret-bundle retained dossier artifact count mismatch.'
Assert-True ([int]$productionAcceptanceDossierGuard.contract_summary.forbidden_secret_bundle_retained_dossier_artifacts -eq 0) 'Production acceptance dossier guard retained dossier artifact names imply secret bundles.'
Assert-True ([string]$productionAcceptanceDossierGuard.contract_summary.acceptance_evidence_manifest_sha256 -eq [string]$manifest.production_acceptance_dossier_guard.acceptance_evidence_manifest_sha256) 'Production acceptance dossier guard acceptance manifest SHA mismatch.'
Assert-True ([string]$manifest.production_acceptance_dossier_guard.acceptance_evidence_manifest_sha256 -match '^(CHANGE_ME|[a-f0-9]{64})') 'Production acceptance dossier guard manifest SHA is malformed.'
Assert-True ($null -ne $productionAcceptanceDossierGuard.checked_files.PSObject.Properties['staticGuardEvidenceVerifier']) 'Production acceptance dossier guard did not retain the staticGuardEvidenceVerifier checked file.'
Assert-True ([string]$productionAcceptanceDossierGuard.checked_files.staticGuardEvidenceVerifier -match 'verify-production-dossier-static-guard-evidence\.ps1$') 'Production acceptance dossier guard retained the wrong staticGuardEvidenceVerifier checked file.'
foreach ($check in @($productionAcceptanceDossierGuard.checks)) {
    Assert-True ([bool]$check.passed) "Production acceptance dossier guard check failed: $($check.name)"
}

$productionPromotionPreflightGuardPath = Assert-ArtifactHash -Artifact $manifest.production_promotion_preflight_guard.evidence -Label 'production promotion preflight guard evidence'
$artifactCount += 1
$productionPromotionPreflightGuard = Read-JsonFile -Path $productionPromotionPreflightGuardPath
Assert-True ([string]$productionPromotionPreflightGuard.kind -eq 'secure-transmission.production-promotion-preflight-guard-result.v1') 'Production promotion preflight guard evidence kind mismatch.'
Assert-True ([string]$productionPromotionPreflightGuard.result -eq 'pass') 'Production promotion preflight guard evidence did not pass.'
Assert-True (@($productionPromotionPreflightGuard.checks).Count -eq [int]$manifest.production_promotion_preflight_guard.check_count) 'Production promotion preflight guard check count mismatch.'
Assert-True ([int]$manifest.production_promotion_preflight_guard.check_count -ge 31) 'Production promotion preflight guard evidence retained too few checks.'
Assert-True ([int]$productionPromotionPreflightGuard.contract_summary.source_requirements -eq [int]$manifest.production_promotion_preflight_guard.source_requirements) 'Production promotion preflight guard source requirement count mismatch.'
Assert-True ([int]$productionPromotionPreflightGuard.contract_summary.source_requirements -ge 21) 'Production promotion preflight guard retained too few source requirements.'
Assert-True ([int]$productionPromotionPreflightGuard.contract_summary.synthetic_binding_checks -eq [int]$manifest.production_promotion_preflight_guard.synthetic_binding_checks) 'Production promotion preflight guard synthetic binding count mismatch.'
Assert-True ([int]$productionPromotionPreflightGuard.contract_summary.synthetic_binding_checks -ge 28) 'Production promotion preflight guard retained too few synthetic binding checks.'
Assert-True ([int]$productionPromotionPreflightGuard.contract_summary.synthetic_negative_cases -eq [int]$manifest.production_promotion_preflight_guard.synthetic_negative_cases) 'Production promotion preflight guard synthetic negative count mismatch.'
Assert-True ([int]$productionPromotionPreflightGuard.contract_summary.synthetic_negative_cases -ge 10) 'Production promotion preflight guard retained too few synthetic negative cases.'
$productionPromotionPreflightExactContractChecks = @(
    'checked source-file keys exactly match the production-promotion preflight source contract',
    'emitted checked_files keys exactly match the production-promotion preflight evidence contract',
    'contract summary keys exactly match the production-promotion preflight evidence contract'
)
foreach ($requiredCheckName in $productionPromotionPreflightExactContractChecks) {
    Assert-True (@($productionPromotionPreflightGuard.checks | Where-Object { $_.name -eq $requiredCheckName -and [bool]$_.passed }).Count -eq 1) "Production promotion preflight guard evidence missing exact contract check: $requiredCheckName"
}
foreach ($check in @($productionPromotionPreflightGuard.checks)) {
    Assert-True ([bool]$check.passed) "Production promotion preflight guard check failed: $($check.name)"
}

$productionDossierVerificationSuiteProofPath = Assert-ArtifactHash -Artifact $manifest.production_dossier_verification_suite_proof.evidence -Label 'production dossier verification suite proof evidence'
$artifactCount += 1
$productionDossierVerificationSuiteProof = Read-JsonFile -Path $productionDossierVerificationSuiteProofPath
Assert-True ([string]$productionDossierVerificationSuiteProof.kind -eq 'secure-transmission.production-dossier-verification-suite-proof.v1') 'Production dossier verification suite proof evidence kind mismatch.'
Assert-True ([string]$productionDossierVerificationSuiteProof.result -eq 'pass') 'Production dossier verification suite proof evidence did not pass.'
Assert-True ([int]$productionDossierVerificationSuiteProof.test_exit_code -eq [int]$manifest.production_dossier_verification_suite_proof.test_exit_code) 'Production dossier verification suite proof test exit code mismatch.'
Assert-True ([int]$productionDossierVerificationSuiteProof.test_exit_code -eq 0) 'Production dossier verification suite proof test run did not pass.'
Assert-True ([int]$productionDossierVerificationSuiteProof.check_count -eq [int]$manifest.production_dossier_verification_suite_proof.check_count) 'Production dossier verification suite proof check count mismatch.'
Assert-True ([int]$manifest.production_dossier_verification_suite_proof.check_count -ge 23) 'Production dossier verification suite proof retained too few source checks.'
Assert-True (@($productionDossierVerificationSuiteProof.source_checks).Count -eq [int]$productionDossierVerificationSuiteProof.check_count) 'Production dossier verification suite proof source check count does not match check_count.'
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
    Assert-True ($null -ne $productionDossierVerificationSuiteProof.checked_files.PSObject.Properties[$checkedFileName]) "Production dossier verification suite proof did not retain the $checkedFileName checked file."
}
$hardenedVerifierSourceLockCheck = @($productionDossierVerificationSuiteProof.source_checks | Where-Object { [string]$_.name -eq 'suite invokes hardened exact-contract dossier verifiers and retains their source locks' })
Assert-True ($hardenedVerifierSourceLockCheck.Count -eq 1) 'Production dossier verification suite proof did not retain the hardened exact-contract verifier source-lock check.'
Assert-True ([bool]$hardenedVerifierSourceLockCheck[0].passed) 'Production dossier verification suite proof hardened exact-contract verifier source-lock check did not pass.'
$firewallSummaryVerifierSourceLockCheck = @($productionDossierVerificationSuiteProof.source_checks | Where-Object { [string]$_.name -eq 'suite proof binds proof-pack summary verifier to firewall reserved-state retained-policy source check' })
Assert-True ($firewallSummaryVerifierSourceLockCheck.Count -eq 1) 'Production dossier verification suite proof did not retain the firewall reserved-state summary-verifier source-lock check.'
Assert-True ([bool]$firewallSummaryVerifierSourceLockCheck[0].passed) 'Production dossier verification suite proof firewall reserved-state summary-verifier source-lock check did not pass.'
$haAdmissionCapSummaryVerifierSourceLockCheck = @($productionDossierVerificationSuiteProof.source_checks | Where-Object { [string]$_.name -eq 'suite proof binds proof-pack summary verifier to HA CONNECT admission-cap overcommit source check' })
Assert-True ($haAdmissionCapSummaryVerifierSourceLockCheck.Count -eq 1) 'Production dossier verification suite proof did not retain the HA CONNECT admission-cap summary-verifier source-lock check.'
Assert-True ([bool]$haAdmissionCapSummaryVerifierSourceLockCheck[0].passed) 'Production dossier verification suite proof HA CONNECT admission-cap summary-verifier source-lock check did not pass.'
foreach ($check in @($productionDossierVerificationSuiteProof.source_checks)) {
    Assert-True ([bool]$check.passed) "Production dossier verification suite proof source check failed: $($check.name)"
}

$productionDossierLiveEvidenceReadinessWriterPath = Assert-ArtifactHash -Artifact $manifest.production_dossier_live_evidence_readiness.writer_source -Label 'production dossier live-evidence readiness writer source'
$artifactCount += 1
$productionDossierLiveEvidenceReadinessWriterSource = Get-Content -Raw -LiteralPath $productionDossierLiveEvidenceReadinessWriterPath
Assert-True ([int]$manifest.production_dossier_live_evidence_readiness.product_requirements -eq 8) 'Production dossier live-evidence readiness manifest did not retain the eight product requirements.'
$requiredProductionDossierLiveEvidenceReadinessSourceLocks = @(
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
foreach ($requiredSourceLock in $requiredProductionDossierLiveEvidenceReadinessSourceLocks) {
    Assert-True (@($manifest.production_dossier_live_evidence_readiness.required_source_locks | Where-Object { [string]$_ -eq $requiredSourceLock }).Count -eq 1) "Production dossier live-evidence readiness manifest is missing source lock: $requiredSourceLock"
    Assert-True ($productionDossierLiveEvidenceReadinessWriterSource.Contains($requiredSourceLock)) "Production dossier live-evidence readiness writer source is missing source lock: $requiredSourceLock"
}
Assert-True ([string]$manifest.production_dossier_live_evidence_readiness.proof_boundary -match 'not itself completed live on-prem evidence') 'Production dossier live-evidence readiness manifest blurred source retention with completed live evidence.'

if ([bool]$manifest.kubernetes_ha_render.skipped) {
    Assert-True ($null -ne $manifest.kubernetes_ha_render.reason) 'Skipped HA render evidence lacks a reason.'
    Assert-True ([bool]$manifest.kubernetes_production_guard.skipped) 'Production guard must be skipped when HA render is skipped.'
    Assert-True ($null -ne $manifest.kubernetes_production_guard.reason) 'Skipped production guard evidence lacks a reason.'
}
else {
    $haRenderLogPath = Assert-ArtifactHash -Artifact $manifest.kubernetes_ha_render.verifier_log -Label 'Kubernetes HA render log'
    $artifactCount += 1
    Assert-True ((Get-Content -Raw -LiteralPath $haRenderLogPath).Length -gt 0) 'Kubernetes HA render log is empty.'
    Assert-True ([string]$manifest.kubernetes_ha_render.result.kind -eq 'secure-transmission.kubernetes-ha-render.validated.v1') 'Kubernetes HA render result kind mismatch.'
    Assert-True ([int]$manifest.kubernetes_ha_render.result.gateway_ids -ge 4) 'Kubernetes HA render has fewer than four gateways.'
    Assert-True ([int]$manifest.kubernetes_ha_render.result.gateway_firewall_daemonsets -eq 2) 'Kubernetes HA render lacks paired gateway/firewall DaemonSets.'
    Assert-True ([int]$manifest.kubernetes_ha_render.result.sessions_per_gateway_node -eq 100) 'Kubernetes HA render did not prove the 100-session per-gateway cap.'
    Assert-True ([int]$manifest.kubernetes_ha_render.result.max_concurrent_authorizations_per_gateway -ge 1) 'Kubernetes HA render did not retain a positive per-gateway CONNECT authorization cap.'
    Assert-True ([int]$manifest.kubernetes_ha_render.result.max_concurrent_authorizations_per_gateway -le [int]$manifest.kubernetes_ha_render.result.sessions_per_gateway_node) 'Kubernetes HA render allowed per-gateway CONNECT authorization overcommit.'
    Assert-True ([int]$manifest.kubernetes_ha_render.result.n_plus_one_surviving_gateway_nodes -eq 3) 'Kubernetes HA render did not prove three surviving gateway/firewall workers after one-node loss.'
    Assert-True ([int]$manifest.kubernetes_ha_render.result.n_plus_one_surviving_capacity -ge 300) 'Kubernetes HA render cannot preserve 300 sessions after one gateway/firewall node loss.'

    $productionGuardLogPath = Assert-ArtifactHash -Artifact $manifest.kubernetes_production_guard.verifier_log -Label 'Kubernetes production guard log'
    $artifactCount += 1
    Assert-True ((Get-Content -Raw -LiteralPath $productionGuardLogPath).Length -gt 0) 'Kubernetes production guard log is empty.'
    Assert-True ([string]$manifest.kubernetes_production_guard.result.kind -eq 'secure-transmission.kubernetes-production-guard.validated.v1') 'Kubernetes production guard result kind mismatch.'
    Assert-True ([int]$manifest.kubernetes_production_guard.result.production_hostNetwork_count -eq 0) 'Kubernetes production guard found host-network production pods.'
    Assert-True ([int]$manifest.kubernetes_production_guard.result.production_daemonset_count -eq 0) 'Kubernetes production guard found production DaemonSets.'
    Assert-True ([int]$manifest.kubernetes_production_guard.result.experimental_production_exit -ne 0) 'Kubernetes production guard did not reject experimental production data plane.'
    Assert-True ([int]$manifest.kubernetes_production_guard.result.pending_evidence_exit -ne 0) 'Kubernetes production guard did not reject pending acceptance evidence.'
    Assert-True ([int]$manifest.kubernetes_production_guard.result.placeholder_manifest_hash_exit -ne 0) 'Kubernetes production guard did not reject placeholder manifest hash.'
    Assert-True ([string]$manifest.kubernetes_production_guard.result.acceptance_evidence_manifest_sha256 -match '^[a-f0-9]{64}$') 'Kubernetes production guard did not record the acceptance evidence manifest SHA-256.'
}

Assert-True ([int]$manifest.artifact_count -eq $artifactCount) "Manifest artifact_count $($manifest.artifact_count) does not match independently verified artifact count $artifactCount."

$manifestHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $ManifestPath).Hash.ToLowerInvariant()
$verification = [pscustomobject]@{
    kind = 'secure-transmission.demo-evidence-manifest.verified.v1'
    verified_at_utc = (Get-Date).ToUniversalTime().ToString('o')
    manifest = [pscustomobject]@{
        path = $ManifestPath
        sha256 = $manifestHash
    }
    artifact_count = $artifactCount
    result = 'pass'
    proof_boundary = 'Integrity and machine-readable evidence verification only. Production still requires commissioned target-host and on-prem acceptance evidence.'
}

$verification | ConvertTo-Json -Compress -Depth 8
