[CmdletBinding()]
param(
    [string]$GatewayImage = 'secure-transmission-strongswan:local'
)

$ErrorActionPreference = 'Stop'

& docker run --rm `
    --network none `
    --cap-drop ALL `
    --cap-add NET_ADMIN `
    --entrypoint sh `
    $GatewayImage `
    -c 'ip link add stxfrmcheck type xfrm if_id 4294967294 && ip -d link show stxfrmcheck | grep -q xfrm'
if ($LASTEXITCODE -ne 0) {
    throw @'
The container kernel cannot create Linux XFRM interfaces. The integrated IKE
profile must run on a Linux host/VM whose kernel enables CONFIG_XFRM_INTERFACE;
do not start the profile or claim its packet path is live on this host.
'@
}

Write-Host 'Integrated IKE host preflight passed: XFRM interfaces are available.' -ForegroundColor Green
