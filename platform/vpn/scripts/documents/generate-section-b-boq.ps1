param(
    [string]$OutputPath = (Join-Path $PSScriptRoot '..\..\tmp\document-exports\Section-B-Controlled-Session-Access-BOQ.docx')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:word = $null
$script:doc = $null

function Release-ComObject {
    param([object]$Object)
    if ($null -ne $Object -and [Runtime.InteropServices.Marshal]::IsComObject($Object)) {
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($Object)
    }
}

function Cm {
    param([double]$Value)
    return $script:word.CentimetersToPoints($Value)
}

function Rgb {
    param([int]$Red, [int]$Green, [int]$Blue)
    return $Red + ($Green * 256) + ($Blue * 65536)
}

$ColorNavy = Rgb 20 43 67
$ColorBlue = Rgb 26 93 140
$ColorTeal = Rgb 0 121 140
$ColorText = Rgb 31 41 51
$ColorMuted = Rgb 93 105 118
$ColorBorder = Rgb 190 200 210
$ColorLight = Rgb 239 245 249
$ColorLighter = Rgb 248 250 252
$ColorWhite = Rgb 255 255 255
$ColorAlert = Rgb 244 238 223

function Ensure-ParagraphStyle {
    param(
        [string]$Name,
        [double]$Size,
        [int]$Color,
        [bool]$Bold,
        [double]$SpaceBefore,
        [double]$SpaceAfter
    )

    try {
        $style = $script:doc.Styles.Item($Name)
    }
    catch {
        $style = $script:doc.Styles.Add($Name, 1)
    }

    $style.Font.Name = 'Aptos'
    $style.Font.NameAscii = 'Aptos'
    $style.Font.Size = $Size
    $style.Font.Bold = if ($Bold) { -1 } else { 0 }
    $style.Font.Color = $Color
    $style.ParagraphFormat.SpaceBefore = $SpaceBefore
    $style.ParagraphFormat.SpaceAfter = $SpaceAfter
    $style.ParagraphFormat.LineSpacingRule = 0
    return $style
}

function New-EndRange {
    $position = $script:doc.Content.End - 1
    return $script:doc.Range($position, $position)
}

function Add-Paragraph {
    param(
        [string]$Text,
        [object]$Style,
        [int]$Alignment = 0,
        [int]$KeepWithNext = 0
    )

    $range = New-EndRange
    $range.Text = $Text
    $range.Style = $Style
    $range.ParagraphFormat.Alignment = $Alignment
    $range.ParagraphFormat.KeepWithNext = $KeepWithNext
    $range.InsertParagraphAfter() | Out-Null
    return $range
}

function Add-PageBreak {
    $range = New-EndRange
    $range.InsertBreak(7)
}

function Add-SectionHeading {
    param([string]$Text)

    $range = Add-Paragraph $Text $script:StyleSection 0 -1
    $range.Font.Color = $ColorWhite
    $range.ParagraphFormat.LeftIndent = Cm 0.22
    $range.ParagraphFormat.RightIndent = Cm 0.22
    $range.ParagraphFormat.SpaceBefore = 8
    $range.ParagraphFormat.SpaceAfter = 6
    $range.Shading.BackgroundPatternColor = $ColorNavy
    return $range
}

function Add-Subheading {
    param([string]$Text, [bool]$PageBreakBefore = $false)

    $range = Add-Paragraph $Text $script:StyleSubsection 0 -1
    $range.ParagraphFormat.PageBreakBefore = if ($PageBreakBefore) { -1 } else { 0 }
    $range.Borders.Item(-3).LineStyle = 1
    $range.Borders.Item(-3).Color = $ColorTeal
    $range.Borders.Item(-3).LineWidth = 8
    return $range
}

function Set-Cell {
    param(
        [object]$Table,
        [int]$Row,
        [int]$Column,
        [string]$Text,
        [int]$Alignment = 0,
        [bool]$Bold = $false,
        [double]$FontSize = 7.8,
        [int]$FontColor = $ColorText,
        [int]$FillColor = -1
    )

    $cell = $Table.Cell($Row, $Column)
    $cell.Range.Text = $Text
    $cell.Range.Font.Name = 'Aptos'
    $cell.Range.Font.NameAscii = 'Aptos'
    $cell.Range.Font.Size = $FontSize
    $cell.Range.Font.Bold = if ($Bold) { -1 } else { 0 }
    $cell.Range.Font.Color = $FontColor
    $cell.Range.ParagraphFormat.Alignment = $Alignment
    $cell.Range.ParagraphFormat.SpaceBefore = 0
    $cell.Range.ParagraphFormat.SpaceAfter = 0
    $cell.Range.ParagraphFormat.LineSpacingRule = 0
    $cell.VerticalAlignment = 1
    if ($FillColor -ge 0) {
        $cell.Shading.BackgroundPatternColor = $FillColor
    }
}

function Format-Table {
    param(
        [object]$Table,
        [double[]]$Widths,
        [bool]$RepeatHeader = $true
    )

    $Table.AllowAutoFit = 0
    $Table.Rows.Alignment = 0
    $Table.Borders.Enable = 1
    $Table.Borders.OutsideColor = $ColorBorder
    $Table.Borders.InsideColor = $ColorBorder
    $Table.TopPadding = 2.5
    $Table.BottomPadding = 2.5
    $Table.LeftPadding = 3.5
    $Table.RightPadding = 3.5

    for ($column = 1; $column -le $Widths.Count; $column++) {
        $Table.Columns.Item($column).SetWidth((Cm $Widths[$column - 1]), 0)
    }

    if ($RepeatHeader) {
        $Table.Rows.Item(1).HeadingFormat = -1
    }

    for ($row = 1; $row -le $Table.Rows.Count; $row++) {
        $Table.Rows.Item($row).AllowBreakAcrossPages = 0
    }
}

function Add-MetadataTable {
    param([object[]]$Rows)

    $table = $script:doc.Tables.Add((New-EndRange), $Rows.Count, 2)
    Format-Table $table @(5.2, 12.8) $false
    $table.Borders.Enable = 0

    for ($row = 1; $row -le $Rows.Count; $row++) {
        Set-Cell $table $row 1 ([string]$Rows[$row - 1][0]) 0 $true 8.2 $ColorWhite $ColorNavy
        Set-Cell $table $row 2 ([string]$Rows[$row - 1][1]) 0 $false 8.2 $ColorText $ColorLight
    }

    return $table
}

function Add-ScopeTable {
    param([object[]]$Rows)

    $table = $script:doc.Tables.Add((New-EndRange), ($Rows.Count + 1), 2)
    Format-Table $table @(2.2, 24.4)
    Set-Cell $table 1 1 'Ref.' 1 $true 8 $ColorWhite $ColorNavy
    Set-Cell $table 1 2 'Minimum Scope Requirement' 0 $true 8 $ColorWhite $ColorNavy

    for ($index = 0; $index -lt $Rows.Count; $index++) {
        $row = $index + 2
        $fill = if (($index % 2) -eq 0) { $ColorLighter } else { $ColorWhite }
        Set-Cell $table $row 1 ([string]$Rows[$index].Ref) 1 $true 7.8 $ColorBlue $fill
        Set-Cell $table $row 2 ([string]$Rows[$index].Requirement) 0 $false 7.8 $ColorText $fill
    }

    return $table
}

function Add-TechnicalTable {
    param([object[]]$Items)

    $table = $script:doc.Tables.Add((New-EndRange), ($Items.Count + 1), 7)
    Format-Table $table @(1.45, 11.55, 1.05, 1.35, 1.45, 4.7, 5.05)

    $headers = @(
        'Item No.',
        'Minimum Requirement',
        'Qty.',
        'Unit',
        'C/PC/NC/NA',
        'Offered Make / Model / Version',
        'Required Evidence / Bidder Ref.'
    )

    for ($column = 1; $column -le $headers.Count; $column++) {
        Set-Cell $table 1 $column $headers[$column - 1] 1 $true 7.2 $ColorWhite $ColorNavy
    }

    for ($index = 0; $index -lt $Items.Count; $index++) {
        $item = $Items[$index]
        $row = $index + 2
        $fill = if (($index % 2) -eq 0) { $ColorLighter } else { $ColorWhite }
        Set-Cell $table $row 1 ([string]$item.Ref) 1 $true 7.3 $ColorBlue $fill
        Set-Cell $table $row 2 ([string]$item.Requirement) 0 $false 7.45 $ColorText $fill
        Set-Cell $table $row 3 ([string]$item.Qty) 1 $false 7.3 $ColorText $fill
        Set-Cell $table $row 4 ([string]$item.Unit) 1 $false 7.3 $ColorText $fill
        Set-Cell $table $row 5 '' 1 $false 7.3 $ColorText $fill
        Set-Cell $table $row 6 '' 0 $false 7.3 $ColorText $fill
        Set-Cell $table $row 7 ([string]$item.Evidence) 0 $false 7.1 $ColorMuted $fill
    }

    return $table
}

function Add-AcceptanceTable {
    param([object[]]$Items)

    $table = $script:doc.Tables.Add((New-EndRange), ($Items.Count + 1), 5)
    Format-Table $table @(1.75, 8.5, 10.2, 2.2, 4.1)
    $headers = @('Test ID', 'Acceptance Test', 'Required Result', 'Compliance', 'Evidence Ref.')

    for ($column = 1; $column -le $headers.Count; $column++) {
        Set-Cell $table 1 $column $headers[$column - 1] 1 $true 7.5 $ColorWhite $ColorNavy
    }

    for ($index = 0; $index -lt $Items.Count; $index++) {
        $item = $Items[$index]
        $row = $index + 2
        $fill = if (($index % 2) -eq 0) { $ColorLighter } else { $ColorWhite }
        Set-Cell $table $row 1 ([string]$item.Id) 1 $true 7.4 $ColorBlue $fill
        Set-Cell $table $row 2 ([string]$item.Test) 0 $false 7.5 $ColorText $fill
        Set-Cell $table $row 3 ([string]$item.Result) 0 $false 7.5 $ColorText $fill
        Set-Cell $table $row 4 '' 1 $false 7.4 $ColorText $fill
        Set-Cell $table $row 5 '' 0 $false 7.4 $ColorText $fill
    }

    return $table
}

function Add-DeliverablesTable {
    param([object[]]$Items)

    $table = $script:doc.Tables.Add((New-EndRange), ($Items.Count + 1), 6)
    Format-Table $table @(1.55, 12.1, 1.05, 1.4, 2.2, 8.3)
    $headers = @('Item No.', 'Deliverable', 'Qty.', 'Unit', 'Compliance', 'Required Format / Evidence')

    for ($column = 1; $column -le $headers.Count; $column++) {
        Set-Cell $table 1 $column $headers[$column - 1] 1 $true 7.5 $ColorWhite $ColorNavy
    }

    for ($index = 0; $index -lt $Items.Count; $index++) {
        $item = $Items[$index]
        $row = $index + 2
        $fill = if (($index % 2) -eq 0) { $ColorLighter } else { $ColorWhite }
        Set-Cell $table $row 1 ([string]$item.Ref) 1 $true 7.4 $ColorBlue $fill
        Set-Cell $table $row 2 ([string]$item.Deliverable) 0 $false 7.5 $ColorText $fill
        Set-Cell $table $row 3 ([string]$item.Qty) 1 $false 7.4 $ColorText $fill
        Set-Cell $table $row 4 ([string]$item.Unit) 1 $false 7.4 $ColorText $fill
        Set-Cell $table $row 5 '' 1 $false 7.4 $ColorText $fill
        Set-Cell $table $row 6 ([string]$item.Format) 0 $false 7.4 $ColorMuted $fill
    }

    return $table
}

function Add-ResponseTable {
    param([object[]]$Items)

    $table = $script:doc.Tables.Add((New-EndRange), ($Items.Count + 1), 3)
    Format-Table $table @(10.3, 10.6, 5.7)
    $headers = @('Parameter', 'Bidder Response', 'Evidence Ref.')

    for ($column = 1; $column -le $headers.Count; $column++) {
        Set-Cell $table 1 $column $headers[$column - 1] 1 $true 7.8 $ColorWhite $ColorNavy
    }

    for ($index = 0; $index -lt $Items.Count; $index++) {
        $row = $index + 2
        $fill = if (($index % 2) -eq 0) { $ColorLighter } else { $ColorWhite }
        Set-Cell $table $row 1 ([string]$Items[$index]) 0 $false 7.6 $ColorText $fill
        Set-Cell $table $row 2 '' 0 $false 7.6 $ColorText $fill
        Set-Cell $table $row 3 '' 0 $false 7.6 $ColorText $fill
        $table.Rows.Item($row).Height = Cm 0.72
        $table.Rows.Item($row).HeightRule = 1
    }

    return $table
}

function Add-CommercialTable {
    param([object[]]$Items)

    $table = $script:doc.Tables.Add((New-EndRange), ($Items.Count + 4), 7)
    Format-Table $table @(1.6, 10.5, 1.05, 1.35, 3.7, 3.7, 4.7)
    $headers = @('Item', 'Commercial Description', 'Qty.', 'Unit', 'Unit Rate', 'Taxes / Duties', 'Total Price')

    for ($column = 1; $column -le $headers.Count; $column++) {
        Set-Cell $table 1 $column $headers[$column - 1] 1 $true 7.5 $ColorWhite $ColorNavy
    }

    for ($index = 0; $index -lt $Items.Count; $index++) {
        $item = $Items[$index]
        $row = $index + 2
        $fill = if (($index % 2) -eq 0) { $ColorLighter } else { $ColorWhite }
        Set-Cell $table $row 1 ([string]$item.Ref) 1 $true 7.4 $ColorBlue $fill
        Set-Cell $table $row 2 ([string]$item.Description) 0 $false 7.5 $ColorText $fill
        Set-Cell $table $row 3 ([string]$item.Qty) 1 $false 7.4 $ColorText $fill
        Set-Cell $table $row 4 ([string]$item.Unit) 1 $false 7.4 $ColorText $fill
        Set-Cell $table $row 5 '' 2 $false 7.4 $ColorText $fill
        Set-Cell $table $row 6 '' 2 $false 7.4 $ColorText $fill
        Set-Cell $table $row 7 '' 2 $false 7.4 $ColorText $fill
    }

    $subtotalRow = $Items.Count + 2
    $taxRow = $Items.Count + 3
    $grandRow = $Items.Count + 4
    Set-Cell $table $subtotalRow 1 '' 0 $false 7.5 $ColorText $ColorLight
    Set-Cell $table $subtotalRow 2 'SUBTOTAL' 2 $true 7.8 $ColorNavy $ColorLight
    Set-Cell $table $taxRow 1 '' 0 $false 7.5 $ColorText $ColorLight
    Set-Cell $table $taxRow 2 'TAXES AND DUTIES' 2 $true 7.8 $ColorNavy $ColorLight
    Set-Cell $table $grandRow 1 '' 0 $false 7.5 $ColorText $ColorNavy
    Set-Cell $table $grandRow 2 'GRAND TOTAL' 2 $true 8.2 $ColorWhite $ColorNavy

    foreach ($row in @($subtotalRow, $taxRow, $grandRow)) {
        for ($column = 3; $column -le 7; $column++) {
            $fill = if ($row -eq $grandRow) { $ColorNavy } else { $ColorLight }
            $font = if ($row -eq $grandRow) { $ColorWhite } else { $ColorText }
            Set-Cell $table $row $column '' 2 ($row -eq $grandRow) 7.8 $font $fill
        }
    }

    return $table
}

function Add-DeclarationTable {
    $rows = @(
        @('Bidder legal name', ''),
        @('Authorized representative', ''),
        @('Designation', ''),
        @('Signature and seal', ''),
        @('Date', ''),
        @('Offer validity', '')
    )

    $table = $script:doc.Tables.Add((New-EndRange), $rows.Count, 2)
    Format-Table $table @(7.0, 19.6) $false

    for ($row = 1; $row -le $rows.Count; $row++) {
        Set-Cell $table $row 1 ([string]$rows[$row - 1][0]) 0 $true 8 $ColorNavy $ColorLight
        Set-Cell $table $row 2 ([string]$rows[$row - 1][1]) 0 $false 8 $ColorText $ColorWhite
        $table.Rows.Item($row).Height = Cm 0.8
        $table.Rows.Item($row).HeightRule = 1
    }

    return $table
}

function Configure-HeaderFooter {
    $section = $script:doc.Sections.Item(1)
    $section.PageSetup.DifferentFirstPageHeaderFooter = -1

    $header = $section.Headers.Item(1).Range
    $header.Text = 'RESTRICTED PROCUREMENT SCHEDULE' + [char]9 + 'SECTION B'
    $header.Font.Name = 'Aptos'
    $header.Font.NameAscii = 'Aptos'
    $header.Font.Size = 7.5
    $header.Font.Bold = -1
    $header.Font.Color = $ColorNavy
    $header.ParagraphFormat.TabStops.ClearAll()
    $header.ParagraphFormat.TabStops.Add((Cm 25.8), 2) | Out-Null
    $header.Borders.Item(-3).LineStyle = 1
    $header.Borders.Item(-3).Color = $ColorTeal
    $header.Borders.Item(-3).LineWidth = 8

    $firstHeader = $section.Headers.Item(2).Range
    $firstHeader.Text = ''

    $footer = $section.Footers.Item(1).Range
    $footer.Text = '[TENDER REFERENCE] | RESTRICTED' + [char]9 + 'Page '
    $footer.ParagraphFormat.TabStops.ClearAll()
    $footer.ParagraphFormat.TabStops.Add((Cm 25.8), 2) | Out-Null
    $footerEnd = $section.Footers.Item(1).Range
    $footerEnd.End = $footerEnd.End - 1
    $footerEnd.Collapse(0)
    $script:doc.Fields.Add($footerEnd, 33) | Out-Null
    $footerEnd = $section.Footers.Item(1).Range
    $footerEnd.End = $footerEnd.End - 1
    $footerEnd.Collapse(0)
    $footerEnd.InsertAfter(' of ')
    $footerEnd = $section.Footers.Item(1).Range
    $footerEnd.End = $footerEnd.End - 1
    $footerEnd.Collapse(0)
    $script:doc.Fields.Add($footerEnd, 26) | Out-Null
    $footer = $section.Footers.Item(1).Range
    $footer.Font.Name = 'Aptos'
    $footer.Font.NameAscii = 'Aptos'
    $footer.Font.Size = 7.2
    $footer.Font.Color = $ColorMuted
    $footer.Borders.Item(-1).LineStyle = 1
    $footer.Borders.Item(-1).Color = $ColorBorder

    $firstFooter = $section.Footers.Item(2).Range
    $firstFooter.Text = ''
}

$scopeRows = @(
    [pscustomobject]@{ Ref = 'B.1.1(a)'; Requirement = 'Supply, licence, install, configure, integrate, test, commission, document and support the complete redundant subsystem.' },
    [pscustomobject]@{ Ref = 'B.1.1(b)'; Requirement = 'Bind every protected session to the authenticated user, enrolled device, approved application, source zone, posture state, authentication strength and current policy.' },
    [pscustomobject]@{ Ref = 'B.1.1(c)'; Requirement = 'Enforce default-deny operation and permit only approved application destinations, protocols and ports.' },
    [pscustomobject]@{ Ref = 'B.1.1(d)'; Requirement = 'Do not provide general network or subnet reachability and do not place an endpoint directly into a protected server network.' },
    [pscustomobject]@{ Ref = 'B.1.1(e)'; Requirement = 'Operate fully on premises without public connectivity or external control dependency.' },
    [pscustomobject]@{ Ref = 'B.1.1(f)'; Requirement = 'Use an independently reviewed, standards-based implementation. Bespoke cryptographic protocols are not acceptable.' },
    [pscustomobject]@{ Ref = 'B.1.1(g)'; Requirement = 'Section A scope and purchaser-furnished shared services are excluded except for the interfaces expressly stated in this schedule.' }
)

$technicalItems = @(
    [pscustomobject]@{ Ref = 'B.1.01'; Requirement = 'Production enforcement nodes; hardened; independently deployable; separate management and traffic functions; deployed across two independent failure domains.'; Qty = '2'; Unit = 'No.'; Evidence = 'Datasheet, architecture and failure-domain statement' },
    [pscustomobject]@{ Ref = 'B.1.02'; Requirement = 'High-availability service entry, cluster formation, active health checks, automatic failover, maintenance drain and split-brain protection.'; Qty = '1'; Unit = 'Lot'; Evidence = 'HA design and version-specific test evidence' },
    [pscustomobject]@{ Ref = 'B.1.03'; Requirement = 'Site software licence covering management, policy enforcement, session establishment, audit and redundancy functions.'; Qty = '1'; Unit = 'Site'; Evidence = 'Licence entitlement schedule' },
    [pscustomobject]@{ Ref = 'B.1.04'; Requirement = 'Managed endpoint software supporting device-bound identity, centrally controlled configuration, approved-application traffic capture, signed upgrade, rollback and fail-closed operation.'; Qty = 'TBD'; Unit = 'Endpoint'; Evidence = 'Supported-platform and lifecycle matrix' },
    [pscustomobject]@{ Ref = 'B.1.05'; Requirement = 'Licensed capacity for not less than [____] enrolled endpoints and [____] simultaneous sessions.'; Qty = '1'; Unit = 'Lot'; Evidence = 'Licence and capacity statement' },
    [pscustomobject]@{ Ref = 'B.1.06'; Requirement = 'Integration with a local identity authority using supported open standards; consume user status and group claims; enforce or pass through purchaser-approved multi-factor authentication.'; Qty = '1'; Unit = 'Lot'; Evidence = 'Connector guide and demonstrated flow' },
    [pscustomobject]@{ Ref = 'B.1.07'; Requirement = 'Device trust integration covering certificate chain, validity, expiry, revocation, device status and device group. Device private keys remain in TPM or approved protected storage where supported.'; Qty = '1'; Unit = 'Lot'; Evidence = 'Certificate flow and key-storage evidence' },
    [pscustomobject]@{ Ref = 'B.1.08'; Requirement = 'Posture inputs include certificate state, approved operating system, endpoint software version, revocation state, storage encryption, host firewall and malware-protection state where available.'; Qty = '1'; Unit = 'Lot'; Evidence = 'Supported-signal matrix' },
    [pscustomobject]@{ Ref = 'B.1.09'; Requirement = 'Policy binding includes user, user group, device, device group, application, source zone, posture, authentication strength, time condition and policy version. Missing, unknown, disabled, stale or invalid inputs are denied.'; Qty = '1'; Unit = 'Lot'; Evidence = 'Interface specification and negative-test matrix' },
    [pscustomobject]@{ Ref = 'B.1.10'; Requirement = 'Signed policy consumption verifies pinned signing identity, generation, application deadline and active state; persists a high-water mark; rejects replay, downgrade, expiry and unexpected signing identity; applies a higher-generation disable instruction.'; Qty = '1'; Unit = 'Lot'; Evidence = 'Consumer-state design and replay-test evidence' },
    [pscustomobject]@{ Ref = 'B.1.11'; Requirement = 'Application-scoped enforcement is limited to approved destinations, protocols and ports. General network or subnet reachability is prohibited.'; Qty = '1'; Unit = 'Lot'; Evidence = 'Policy and traffic-enforcement design' },
    [pscustomobject]@{ Ref = 'B.1.12'; Requirement = 'TLS 1.3 for applicable control interfaces; protected traffic uses modern AEAD, forward secrecy, anti-replay, certificate validation and configurable time- and volume-based rekey.'; Qty = '1'; Unit = 'Lot'; Evidence = 'Version-specific cryptographic profile' },
    [pscustomobject]@{ Ref = 'B.1.13'; Requirement = 'Supported traffic algorithms include AES-256-GCM or ChaCha20-Poly1305 and an approved ephemeral classical key-agreement profile such as X25519 or equivalent.'; Qty = '1'; Unit = 'Lot'; Evidence = 'Product security documentation' },
    [pscustomobject]@{ Ref = 'B.1.14'; Requirement = 'Conditional option: where natively supported in an independently reviewed release, hybrid classical plus ML-KEM-768 establishment, transcript-bound derivation, downgrade resistance, key confirmation, controlled rekey and fail-safe error handling. No custom implementation.'; Qty = '1'; Unit = 'Option'; Evidence = 'Exact release, review and interoperability evidence' },
    [pscustomobject]@{ Ref = 'B.1.15'; Requirement = 'Integration with the local certificate authority for service and device certificate issuance, renewal, trust-chain validation, revocation checking and controlled replacement.'; Qty = '1'; Unit = 'Lot'; Evidence = 'Integration and revocation procedure' },
    [pscustomobject]@{ Ref = 'B.1.16'; Requirement = 'Audit events include session ID, user, device, application, source zone, policy/version, decision/reason, authentication strength, node, certificate identifier, algorithm profile, start/stop, rekey, traffic counters and failure.'; Qty = '1'; Unit = 'Lot'; Evidence = 'Event schema and redacted sample' },
    [pscustomobject]@{ Ref = 'B.1.17'; Requirement = 'Structured event export to the local monitoring platform; protected buffering during collector interruption; configurable retention; no passwords, private keys, shared secrets, session keys or raw authentication values in logs.'; Qty = '1'; Unit = 'Lot'; Evidence = 'Logging guide, buffer limit and sample' },
    [pscustomobject]@{ Ref = 'B.1.18'; Requirement = 'Operational monitoring covers node health, cluster state, active sessions, establishment failures, authentication errors, policy failures, latency, throughput, CPU, memory, storage and certificate expiry.'; Qty = '1'; Unit = 'Lot'; Evidence = 'Monitoring interface and metric catalogue' },
    [pscustomobject]@{ Ref = 'B.1.19'; Requirement = 'Security hardening follows an applicable vendor, CIS or equivalent benchmark; unused services removed; least-privilege administration, RBAC, administrator MFA, configuration audit and no default credentials.'; Qty = '1'; Unit = 'Lot'; Evidence = 'Completed hardening checklist' },
    [pscustomobject]@{ Ref = 'B.1.20'; Requirement = 'Signed offline installation and update packages, checksums, SBOM, dependency inventory, offline licence activation, controlled rollback and no mandatory external telemetry or service dependency.'; Qty = '1'; Unit = 'Lot'; Evidence = 'Offline supply-chain procedure' },
    [pscustomobject]@{ Ref = 'B.1.21'; Requirement = 'Encrypted configuration backup with documented restore, node replacement, cluster rebuild and disaster-recovery procedures.'; Qty = '1'; Unit = 'Lot'; Evidence = 'Backup, restore and rebuild evidence' },
    [pscustomobject]@{ Ref = 'B.1.22'; Requirement = 'Bidder sizing for [____] simultaneous sessions, [____] Gbit/s aggregate traffic, [____] new sessions/s and [____] ms maximum added P95 latency, with declared resource headroom.'; Qty = '1'; Unit = 'Lot'; Evidence = 'Sizing calculation and performance report' },
    [pscustomobject]@{ Ref = 'B.1.23'; Requirement = 'Installation, integration, configuration, migration support, commissioning and controlled production cutover.'; Qty = '1'; Unit = 'Lot'; Evidence = 'Method statement and cutover plan' },
    [pscustomobject]@{ Ref = 'B.1.24'; Requirement = 'Administrator and operator training covering fault isolation, certificate events, policy denials, failover, backup, restore, upgrade and rollback.'; Qty = '1'; Unit = 'Batch'; Evidence = 'Training plan and syllabus' },
    [pscustomobject]@{ Ref = 'B.1.25'; Requirement = 'Warranty, security updates, technical support and defect correction for [____] months from final acceptance.'; Qty = '1'; Unit = 'Term'; Evidence = 'Support and escalation schedule' }
)

$acceptanceItems = @(
    [pscustomobject]@{ Id = 'B-AT-01'; Test = 'Approved user, enrolled device, compliant posture, approved application and permitted source zone.'; Result = 'Application-scoped protected session established.' },
    [pscustomobject]@{ Id = 'B-AT-02'; Test = 'Approved user with unknown, disabled or unapproved device.'; Result = 'Denied by default; exact reason protected and logged.' },
    [pscustomobject]@{ Id = 'B-AT-03'; Test = 'Approved device with unknown, disabled or unapproved user.'; Result = 'Denied by default; exact reason protected and logged.' },
    [pscustomobject]@{ Id = 'B-AT-04'; Test = 'Expired or revoked device certificate.'; Result = 'Denied within the purchaser-approved revocation propagation limit.' },
    [pscustomobject]@{ Id = 'B-AT-05'; Test = 'Failed posture, disallowed source zone, suspended application, stale policy or missing policy input.'; Result = 'Denied by default with correlated audit evidence.' },
    [pscustomobject]@{ Id = 'B-AT-06'; Test = 'Attempt to access an unapproved application, port or protected backend address.'; Result = 'Blocked; no broad network reachability established.' },
    [pscustomobject]@{ Id = 'B-AT-07'; Test = 'Policy change, user/device disable, role change or access revocation.'; Result = 'New and stale session state is denied within [____] seconds.' },
    [pscustomobject]@{ Id = 'B-AT-08'; Test = 'Older signed policy generation, expired instruction or unexpected signing identity.'; Result = 'Rejected without changing active consumer state; higher-generation disable instruction accepted.' },
    [pscustomobject]@{ Id = 'B-AT-09'; Test = 'Loss of either production node.'; Result = 'New sessions continue within [____] seconds; existing-session behavior declared and demonstrated.' },
    [pscustomobject]@{ Id = 'B-AT-10'; Test = 'Planned node maintenance and drain.'; Result = 'No new sessions placed on drained node; service remains available.' },
    [pscustomobject]@{ Id = 'B-AT-11'; Test = 'Invalid service certificate, invalid device certificate, replay, unsupported algorithm or failed rekey.'; Result = 'Connection rejected safely and event logged without secret disclosure.' },
    [pscustomobject]@{ Id = 'B-AT-12'; Test = 'Conditional hybrid profile, where offered and approved.'; Result = 'Interoperability, transcript binding, downgrade resistance, key confirmation, rekey and failure handling demonstrated.' },
    [pscustomobject]@{ Id = 'B-AT-13'; Test = 'Contracted concurrency, establishment rate and throughput test.'; Result = 'Capacity and latency thresholds achieved with declared resource headroom.' },
    [pscustomobject]@{ Id = 'B-AT-14'; Test = 'Monitoring-platform interruption.'; Result = 'Events buffered and forwarded after recovery without loss beyond [____] or secret disclosure.' },
    [pscustomobject]@{ Id = 'B-AT-15'; Test = 'Offline installation, signed update, failed-update rollback and licence validation.'; Result = 'Completed without external connectivity.' },
    [pscustomobject]@{ Id = 'B-AT-16'; Test = 'Encrypted configuration backup and clean restore.'; Result = 'Functional service and configuration restored within the approved RTO and RPO.' },
    [pscustomobject]@{ Id = 'B-AT-17'; Test = 'Administrative RBAC, MFA, denied action, approved change and logout.'; Result = 'Controls enforced and complete correlated audit trail produced.' }
)

$deliverableItems = @(
    [pscustomobject]@{ Ref = 'B-D-01'; Deliverable = 'Approved high-level, low-level and as-built architecture.'; Qty = '1'; Unit = 'Set'; Format = 'Editable source and PDF' },
    [pscustomobject]@{ Ref = 'B-D-02'; Deliverable = 'Final hardware, virtual-resource, software, licence and dependency schedule.'; Qty = '1'; Unit = 'Set'; Format = 'Spreadsheet and signed PDF' },
    [pscustomobject]@{ Ref = 'B-D-03'; Deliverable = 'Installation, configuration, hardening and secure-build guides.'; Qty = '1'; Unit = 'Set'; Format = 'Editable source and PDF' },
    [pscustomobject]@{ Ref = 'B-D-04'; Deliverable = 'Endpoint packages, signed hashes, deployment settings, supported-platform matrix, upgrade guide and rollback guide.'; Qty = '1'; Unit = 'Set'; Format = 'Signed offline media and PDF' },
    [pscustomobject]@{ Ref = 'B-D-05'; Deliverable = 'Identity, device trust, certificate, policy, logging and monitoring integration documents.'; Qty = '1'; Unit = 'Set'; Format = 'Editable source and PDF' },
    [pscustomobject]@{ Ref = 'B-D-06'; Deliverable = 'Cryptographic profile, enabled/disabled algorithm list, certificate requirements, rekey values and version-specific conditional capability declaration.'; Qty = '1'; Unit = 'Set'; Format = 'Signed declaration and PDF' },
    [pscustomobject]@{ Ref = 'B-D-07'; Deliverable = 'Configuration baseline, encrypted backup, restore procedure and recovery validation report.'; Qty = '1'; Unit = 'Set'; Format = 'Protected offline media and PDF' },
    [pscustomobject]@{ Ref = 'B-D-08'; Deliverable = 'SBOM, dependency inventory, release signatures, checksums, vulnerability status and third-party notices.'; Qty = '1'; Unit = 'Set'; Format = 'Machine-readable files and PDF' },
    [pscustomobject]@{ Ref = 'B-D-09'; Deliverable = 'Capacity calculation, performance report, HA report and security acceptance report.'; Qty = '1'; Unit = 'Set'; Format = 'Signed report with evidence checksums' },
    [pscustomobject]@{ Ref = 'B-D-10'; Deliverable = 'Operations, monitoring, incident, maintenance, upgrade, rollback and troubleshooting runbooks.'; Qty = '1'; Unit = 'Set'; Format = 'Editable source and PDF' },
    [pscustomobject]@{ Ref = 'B-D-11'; Deliverable = 'Training material, attendance record and knowledge-transfer completion report.'; Qty = '1'; Unit = 'Set'; Format = 'Editable source and PDF' },
    [pscustomobject]@{ Ref = 'B-D-12'; Deliverable = 'Warranty, support contacts, escalation matrix, response targets, release policy and end-of-support roadmap.'; Qty = '1'; Unit = 'Set'; Format = 'Signed schedule' }
)

$responseItems = @(
    'Manufacturer, product, edition and exact offered version',
    'Deployment model: appliance, virtual machine, container or combination',
    'Per-node CPU, memory, storage, interfaces and power requirement',
    'Supported endpoint operating systems, versions and lifecycle dates',
    'Included enrolled-endpoint and simultaneous-session capacity',
    'Maximum tested traffic throughput and new-session rate',
    'HA mode and behavior of active sessions during node failure',
    'Supported local identity and multi-factor integration standards',
    'Supported device-certificate and revocation mechanisms',
    'Supported posture signals',
    'Policy interface, signed-generation handling, cache behavior and default-deny handling',
    'Event formats, monitoring interfaces and buffering capacity',
    'Standard cryptographic profile',
    'Conditional ML-KEM capability, exact release, maturity and feature-control method',
    'Security certification or independent review references',
    'Offline installation, update, licensing and operation method',
    'Mandatory external services or telemetry',
    'Backup method, RPO, RTO and restore method',
    'Warranty and support period',
    'Product end-of-sale and end-of-support dates',
    'Assumptions, exclusions and deviations'
)

$commercialItems = @(
    [pscustomobject]@{ Ref = 'B-C-01'; Description = 'Two production enforcement nodes, including required hardware or virtual subscriptions.'; Qty = '2'; Unit = 'No.' },
    [pscustomobject]@{ Ref = 'B-C-02'; Description = 'HA, management, session-enforcement and site software licences.'; Qty = '1'; Unit = 'Site' },
    [pscustomobject]@{ Ref = 'B-C-03'; Description = 'Managed endpoint software licences.'; Qty = 'TBD'; Unit = 'Endpoint' },
    [pscustomobject]@{ Ref = 'B-C-04'; Description = 'Simultaneous-session or throughput capacity licences, where separately applicable.'; Qty = '1'; Unit = 'Lot' },
    [pscustomobject]@{ Ref = 'B-C-05'; Description = 'Identity, device trust, certificate, policy, logging and monitoring integration.'; Qty = '1'; Unit = 'Lot' },
    [pscustomobject]@{ Ref = 'B-C-06'; Description = 'Installation, hardening, commissioning, acceptance testing and controlled cutover.'; Qty = '1'; Unit = 'Lot' },
    [pscustomobject]@{ Ref = 'B-C-07'; Description = 'Conditional hybrid cryptographic capability, where offered and approved.'; Qty = '1'; Unit = 'Option' },
    [pscustomobject]@{ Ref = 'B-C-08'; Description = 'Documentation, training and knowledge transfer.'; Qty = '1'; Unit = 'Lot' },
    [pscustomobject]@{ Ref = 'B-C-09'; Description = 'Warranty and support for the initial [____]-month term.'; Qty = '1'; Unit = 'Term' },
    [pscustomobject]@{ Ref = 'B-C-10'; Description = 'Annual support renewal after the initial term.'; Qty = '[__]'; Unit = 'Year' }
)

try {
    $OutputPath = [IO.Path]::GetFullPath($OutputPath)
    $outputDirectory = Split-Path -Parent $OutputPath
    if (-not (Test-Path -LiteralPath $outputDirectory)) {
        [IO.Directory]::CreateDirectory($outputDirectory) | Out-Null
    }

    $script:word = New-Object -ComObject Word.Application
    $script:word.Visible = $false
    $script:word.DisplayAlerts = 0
    $script:word.ScreenUpdating = $false
    $script:doc = $script:word.Documents.Add()

    $page = $script:doc.Sections.Item(1).PageSetup
    $page.PaperSize = 7
    $page.Orientation = 1
    $page.TopMargin = Cm 1.35
    $page.BottomMargin = Cm 1.45
    $page.LeftMargin = Cm 1.2
    $page.RightMargin = Cm 1.2
    $page.HeaderDistance = Cm 0.55
    $page.FooterDistance = Cm 0.65

    $normal = $script:doc.Styles.Item(-1)
    $normal.Font.Name = 'Aptos'
    $normal.Font.NameAscii = 'Aptos'
    $normal.Font.Size = 8.5
    $normal.Font.Color = $ColorText
    $normal.ParagraphFormat.SpaceAfter = 3

    $script:StyleCoverLabel = Ensure-ParagraphStyle 'Tender Cover Label' 10 $ColorTeal $true 50 8
    $script:StyleCoverTitle = Ensure-ParagraphStyle 'Tender Cover Title' 25 $ColorNavy $true 0 8
    $script:StyleCoverSubtitle = Ensure-ParagraphStyle 'Tender Cover Subtitle' 13 $ColorMuted $false 0 24
    $script:StyleSection = Ensure-ParagraphStyle 'Tender Section' 14 $ColorWhite $true 10 6
    $script:StyleSubsection = Ensure-ParagraphStyle 'Tender Subsection' 11 $ColorNavy $true 9 5
    $script:StyleBody = Ensure-ParagraphStyle 'Tender Body' 8.5 $ColorText $false 0 4
    $script:StyleNote = Ensure-ParagraphStyle 'Tender Note' 7.8 $ColorMuted $false 5 5
    $script:StyleSmall = Ensure-ParagraphStyle 'Tender Small' 7.2 $ColorMuted $false 2 2

    Configure-HeaderFooter

    $label = Add-Paragraph 'SECTION B' $script:StyleCoverLabel
    $label.Font.AllCaps = -1
    $rule = Add-Paragraph '' $script:StyleSmall
    $rule.Borders.Item(-3).LineStyle = 1
    $rule.Borders.Item(-3).Color = $ColorTeal
    $rule.Borders.Item(-3).LineWidth = 24
    Add-Paragraph 'CONTROLLED SESSION ACCESS LAYER' $script:StyleCoverTitle | Out-Null
    Add-Paragraph 'Technical Compliance and Bill of Quantities Schedule' $script:StyleCoverSubtitle | Out-Null

    $issueDate = Get-Date -Format 'dd MMMM yyyy'
    Add-MetadataTable @(
        @('Document reference', '[TO BE ASSIGNED]'),
        @('Tender reference', '[TO BE ASSIGNED]'),
        @('Revision / status', 'Draft 1.0 / For Tender'),
        @('Issue date', $issueDate),
        @('Classification', 'RESTRICTED - PROCUREMENT')
    ) | Out-Null

    Add-Paragraph '' $script:StyleSmall | Out-Null
    $notice = Add-Paragraph 'CONTROLLED DISTRIBUTION NOTICE' $script:StyleBody 0 -1
    $notice.Font.Bold = -1
    $notice.Font.Color = $ColorNavy
    $notice.Shading.BackgroundPatternColor = $ColorAlert
    $notice.ParagraphFormat.LeftIndent = Cm 0.25
    $notice.ParagraphFormat.RightIndent = Cm 0.25
    Add-Paragraph 'Neutral functional labels are used throughout. Product names, deployment addresses, topology diagrams, credentials, cryptographic keys and Section A requirements are intentionally excluded. Detailed implementation mapping shall be issued only through the purchaser-controlled design schedule.' $script:StyleNote | Out-Null

    Add-PageBreak

    Add-SectionHeading 'SECTION B - CONTROLLED SESSION ACCESS LAYER' | Out-Null
    Add-Paragraph 'Bidder response basis: C = Comply; PC = Partially Comply; NC = Non-Comply; NA = Not Applicable. Every response shall cite version-specific evidence. A roadmap item, future release or unsupported declaration is not compliance.' $script:StyleNote | Out-Null
    Add-Paragraph 'Quantities are minimums. Values shown as [____] or TBD shall be completed in the purchaser site workbook and bidder response; they shall not be invented by the bidder.' $script:StyleNote | Out-Null

    Add-Subheading 'B.1 PROTECTED MEDIATION SUBSYSTEM' | Out-Null
    Add-Subheading 'B.1.1 Scope' | Out-Null
    Add-ScopeTable $scopeRows | Out-Null

    Add-Subheading 'B.1.2 Technical BOQ' | Out-Null
    Add-TechnicalTable $technicalItems | Out-Null
    Add-Paragraph 'NA is permitted only for Item B.1.14 where the offered release has no independently reviewed native conditional capability. Any partial compliance, exclusion, dependency or qualification shall be cross-referenced to the deviation schedule.' $script:StyleNote | Out-Null

    Add-Subheading 'B.1.3 Mandatory Acceptance Schedule' $true | Out-Null
    Add-AcceptanceTable $acceptanceItems | Out-Null
    Add-Paragraph 'Each test record shall include test ID, exact offered release/version, UTC start/end time, engineer, test identity/device/application/source context, procedure, expected and actual result, correlation identifiers, evidence checksum and pass/fail/exception status. Unset numeric thresholds are unresolved production gates.' $script:StyleNote | Out-Null

    Add-Subheading 'B.1.4 Deliverables' $true | Out-Null
    Add-DeliverablesTable $deliverableItems | Out-Null

    Add-Subheading 'B.1.5 Bidder Response Schedule' | Out-Null
    Add-ResponseTable $responseItems | Out-Null
    Add-Paragraph 'All mandatory external dependencies, telemetry, licence checks, assumptions and limitations shall be disclosed. Silence shall be treated as no stated deviation, without limiting the bidder obligations in this schedule.' $script:StyleNote | Out-Null

    Add-Subheading 'B.1.6 Commercial Summary' $true | Out-Null
    Add-Paragraph 'Currency: [__________]     Price basis: [__________]     Offer validity: [__________] days' $script:StyleBody | Out-Null
    Add-CommercialTable $commercialItems | Out-Null
    Add-Paragraph 'Rates shall include all licences, subscriptions, accessories, media, delivery, installation, integration, testing, documentation, training and incidental items required for a complete accepted system. Taxes and duties shall be identified separately.' $script:StyleNote | Out-Null

    Add-Subheading 'B.1.7 Bidder Declaration' | Out-Null
    Add-Paragraph 'The bidder confirms that this response is complete, version-specific and inclusive of every dependency required to meet the stated requirements, except for deviations expressly listed and cross-referenced.' $script:StyleBody | Out-Null
    Add-DeclarationTable | Out-Null

    try {
        $script:doc.BuiltInDocumentProperties('Title').Value = 'Section B - Controlled Session Access Layer - BOQ'
        $script:doc.BuiltInDocumentProperties('Subject').Value = 'Restricted technical compliance and commercial schedule'
        $script:doc.BuiltInDocumentProperties('Keywords').Value = 'Section B, tender, BOQ, controlled access'
    }
    catch {
        # Built-in property assignment is non-critical.
    }

    $script:doc.Fields.Update() | Out-Null
    $script:doc.Repaginate()
    $script:doc.SaveAs2($OutputPath, 16)
    $script:doc.Close(0)
    Release-ComObject $script:doc
    $script:doc = $null

    $check = $script:word.Documents.Open($OutputPath, $false, $true)
    $check.Fields.Update() | Out-Null
    $check.Repaginate()
    $pageCount = $check.ComputeStatistics(2)
    $tableCount = $check.Tables.Count
    $paragraphCount = $check.Paragraphs.Count
    $documentText = $check.Content.Text

    $requiredMarkers = @(
        'SECTION B - CONTROLLED SESSION ACCESS LAYER',
        'B.1 PROTECTED MEDIATION SUBSYSTEM',
        'B.1.2 Technical BOQ',
        'B.1.3 Mandatory Acceptance Schedule',
        'B.1.6 Commercial Summary'
    )

    foreach ($marker in $requiredMarkers) {
        if ($documentText -notlike ('*' + $marker + '*')) {
            throw "Generated document is missing required marker: $marker"
        }
    }

    $forbiddenPattern = '(?i)\b(dns|vpn|gateway|keycloak|powerdns|dnsdist|unbound|postgresql)\b'
    if ($documentText -match $forbiddenPattern) {
        throw "Generated document contains an excluded or product-specific term: $($Matches[0])"
    }

    if ($tableCount -lt 7) {
        throw "Generated document contains fewer tables than expected: $tableCount"
    }

    $check.Close(0)
    Release-ComObject $check

    [pscustomobject]@{
        OutputPath = $OutputPath
        Pages = $pageCount
        Tables = $tableCount
        Paragraphs = $paragraphCount
        ExcludedTermsCheck = 'PASS'
        RequiredMarkersCheck = 'PASS'
    } | Format-List
}
finally {
    if ($null -ne $script:doc) {
        try {
            $script:doc.Close(0)
        }
        catch {
        }
        Release-ComObject $script:doc
        $script:doc = $null
    }

    if ($null -ne $script:word) {
        try {
            $script:word.Quit()
        }
        catch {
        }
        Release-ComObject $script:word
        $script:word = $null
    }

    [GC]::Collect()
    [GC]::WaitForPendingFinalizers()
}
