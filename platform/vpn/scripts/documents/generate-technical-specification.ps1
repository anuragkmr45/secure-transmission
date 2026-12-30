param(
    [string]$OutputPath = (Join-Path $PSScriptRoot '..\..\tmp\document-exports\Technical-Specification.docx')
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

$ColorInk = Rgb 24 35 48
$ColorNavy = Rgb 18 43 68
$ColorBlue = Rgb 31 91 132
$ColorCyan = Rgb 0 126 148
$ColorSlate = Rgb 90 105 119
$ColorBorder = Rgb 188 200 210
$ColorLight = Rgb 238 244 248
$ColorLighter = Rgb 248 250 252
$ColorWhite = Rgb 255 255 255
$ColorNotice = Rgb 241 237 224

function Ensure-Style {
    param(
        [string]$Name,
        [double]$Size,
        [int]$Color,
        [bool]$Bold,
        [double]$Before,
        [double]$After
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
    $style.ParagraphFormat.SpaceBefore = $Before
    $style.ParagraphFormat.SpaceAfter = $After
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

function Add-BandHeading {
    param([string]$Text)

    $range = Add-Paragraph $Text $script:StyleBand 0 -1
    $range.Font.Color = $ColorWhite
    $range.ParagraphFormat.LeftIndent = Cm 0.24
    $range.ParagraphFormat.RightIndent = Cm 0.24
    $range.Shading.BackgroundPatternColor = $ColorNavy
    return $range
}

function Add-Subheading {
    param([string]$Text)

    $range = Add-Paragraph $Text $script:StyleSubheading 0 -1
    $range.Borders.Item(-3).LineStyle = 1
    $range.Borders.Item(-3).Color = $ColorCyan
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
        [double]$Size = 7.8,
        [int]$Color = $ColorInk,
        [int]$Fill = -1
    )

    $cell = $Table.Cell($Row, $Column)
    $cell.Range.Text = $Text
    $cell.Range.Font.Name = 'Aptos'
    $cell.Range.Font.NameAscii = 'Aptos'
    $cell.Range.Font.Size = $Size
    $cell.Range.Font.Bold = if ($Bold) { -1 } else { 0 }
    $cell.Range.Font.Color = $Color
    $cell.Range.ParagraphFormat.Alignment = $Alignment
    $cell.Range.ParagraphFormat.SpaceBefore = 0
    $cell.Range.ParagraphFormat.SpaceAfter = 0
    $cell.VerticalAlignment = 1
    if ($Fill -ge 0) {
        $cell.Shading.BackgroundPatternColor = $Fill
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
    $Table.TopPadding = 2.6
    $Table.BottomPadding = 2.6
    $Table.LeftPadding = 3.8
    $Table.RightPadding = 3.8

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
    Format-Table $table @(5.2, 12.9) $false
    $table.Borders.Enable = 0

    for ($row = 1; $row -le $Rows.Count; $row++) {
        Set-Cell $table $row 1 ([string]$Rows[$row - 1][0]) 0 $true 8.2 $ColorWhite $ColorNavy
        Set-Cell $table $row 2 ([string]$Rows[$row - 1][1]) 0 $false 8.2 $ColorInk $ColorLight
    }

    return $table
}

function Add-ComponentSummary {
    param([object[]]$Items)

    $table = $script:doc.Tables.Add((New-EndRange), ($Items.Count + 1), 4)
    Format-Table $table @(1.6, 7.0, 6.0, 11.8)
    $headers = @('Ref.', 'Coded Component', 'Minimum Deployment Basis', 'Normative Boundary')

    for ($column = 1; $column -le 4; $column++) {
        Set-Cell $table 1 $column $headers[$column - 1] 1 $true 7.7 $ColorWhite $ColorNavy
    }

    for ($index = 0; $index -lt $Items.Count; $index++) {
        $row = $index + 2
        $fill = if (($index % 2) -eq 0) { $ColorLighter } else { $ColorWhite }
        Set-Cell $table $row 1 ([string]$Items[$index].Ref) 1 $true 7.8 $ColorBlue $fill
        Set-Cell $table $row 2 ([string]$Items[$index].Name) 0 $true 7.8 $ColorNavy $fill
        Set-Cell $table $row 3 ([string]$Items[$index].Basis) 0 $false 7.7 $ColorInk $fill
        Set-Cell $table $row 4 ([string]$Items[$index].Boundary) 0 $false 7.7 $ColorInk $fill
    }

    return $table
}

function Add-SpecificationTable {
    param([object[]]$Items)

    $table = $script:doc.Tables.Add((New-EndRange), ($Items.Count + 1), 3)
    Format-Table $table @(1.55, 18.05, 6.8)
    $headers = @('Clause', 'Minimum Technical Specification', 'Verification Basis')

    for ($column = 1; $column -le 3; $column++) {
        Set-Cell $table 1 $column $headers[$column - 1] 1 $true 7.7 $ColorWhite $ColorNavy
    }

    for ($index = 0; $index -lt $Items.Count; $index++) {
        $row = $index + 2
        $fill = if (($index % 2) -eq 0) { $ColorLighter } else { $ColorWhite }
        Set-Cell $table $row 1 ([string]$Items[$index].Ref) 1 $true 7.35 $ColorBlue $fill
        Set-Cell $table $row 2 ([string]$Items[$index].Requirement) 0 $false 7.55 $ColorInk $fill
        Set-Cell $table $row 3 ([string]$Items[$index].Evidence) 0 $false 7.35 $ColorSlate $fill
    }

    return $table
}

function Add-VerificationTable {
    param([object[]]$Items)

    $table = $script:doc.Tables.Add((New-EndRange), ($Items.Count + 1), 3)
    Format-Table $table @(1.8, 10.3, 14.3)
    $headers = @('Test Ref.', 'Technical Vector', 'Required Result')

    for ($column = 1; $column -le 3; $column++) {
        Set-Cell $table 1 $column $headers[$column - 1] 1 $true 7.7 $ColorWhite $ColorNavy
    }

    for ($index = 0; $index -lt $Items.Count; $index++) {
        $row = $index + 2
        $fill = if (($index % 2) -eq 0) { $ColorLight } else { $ColorWhite }
        Set-Cell $table $row 1 ([string]$Items[$index].Ref) 1 $true 7.5 $ColorBlue $fill
        Set-Cell $table $row 2 ([string]$Items[$index].Vector) 0 $false 7.55 $ColorInk $fill
        Set-Cell $table $row 3 ([string]$Items[$index].Result) 0 $false 7.55 $ColorInk $fill
    }

    return $table
}

function Configure-HeaderFooter {
    $section = $script:doc.Sections.Item(1)
    $section.PageSetup.DifferentFirstPageHeaderFooter = -1

    $header = $section.Headers.Item(1).Range
    $header.Text = 'RESTRICTED TECHNICAL SCHEDULE' + [char]9 + 'SECTION B'
    $header.Font.Name = 'Aptos'
    $header.Font.NameAscii = 'Aptos'
    $header.Font.Size = 7.5
    $header.Font.Bold = -1
    $header.Font.Color = $ColorNavy
    $header.ParagraphFormat.TabStops.ClearAll()
    $header.ParagraphFormat.TabStops.Add((Cm 25.8), 2) | Out-Null
    $header.Borders.Item(-3).LineStyle = 1
    $header.Borders.Item(-3).Color = $ColorCyan
    $header.Borders.Item(-3).LineWidth = 8
    $section.Headers.Item(2).Range.Text = ''

    $footer = $section.Footers.Item(1).Range
    $footer.Text = '[DOCUMENT REFERENCE] | RESTRICTED' + [char]9 + 'Page '
    $footer.ParagraphFormat.TabStops.ClearAll()
    $footer.ParagraphFormat.TabStops.Add((Cm 25.8), 2) | Out-Null
    $cursor = $section.Footers.Item(1).Range
    $cursor.End = $cursor.End - 1
    $cursor.Collapse(0)
    $script:doc.Fields.Add($cursor, 33) | Out-Null
    $cursor = $section.Footers.Item(1).Range
    $cursor.End = $cursor.End - 1
    $cursor.Collapse(0)
    $cursor.InsertAfter(' of ')
    $cursor = $section.Footers.Item(1).Range
    $cursor.End = $cursor.End - 1
    $cursor.Collapse(0)
    $script:doc.Fields.Add($cursor, 26) | Out-Null
    $footer = $section.Footers.Item(1).Range
    $footer.Font.Name = 'Aptos'
    $footer.Font.NameAscii = 'Aptos'
    $footer.Font.Size = 7.2
    $footer.Font.Color = $ColorSlate
    $footer.Borders.Item(-1).LineStyle = 1
    $footer.Borders.Item(-1).Color = $ColorBorder
    $section.Footers.Item(2).Range.Text = ''
}

$componentSummary = @(
    [pscustomobject]@{
        Ref = 'B.1'
        Name = 'Entropy-Derived Session Transit Fabric'
        Basis = '2 execution nodes across independent failure domains; endpoint quantity from site schedule'
        Boundary = 'Authenticated, encrypted, application-scoped associations driven by current subject, device and policy state'
    },
    [pscustomobject]@{
        Ref = 'B.2'
        Name = 'State-Indexed Constraint Adjudicator'
        Basis = '2 execution nodes as one resilient set'
        Boundary = 'Default-restrictive, state-aware and object-exact inter-segment flow decisions'
    },
    [pscustomobject]@{
        Ref = 'B.3'
        Name = 'Identity-Bound Entitlement Orchestration Surface'
        Basis = '1 site service; minimum 2 application-process instances'
        Boundary = 'Subject, device, service-object, policy, change, audit and signed-publication governance'
    }
)

$b1Specifications = @(
    [pscustomobject]@{ Ref = 'B.1.01'; Requirement = 'Two independently deployable execution elements shall occupy purchaser-approved failure domains and expose logically separated service, control and operator paths.'; Evidence = 'Topology, interface matrix and failure-domain declaration' },
    [pscustomobject]@{ Ref = 'B.1.02'; Requirement = 'Managed endpoints shall initiate authenticated protected associations without receiving ordinary routed presence inside protected server segments.'; Evidence = 'Endpoint flow and route-table evidence' },
    [pscustomobject]@{ Ref = 'B.1.03'; Requirement = 'Association admission shall conjunctively resolve subject identity, device identity, credential state, subject group, device group, service object, source zone, posture vector, assurance strength, temporal condition and policy revision.'; Evidence = 'Decision-input schema and negative matrix' },
    [pscustomobject]@{ Ref = 'B.1.04'; Requirement = 'Null, missing, unknown, disabled, revoked, expired, mismatched, stale, non-current or non-compliant admission dimensions shall collapse to a restrictive terminal state.'; Evidence = 'Fail-closed test evidence' },
    [pscustomobject]@{ Ref = 'B.1.05'; Requirement = 'Resulting reachability shall be service-object, protocol and destination-port exact. General network, prefix-wide or server-segment carriage shall remain unavailable.'; Evidence = 'Effective path and denial tests' },
    [pscustomobject]@{ Ref = 'B.1.06'; Requirement = 'Identity, trust-state and policy dependencies shall be locally reachable; normal operation, licensing and enforcement shall not require public connectivity or an external control service.'; Evidence = 'Offline architecture and licence statement' },
    [pscustomobject]@{ Ref = 'B.1.07'; Requirement = 'Applicable control interfaces shall use TLS 1.3. Protected traffic shall use an approved AEAD profile and ephemeral X25519 or purchaser-approved ECDH with forward-secret establishment.'; Evidence = 'Exact release cryptographic profile' },
    [pscustomobject]@{ Ref = 'B.1.08'; Requirement = 'Conditional capability: an independently reviewed native release may combine ML-KEM-768 with the classical component. Enablement shall remain gated by purchaser-approved interoperability and operational evidence; bespoke implementation is prohibited.'; Evidence = 'Independent review, exact release and feature-control statement' },
    [pscustomobject]@{ Ref = 'B.1.09'; Requirement = 'Where the conditional profile is enabled, derivation shall bind both shared secrets and the negotiation transcript, resist downgrade, confirm key possession, re-key safely and reject failure without unapproved fallback.'; Evidence = 'Transcript, downgrade, confirmation and failure tests' },
    [pscustomobject]@{ Ref = 'B.1.10'; Requirement = 'Peer-chain validation, certificate validity, local revocation state, anti-replay and configurable time- and volume-triggered re-key shall be enforced.'; Evidence = 'Certificate, replay and re-key tests' },
    [pscustomobject]@{ Ref = 'B.1.11'; Requirement = 'Signed decision material shall be accepted only for the pinned signing identity, active state, valid application window and strictly increasing generation. A persistent high-water mark shall reject replay and downgrade; higher-generation disable material shall supersede prior state.'; Evidence = 'Consumer state design and generation tests' },
    [pscustomobject]@{ Ref = 'B.1.12'; Requirement = 'Policy cache and association state shall be stateless or safely replicated. Loss of a dependency, node or control source shall not synthesize permissive state; stale-state behavior shall be declared.'; Evidence = 'State model and dependency-loss test' },
    [pscustomobject]@{ Ref = 'B.1.13'; Requirement = 'Active health probes, maintenance drain and deterministic failover shall retain new-association service after loss of either execution element. Existing-association behavior and convergence shall be declared.'; Evidence = 'HA and drain test report' },
    [pscustomobject]@{ Ref = 'B.1.14'; Requirement = 'Telemetry shall include association ID, subject, device, service object, policy/version, node, certificate identifier, algorithm profile, decision/reason, start/stop, re-key, counters and failure. Private keys, shared secrets, traffic keys, credentials and protected payload shall not be recorded.'; Evidence = 'Event schema and redacted sample' },
    [pscustomobject]@{ Ref = 'B.1.15'; Requirement = 'Installation and update media shall be signed, checksum-verifiable and operable offline with SBOM, dependency inventory and controlled rollback.'; Evidence = 'Offline update and rollback procedure' },
    [pscustomobject]@{ Ref = 'B.1.16'; Requirement = 'Bidder shall state licensed endpoints, concurrent associations, sustained protected throughput, establishment rate, P95 added latency, enabled profile and tested resource headroom against purchaser-entered thresholds.'; Evidence = 'Capacity calculation and reproducible performance report' }
)

$b1Verification = @(
    [pscustomobject]@{ Ref = 'B.1-A1'; Vector = 'Current subject + enrolled device + compliant posture + approved service object.'; Result = 'Protected application-scoped association established; correlation evidence complete.' },
    [pscustomobject]@{ Ref = 'B.1-A2'; Vector = 'Revoked/expired credential, disabled subject/device, wrong source zone, failed posture or unapproved service object.'; Result = 'Admission denied; no broad or alternate reachability; exact reason protected and logged.' },
    [pscustomobject]@{ Ref = 'B.1-A3'; Vector = 'Certificate error, replay, unsupported profile, re-key failure and conditional-profile downgrade.'; Result = 'Safe rejection without secret disclosure or weaker unapproved fallback.' },
    [pscustomobject]@{ Ref = 'B.1-A4'; Vector = 'Loss and maintenance drain of either execution element.'; Result = 'New associations continue within the purchaser threshold; existing-association behavior matches declaration.' },
    [pscustomobject]@{ Ref = 'B.1-A5'; Vector = 'New generation, disable generation, older generation, expired material and unexpected signing identity.'; Result = 'New/disable material accepted in order; replay, expiry, downgrade and wrong identity rejected without state regression.' }
)

$b2Specifications = @(
    [pscustomobject]@{ Ref = 'B.2.01'; Requirement = 'Two execution elements shall form one resilient set across purchaser-approved failure domains with isolated state/heartbeat exchange and protected operator access.'; Evidence = 'HA topology and interface schedule' },
    [pscustomobject]@{ Ref = 'B.2.02'; Requirement = 'Ordered, directional and state-aware constraint sets shall terminate unmatched inter-segment flows in deny. Permit shall require an explicit accepted rule.'; Evidence = 'Effective rule set and default-action proof' },
    [pscustomobject]@{ Ref = 'B.2.03'; Requirement = 'Rule selectors shall be source object, destination object, protocol, destination service, direction and zone exact; optional schedule conditions shall be bound when supplied.'; Evidence = 'Rule schema and compiled policy sample' },
    [pscustomobject]@{ Ref = 'B.2.04'; Requirement = 'Ordinary endpoint-origin segments shall have no direct path to protected server segments, management segments or application presentation addresses. Only purchaser-approved mediated source objects may reach the presentation boundary.'; Evidence = 'Segment matrix and bypass tests' },
    [pscustomobject]@{ Ref = 'B.2.05'; Requirement = 'Each downstream permit shall bind the approved intermediary source group to one registered backend address, protocol and port. Broad source, destination or service wildcards are prohibited.'; Evidence = 'Per-service rule diff and negative scan' },
    [pscustomobject]@{ Ref = 'B.2.06'; Requirement = 'Valid return flow shall depend on tracked state. Unsolicited reverse flow, expired state and invalid state shall receive the restrictive outcome.'; Evidence = 'State-table and reverse-flow tests' },
    [pscustomobject]@{ Ref = 'B.2.07'; Requirement = 'Source plausibility and invalid-state controls shall reject spoofed or impossible segment-origin combinations before an allow rule can be selected.'; Evidence = 'Anti-spoof and invalid-state tests' },
    [pscustomobject]@{ Ref = 'B.2.08'; Requirement = 'Operator, publication and diagnostic actions shall use named least-privilege roles through the approved management jump path; ordinary endpoint segments shall not expose the management plane.'; Evidence = 'RBAC matrix and path test' },
    [pscustomobject]@{ Ref = 'B.2.09'; Requirement = 'Accepted rule material shall be integrity-protected, key-pinned, window-bounded and generation-monotonic. Persistent high-water state shall reject stale, replayed, expired or unexpected-key material.'; Evidence = 'Publication contract and replay tests' },
    [pscustomobject]@{ Ref = 'B.2.10'; Requirement = 'Candidate sets shall pass syntax, object-reference and ordering validation before activation. Application shall be atomic or restore the immediately preceding accepted checkpoint.'; Evidence = 'Staging, validation and rollback test' },
    [pscustomobject]@{ Ref = 'B.2.11'; Requirement = 'Loss of the publication source shall preserve the last accepted restrictive set and shall not create an implicit permit or erase a higher-generation disable state.'; Evidence = 'Control-loss and restart test' },
    [pscustomobject]@{ Ref = 'B.2.12'; Requirement = 'Named emergency access shall require dual approval, jump-path restriction, bounded duration, complete logging and post-use review.'; Evidence = 'Emergency workflow and event record' },
    [pscustomobject]@{ Ref = 'B.2.13'; Requirement = 'Decision telemetry shall record UTC time, element ID, accepted-set generation, rule ID, action, source/destination tuple, protocol/service, direction/zone and correlation value. Protected payload capture is outside the default requirement.'; Evidence = 'Event schema and sample records' },
    [pscustomobject]@{ Ref = 'B.2.14'; Requirement = 'Configuration backup, clean restore, node replacement, signed offline update and controlled rollback shall be supported and tested.'; Evidence = 'Recovery and offline maintenance report' },
    [pscustomobject]@{ Ref = 'B.2.15'; Requirement = 'Bidder shall state sustained decision throughput, new-state rate, concurrent-state capacity, P95 added latency, frame-size basis and failover interval against purchaser-entered thresholds.'; Evidence = 'Capacity calculation and test report' }
)

$b2Verification = @(
    [pscustomobject]@{ Ref = 'B.2-A1'; Vector = 'Unmatched inter-segment vectors followed by one approved object/port-exact exception.'; Result = 'Unmatched vectors denied; only the exact accepted vector admitted and logged.' },
    [pscustomobject]@{ Ref = 'B.2-A2'; Vector = 'Direct ordinary-endpoint and quarantine-origin attempts to protected presentation and backend addresses.'; Result = 'All bypass vectors denied; protected backend records show only approved intermediary sources.' },
    [pscustomobject]@{ Ref = 'B.2-A3'; Vector = 'Tracked return, unsolicited reverse, expired state, spoofed origin and invalid-state samples.'; Result = 'Only valid tracked return admitted; every invalid vector denied with responsible rule/state evidence.' },
    [pscustomobject]@{ Ref = 'B.2-A4'; Vector = 'Valid generation, higher disable generation, stale generation, wrong key, malformed set and forced apply failure.'; Result = 'Valid state applied atomically; invalid material rejected; failure restores the preceding accepted checkpoint.' },
    [pscustomobject]@{ Ref = 'B.2-A5'; Vector = 'Loss of either execution element and loss of the publication source.'; Result = 'Declared failover achieved with consistent accepted-set generation and no permissive transition.' },
    [pscustomobject]@{ Ref = 'B.2-A6'; Vector = 'Operator access from ordinary endpoint segment and approved jump path.'; Result = 'Ordinary path denied; named authorized jump-path action permitted and audited.' }
)

$b3Specifications = @(
    [pscustomobject]@{ Ref = 'B.3.01'; Requirement = 'A protected browser-delivered governance surface and versioned REST interface shall manage subject, device, service-object, entitlement, change, signed-publication and audit lifecycles.'; Evidence = 'Interface inventory and API contract' },
    [pscustomobject]@{ Ref = 'B.3.02'; Requirement = 'Production presentation shall use a local HTTPS endpoint with not less than two application-process instances. Shared transactional state shall use the purchaser-approved resilient relational endpoint.'; Evidence = 'Deployment topology and readiness test' },
    [pscustomobject]@{ Ref = 'B.3.03'; Requirement = 'Operator authentication shall use bounded server-side sessions, hashed opaque tokens, Secure/HttpOnly/SameSite cookie controls, request-forgery protection, logout revocation and current identity-security epochs.'; Evidence = 'Session design and security tests' },
    [pscustomobject]@{ Ref = 'B.3.04'; Requirement = 'Production login shall require MFA. Failed authentication shall be rate-limited and lockable; credential, MFA, role or status mutation shall invalidate stale in-flight and established operator sessions.'; Evidence = 'Authentication concurrency and lockout tests' },
    [pscustomobject]@{ Ref = 'B.3.05'; Requirement = 'RBAC shall separate full administration, security governance, network governance, service ownership, operation and audit. Privilege-sensitive mutation shall require a named operator session.'; Evidence = 'Role-permission matrix and denial tests' },
    [pscustomobject]@{ Ref = 'B.3.06'; Requirement = 'Subject records shall maintain active/disabled/locked state, groups, roles, attributes and MFA state. Device records shall maintain ownership, group, certificate serial/state/validity, posture, attributes and active/revoked/lost/quarantined/retired state.'; Evidence = 'Schema and lifecycle tests' },
    [pscustomobject]@{ Ref = 'B.3.07'; Requirement = 'Service objects shall maintain owner, criticality, approved backend set, transport mode, certificate metadata, logging profile, version and draft/review/approved/published/suspended/retired state.'; Evidence = 'Schema and transition tests' },
    [pscustomobject]@{ Ref = 'B.3.08'; Requirement = 'Entitlement evaluation shall consume subject, subject groups, device group, device certificate, source zone, posture, MFA, service-object state, time condition and policy priority from one coherent transactional snapshot.'; Evidence = 'Decision trace with record versions' },
    [pscustomobject]@{ Ref = 'B.3.09'; Requirement = 'Explicit deny shall precede allow. An allow definition lacking a subject or subject group, device group, source zone or explicit posture requirement shall be rejected at write time.'; Evidence = 'Unsafe-policy rejection tests' },
    [pscustomobject]@{ Ref = 'B.3.10'; Requirement = 'Each decision shall return allow/deny, protected reason, policy identifier and bounded session lifetime where applicable, and shall persist the subject, device, service-object and policy versions used.'; Evidence = 'Positive/negative decision fixtures and audit record' },
    [pscustomobject]@{ Ref = 'B.3.11'; Requirement = 'Change execution shall bind immutable external evidence ID and SHA-256 digest, exact proposed patch and expected version, independent approver, bounded implementation window and atomic approval consumption. A requester shall not self-approve.'; Evidence = 'Maker/checker and exact-patch tests' },
    [pscustomobject]@{ Ref = 'B.3.12'; Requirement = 'Deterministic signed publication shall include global generation, artifact identity, pinned signing-key identity, issue/application deadline, service-object version/state and complete policy revision set. Review state shall not be enforceable; disabled state shall be a higher-generation deny instruction.'; Evidence = 'Canonical output, signature and state fixtures' },
    [pscustomobject]@{ Ref = 'B.3.13'; Requirement = 'Administrative mutations and decisions shall create ordered tamper-evident audit events with actor, action, target, result, source, request/correlation value, prior hash and event authentication value; complete-chain verification shall be exposed.'; Evidence = 'Audit schema and chain verification test' },
    [pscustomobject]@{ Ref = 'B.3.14'; Requirement = 'The local chain shall be exported to the purchaser-provided independent immutable evidence sink; local tamper evidence shall not be represented as independent immutability.'; Evidence = 'Export interface and out-of-band anchor evidence' },
    [pscustomobject]@{ Ref = 'B.3.15'; Requirement = 'The service shall not retain certificate-authority private keys, device private keys, protected-session traffic keys, plaintext passwords or raw OTP values. Stored credentials and MFA material shall use approved hashing or field protection.'; Evidence = 'Data inventory and secret-scan evidence' },
    [pscustomobject]@{ Ref = 'B.3.16'; Requirement = 'Strict schema validation, parameterized persistence, structured errors, security headers, global and authentication-specific rate limits, authenticated metrics and liveness/readiness probes shall be present.'; Evidence = 'Security configuration and negative tests' },
    [pscustomobject]@{ Ref = 'B.3.17'; Requirement = 'Transactional migrations, encrypted backup, isolated restore, rollback, support bundle, checksum, SBOM and signed offline release workflows shall be supplied.'; Evidence = 'Release, backup/restore and rollback evidence' },
    [pscustomobject]@{ Ref = 'B.3.18'; Requirement = 'One-time bootstrap shall create named operator and least-privilege service identities without default credentials; service-token secrets shall be returned once, stored hashed and independently revocable.'; Evidence = 'Bootstrap and token lifecycle tests' }
)

$b3Verification = @(
    [pscustomobject]@{ Ref = 'B.3-A1'; Vector = 'Role matrix across subject/device/service/policy/change/publication/audit operations.'; Result = 'Every permitted action succeeds only for its named role; all cross-role and anonymous attempts are denied and audited.' },
    [pscustomobject]@{ Ref = 'B.3-A2'; Vector = 'Valid and invalid subject-device-service combinations, including revoked certificate, wrong zone, failed posture, missing input and suspended object.'; Result = 'One valid fixture allows; every incomplete or non-current vector denies from one coherent version snapshot.' },
    [pscustomobject]@{ Ref = 'B.3-A3'; Vector = 'Self-approval, altered patch, stale expected version, missing evidence digest, expired window and valid independent approval.'; Result = 'Invalid changes rejected; valid exact mutation consumes approval atomically and is fully audited.' },
    [pscustomobject]@{ Ref = 'B.3-A4'; Vector = 'Active publication, review publication, higher-generation disable, replayed generation, expired material and wrong signing identity.'; Result = 'Only active current material and higher disable state are consumable; review/replay/expiry/wrong identity are rejected.' },
    [pscustomobject]@{ Ref = 'B.3-A5'; Vector = 'Credential, MFA, role and status change concurrent with login and an established operator session.'; Result = 'Stale authentication state becomes unusable; no privilege survives its originating identity-security epoch.' },
    [pscustomobject]@{ Ref = 'B.3-A6'; Vector = 'Audit mutation, chain verification, event alteration and independent export.'; Result = 'Complete chain verifies before alteration, fails at the changed sequence after alteration, and external evidence is correlated.' },
    [pscustomobject]@{ Ref = 'B.3-A7'; Vector = 'Loss of either application-process instance followed by encrypted backup and isolated clean restore.'; Result = 'Management service remains ready after process loss; restored counts, login, decisions and audit verification match the accepted checkpoint.' }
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
    $normal.Font.Color = $ColorInk
    $normal.ParagraphFormat.SpaceAfter = 3

    $script:StyleCoverLabel = Ensure-Style 'Spec Cover Label' 10 $ColorCyan $true 48 8
    $script:StyleCoverTitle = Ensure-Style 'Spec Cover Title' 27 $ColorNavy $true 0 7
    $script:StyleCoverSubtitle = Ensure-Style 'Spec Cover Subtitle' 13 $ColorSlate $false 0 24
    $script:StyleBand = Ensure-Style 'Spec Band' 14 $ColorWhite $true 9 6
    $script:StyleComponent = Ensure-Style 'Spec Component' 15 $ColorNavy $true 7 6
    $script:StyleSubheading = Ensure-Style 'Spec Subheading' 10.5 $ColorNavy $true 8 5
    $script:StyleBody = Ensure-Style 'Spec Body' 8.4 $ColorInk $false 0 4
    $script:StyleNote = Ensure-Style 'Spec Note' 7.7 $ColorSlate $false 4 4
    $script:StyleSmall = Ensure-Style 'Spec Small' 7.1 $ColorSlate $false 2 2

    Configure-HeaderFooter

    $coverLabel = Add-Paragraph 'SECTION B' $script:StyleCoverLabel
    $coverLabel.Font.AllCaps = -1
    $rule = Add-Paragraph '' $script:StyleSmall
    $rule.Borders.Item(-3).LineStyle = 1
    $rule.Borders.Item(-3).Color = $ColorCyan
    $rule.Borders.Item(-3).LineWidth = 24
    Add-Paragraph 'TECHNICAL SPECIFICATION' $script:StyleCoverTitle | Out-Null
    Add-Paragraph 'Controlled Reachability and Constraint Plane' $script:StyleCoverSubtitle | Out-Null

    Add-MetadataTable @(
        @('Document reference', '[TO BE ASSIGNED]'),
        @('Tender reference', '[TO BE ASSIGNED]'),
        @('Revision / status', 'Draft 1.0 / Technical Issue'),
        @('Issue date', (Get-Date -Format 'dd MMMM yyyy')),
        @('Classification', 'RESTRICTED - TECHNICAL PROCUREMENT')
    ) | Out-Null

    Add-Paragraph '' $script:StyleSmall | Out-Null
    $notice = Add-Paragraph 'CONTROLLED NOMENCLATURE' $script:StyleBody 0 -1
    $notice.Font.Bold = -1
    $notice.Font.Color = $ColorNavy
    $notice.Shading.BackgroundPatternColor = $ColorNotice
    Add-Paragraph 'Coded functional terms are normative. Product mapping, physical addresses, credentials, key material, detailed topology and Section A scope are excluded from this issue. Bracketed performance values remain purchaser-controlled site parameters.' $script:StyleNote | Out-Null

    Add-PageBreak
    Add-BandHeading 'SECTION B - CONTROLLED REACHABILITY AND CONSTRAINT PLANE' | Out-Null
    Add-ComponentSummary $componentSummary | Out-Null
    Add-Paragraph 'Only B.1, B.2 and B.3 are components of this section. Shared services are interface dependencies only and are not supplied under this schedule unless explicitly stated.' $script:StyleNote | Out-Null

    Add-PageBreak
    Add-Paragraph 'B.1  ENTROPY-DERIVED SESSION TRANSIT FABRIC' $script:StyleComponent 0 -1 | Out-Null
    Add-Subheading 'Minimum Technical Specification' | Out-Null
    Add-SpecificationTable $b1Specifications | Out-Null
    Add-Subheading 'Acceptance Kernel' | Out-Null
    Add-VerificationTable $b1Verification | Out-Null

    Add-PageBreak
    Add-Paragraph 'B.2  STATE-INDEXED CONSTRAINT ADJUDICATOR' $script:StyleComponent 0 -1 | Out-Null
    Add-Subheading 'Minimum Technical Specification' | Out-Null
    Add-SpecificationTable $b2Specifications | Out-Null
    Add-Subheading 'Acceptance Kernel' | Out-Null
    Add-VerificationTable $b2Verification | Out-Null

    Add-PageBreak
    Add-Paragraph 'B.3  IDENTITY-BOUND ENTITLEMENT ORCHESTRATION SURFACE' $script:StyleComponent 0 -1 | Out-Null
    Add-Subheading 'Minimum Technical Specification' | Out-Null
    Add-SpecificationTable $b3Specifications | Out-Null
    Add-Subheading 'Acceptance Kernel' | Out-Null
    Add-VerificationTable $b3Verification | Out-Null

    Add-Paragraph 'END OF SECTION B' $script:StyleSmall 2 | Out-Null

    try {
        $script:doc.BuiltInDocumentProperties('Title').Value = 'Technical Specification'
        $script:doc.BuiltInDocumentProperties('Subject').Value = 'Section B controlled technical schedule'
        $script:doc.BuiltInDocumentProperties('Keywords').Value = 'technical specification, section B, restricted'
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
    $pages = $check.ComputeStatistics(2)
    $tables = $check.Tables.Count
    $paragraphs = $check.Paragraphs.Count
    $text = $check.Content.Text

    $required = @(
        'TECHNICAL SPECIFICATION',
        'B.1  ENTROPY-DERIVED SESSION TRANSIT FABRIC',
        'B.2  STATE-INDEXED CONSTRAINT ADJUDICATOR',
        'B.3  IDENTITY-BOUND ENTITLEMENT ORCHESTRATION SURFACE'
    )

    foreach ($marker in $required) {
        if ($text -notlike ('*' + $marker + '*')) {
            throw "Missing required marker: $marker"
        }
    }

    $forbiddenPattern = '(?i)\b(dns|vpn|firewall|gateway|keycloak|powerdns|dnsdist|unbound|postgresql|nginx|console|portal|tunnel)\b|load balancer|reverse proxy'
    if ($text -match $forbiddenPattern) {
        throw "Excluded or direct product-class term found: $($Matches[0])"
    }

    if ($text -match '\bB\.4\b') {
        throw 'Unexpected fourth component reference found.'
    }

    if ($tables -ne 8) {
        throw "Unexpected table count: $tables"
    }

    $check.Close(0)
    Release-ComObject $check

    [pscustomobject]@{
        OutputPath = $OutputPath
        Pages = $pages
        Tables = $tables
        Paragraphs = $paragraphs
        ComponentCount = 3
        DirectTermCheck = 'PASS'
        SectionBoundaryCheck = 'PASS'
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
