param(
    [string]$DocumentPath = (Join-Path $PSScriptRoot '..\..\tmp\document-exports\Section-B-Controlled-Session-Access-BOQ.docx'),
    [string]$PreviewPath = (Join-Path ([IO.Path]::GetTempPath()) 'Section-B-Controlled-Session-Access-BOQ-preview.pdf')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Release-ComObject {
    param([object]$Object)
    if ($null -ne $Object -and [Runtime.InteropServices.Marshal]::IsComObject($Object)) {
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($Object)
    }
}

$word = $null
$doc = $null

try {
    $DocumentPath = [IO.Path]::GetFullPath($DocumentPath)
    $PreviewPath = [IO.Path]::GetFullPath($PreviewPath)

    $word = New-Object -ComObject Word.Application
    $word.Visible = $false
    $word.DisplayAlerts = 0
    $word.ScreenUpdating = $false

    $doc = $word.Documents.Open($DocumentPath, $false, $true, $false)
    $doc.Fields.Update() | Out-Null
    $doc.Repaginate()

    $pages = $doc.ComputeStatistics(2)
    $tables = $doc.Tables.Count
    $paragraphs = $doc.Paragraphs.Count
    $words = $doc.ComputeStatistics(0)

    $pageChecks = @()
    for ($page = 1; $page -le $pages; $page++) {
        $start = $doc.GoTo(1, 1, $page).Start
        if ($page -lt $pages) {
            $end = $doc.GoTo(1, 1, ($page + 1)).Start
        }
        else {
            $end = $doc.Content.End
        }

        $range = $doc.Range($start, $end)
        $plain = [regex]::Replace($range.Text, '[\u0007\u000B\u000C\u000D]+', ' ')
        $plain = [regex]::Replace($plain, '\s+', ' ').Trim()
        $pageChecks += [pscustomobject]@{
            Page = $page
            TextCharacters = $plain.Length
            NonBlank = ($plain.Length -gt 40)
            Preview = if ($plain.Length -gt 100) { $plain.Substring(0, 100) } else { $plain }
        }
        Release-ComObject $range
    }

    $blankPages = @($pageChecks | Where-Object { -not $_.NonBlank })
    $doc.ExportAsFixedFormat($PreviewPath, 17)

    [pscustomobject]@{
        DocumentPath = $DocumentPath
        PreviewPath = $PreviewPath
        Pages = $pages
        Tables = $tables
        Paragraphs = $paragraphs
        Words = $words
        BlankPages = $blankPages.Count
        MinimumPageTextCharacters = ($pageChecks | Measure-Object TextCharacters -Minimum).Minimum
        Status = if ($blankPages.Count -eq 0) { 'PASS' } else { 'FAIL - BLANK PAGE' }
    } | Format-List

    $pageChecks | Format-Table -AutoSize

    if ($blankPages.Count -gt 0) {
        throw "Blank or near-blank pages detected: $($blankPages.Page -join ', ')"
    }
}
finally {
    if ($null -ne $doc) {
        try {
            $doc.Close(0)
        }
        catch {
        }
        Release-ComObject $doc
    }

    if ($null -ne $word) {
        try {
            $word.Quit()
        }
        catch {
        }
        Release-ComObject $word
    }

    [GC]::Collect()
    [GC]::WaitForPendingFinalizers()
}
