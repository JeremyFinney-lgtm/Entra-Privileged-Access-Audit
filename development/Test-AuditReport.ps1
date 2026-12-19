<#
.SYNOPSIS
Checks an audit workbook against the expected results written by Initialize-AuditTestTenant.ps1.

.DESCRIPTION
Read-only: no sign-in and no tenant changes. Prints PASS, FAIL or WARN per check and exits with code 1 when any non-optional check
fails. Optional checks (for example the manual access-package step) report WARN instead.
Column names match exactly first, then by prefix, so long headers such as 'Account Enabled - (...)' can be referenced as 'Account Enabled'.

.PARAMETER WorkbookPath
Workbook to check. Default: the newest PrivilegedAccessAudit_*.xlsx in the current folder or the script folder.

.PARAMETER ExpectedPath
Expected-results file. Default: audit-test.expected.json beside the script.

.EXAMPLE
pwsh -NoProfile -File .\development\Test-AuditReport.ps1

.EXAMPLE
pwsh -NoProfile -File .\development\Test-AuditReport.ps1 -WorkbookPath .\PrivilegedAccessAudit_contoso_20261126-0500_v16_60.xlsx

.NOTES
See ../CHANGELOG.md for version history.
#>
#requires -Version 7.0
[CmdletBinding()]
param(
    [string]$WorkbookPath,
    [string]$ExpectedPath = (Join-Path $PSScriptRoot 'audit-test.expected.json')
)
$ScriptName, $ScriptVersion = 'Test-AuditReport.ps1', '1.5'
Write-Host "Running $ScriptName version $ScriptVersion" -ForegroundColor Cyan
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module -Name 'ImportExcel' -ErrorAction Stop
if (-not (Test-Path -LiteralPath $ExpectedPath)) {
    throw "Expected-results file not found: $ExpectedPath. Run '.\development\Initialize-AuditTestTenant.ps1' first."
}
if (-not $WorkbookPath) {
    $WorkbookPath = Get-ChildItem -Path @((Get-Location).Path, $PSScriptRoot) -Filter 'PrivilegedAccessAudit_*.xlsx' -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1 -ExpandProperty FullName
}
if (-not $WorkbookPath -or -not (Test-Path -LiteralPath $WorkbookPath)) {
    throw "Report workbook not found. Pass -WorkbookPath or run 'Invoke-PrivilegedAccessAudit.ps1' first."
}
$expected = Get-Content -LiteralPath $ExpectedPath -Raw | ConvertFrom-Json -AsHashtable
Write-Host "Workbook: $WorkbookPath"
Write-Host "Expected: $ExpectedPath ($($expected.generatedBy), $($expected.generatedAt))"
Write-Host "The report must have been run as: $($expected.reportCommand)" -ForegroundColor DarkGray
$sheetNames = @(Get-ExcelSheetInfo -Path $WorkbookPath | ForEach-Object { $_.Name })
$sheetCache = @{}
function Get-SheetRows {
    param([string]$Name)
    if (-not $sheetCache.ContainsKey($Name)) {
        $sheetCache[$Name] = @(Import-Excel -Path $WorkbookPath -WorksheetName $Name)
    }
    $sheetCache[$Name]
}
function Get-Cell {
    param($Row, [string]$Column)
    $props = @($Row.PSObject.Properties)
    $p = $props | Where-Object { $_.Name -ieq $Column } | Select-Object -First 1
    if (-not $p) {
        $p = $props | Where-Object {
            $_.Name.StartsWith($Column, [System.StringComparison]::OrdinalIgnoreCase)
        } | Select-Object -First 1
    }
    if (-not $p) { throw "column '$Column' not found" }
    [string]$p.Value
}
function Get-RowProblems {
    param($Row, $Check)
    foreach ($k in $Check.equals.Keys) {
        $v = Get-Cell $Row $k
        if ($v -ine [string]$Check.equals[$k]) { "$k = '$v' (expected '$($Check.equals[$k])')" }
    }
    foreach ($k in $Check.contains.Keys) {
        $v = Get-Cell $Row $k
        foreach ($s in @($Check.contains[$k])) {
            if ($v.IndexOf([string]$s, [System.StringComparison]::OrdinalIgnoreCase) -lt 0) { "$k does not contain '$s'" }
        }
    }
    foreach ($k in $Check.notContains.Keys) {
        $v = Get-Cell $Row $k
        foreach ($s in @($Check.notContains[$k])) {
            if ($v.IndexOf([string]$s, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { "$k unexpectedly contains '$s'" }
        }
    }
}
$results = foreach ($c in $expected.checks) {
    $status = 'PASS'
    $reason = ''
    try {
        if ($sheetNames -notcontains $c.sheet) { throw "sheet '$($c.sheet)' not found" }
        $rows = @(Get-SheetRows $c.sheet | Where-Object {
                $r = $_
                -not @($c.where.Keys | Where-Object { (Get-Cell $r $_) -ine [string]$c.where[$_] }).Count
            })
        if ($c.absent) {
            if ($rows.Count) { throw "expected no matching row, found $($rows.Count)" }
        } elseif (-not $rows.Count) {
            throw "no row where $(($c.where.Keys | ForEach-Object { "$_ = '$($c.where[$_])'" }) -join ', ')"
        } else {
            $ok = $false
            $firstProblems = $null
            foreach ($r in $rows) {
                $p = @(Get-RowProblems -Row $r -Check $c)
                if (-not $p.Count) {
                    $ok = $true
                    break
                }
                if ($null -eq $firstProblems) { $firstProblems = $p }
            }
            if (-not $ok) { throw ($firstProblems -join '; ') }
        }
    } catch {
        $status = if ($c.optional) { 'WARN' } else { 'FAIL' }
        $reason = $_.Exception.Message
    }
    [PSCustomObject]@{ Status = $status; Id = $c.id; Description = $c.description; Reason = $reason }
}
Write-Host ''
foreach ($r in $results) {
    $color = switch ($r.Status) { 'PASS' { 'Green' } 'WARN' { 'Yellow' } default { 'Red' } }
    Write-Host "[$($r.Status)] $($r.Id) - $($r.Description)" -ForegroundColor $color
    if ($r.Reason) { Write-Host "        $($r.Reason)" -ForegroundColor DarkGray }
}
$failed = @($results | Where-Object Status -eq 'FAIL').Count
$warned = @($results | Where-Object Status -eq 'WARN').Count
Write-Host "`n$(@($results).Count) checks: $(@($results).Count - $failed - $warned) passed, $failed failed, $warned warning(s)." -ForegroundColor $(if ($failed) { 'Red' } elseif ($warned) { 'Yellow' } else { 'Green' })
if ($failed) { exit 1 }
