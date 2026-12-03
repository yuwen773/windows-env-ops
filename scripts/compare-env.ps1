#requires -Version 5.1
<#
.SYNOPSIS
    Compares two env-audit.ps1 JSON snapshots: renders a 10-metric Before/After
    compliance table AND a granular Environment Drift Diff (PATH, env vars, toolchains).
#>
param(
    [Parameter(Mandatory = $true)][string]$BeforeJson,
    [Parameter(Mandatory = $true)][string]$AfterJson,
    [string]$OutMarkdown
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
. (Join-Path $PSScriptRoot 'env-common.ps1')

$b = Read-JsonFile -Path $BeforeJson
$a = Read-JsonFile -Path $AfterJson

function Fmt-BoolSwitch($val) {
    if ($val -eq 1 -or $val -eq $true) { return 'ON (1)' }
    return 'OFF (0)'
}

function Fmt-DeltaNum($bv, $av) {
    $d = [int]$av - [int]$bv
    if ($d -eq 0) { return '0' }
    if ($d -gt 0) { return "+$d" }
    return "$d"
}

$javaBefore = if ($b.toolchains.java) { "$($b.toolchains.java.executable) (healthy=$($b.toolchains.java.healthy))" } else { 'N/A' }
$javaAfter  = if ($a.toolchains.java) { "$($a.toolchains.java.executable) (healthy=$($a.toolchains.java.healthy))" } else { 'N/A' }

$rows = @(
    @('Broken Primary Toolchains',     $b.metrics.broken_toolchains_count,   $a.metrics.broken_toolchains_count,   (Fmt-DeltaNum $b.metrics.broken_toolchains_count $a.metrics.broken_toolchains_count)),
    @('Store Stub Primary Hijacks',    $b.metrics.store_stub_primary_count,  $a.metrics.store_stub_primary_count,  (Fmt-DeltaNum $b.metrics.store_stub_primary_count $a.metrics.store_stub_primary_count)),
    @('Store Stub Total Residuals',    $b.metrics.store_stub_total_count,    $a.metrics.store_stub_total_count,    (Fmt-DeltaNum $b.metrics.store_stub_total_count $a.metrics.store_stub_total_count)),
    @('Multi-Install Shadowed Cmds',   $b.metrics.shadowed_commands_count,   $a.metrics.shadowed_commands_count,   (Fmt-DeltaNum $b.metrics.shadowed_commands_count $a.metrics.shadowed_commands_count)),
    @('Dead PATH Entries',             $b.metrics.dead_path_entries_count,   $a.metrics.dead_path_entries_count,   (Fmt-DeltaNum $b.metrics.dead_path_entries_count $a.metrics.dead_path_entries_count)),
    @('Dead Path-Like Env Vars',       $b.metrics.dead_env_vars_count,       $a.metrics.dead_env_vars_count,       (Fmt-DeltaNum $b.metrics.dead_env_vars_count $a.metrics.dead_env_vars_count)),
    @('Win32 LongPathsEnabled',        (Fmt-BoolSwitch $b.metrics.long_paths_enabled), (Fmt-BoolSwitch $a.metrics.long_paths_enabled), $(if ($b.metrics.long_paths_enabled -ne $a.metrics.long_paths_enabled) { 'CHANGED' } else { 'unchanged' })),
    @('Windows Developer Mode',        (Fmt-BoolSwitch $b.metrics.dev_mode_enabled),   (Fmt-BoolSwitch $a.metrics.dev_mode_enabled),   $(if ($b.metrics.dev_mode_enabled -ne $a.metrics.dev_mode_enabled) { 'CHANGED' } else { 'unchanged' })),
    @('PYTHONUTF8 Effective',          (Fmt-BoolSwitch $b.metrics.pythonutf8_effective), (Fmt-BoolSwitch $a.metrics.pythonutf8_effective), $(if ($b.metrics.pythonutf8_effective -ne $a.metrics.pythonutf8_effective) { 'CHANGED' } else { 'unchanged' })),
    @('Git core.quotepath = false',    (Fmt-BoolSwitch $b.metrics.git_quotepath_false),  (Fmt-BoolSwitch $a.metrics.git_quotepath_false),  $(if ($b.metrics.git_quotepath_false -ne $a.metrics.git_quotepath_false) { 'CHANGED' } else { 'unchanged' })),
    @('Active java Target',            $javaBefore, $javaAfter, $(if ($javaBefore -ne $javaAfter) { 'CHANGED' } else { 'unchanged' })),
    @('Ranked Findings (P0/P1/P2)',    "$($b.metrics.findings_p0)/$($b.metrics.findings_p1)/$($b.metrics.findings_p2)", "$($a.metrics.findings_p0)/$($a.metrics.findings_p1)/$($a.metrics.findings_p2)", (Fmt-DeltaNum ($b.metrics.findings_p0 + $b.metrics.findings_p1 + $b.metrics.findings_p2) ($a.metrics.findings_p0 + $a.metrics.findings_p1 + $a.metrics.findings_p2)))
)

$lines = New-Object System.Collections.Generic.List[string]
$lines.Add('## Windows Env Ops — Before / After & Drift Comparison')
$lines.Add('')
$lines.Add("- **Before**: ``$($b.timestamp)``")
$lines.Add("- **After** : ``$($a.timestamp)``")
$lines.Add('')
$lines.Add('| Metric | Before | After | Delta |')
$lines.Add('|---|---|---|---|')
foreach ($r in $rows) {
    $lines.Add(("| {0} | {1} | {2} | {3} |" -f $r[0], $r[1], $r[2], $r[3]))
}

# --- Environment Drift Diff ---
$lines.Add('')
$lines.Add('### Environment Drift Diff')

foreach ($plane in @('machine', 'user')) {
    $bEntries = @($b.path_topology.$plane.entries | ForEach-Object { $_.raw })
    $aEntries = @($a.path_topology.$plane.entries | ForEach-Object { $_.raw })
    $bSet = @{}; foreach ($x in $bEntries) { $bSet[(Normalize-PathEntry $x)] = $x }
    $aSet = @{}; foreach ($x in $aEntries) { $aSet[(Normalize-PathEntry $x)] = $x }
    $added = @($aSet.Keys | Where-Object { -not $bSet.ContainsKey($_) } | ForEach-Object { $aSet[$_] })
    $removed = @($bSet.Keys | Where-Object { -not $aSet.ContainsKey($_) } | ForEach-Object { $bSet[$_] })
    if ($added.Count -gt 0 -or $removed.Count -gt 0) {
        $lines.Add("- **$($plane.ToUpperInvariant()) PATH Drift**:")
        foreach ($x in $removed) { $lines.Add("  - ``[-] $x``") }
        foreach ($x in $added)   { $lines.Add("  - ``[+] $x``") }
    }
}

foreach ($scope in @('Machine', 'User')) {
    $bMap = @{}
    if ($b.env_hygiene.sanitized_vars.$scope) {
        foreach ($p in $b.env_hygiene.sanitized_vars.$scope.PSObject.Properties) { $bMap[$p.Name] = [string]$p.Value }
    }
    $aMap = @{}
    if ($a.env_hygiene.sanitized_vars.$scope) {
        foreach ($p in $a.env_hygiene.sanitized_vars.$scope.PSObject.Properties) { $aMap[$p.Name] = [string]$p.Value }
    }
    $allKeys = @((@($bMap.Keys) + @($aMap.Keys)) | Select-Object -Unique | Sort-Object)
    $varDiffs = New-Object System.Collections.Generic.List[string]
    foreach ($k in $allKeys) {
        $inB = $bMap.ContainsKey($k)
        $inA = $aMap.ContainsKey($k)
        if ($inB -and -not $inA) { $varDiffs.Add("  - ``[-] $k`` (was ``$($bMap[$k])``)") }
        elseif (-not $inB -and $inA) { $varDiffs.Add("  - ``[+] $k = $($aMap[$k])``") }
        elseif ($bMap[$k] -ne $aMap[$k]) { $varDiffs.Add("  - ``[~] $k``: ``$($bMap[$k])`` -> ``$($aMap[$k])``") }
    }
    if ($varDiffs.Count -gt 0) {
        $lines.Add("- **$scope Env Var Drift**:")
        foreach ($d in $varDiffs) { $lines.Add($d) }
    }
}

if ($lines[$lines.Count - 1] -eq '### Environment Drift Diff') {
    $lines.Add('- No PATH or environment variable drift detected between snapshots.')
}

$md = $lines -join "`r`n"
if ($OutMarkdown) {
    Write-Utf8NoBom -Path $OutMarkdown -Text $md
}
Write-Output $md
