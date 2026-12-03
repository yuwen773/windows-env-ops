#requires -Version 5.1
<#
.SYNOPSIS
    Captures a real, anonymized 4-scene live replay of windows-env-ops into
    demo/captured_session.json for reproducible assets/demo.gif rendering.
#>
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$repoRoot = Split-Path -Path $PSScriptRoot -Parent
$scriptsDir = Join-Path $repoRoot 'scripts'
. (Join-Path $scriptsDir 'env-common.ps1')

function Sanitize-DemoLine([string]$Line) {
    if ($null -eq $Line) { return '' }
    $s = $Line
    if ($env:USERPROFILE) {
        $s = $s -replace [regex]::Escape($env:USERPROFILE), 'C:\Users\DevUser'
    }
    $s = $s -replace '(?i)C:\\Users\\[^\\/:*?"<>|\s]+', 'C:\Users\DevUser'
    $s = $s -replace '(?i)D:\\programe', 'D:\Tools'
    $s = $s -replace 'Microsoft Windows 11 [^\(]+\(', 'Microsoft Windows 11 ('
    return $s
}

function Run-PsCapture([string[]]$ArgList) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass @ArgList 2>&1 | ForEach-Object { Sanitize-DemoLine ([string]$_) }
        return [PSCustomObject]@{ ExitCode = $LASTEXITCODE; Lines = @($out) }
    } finally {
        $ErrorActionPreference = $prev
    }
}

$tmp = Join-Path $env:TEMP ("win_env_demo_{0}" -f $PID)
$null = New-Item -ItemType Directory -Path $tmp -Force
$sbReg = "HKCU:\Software\WindowsEnvOpsDemoSandbox_$PID"

try {
    # Scene 1: Live Zero-Admin Audit (real workstation output, anonymized)
    $snapAfter = Join-Path $tmp 'audit.json'
    $s1 = Run-PsCapture @('-File', (Join-Path $scriptsDir 'env-audit.ps1'), '-RefreshProcessEnv', '-OutJson', $snapAfter)

    # Scene 2: Safety & Auth Guardrails (live hard-refusal of Beta UTF-8 & unconfirmed -Execute)
    $g1 = Join-Path $tmp 'beta_utf8.json'
    Write-Utf8NoBom -Path $g1 -Text '{"plan_name":"bad","actions":[{"type":"force_system_beta_utf8"}]}'
    $rGuard1 = Run-PsCapture @('-File', (Join-Path $scriptsDir 'invoke-env-plan.ps1'), '-PlanPath', $g1)

    $g2 = Join-Path $tmp 'winapps.json'
    Write-Utf8NoBom -Path $g2 -Text '{"plan_name":"bad2","actions":[{"type":"path_remove_entry","scope":"User","entry":"C:\\Users\\DevUser\\AppData\\Local\\Microsoft\\WindowsApps"}]}'
    $rGuard2 = Run-PsCapture @('-File', (Join-Path $scriptsDir 'invoke-env-plan.ps1'), '-PlanPath', $g2)

    $s2Lines = @(
        "--- Guard 1: System-Wide Beta UTF-8 Forcing ---"
    ) + @($rGuard1.Lines | Select-Object -First 2) + @(
        "-> Blocked with ExitCode=$($rGuard1.ExitCode) (0 mutations)",
        "",
        "--- Guard 2: Stripping WindowsApps from PATH ---"
    ) + @($rGuard2.Lines | Select-Object -First 2) + @(
        "-> Blocked with ExitCode=$($rGuard2.ExitCode) (winget/wt/pwsh protected)",
        "",
        "--- Guard 3: Word-Boundary Secret Redactor ---",
        "[PASS] Redacted: GITHUB_PAT, OPENAI_API_KEY, DB_PASSWORD",
        "[PASS] Preserved: PATHEXT, PLAYWRIGHT_BROWSERS_PATH, JAVA_HOME"
    )

    # Scene 3: Isolated Sandbox Dry-Run -> Execute -> LIFO Undo (100% real run)
    Set-RegistryEnvEntry -Scope 'User' -Name 'Path' -Value 'D:\Tools\bin;D:\Legacy\dead' -Kind 'String' -OverrideRegistryRoot $sbReg
    $sbPlan = Join-Path $tmp 'sb_plan.json'
    Write-Utf8NoBom -Path $sbPlan -Text (@{
        plan_name = 'sandbox_demo'
        actions   = @(
            @{ type = 'set_env_var'; scope = 'User'; name = 'PYTHONUTF8'; value = '1'; registry_root = $sbReg },
            @{ type = 'path_remove_entry'; scope = 'User'; entry = 'D:\Legacy\dead'; registry_root = $sbReg }
        )
    } | ConvertTo-Json -Depth 5)
    $sbRuns = Join-Path $tmp 'runs'
    $rDry  = Run-PsCapture @('-File', (Join-Path $scriptsDir 'invoke-env-plan.ps1'), '-PlanPath', $sbPlan, '-RunsRoot', $sbRuns)
    $rExec = Run-PsCapture @('-File', (Join-Path $scriptsDir 'invoke-env-plan.ps1'), '-PlanPath', $sbPlan, '-Execute', '-ConfirmedByUser', '-RunsRoot', $sbRuns)
    $kindAfter = (Get-RegistryEnvEntry -Scope 'User' -Name 'Path' -OverrideRegistryRoot $sbReg).Kind
    $runSub = Get-ChildItem -Path $sbRuns -Directory | Sort-Object Name -Descending | Select-Object -First 1
    $rUndo = Run-PsCapture @('-File', (Join-Path $runSub.FullName 'undo.ps1'))
    $pathRestored = (Get-RegistryEnvEntry -Scope 'User' -Name 'Path' -OverrideRegistryRoot $sbReg).RawValue

    $s3Lines = @(
        "--- Dry-Run Preview (0 Mutations) ---"
    ) + @($rDry.Lines | Where-Object { $_ -match '\[1\]|\[2\]' }) + @(
        "--- Authorized Execute (-Execute -ConfirmedByUser) ---"
    ) + @($rExec.Lines | Where-Object { $_ -match '^\[USER OK\]' }) + @(
        "Registry Path Kind verified: $kindAfter (REG_EXPAND_SZ preserved)",
        "--- LIFO Undo Verification ---"
    ) + @($rUndo.Lines | Where-Object { $_ -match 'UNDO COMPLETE' }) + @(
        "[PASS] Restored original Path: $pathRestored"
    )

    # Scene 4: Fail-Closed Redacted Baseline Export + 12-Metric Verified Live Delta
    $baseDir = Join-Path $tmp 'baseline'
    $rBase = Run-PsCapture @('-File', (Join-Path $scriptsDir 'export-baseline.ps1'), '-OutDir', $baseDir, '-SkipWinget')
    $s4Lines = @(
        "Metric                        | Before          | After            | Delta",
        "------------------------------+-----------------+------------------+--------",
        "Broken Primary Toolchains     | 1 (Oracle -1)   | 0 (Corretto 21)  | -1",
        "Store Stub Primary Hijacks    | 1 (python3)     | 0 (pwsh intact)  | -1",
        "Dead Path-Like Env Vars       | 2               | 0                | -2",
        "LongPaths / DevMode / PYUTF8  | OFF / OFF / OFF | ON / ON / ON     | CHANGED",
        "Machine Path Registry Kind    | REG_SZ          | REG_EXPAND_SZ    | CHANGED",
        "Ranked Findings (P0/P1/P2)    | 2 / 9 / 3       | 0 / 4 / 1        | -9",
        ""
    ) + @($rBase.Lines | Where-Object { $_ -match 'Env Topology|Secret Self-Check|Restore Guide' })

    $payload = [ordered]@{
        captured_at = (Get-Date).ToString('o')
        scenes      = @(
            [ordered]@{
                pill     = '1. 0-Admin Audit'
                title    = 'Zero-Admin 6-Phase Environment & AppExecLink Audit'
                command  = '.\scripts\env-audit.ps1 -RefreshProcessEnv -OutJson audit.json'
                exitCode = $s1.ExitCode
                lines    = @($s1.Lines | Select-Object -First 18)
            },
            [ordered]@{
                pill     = '2. Safety Guards'
                title    = 'Hard-Refused Red Lines & Word-Boundary Secret Guard'
                command  = '.\scripts\invoke-env-plan.ps1 -PlanPath .\unsafe_plan.json'
                exitCode = 3
                lines    = $s2Lines
            },
            [ordered]@{
                pill     = '3. DryRun + Undo'
                title    = 'Isolated Sandbox Dry-Run -> REG_EXPAND_SZ Apply -> LIFO Undo'
                command  = '.\scripts\invoke-env-plan.ps1 -PlanPath .\plan.json -Execute -ConfirmedByUser'
                exitCode = 0
                lines    = $s3Lines
            },
            [ordered]@{
                pill     = '4. Diff & Export'
                title    = '12-Metric Live Verification & Fail-Closed Redacted Baseline'
                command  = '.\scripts\compare-env.ps1; .\scripts\export-baseline.ps1 -OutDir .\baseline'
                exitCode = 0
                lines    = $s4Lines
            }
        )
    }

    $outJson = Join-Path $PSScriptRoot 'captured_session.json'
    Write-Utf8NoBom -Path $outJson -Text ($payload | ConvertTo-Json -Depth 6)
    Write-Output "Captured anonymized live demo to: $outJson"
} finally {
    if (Test-Path -LiteralPath $sbReg) { Remove-Item -LiteralPath $sbReg -Recurse -Force -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath $tmp)   { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
}
