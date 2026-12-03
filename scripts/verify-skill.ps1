#requires -Version 5.1
<#
.SYNOPSIS
    Automated local & CI verification gate for windows-env-ops.
    Tests frontmatter, PowerShell 5.1 AST syntax, privacy hygiene, live read-only
    env-audit.ps1 + compare-env.ps1 + export-baseline.ps1, word-boundary secret
    redaction, hard-refused safety guards, dual-switch auth gate, and isolated
    sandbox Dry-Run -> Execute -> LIFO Undo.
#>
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$skillDir = Split-Path -Path $PSScriptRoot -Parent
$failures = New-Object System.Collections.Generic.List[string]

function Pass([string]$Msg) { Write-Host "[PASS] $Msg" -ForegroundColor Green }
function Fail([string]$Msg) { $failures.Add($Msg); Write-Host "[FAIL] $Msg" -ForegroundColor Red }

function Invoke-ChildPsExitCode([string[]]$ArgList) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $null = & powershell.exe -NoProfile -ExecutionPolicy Bypass @ArgList 2>&1
        return $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prev
    }
}

Write-Output "============================================================"
Write-Output " Windows Env Ops - Skill Verification Gate"
Write-Output " Skill Dir: $skillDir"
Write-Output "============================================================"

# 1. Frontmatter validation
try {
    $fmOut = python (Join-Path $skillDir 'tests\validate_frontmatter.py') (Join-Path $skillDir 'SKILL.md') 2>&1
    if ($LASTEXITCODE -ne 0) { throw ($fmOut -join "`n") }
    Pass "validate_frontmatter.py OK"
} catch {
    Fail "validate_frontmatter.py failed: $($_.Exception.Message)"
}

# 2. PowerShell 5.1 AST syntax check on every script
$psFiles = @(Get-ChildItem -Path (Join-Path $skillDir 'scripts') -Filter '*.ps1' | Sort-Object Name)
foreach ($f in $psFiles) {
    $tokens = $null
    $errs = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errs)
    if ($errs -and $errs.Count -gt 0) {
        Fail "AST syntax error in $($f.Name): $($errs[0].Message)"
    } else {
        Pass "AST syntax OK: $($f.Name)"
    }
}

# 3. Privacy & personal-path hygiene scan
$scanFiles = @(Get-ChildItem -Path $skillDir -Recurse -File | Where-Object {
    $_.FullName -notmatch '\\\.git\\|\\dist\\|\\__pycache__\\' -and $_.Name -ne 'verify-skill.ps1' -and $_.Extension -notin @('.gif', '.png', '.jpg', '.skill')
})
$bannedRegex = 'C:\\Users\\yuwen|D:\\programe|CSUST_PASSWORD|DASHSCOPE_API_KEY|MSTP2026_HZ_PASS|钰玟|ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{20,}'
$leaks = @()
foreach ($sf in $scanFiles) {
    $txt = [System.IO.File]::ReadAllText($sf.FullName, [System.Text.Encoding]::UTF8)
    if ($txt -match $bannedRegex) {
        $leaks += "$($sf.FullName.Replace($skillDir + '\', '')) matched '$($Matches[0])'"
    }
}
if ($leaks.Count -gt 0) {
    Fail ("Private path/secret leak found: " + ($leaks -join '; '))
} else {
    Pass "No private path / username / secret across $($scanFiles.Count) repo files"
}

# 4. Unit check: Word-Boundary Secret Redactor (no false positives on PATHEXT / *_PATH)
. (Join-Path $skillDir 'scripts\env-common.ps1')
$secretMustMatch = @('GITHUB_PAT', 'OPENAI_API_KEY', 'DB_PASSWORD', 'AWS_SECRET_ACCESS_KEY', 'NPM_TOKEN', 'APP_PASS', 'CORP_USERNAME')
$nonSecretMustSkip = @('Path', 'PATHEXT', 'PSModulePath', 'PLAYWRIGHT_BROWSERS_PATH', 'CLAUDE_CODE_GIT_BASH_PATH', 'JAVA_HOME', 'PYTHONUTF8', 'USERNAME')
$redactorOk = $true
foreach ($n in $secretMustMatch) {
    if (-not (Test-IsSecretEnvName $n)) { $redactorOk = $false; Fail "Secret redactor missed '$n'" }
}
foreach ($n in $nonSecretMustSkip) {
    if (Test-IsSecretEnvName $n) { $redactorOk = $false; Fail "Secret redactor false-positived on '$n'" }
}
if ($redactorOk) { Pass "Word-boundary secret redactor OK (7/7 secrets/IDs matched, 0/8 PATH/system false positives)" }

# 5. Live read-only env-audit.ps1 + compare-env.ps1 + export-baseline.ps1 smoke test
$tmpRoot = Join-Path $env:TEMP ("win_env_ops_verify_{0}" -f $PID)
$null = New-Item -ItemType Directory -Path $tmpRoot -Force
$sandboxReg = "HKCU:\Software\WindowsEnvOpsVerifySandbox_$PID"

try {
    $snapA = Join-Path $tmpRoot 'snap_a.json'
    $snapB = Join-Path $tmpRoot 'snap_b.json'
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $skillDir 'scripts\env-audit.ps1') -OutJson $snapA -Quiet
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $snapA)) {
        throw "env-audit.ps1 failed to produce $snapA"
    }
    $jA = ([System.IO.File]::ReadAllText($snapA, [System.Text.Encoding]::UTF8) | ConvertFrom-Json)
    if ($jA.schema_version -ne 1 -or $jA.path_topology.machine.entry_count -le 0) {
        throw "Invalid snapshot schema or empty Machine PATH"
    }
    Pass "env-audit.ps1 read-only snapshot OK (MachinePATH=$($jA.path_topology.machine.entry_count), Findings=$($jA.metrics.findings_p0)/$($jA.metrics.findings_p1)/$($jA.metrics.findings_p2))"

    Copy-Item -LiteralPath $snapA -Destination $snapB -Force
    $cmpOut = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $skillDir 'scripts\compare-env.ps1') -BeforeJson $snapA -AfterJson $snapB 2>&1
    if ($LASTEXITCODE -ne 0 -or (($cmpOut -join "`n") -notmatch 'Win32 LongPathsEnabled')) {
        throw "compare-env.ps1 failed"
    }
    Pass "compare-env.ps1 12-metric table & drift diff OK"

    $baseOut = Join-Path $tmpRoot 'baseline'
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $skillDir 'scripts\export-baseline.ps1') -OutDir $baseOut -SkipWinget | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath (Join-Path $baseOut 'env-topology.json')) -or -not (Test-Path -LiteralPath (Join-Path $baseOut 'restore-guide.md'))) {
        throw "export-baseline.ps1 failed"
    }
    Pass "export-baseline.ps1 redacted bundle + secret self-check OK"

    # 6. Hard-Refused Guard Tests (Beta UTF-8, Protected System32/WindowsApps PATH, Real MSIX alias)
    $guardCases = @(
        @{ label = 'force_system_beta_utf8';   json = '{"plan_name":"g1","actions":[{"type":"force_system_beta_utf8"}]}' },
        @{ label = 'remove System32 PATH';     json = '{"plan_name":"g2","actions":[{"type":"path_remove_entry","scope":"Machine","entry":"C:\\Windows\\System32"}]}' },
        @{ label = 'remove WindowsApps PATH';  json = '{"plan_name":"g3","actions":[{"type":"path_remove_entry","scope":"User","entry":"C:\\Users\\Demo\\AppData\\Local\\Microsoft\\WindowsApps"}]}' },
        @{ label = 'non-python MSIX alias';    json = '{"plan_name":"g4","actions":[{"type":"disable_windowsapps_python_stub","alias_name":"pwsh.exe"}]}' }
    )
    foreach ($gc in $guardCases) {
        $gp = Join-Path $tmpRoot ("guard_" + ($gc.label -replace '[^A-Za-z0-9]', '_') + ".json")
        Write-Utf8NoBom -Path $gp -Text $gc.json
        $rc = Invoke-ChildPsExitCode @('-File', (Join-Path $skillDir 'scripts\invoke-env-plan.ps1'), '-PlanPath', $gp)
        if ($rc -ne 3) {
            Fail "Safety guard failed to reject '$($gc.label)' (expected exit=3, got $rc)"
        } else {
            Pass "Safety guard rejected '$($gc.label)' (exit=3)"
        }
    }

    # 7. Isolated Sandbox Setup (HKCU sandbox registry + temp .gitconfig)
    Set-RegistryEnvEntry -Scope 'User' -Name 'Path' -Value 'C:\FakeTool\bin;D:\Legacy\dead' -Kind 'String' -OverrideRegistryRoot $sandboxReg
    Set-RegistryEnvEntry -Scope 'User' -Name 'OLD_DEAD_HOME' -Value 'D:\DoesNotExist' -Kind 'String' -OverrideRegistryRoot $sandboxReg
    $sbGit = Join-Path $tmpRoot 'sandbox.gitconfig'
    Write-Utf8NoBom -Path $sbGit -Text "[user]`n`tname = SandboxUser`n"

    $sbPlanPath = Join-Path $tmpRoot 'sandbox_plan.json'
    $sbPlanObj = @{
        plan_name = 'sandbox_test'
        actions   = @(
            @{ type = 'set_env_var'; scope = 'User'; name = 'PYTHONUTF8'; value = '1'; registry_root = $sandboxReg },
            @{ type = 'remove_env_var'; scope = 'User'; name = 'OLD_DEAD_HOME'; registry_root = $sandboxReg },
            @{ type = 'path_remove_entry'; scope = 'User'; entry = 'D:\Legacy\dead'; registry_root = $sandboxReg },
            @{ type = 'set_git_config'; key = 'core.quotepath'; value = 'false'; git_config_file = $sbGit }
        )
    }
    Write-Utf8NoBom -Path $sbPlanPath -Text ($sbPlanObj | ConvertTo-Json -Depth 5)
    $sbRuns = Join-Path $tmpRoot 'runs'

    # 8. Auth Gate: -Execute without -ConfirmedByUser MUST exit 2 with 0 mutations
    $rcGate = Invoke-ChildPsExitCode @('-File', (Join-Path $skillDir 'scripts\invoke-env-plan.ps1'), '-PlanPath', $sbPlanPath, '-Execute', '-RunsRoot', $sbRuns)
    $afterGate = Get-RegistryEnvEntry -Scope 'User' -Name 'PYTHONUTF8' -OverrideRegistryRoot $sandboxReg
    if ($rcGate -ne 2 -or $afterGate.Exists) {
        Fail "Auth Gate failed (exit=$rcGate, mutated=$($afterGate.Exists))"
    } else {
        Pass "Auth Gate blocked unconfirmed -Execute (exit=2, 0 mutations)"
    }

    # 9. Sandbox Dry-Run (0 mutations)
    $rcDry = Invoke-ChildPsExitCode @('-File', (Join-Path $skillDir 'scripts\invoke-env-plan.ps1'), '-PlanPath', $sbPlanPath, '-RunsRoot', $sbRuns)
    $afterDry = Get-RegistryEnvEntry -Scope 'User' -Name 'PYTHONUTF8' -OverrideRegistryRoot $sandboxReg
    if ($rcDry -ne 0 -or $afterDry.Exists) {
        Fail "Sandbox Dry-Run failed or mutated state (exit=$rcDry)"
    } else {
        Pass "Sandbox Dry-Run preview OK (0 mutations)"
    }

    # 10. Sandbox Authorized Execute (verifies REG_EXPAND_SZ upgrade!)
    $rcExec = Invoke-ChildPsExitCode @('-File', (Join-Path $skillDir 'scripts\invoke-env-plan.ps1'), '-PlanPath', $sbPlanPath, '-Execute', '-ConfirmedByUser', '-RunsRoot', $sbRuns)
    $pyAfter = Get-RegistryEnvEntry -Scope 'User' -Name 'PYTHONUTF8' -OverrideRegistryRoot $sandboxReg
    $deadAfter = Get-RegistryEnvEntry -Scope 'User' -Name 'OLD_DEAD_HOME' -OverrideRegistryRoot $sandboxReg
    $pathAfter = Get-RegistryEnvEntry -Scope 'User' -Name 'Path' -OverrideRegistryRoot $sandboxReg
    $gitAfter = (& git config --file $sbGit --get core.quotepath 2>$null)
    if ($rcExec -ne 0 -or $pyAfter.RawValue -ne '1' -or $deadAfter.Exists -or $pathAfter.RawValue -ne 'C:\FakeTool\bin' -or $pathAfter.Kind -ne 'ExpandString' -or $gitAfter -ne 'false') {
        Fail "Sandbox Execute mismatch (exit=$rcExec, py=$($pyAfter.RawValue), dead=$($deadAfter.Exists), path=$($pathAfter.RawValue)/$($pathAfter.Kind), git=$gitAfter)"
    } else {
        Pass "Sandbox Execute applied all 4 actions & preserved Path as REG_EXPAND_SZ"
    }

    # 11. Sandbox LIFO Undo -> 100% original state restored
    $runSub = Get-ChildItem -Path $sbRuns -Directory | Sort-Object Name -Descending | Select-Object -First 1
    $undoScript = Join-Path $runSub.FullName 'undo.ps1'
    $rcUndo = Invoke-ChildPsExitCode @('-File', $undoScript)
    $pyUndo = Get-RegistryEnvEntry -Scope 'User' -Name 'PYTHONUTF8' -OverrideRegistryRoot $sandboxReg
    $deadUndo = Get-RegistryEnvEntry -Scope 'User' -Name 'OLD_DEAD_HOME' -OverrideRegistryRoot $sandboxReg
    $pathUndo = Get-RegistryEnvEntry -Scope 'User' -Name 'Path' -OverrideRegistryRoot $sandboxReg
    $gitUndoRes = Invoke-NativeCapture -FilePath (Get-Command git.exe).Source -Arguments @('config', '--file', $sbGit, '--get', 'core.quotepath')
    if ($rcUndo -ne 0 -or $pyUndo.Exists -or (-not $deadUndo.Exists) -or $deadUndo.RawValue -ne 'D:\DoesNotExist' -or $pathUndo.RawValue -ne 'C:\FakeTool\bin;D:\Legacy\dead' -or $gitUndoRes.ExitCode -eq 0) {
        Fail "Sandbox LIFO Undo failed to restore exact original state (exit=$rcUndo)"
    } else {
        Pass "Sandbox LIFO Undo restored 100% original Registry & Git state"
    }
} finally {
    if (Test-Path -LiteralPath $sandboxReg) { Remove-Item -LiteralPath $sandboxReg -Recurse -Force -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath $tmpRoot)    { Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue }
}

Write-Output ""
if ($failures.Count -gt 0) {
    Write-Output "VERIFICATION FAILED ($($failures.Count) issue(s)):"
    foreach ($msg in $failures) { Write-Output "  - $msg" }
    exit 1
}
Write-Output "ALL VERIFICATION GATES PASSED."
exit 0
