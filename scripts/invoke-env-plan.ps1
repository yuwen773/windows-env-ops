#requires -Version 5.1
<#
.SYNOPSIS
    Dry-Run + dual-switch authorized (-Execute -ConfirmedByUser) split-privilege
    executor for windows-env-ops with targeted backups, single UAC launcher,
    WM_SETTINGCHANGE broadcast, and LIFO rollback scripts.
#>
param(
    [Parameter(Mandatory = $true)][string]$PlanPath,
    [switch]$Execute,
    [switch]$ConfirmedByUser,
    [string]$RunsRoot
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
. (Join-Path $PSScriptRoot 'env-common.ps1')

$plan = Read-JsonFile -Path $PlanPath
$planName = if ($plan.plan_name) { ($plan.plan_name -replace '[^A-Za-z0-9_-]', '_') } else { 'env_plan' }
$actions = @($plan.actions)

if ($actions.Count -eq 0) {
    throw "Plan contains zero actions: $PlanPath"
}

$supportedTypes = @(
    'set_env_var',
    'remove_env_var',
    'path_remove_entry',
    'path_add_entry',
    'set_git_config',
    'disable_windowsapps_python_stub',
    'set_long_paths',
    'set_developer_mode'
)

# --- 1. Hard-Refused Safety Validation (Runs BEFORE Dry-Run & Execute) ---
foreach ($act in $actions) {
    $t = [string]$act.type
    if ($script:BlockedActionTypes -contains $t) {
        [Console]::Error.WriteLine("SAFETY BLOCK: Action type '$t' is hard-refused by windows-env-ops policy.")
        exit 3
    }
    if ($supportedTypes -notcontains $t) {
        [Console]::Error.WriteLine("SAFETY BLOCK: Unsupported action type '$t'.")
        exit 3
    }
    if ($t -eq 'path_remove_entry') {
        $entryStr = [string]$act.entry
        if (Test-IsProtectedPathEntry $entryStr) {
            [Console]::Error.WriteLine("SAFETY BLOCK: Refusing to remove protected Windows system/WindowsApps PATH entry '$entryStr'.")
            exit 3
        }
    }
    if ($t -eq 'disable_windowsapps_python_stub') {
        $an = [string]$act.alias_name
        if ($an -notin @('python.exe', 'python3.exe')) {
            [Console]::Error.WriteLine("SAFETY BLOCK: disable_windowsapps_python_stub only permits 'python.exe' or 'python3.exe' (got '$an'). Never touch real MSIX apps.")
            exit 3
        }
    }
}

# --- 2. Dual-Switch Authorization Gate ---
if ($Execute -and -not $ConfirmedByUser) {
    [Console]::Error.WriteLine("AUTHORIZATION GATE: -Execute requires explicit -ConfirmedByUser switch. Zero mutations performed.")
    exit 2
}

function Get-ActionPlane($act) {
    $t = [string]$act.type
    if ($t -in @('set_long_paths', 'set_developer_mode')) { return 'Admin' }
    if ($t -in @('set_env_var', 'remove_env_var', 'path_remove_entry', 'path_add_entry')) {
        $sc = if ($act.scope) { [string]$act.scope } else { 'User' }
        if ($sc -ieq 'Machine') { return 'Admin' }
    }
    return 'User'
}

function Escape-PsSingleQuote([string]$s) {
    if ($null -eq $s) { return '' }
    return $s.Replace("'", "''")
}

# --- 3. Dry-Run Preview ---
if (-not $Execute) {
    Write-Output "============================================================"
    Write-Output " Windows Env Ops - DRY-RUN PREVIEW (0 Mutations)"
    Write-Output " Plan: $planName ($($actions.Count) actions)"
    Write-Output "============================================================"
    $idx = 0
    foreach ($act in $actions) {
        $idx++
        $plane = Get-ActionPlane $act
        $desc = switch ([string]$act.type) {
            'set_env_var'                     { "Set $($act.scope) env '$($act.name)' = '$(if (Test-IsSecretEnvName $act.name) { '<REDACTED>' } else { $act.value })'" }
            'remove_env_var'                  { "Remove $($act.scope) env '$($act.name)'" }
            'path_remove_entry'               { "Remove from $($act.scope) PATH: '$($act.entry)'" }
            'path_add_entry'                  { "Add to $($act.scope) PATH (pos=$(if ($act.position) { $act.position } else { 'append' })): '$($act.entry)'" }
            'set_git_config'                  { "Set Git config '$($act.key)' = '$($act.value)'" }
            'disable_windowsapps_python_stub' { "Disable WindowsApps Store stub '$($act.alias_name)' (only if AppInstallerPythonRedirector verified)" }
            'set_long_paths'                  { "Set HKLM Win32 LongPathsEnabled = $(if ($null -ne $act.enabled) { $act.enabled } else { 1 })" }
            'set_developer_mode'              { "Set HKLM AllowDevelopmentWithoutDevLicense = $(if ($null -ne $act.enabled) { $act.enabled } else { 1 })" }
        }
        Write-Output ("  [{0}] ({1}) {2}" -f $idx, $plane, $desc)
    }
    Write-Output ""
    Write-Output "To execute, re-run with: -Execute -ConfirmedByUser"
    exit 0
}

# --- 4. Authorized Execution Setup ---
$runsBase = Get-EnvRunsRoot -OverrideRoot $RunsRoot
$runId = "{0}_{1}" -f (Get-Date -Format 'yyyyMMdd_HHmmss'), $planName
$runDir = Join-Path $runsBase $runId
$backupDir = Join-Path $runDir 'backup'
$null = New-Item -ItemType Directory -Path $backupDir -Force

$userActions = @($actions | Where-Object { (Get-ActionPlane $_) -eq 'User' })
$adminActions = @($actions | Where-Object { (Get-ActionPlane $_) -eq 'Admin' })

$backupRecords = New-Object System.Collections.Generic.List[object]
$userUndoSteps = New-Object System.Collections.Generic.List[string]
$adminApplySteps = New-Object System.Collections.Generic.List[string]
$adminUndoSteps = New-Object System.Collections.Generic.List[string]

$commonPath = Join-Path $PSScriptRoot 'env-common.ps1'

Write-Output "============================================================"
Write-Output " Windows Env Ops - AUTHORIZED EXECUTION"
Write-Output " Run Dir : $runDir"
Write-Output " Actions : User=$($userActions.Count) | Admin=$($adminActions.Count)"
Write-Output "============================================================"

# --- 5. Execute User-Plane Actions Immediately ---
$userPathChanged = $false
foreach ($act in $userActions) {
    $t = [string]$act.type
    $overrideReg = if ($act.registry_root) { [string]$act.registry_root } else { $null }

    switch ($t) {
        'set_env_var' {
            $name = [string]$act.name
            $val = [string]$act.value
            $kind = if ($act.kind) { [string]$act.kind } else { 'String' }
            $prev = Get-RegistryEnvEntry -Scope 'User' -Name $name -OverrideRegistryRoot $overrideReg
            $backupRecords.Add([ordered]@{ plane = 'User'; type = $t; name = $name; prev_exists = $prev.Exists; prev_raw = $(if (Test-IsSecretEnvName $name) { '<REDACTED>' } else { $prev.RawValue }); prev_kind = $prev.Kind })
            Set-RegistryEnvEntry -Scope 'User' -Name $name -Value $val -Kind $kind -OverrideRegistryRoot $overrideReg
            $regArg = if ($overrideReg) { " -OverrideRegistryRoot '$(Escape-PsSingleQuote $overrideReg)'" } else { '' }
            if ($prev.Exists) {
                $userUndoSteps.Add("Set-RegistryEnvEntry -Scope 'User' -Name '$(Escape-PsSingleQuote $prev.Name)' -Value '$(Escape-PsSingleQuote $prev.RawValue)' -Kind '$($prev.Kind)'$regArg")
            } else {
                $userUndoSteps.Add("[void](Remove-RegistryEnvEntry -Scope 'User' -Name '$(Escape-PsSingleQuote $name)'$regArg)")
            }
            $userPathChanged = $true
            Write-Output "[USER OK] Set User env '$name' = '$val'"
        }
        'remove_env_var' {
            $name = [string]$act.name
            $prev = Get-RegistryEnvEntry -Scope 'User' -Name $name -OverrideRegistryRoot $overrideReg
            if ($prev.Exists) {
                $backupRecords.Add([ordered]@{ plane = 'User'; type = $t; name = $name; prev_exists = $true; prev_raw = $(if (Test-IsSecretEnvName $name) { '<REDACTED>' } else { $prev.RawValue }); prev_kind = $prev.Kind })
                [void](Remove-RegistryEnvEntry -Scope 'User' -Name $name -OverrideRegistryRoot $overrideReg)
                $regArg = if ($overrideReg) { " -OverrideRegistryRoot '$(Escape-PsSingleQuote $overrideReg)'" } else { '' }
                $userUndoSteps.Add("Set-RegistryEnvEntry -Scope 'User' -Name '$(Escape-PsSingleQuote $prev.Name)' -Value '$(Escape-PsSingleQuote $prev.RawValue)' -Kind '$($prev.Kind)'$regArg")
                $userPathChanged = $true
                Write-Output "[USER OK] Removed User env '$name'"
            } else {
                Write-Output "[USER SKIP] User env '$name' already absent"
            }
        }
        'path_remove_entry' {
            $targetEntry = [string]$act.entry
            $targetNorm = Normalize-PathEntry $targetEntry
            $prev = Get-RegistryEnvEntry -Scope 'User' -Name 'Path' -OverrideRegistryRoot $overrideReg
            $rawStr = if ($prev.Exists -and $prev.RawValue) { $prev.RawValue } else { '' }
            $items = @($rawStr -split ';' | Where-Object { $_ -ne '' })
            $kept = @($items | Where-Object { (Normalize-PathEntry $_) -ne $targetNorm })
            if ($kept.Count -lt $items.Count) {
                $backupRecords.Add([ordered]@{ plane = 'User'; type = $t; removed = $targetEntry; prev_raw_path = $rawStr; prev_kind = $prev.Kind })
                $newPath = $kept -join ';'
                Set-RegistryEnvEntry -Scope 'User' -Name 'Path' -Value $newPath -Kind 'ExpandString' -OverrideRegistryRoot $overrideReg
                $regArg = if ($overrideReg) { " -OverrideRegistryRoot '$(Escape-PsSingleQuote $overrideReg)'" } else { '' }
                $userUndoSteps.Add("Set-RegistryEnvEntry -Scope 'User' -Name 'Path' -Value '$(Escape-PsSingleQuote $rawStr)' -Kind '$(if ($prev.Kind) { $prev.Kind } else { 'ExpandString' })'$regArg")
                $userPathChanged = $true
                Write-Output "[USER OK] Removed '$targetEntry' from User PATH (preserved REG_EXPAND_SZ)"
            } else {
                Write-Output "[USER SKIP] '$targetEntry' not found in User PATH"
            }
        }
        'path_add_entry' {
            $newEntry = [string]$act.entry
            $newNorm = Normalize-PathEntry $newEntry
            $pos = if ($act.position) { [string]$act.position } else { 'append' }
            $prev = Get-RegistryEnvEntry -Scope 'User' -Name 'Path' -OverrideRegistryRoot $overrideReg
            $rawStr = if ($prev.Exists -and $prev.RawValue) { $prev.RawValue } else { '' }
            $items = @($rawStr -split ';' | Where-Object { $_ -ne '' })
            $filtered = @($items | Where-Object { (Normalize-PathEntry $_) -ne $newNorm })
            $updated = if ($pos -ieq 'prepend') { @($newEntry) + $filtered } else { $filtered + @($newEntry) }
            $backupRecords.Add([ordered]@{ plane = 'User'; type = $t; added = $newEntry; position = $pos; prev_raw_path = $rawStr; prev_kind = $prev.Kind })
            Set-RegistryEnvEntry -Scope 'User' -Name 'Path' -Value ($updated -join ';') -Kind 'ExpandString' -OverrideRegistryRoot $overrideReg
            $regArg = if ($overrideReg) { " -OverrideRegistryRoot '$(Escape-PsSingleQuote $overrideReg)'" } else { '' }
            if ($prev.Exists) {
                $userUndoSteps.Add("Set-RegistryEnvEntry -Scope 'User' -Name 'Path' -Value '$(Escape-PsSingleQuote $rawStr)' -Kind '$($prev.Kind)'$regArg")
            } else {
                $userUndoSteps.Add("[void](Remove-RegistryEnvEntry -Scope 'User' -Name 'Path'$regArg)")
            }
            $userPathChanged = $true
            Write-Output "[USER OK] Added '$newEntry' to User PATH ($pos)"
        }
        'set_git_config' {
            $gKey = [string]$act.key
            $gVal = [string]$act.value
            $gFile = if ($act.git_config_file) { [string]$act.git_config_file } else { $null }
            $gitExe = (Get-Command git.exe -ErrorAction Stop).Source
            $scopeArgs = if ($gFile) { @('--file', $gFile) } else { @('--global') }
            $prevRes = Invoke-NativeCapture -FilePath $gitExe -Arguments (@('config') + $scopeArgs + @('--get', $gKey))
            $hadPrev = ($prevRes.ExitCode -eq 0)
            $prevVal = if ($hadPrev) { $prevRes.StdOut } else { $null }
            $backupRecords.Add([ordered]@{ plane = 'User'; type = $t; key = $gKey; prev_exists = $hadPrev; prev_value = $prevVal; git_config_file = $gFile })
            $setRes = Invoke-NativeCapture -FilePath $gitExe -Arguments (@('config') + $scopeArgs + @($gKey, $gVal))
            if ($setRes.ExitCode -ne 0) { throw "git config failed for $gKey : $($setRes.StdErr)" }
            $scopeCli = if ($gFile) { "--file '$(Escape-PsSingleQuote $gFile)'" } else { '--global' }
            if ($hadPrev) {
                $userUndoSteps.Add("& git config $scopeCli '$(Escape-PsSingleQuote $gKey)' '$(Escape-PsSingleQuote $prevVal)'")
            } else {
                $userUndoSteps.Add("& git config $scopeCli --unset '$(Escape-PsSingleQuote $gKey)'")
            }
            Write-Output "[USER OK] Set Git config '$gKey' = '$gVal'"
        }
        'disable_windowsapps_python_stub' {
            $aliasName = [string]$act.alias_name
            $waDir = if ($act.windowsapps_dir) { [string]$act.windowsapps_dir } else { Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps' }
            $aliasPath = Join-Path $waDir $aliasName
            if (-not (Test-Path -LiteralPath $aliasPath)) {
                Write-Output "[USER SKIP] WindowsApps alias '$aliasName' already absent"
                break
            }
            $info = Get-AppExecLinkInfo -Path $aliasPath
            if (-not $info.IsStoreStub) {
                throw "SAFETY REFUSAL: '$aliasPath' is NOT an AppInstallerPythonRedirector Store stub (Classification=$($info.Classification), Target=$($info.TargetExe))."
            }
            $backupRecords.Add([ordered]@{ plane = 'User'; type = $t; alias_path = $aliasPath; reparse_target = $info.TargetExe; package_family = $info.PackageFamily })
            # Remove the Store redirector reparse point (keep package-private copy intact)
            [System.IO.File]::Delete($aliasPath)
            $userUndoSteps.Add("Write-Host 'To re-enable Store stub $aliasName, open Settings -> App execution aliases (ms-settings:appsfeatures-app) and toggle App Installer ($aliasName) ON.' -ForegroundColor Yellow")
            Write-Output "[USER OK] Disabled WindowsApps Store stub '$aliasName' (verified target: $($info.TargetExe))"
        }
    }
}

if ($userPathChanged) {
    [void](Publish-EnvironmentChange)
}

# Write User LIFO undo.ps1
$userUndoLines = New-Object System.Collections.Generic.List[string]
$userUndoLines.Add('#requires -Version 5.1')
$userUndoLines.Add('$ErrorActionPreference = "Stop"')
$userUndoLines.Add('. "' + $commonPath + '"')
$userUndoLines.Add('Write-Output "=== Rolling back User-Plane Env Ops (LIFO) ==="')
for ($i = $userUndoSteps.Count - 1; $i -ge 0; $i--) {
    $userUndoLines.Add($userUndoSteps[$i])
}
$userUndoLines.Add('[void](Publish-EnvironmentChange)')
$userUndoLines.Add('Write-Output "=== USER UNDO COMPLETE ==="')
$undoPs1Path = Join-Path $runDir 'undo.ps1'
Write-Utf8Bom -Path $undoPs1Path -Text ($userUndoLines -join "`r`n")

# --- 6. Build Single UAC Admin Apply + LIFO Admin Undo Scripts ---
$adminCmdPath = $null
$adminUndoCmdPath = $null

if ($adminActions.Count -gt 0) {
    # Track cumulative Machine PATH edits inside one plan
    $mPathEntry = Get-RegistryEnvEntry -Scope 'Machine' -Name 'Path'
    $mPathOrigRaw = if ($mPathEntry.Exists -and $mPathEntry.RawValue) { $mPathEntry.RawValue } else { '' }
    $mPathOrigKind = if ($mPathEntry.Exists -and $mPathEntry.Kind) { $mPathEntry.Kind } else { 'ExpandString' }
    $mPathWorkItems = @($mPathOrigRaw -split ';' | Where-Object { $_ -ne '' })
    $mPathMutated = $false

    foreach ($act in $adminActions) {
        $t = [string]$act.type
        switch ($t) {
            'set_long_paths' {
                $targetVal = if ($null -ne $act.enabled) { [int]$act.enabled } else { 1 }
                $curProp = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name LongPathsEnabled -ErrorAction SilentlyContinue
                $hadPrev = ($null -ne $curProp -and $null -ne $curProp.LongPathsEnabled)
                $prevVal = if ($hadPrev) { [int]$curProp.LongPathsEnabled } else { $null }
                $backupRecords.Add([ordered]@{ plane = 'Admin'; type = $t; prev_exists = $hadPrev; prev_value = $prevVal; target_value = $targetVal })
                $adminApplySteps.Add("Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name 'LongPathsEnabled' -Type DWord -Value $targetVal")
                $adminApplySteps.Add("Write-Output '[ADMIN OK] Set LongPathsEnabled = $targetVal'")
                if ($hadPrev) {
                    $adminUndoSteps.Add("Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name 'LongPathsEnabled' -Type DWord -Value $prevVal")
                } else {
                    $adminUndoSteps.Add("Remove-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name 'LongPathsEnabled' -ErrorAction SilentlyContinue")
                }
            }
            'set_developer_mode' {
                $targetVal = if ($null -ne $act.enabled) { [int]$act.enabled } else { 1 }
                $keyPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock'
                $curProp = Get-ItemProperty $keyPath -Name AllowDevelopmentWithoutDevLicense -ErrorAction SilentlyContinue
                $hadPrev = ($null -ne $curProp -and $null -ne $curProp.AllowDevelopmentWithoutDevLicense)
                $prevVal = if ($hadPrev) { [int]$curProp.AllowDevelopmentWithoutDevLicense } else { $null }
                $backupRecords.Add([ordered]@{ plane = 'Admin'; type = $t; prev_exists = $hadPrev; prev_value = $prevVal; target_value = $targetVal })
                $adminApplySteps.Add("if (-not (Test-Path -LiteralPath '$keyPath')) { New-Item -Path '$keyPath' -Force | Out-Null }")
                $adminApplySteps.Add("Set-ItemProperty -Path '$keyPath' -Name 'AllowDevelopmentWithoutDevLicense' -Type DWord -Value $targetVal")
                $adminApplySteps.Add("Write-Output '[ADMIN OK] Set Developer Mode (AllowDevelopmentWithoutDevLicense) = $targetVal'")
                if ($hadPrev) {
                    $adminUndoSteps.Add("Set-ItemProperty -Path '$keyPath' -Name 'AllowDevelopmentWithoutDevLicense' -Type DWord -Value $prevVal")
                } else {
                    $adminUndoSteps.Add("Remove-ItemProperty -Path '$keyPath' -Name 'AllowDevelopmentWithoutDevLicense' -ErrorAction SilentlyContinue")
                }
            }
            'path_remove_entry' {
                $targetEntry = [string]$act.entry
                $targetNorm = Normalize-PathEntry $targetEntry
                $beforeCnt = $mPathWorkItems.Count
                $mPathWorkItems = @($mPathWorkItems | Where-Object { (Normalize-PathEntry $_) -ne $targetNorm })
                if ($mPathWorkItems.Count -lt $beforeCnt) {
                    $mPathMutated = $true
                    $backupRecords.Add([ordered]@{ plane = 'Admin'; type = $t; removed = $targetEntry; prev_raw_path = $mPathOrigRaw; prev_kind = $mPathOrigKind })
                }
            }
            'path_add_entry' {
                $newEntry = [string]$act.entry
                $newNorm = Normalize-PathEntry $newEntry
                $pos = if ($act.position) { [string]$act.position } else { 'append' }
                $filtered = @($mPathWorkItems | Where-Object { (Normalize-PathEntry $_) -ne $newNorm })
                $mPathWorkItems = if ($pos -ieq 'prepend') { @($newEntry) + $filtered } else { $filtered + @($newEntry) }
                $mPathMutated = $true
                $backupRecords.Add([ordered]@{ plane = 'Admin'; type = $t; added = $newEntry; position = $pos; prev_raw_path = $mPathOrigRaw; prev_kind = $mPathOrigKind })
            }
            'set_env_var' {
                $name = [string]$act.name
                $val = [string]$act.value
                $kind = if ($act.kind) { [string]$act.kind } else { 'String' }
                $prev = Get-RegistryEnvEntry -Scope 'Machine' -Name $name
                $backupRecords.Add([ordered]@{ plane = 'Admin'; type = $t; name = $name; prev_exists = $prev.Exists; prev_raw = $(if (Test-IsSecretEnvName $name) { '<REDACTED>' } else { $prev.RawValue }); prev_kind = $prev.Kind })
                $adminApplySteps.Add("Set-RegistryEnvEntry -Scope 'Machine' -Name '$(Escape-PsSingleQuote $name)' -Value '$(Escape-PsSingleQuote $val)' -Kind '$kind'")
                $adminApplySteps.Add("Write-Output ""[ADMIN OK] Set Machine env '$name'""")
                if ($prev.Exists) {
                    $adminUndoSteps.Add("Set-RegistryEnvEntry -Scope 'Machine' -Name '$(Escape-PsSingleQuote $prev.Name)' -Value '$(Escape-PsSingleQuote $prev.RawValue)' -Kind '$($prev.Kind)'")
                } else {
                    $adminUndoSteps.Add("[void](Remove-RegistryEnvEntry -Scope 'Machine' -Name '$(Escape-PsSingleQuote $name)')")
                }
            }
            'remove_env_var' {
                $name = [string]$act.name
                $prev = Get-RegistryEnvEntry -Scope 'Machine' -Name $name
                if ($prev.Exists) {
                    $backupRecords.Add([ordered]@{ plane = 'Admin'; type = $t; name = $name; prev_exists = $true; prev_raw = $(if (Test-IsSecretEnvName $name) { '<REDACTED>' } else { $prev.RawValue }); prev_kind = $prev.Kind })
                    $adminApplySteps.Add("[void](Remove-RegistryEnvEntry -Scope 'Machine' -Name '$(Escape-PsSingleQuote $name)')")
                    $adminApplySteps.Add("Write-Output ""[ADMIN OK] Removed Machine env '$name'""")
                    $adminUndoSteps.Add("Set-RegistryEnvEntry -Scope 'Machine' -Name '$(Escape-PsSingleQuote $prev.Name)' -Value '$(Escape-PsSingleQuote $prev.RawValue)' -Kind '$($prev.Kind)'")
                } else {
                    $adminApplySteps.Add("Write-Output ""[ADMIN SKIP] Machine env '$name' already absent""")
                }
            }
        }
    }

    if ($mPathMutated) {
        $newMachinePath = $mPathWorkItems -join ';'
        $adminApplySteps.Add("Set-RegistryEnvEntry -Scope 'Machine' -Name 'Path' -Value '$(Escape-PsSingleQuote $newMachinePath)' -Kind 'ExpandString'")
        $adminApplySteps.Add("Write-Output '[ADMIN OK] Updated Machine PATH (saved as REG_EXPAND_SZ)'")
        $adminUndoSteps.Add("Set-RegistryEnvEntry -Scope 'Machine' -Name 'Path' -Value '$(Escape-PsSingleQuote $mPathOrigRaw)' -Kind '$mPathOrigKind'")
    }

    $applyAdminPs1 = Join-Path $runDir 'apply_admin.ps1'
    $applyLog = Join-Path $runDir 'admin_apply.log'
    $applyBody = @(
        '#requires -Version 5.1',
        '$ErrorActionPreference = "Stop"',
        '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
        ('. "' + $commonPath + '"'),
        ('Start-Transcript -Path "' + $applyLog + '" -Force | Out-Null'),
        'try {',
        '    if (-not (Test-IsAdministrator)) { throw "Must run as Administrator." }',
        '    Write-Output "=== Windows Env Ops Admin Apply ==="'
    ) + @($adminApplySteps | ForEach-Object { "    $_" }) + @(
        '    [void](Publish-EnvironmentChange)',
        '    Write-Output "=== ADMIN APPLY COMPLETE ==="',
        '} finally {',
        '    Stop-Transcript | Out-Null',
        '}'
    )
    Write-Utf8Bom -Path $applyAdminPs1 -Text ($applyBody -join "`r`n")

    $undoAdminPs1 = Join-Path $runDir 'undo_admin.ps1'
    $undoAdminBody = @(
        '#requires -Version 5.1',
        '$ErrorActionPreference = "Stop"',
        '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
        ('. "' + $commonPath + '"'),
        'if (-not (Test-IsAdministrator)) { throw "Must run as Administrator." }',
        'Write-Output "=== Rolling back Admin-Plane Env Ops (LIFO) ==="'
    )
    for ($i = $adminUndoSteps.Count - 1; $i -ge 0; $i--) {
        $undoAdminBody += $adminUndoSteps[$i]
    }
    $undoAdminBody += '[void](Publish-EnvironmentChange)'
    $undoAdminBody += 'Write-Output "=== ADMIN UNDO COMPLETE ==="'
    Write-Utf8Bom -Path $undoAdminPs1 -Text ($undoAdminBody -join "`r`n")

    $launcherScript = Join-Path $PSScriptRoot 'new-admin-launcher.ps1'
    $adminCmdPath = Join-Path $runDir 'run_admin_env.cmd'
    $adminUndoCmdPath = Join-Path $runDir 'run_undo_admin.cmd'
    & $launcherScript -TargetScript $applyAdminPs1 -OutputCmdPath $adminCmdPath -WindowTitle "Windows Env Ops - Apply ($planName)" | Out-Null
    & $launcherScript -TargetScript $undoAdminPs1 -OutputCmdPath $adminUndoCmdPath -WindowTitle "Windows Env Ops - Undo ($planName)" | Out-Null
}

# Save targeted backup manifest (never copies untouched secrets!)
$backupJsonPath = Join-Path $backupDir 'targeted_backup.json'
Write-Utf8NoBom -Path $backupJsonPath -Text (@{
    run_id   = $runId
    plan     = $planName
    created  = (Get-Date).ToString('o')
    records  = $backupRecords.ToArray()
} | ConvertTo-Json -Depth 6)

Write-Output ""
Write-Output "Backup manifest : $backupJsonPath"
Write-Output "User rollback   : $undoPs1Path"
if ($adminCmdPath) {
    Write-Output "Admin launcher  : $adminCmdPath"
    Write-Output "Admin rollback  : $adminUndoCmdPath"
}
Write-Output "=== USER APPLY COMPLETE ==="
