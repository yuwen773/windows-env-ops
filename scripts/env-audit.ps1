#requires -Version 5.1
<#
.SYNOPSIS
    Zero-admin 6-phase read-only Windows developer environment, PATH shadowing,
    encoding/switch, and toolchain contract auditor.
.DESCRIPTION
    Collects strictly read-only evidence with fail-closed secret redaction:
      1. Host, Locale & Encoding Matrix (ACP/OEMCP, PYTHONUTF8, PS 5.1/7, profiles)
      2. Windows Developer Switches & Git Global Config (LongPaths, DevMode, Git)
      3. Dual-Plane PATH Topology (Machine vs User, REG_EXPAND_SZ vs REG_SZ, dead/dups)
      4. Semantic Toolchain Shadowing & AppExecLink Reparse Inspection (0-admin)
      5. Paired Toolchain Health & Consistency (python/pip, java/JAVA_HOME, node/npm)
      6. Path-Like Env Var Verification & Ranked P0/P1/P2 Findings
#>
param(
    [string]$OutJson,
    [switch]$RefreshProcessEnv,
    [switch]$Quiet
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
. (Join-Path $PSScriptRoot 'env-common.ps1')

if ($RefreshProcessEnv) {
    Sync-ProcessEnv
}

$ts = (Get-Date).ToString('o')
$isAdmin = Test-IsAdministrator

# --- Phase 1: Host, Locale & Encoding Matrix ---
$osInfo = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
$cpKey = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Nls\CodePage' -ErrorAction SilentlyContinue
$systemAcp = if ($cpKey -and $cpKey.ACP) { [int]$cpKey.ACP } else { [System.Text.Encoding]::Default.CodePage }
$systemOemcp = if ($cpKey -and $cpKey.OEMCP) { [int]$cpKey.OEMCP } else { 0 }
$psDefaultCp = [System.Text.Encoding]::Default.CodePage
$sysLocale = try { (Get-WinSystemLocale).Name } catch { [System.Globalization.CultureInfo]::InstalledUICulture.Name }
$uiLocale = [System.Globalization.CultureInfo]::CurrentUICulture.Name

$pyUtf8User = (Get-RegistryEnvEntry -Scope 'User' -Name 'PYTHONUTF8').ExpandedValue
$pyUtf8Machine = (Get-RegistryEnvEntry -Scope 'Machine' -Name 'PYTHONUTF8').ExpandedValue
$pyIoEncUser = (Get-RegistryEnvEntry -Scope 'User' -Name 'PYTHONIOENCODING').ExpandedValue
$langUser = (Get-RegistryEnvEntry -Scope 'User' -Name 'LANG').ExpandedValue

$ps5ExecUser = try { (Get-ExecutionPolicy -Scope CurrentUser).ToString() } catch { 'Unknown' }
$ps5ExecMach = try { (Get-ExecutionPolicy -Scope LocalMachine).ToString() } catch { 'Unknown' }
$ps5ExecEff = try { (Get-ExecutionPolicy).ToString() } catch { 'Unknown' }

$ps5Profile = $PROFILE.CurrentUserCurrentHost
$ps7Profile = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'PowerShell\Microsoft.PowerShell_profile.ps1'

# --- Phase 2: Windows Developer Switches & Git Config ---
$fsKey = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name LongPathsEnabled -ErrorAction SilentlyContinue
$longPathsEnabled = if ($fsKey -and $null -ne $fsKey.LongPathsEnabled) { [int]$fsKey.LongPathsEnabled } else { 0 }

$devKey = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' -Name AllowDevelopmentWithoutDevLicense -ErrorAction SilentlyContinue
$devModeEnabled = if ($devKey -and $null -ne $devKey.AllowDevelopmentWithoutDevLicense) { [int]$devKey.AllowDevelopmentWithoutDevLicense } else { 0 }

$gitPathCmd = Get-Command git.exe -ErrorAction SilentlyContinue
$gitAudit = [ordered]@{
    installed       = [bool]$gitPathCmd
    version         = $null
    core_autocrlf   = $null
    core_longpaths  = $null
    core_quotepath  = $null
    http_sslbackend = $null
    http_sslverify  = $null
    http_sslcainfo  = $null
    sslcainfo_exists = $null
}
if ($gitPathCmd) {
    $gv = Invoke-NativeCapture -FilePath $gitPathCmd.Source -Arguments @('--version')
    if ($gv.ExitCode -eq 0) { $gitAudit.version = $gv.StdOut }
    foreach ($gpair in @(
        @('core.autocrlf', 'core_autocrlf'),
        @('core.longpaths', 'core_longpaths'),
        @('core.quotepath', 'core_quotepath'),
        @('http.sslbackend', 'http_sslbackend'),
        @('http.sslverify', 'http_sslverify'),
        @('http.sslcainfo', 'http_sslcainfo')
    )) {
        $gr = Invoke-NativeCapture -FilePath $gitPathCmd.Source -Arguments @('config', '--global', '--get', $gpair[0])
        if ($gr.ExitCode -eq 0 -and $gr.StdOut) {
            $gitAudit[$gpair[1]] = $gr.StdOut
        }
    }
    if ($gitAudit.http_sslcainfo) {
        $gitAudit.sslcainfo_exists = Test-Path -LiteralPath $gitAudit.http_sslcainfo
    }
}

# --- Phase 3: Dual-Plane PATH Topology ---
function Inspect-PathPlane([string]$Scope) {
    $entry = Get-RegistryEnvEntry -Scope $Scope -Name 'Path'
    $rawStr = if ($entry.Exists -and $entry.RawValue) { $entry.RawValue } else { '' }
    $rawItems = @($rawStr -split ';' | Where-Object { $_ -ne '' })
    $parsed = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    $deadCount = 0
    $dupCount = 0
    $idx = 0
    foreach ($item in $rawItems) {
        $idx++
        $exp = [Environment]::ExpandEnvironmentVariables($item)
        $exists = Test-Path -LiteralPath $exp
        $norm = Normalize-PathEntry $exp
        $isDup = $seen.ContainsKey($norm)
        $seen[$norm] = $true
        if (-not $exists) { $deadCount++ }
        if ($isDup) { $dupCount++ }
        $parsed.Add([ordered]@{
            index      = $idx
            raw        = $item
            expanded   = $exp
            exists     = $exists
            duplicate  = $isDup
            protected  = (Test-IsProtectedPathEntry $item)
            has_vars   = ($item -match '%[^%]+%')
        })
    }
    $regKind = if ($entry.Exists) { [string]$entry.Kind } else { 'Missing' }
    return [ordered]@{
        scope           = $Scope
        registry_kind   = $regKind
        raw_length      = $rawStr.Length
        entry_count     = $parsed.Count
        dead_count      = $deadCount
        duplicate_count = $dupCount
        entries         = $parsed.ToArray()
    }
}

$machinePathInfo = Inspect-PathPlane 'Machine'
$userPathInfo = Inspect-PathPlane 'User'

# Cross-plane duplicates & plane lookup sets
$mNormSet = @{}
foreach ($e in $machinePathInfo.entries) { $mNormSet[(Normalize-PathEntry $e.expanded)] = $true }
$uNormSet = @{}
foreach ($e in $userPathInfo.entries) { $uNormSet[(Normalize-PathEntry $e.expanded)] = $true }
$crossPlaneDups = @()
foreach ($e in $userPathInfo.entries) {
    $n = Normalize-PathEntry $e.expanded
    if ($mNormSet.ContainsKey($n)) { $crossPlaneDups += $e.expanded }
}

# --- Phase 4: Semantic Toolchain Shadowing & AppExecLink Inspection ---
$probeCmds = @(
    'python', 'python3', 'py', 'pip', 'pip3',
    'node', 'npm', 'npx', 'pnpm',
    'git', 'java', 'javac', 'mvn', 'gradle',
    'go', 'rustc', 'cargo', 'dotnet',
    'gcc', 'clang', 'cmake', 'docker',
    'ssh', 'curl', 'find', 'pwsh', 'uv', 'conda', 'winget'
)

$shadowResults = New-Object System.Collections.Generic.List[object]
$storeStubPrimary = New-Object System.Collections.Generic.List[object]
$storeStubSecondary = New-Object System.Collections.Generic.List[object]
$machineOverridesUser = New-Object System.Collections.Generic.List[object]

$whereExe = Join-Path $env:SystemRoot 'System32\where.exe'
foreach ($cmd in $probeCmds) {
    $res = Invoke-NativeCapture -FilePath $whereExe -Arguments @($cmd)
    if ($res.ExitCode -ne 0 -or -not $res.StdOut) { continue }
    $rawHits = @($res.StdOut -split "`r?`n" | Where-Object { $_ -and (Test-Path -LiteralPath $_) })
    if ($rawHits.Count -eq 0) { continue }

    # Group hits by directory to eliminate same-dir wrapper false positives (e.g. npm vs npm.cmd)
    $byDir = [ordered]@{}
    foreach ($h in $rawHits) {
        $dir = [System.IO.Path]::GetDirectoryName($h)
        $dirNorm = Normalize-PathEntry $dir
        if (-not $byDir.Contains($dirNorm)) {
            $appLink = if ($h -match '(?i)\\Microsoft\\WindowsApps\\') { Get-AppExecLinkInfo -Path $h } else { $null }
            $plane = if ($mNormSet.ContainsKey($dirNorm)) { 'Machine' } elseif ($uNormSet.ContainsKey($dirNorm)) { 'User' } else { 'Process' }
            $cls = if ($appLink) { [string]$appLink.Classification } elseif ($dir -match '(?i)\\Oracle\\Java\\javapath$') { 'ORACLE_JAVAPATH_SHIM' } else { 'NATIVE_BIN' }
            $repTgt = if ($appLink -and $appLink.TargetExe) { [string]$appLink.TargetExe } else { $null }
            $byDir[$dirNorm] = [ordered]@{
                directory      = $dir
                plane          = $plane
                primary_file   = $h
                all_files      = New-Object System.Collections.Generic.List[string]
                classification = $cls
                reparse_target = $repTgt
            }
        }
        $byDir[$dirNorm].all_files.Add($h)
    }

    $distinctDirs = @($byDir.Values)
    $primaryHit = $distinctDirs[0]
    $hasShadow = ($distinctDirs.Count -gt 1)

    # Check Store stub hits
    for ($i = 0; $i -lt $distinctDirs.Count; $i++) {
        if ($distinctDirs[$i].classification -eq 'STORE_REDIRECTOR_STUB') {
            $stubRec = [ordered]@{
                command = $cmd
                rank    = ($i + 1)
                path    = $distinctDirs[$i].primary_file
                target  = $distinctDirs[$i].reparse_target
            }
            if ($i -eq 0) { $storeStubPrimary.Add($stubRec) }
            else { $storeStubSecondary.Add($stubRec) }
        }
    }

    # Special filter: ignore same-install conda internal dirs (Library\bin, Scripts, condabin under same root) for conflict severity
    $uniqueRoots = @($distinctDirs | ForEach-Object {
        $d = $_.directory
        if ($cmd -eq 'conda' -and $d -match '(?i)^(.+?)\\(Library\\bin|Scripts|condabin)$') { $Matches[1].ToLowerInvariant() }
        else { (Normalize-PathEntry $d) }
    } | Select-Object -Unique)
    $isRealMultiInstallShadow = ($uniqueRoots.Count -gt 1)

    # Check Machine-overrides-User precedence inversion (only for real multi-install conflicts, ignoring Store stubs)
    if ($isRealMultiInstallShadow -and $primaryHit.plane -eq 'Machine') {
        $userReal = @($distinctDirs | Select-Object -Skip 1 | Where-Object { $_.plane -eq 'User' -and $_.classification -ne 'STORE_REDIRECTOR_STUB' })
        if ($userReal.Count -gt 0) {
            $machineOverridesUser.Add([ordered]@{
                command      = $cmd
                winner       = $primaryHit.primary_file
                shadowed     = @($userReal | ForEach-Object { $_.primary_file })
            })
        }
    }

    $shadowResults.Add([ordered]@{
        command              = $cmd
        distinct_dir_count   = $distinctDirs.Count
        is_shadowed          = $isRealMultiInstallShadow
        primary_path         = $primaryHit.primary_file
        primary_plane        = $primaryHit.plane
        primary_class        = $primaryHit.classification
        candidates           = @($distinctDirs | ForEach-Object {
            [ordered]@{
                file           = $_.primary_file
                plane          = $_.plane
                classification = $_.classification
                reparse_target = $_.reparse_target
                sibling_count  = $_.all_files.Count
            }
        })
    })
}

# --- Phase 5: Paired Toolchain Health & Consistency ---
$brokenToolchains = New-Object System.Collections.Generic.List[object]
$toolchains = [ordered]@{}

# Python + pip pairing
$pyEntry = $shadowResults | Where-Object { $_.command -eq 'python' } | Select-Object -First 1
if ($pyEntry -and $pyEntry.primary_class -ne 'STORE_REDIRECTOR_STUB') {
    $pyRes = Invoke-NativeCapture -FilePath $pyEntry.primary_path -Arguments @('-c', '"import sys; print(sys.executable + ''|'' + sys.version.split()[0] + ''|'' + str(sys.stdout.encoding))"')
    if ($pyRes.ExitCode -eq 0 -and $pyRes.StdOut) {
        $parts = $pyRes.StdOut -split '\|'
        $pyExec = if ($parts.Count -gt 0) { [string]$parts[0] } else { [string]$pyEntry.primary_path }
        $pyVer  = if ($parts.Count -gt 1) { [string]$parts[1] } else { 'unknown' }
        $pyEnc  = if ($parts.Count -gt 2) { [string]$parts[2] } else { 'unknown' }
        $toolchains['python'] = [ordered]@{
            executable      = $pyExec
            version         = $pyVer
            stdout_encoding = $pyEnc
            healthy         = $true
        }
    } else {
        $toolchains['python'] = [ordered]@{ executable = $pyEntry.primary_path; healthy = $false; exit_code = $pyRes.ExitCode; error = $pyRes.StdErr }
        $brokenToolchains.Add([ordered]@{ command = 'python'; path = $pyEntry.primary_path; exit_code = $pyRes.ExitCode; reason = 'Non-zero exit on version probe' })
    }
}

$pipEntry = $shadowResults | Where-Object { $_.command -eq 'pip' } | Select-Object -First 1
$pipPythonMismatch = $false
if ($pipEntry) {
    $pipRes = Invoke-NativeCapture -FilePath $pipEntry.primary_path -Arguments @('--version')
    if ($pipRes.ExitCode -eq 0 -and $pipRes.StdOut) {
        $pipText = $pipRes.StdOut
        $pyDir = if ($toolchains.Contains('python')) { [System.IO.Path]::GetDirectoryName($toolchains['python'].executable) } else { $null }
        if ($pyDir -and ($pipText.ToLowerInvariant().IndexOf($pyDir.ToLowerInvariant()) -lt 0)) {
            $pipPythonMismatch = $true
        }
        $toolchains['pip'] = [ordered]@{
            executable          = $pipEntry.primary_path
            raw_version         = $pipText
            matches_python_root = (-not $pipPythonMismatch)
            healthy             = $true
        }
    } else {
        $toolchains['pip'] = [ordered]@{ executable = $pipEntry.primary_path; healthy = $false; exit_code = $pipRes.ExitCode }
        $brokenToolchains.Add([ordered]@{ command = 'pip'; path = $pipEntry.primary_path; exit_code = $pipRes.ExitCode; reason = 'pip --version failed' })
    }
}

# Java + JAVA_HOME pairing
$javaHomeUser = (Get-RegistryEnvEntry -Scope 'User' -Name 'JAVA_HOME').ExpandedValue
$javaHomeMach = (Get-RegistryEnvEntry -Scope 'Machine' -Name 'JAVA_HOME').ExpandedValue
$javaHomeEff = if ($javaHomeUser) { $javaHomeUser } else { $javaHomeMach }
$javaEntry = $shadowResults | Where-Object { $_.command -eq 'java' } | Select-Object -First 1
$javaHomeMismatch = $false
if ($javaEntry) {
    $jRes = Invoke-NativeCapture -FilePath $javaEntry.primary_path -Arguments @('-version')
    $jVerLine = (($jRes.StdErr + "`n" + $jRes.StdOut).Trim() -split "`r?`n")[0]
    $jHealthy = ($jRes.ExitCode -eq 0 -and [bool]$jVerLine)
    if (-not $jHealthy) {
        $brokenToolchains.Add([ordered]@{
            command   = 'java'
            path      = $javaEntry.primary_path
            exit_code = $jRes.ExitCode
            reason    = "java -version failed (ExitCode=$($jRes.ExitCode), Class=$($javaEntry.primary_class))"
        })
    }
    if ($javaHomeEff -and ($javaEntry.primary_path.ToLowerInvariant().IndexOf($javaHomeEff.ToLowerInvariant()) -lt 0)) {
        $javaHomeMismatch = $true
    }
    $jHomeExists = if ($javaHomeEff) { [bool](Test-Path -LiteralPath $javaHomeEff) } else { $false }
    $toolchains['java'] = [ordered]@{
        executable         = $javaEntry.primary_path
        classification     = $javaEntry.primary_class
        version_line       = $jVerLine
        exit_code          = $jRes.ExitCode
        healthy            = $jHealthy
        java_home          = $javaHomeEff
        java_home_exists   = $jHomeExists
        matches_java_home  = (-not $javaHomeMismatch)
    }
}

# Node, Go, Rust, Dotnet, Winget, Pwsh
foreach ($spec in @(
    @{ cmd = 'node';   args = @('-v') },
    @{ cmd = 'npm';    args = @('-v') },
    @{ cmd = 'go';     args = @('version') },
    @{ cmd = 'rustc';  args = @('--version') },
    @{ cmd = 'dotnet'; args = @('--version') },
    @{ cmd = 'pwsh';   args = @('-v') },
    @{ cmd = 'winget'; args = @('--version') }
)) {
    $ent = $shadowResults | Where-Object { $_.command -eq $spec.cmd } | Select-Object -First 1
    if ($ent -and $ent.primary_class -ne 'STORE_REDIRECTOR_STUB') {
        $r = Invoke-NativeCapture -FilePath $ent.primary_path -Arguments $spec.args
        $firstLine = (($r.StdOut + "`n" + $r.StdErr).Trim() -split "`r?`n")[0]
        $toolchains[$spec.cmd] = [ordered]@{
            executable = $ent.primary_path
            version    = $firstLine
            exit_code  = $r.ExitCode
            healthy    = ($r.ExitCode -eq 0)
        }
    }
}

# --- Phase 6: Environment Variable Hygiene (Fail-Closed Secret Redaction) ---
$deadEnvVars = New-Object System.Collections.Generic.List[object]
$malformedEnvVars = New-Object System.Collections.Generic.List[object]
$sanitizedEnvMap = [ordered]@{ Machine = [ordered]@{}; User = [ordered]@{} }
$redactedCounts = [ordered]@{ Machine = 0; User = 0 }

$pathLikeNameRx = '(?i)(^|[_-])(HOME|ROOT|DIR|PATH)$'
foreach ($scope in @('Machine', 'User')) {
    $loc = Resolve-EnvRegistryLocation -Scope $scope
    $rk = $loc.Hive.OpenSubKey($loc.SubKey, $false)
    if (-not $rk) { continue }
    try {
        $valNames = @($rk.GetValueNames() | Sort-Object)
        foreach ($vn in $valNames) {
            if ($vn -ieq 'Path') { continue }
            $rawV = [string]$rk.GetValue($vn, '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $expV = [string]$rk.GetValue($vn, '')
            $isSecret = (Test-IsSecretEnvName $vn) -or (Test-LooksLikeSecretValue $expV)
            if ($isSecret) {
                $redactedCounts[$scope]++
                $sanitizedEnvMap[$scope][$vn] = '<REDACTED>'
                continue
            }
            $sanitizedEnvMap[$scope][$vn] = $rawV
            if ($vn -notin @('PATHEXT', 'PSModulePath', 'HOMEPATH', 'TEMP', 'TMP') -and ($vn -match $pathLikeNameRx)) {
                if ($expV -match '^[A-Za-z]:\\') {
                    if ($expV.EndsWith(';')) {
                        $malformedEnvVars.Add([ordered]@{ scope = $scope; name = $vn; value = $expV; issue = 'Trailing semicolon in single-path variable' })
                    }
                    $cleanPath = $expV.TrimEnd(';')
                    if (-not (Test-Path -LiteralPath $cleanPath)) {
                        $deadEnvVars.Add([ordered]@{ scope = $scope; name = $vn; value = $cleanPath })
                    }
                }
            }
        }
    } finally {
        $rk.Close()
    }
}

# --- Build Ranked Findings (P0 / P1 / P2) ---
$findings = New-Object System.Collections.Generic.List[object]

foreach ($bt in $brokenToolchains) {
    $findings.Add([ordered]@{
        severity = 'P0'
        code     = 'BROKEN_TOOLCHAIN'
        title    = "Primary '$($bt.command)' binary failed health check"
        detail   = "$($bt.path) -> $($bt.reason)"
    })
}
foreach ($st in $storeStubPrimary) {
    $findings.Add([ordered]@{
        severity = 'P0'
        code     = 'STORE_STUB_HIJACK'
        title    = "'$($st.command)' resolves to Microsoft Store PythonRedirector stub"
        detail   = "$($st.path) -> $($st.target)"
    })
}
if ($pipPythonMismatch) {
    $findings.Add([ordered]@{
        severity = 'P0'
        code     = 'PIP_PYTHON_SPLIT'
        title    = "'pip' and 'python' point to different installations"
        detail   = "python=$($toolchains['python'].executable) vs pip=$($toolchains['pip'].raw_version)"
    })
}
if ($javaHomeMismatch -and $toolchains.Contains('java') -and $toolchains['java'].healthy) {
    $findings.Add([ordered]@{
        severity = 'P1'
        code     = 'JAVA_HOME_MISMATCH'
        title    = "Active 'java' binary does not match JAVA_HOME"
        detail   = "PATH java=$($toolchains['java'].executable) vs JAVA_HOME=$($toolchains['java'].java_home)"
    })
}
if ($longPathsEnabled -ne 1) {
    $findings.Add([ordered]@{
        severity = 'P1'
        code     = 'LONG_PATHS_DISABLED'
        title    = 'Windows Win32 LongPathsEnabled is OFF (260-char MAX_PATH active)'
        detail   = 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem\LongPathsEnabled = 0'
    })
}
if ($devModeEnabled -ne 1) {
    $findings.Add([ordered]@{
        severity = 'P1'
        code     = 'DEV_MODE_DISABLED'
        title    = 'Windows Developer Mode is OFF (non-admin symlinks blocked)'
        detail   = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock\AllowDevelopmentWithoutDevLicense != 1'
    })
}
if ($systemAcp -ne 65001 -and $pyUtf8User -ne '1' -and $pyUtf8Machine -ne '1') {
    $findings.Add([ordered]@{
        severity = 'P1'
        code     = 'GBK_PYTHONUTF8_UNSET'
        title    = "Legacy code page (ACP=$systemAcp) without PYTHONUTF8=1"
        detail   = 'Python file I/O defaults to locale encoding instead of UTF-8; set User PYTHONUTF8=1 (do NOT blindly force OS Beta UTF-8).'
    })
}
foreach ($mu in $machineOverridesUser) {
    $findings.Add([ordered]@{
        severity = 'P1'
        code     = 'MACHINE_SHADOWS_USER'
        title    = "Machine PATH '$($mu.command)' shadows User PATH entry"
        detail   = "Winner (Machine): $($mu.winner) >> Shadowed (User): $($mu.shadowed -join ', ')"
    })
}
foreach ($de in $deadEnvVars) {
    $findings.Add([ordered]@{
        severity = 'P1'
        code     = 'DEAD_ENV_VAR'
        title    = "Dead $($de.scope) environment variable '$($de.name)'"
        detail   = "Target path does not exist: $($de.value)"
    })
}
if ($gitAudit.http_sslcainfo -and ($gitAudit.sslcainfo_exists -eq $false)) {
    $findings.Add([ordered]@{
        severity = 'P1'
        code     = 'GIT_DEAD_SSLCAINFO'
        title    = 'Git global http.sslcainfo points to a missing file'
        detail   = $gitAudit.http_sslcainfo
    })
}
if ($gitAudit.installed -and ($gitAudit.core_quotepath -ne 'false')) {
    $findings.Add([ordered]@{
        severity = 'P2'
        code     = 'GIT_QUOTEPATH_DEFAULT'
        title    = 'Git global core.quotepath is not false (non-ASCII filenames escaped as octal)'
        detail   = "Current core.quotepath = '$($gitAudit.core_quotepath)'"
    })
}
if ($machinePathInfo.registry_kind -eq 'String' -or $userPathInfo.registry_kind -eq 'String') {
    $findings.Add([ordered]@{
        severity = 'P2'
        code     = 'PATH_REG_SZ_DEGRADED'
        title    = 'Registry Path type degraded from REG_EXPAND_SZ to REG_SZ'
        detail   = "Machine=$($machinePathInfo.registry_kind), User=$($userPathInfo.registry_kind)"
    })
}
foreach ($st2 in $storeStubSecondary) {
    $findings.Add([ordered]@{
        severity = 'P2'
        code     = 'STORE_STUB_RESIDUAL'
        title    = "Residual Microsoft Store '$($st2.command)' stub remains in WindowsApps"
        detail   = "Rank #$($st2.rank): $($st2.path) -> $($st2.target)"
    })
}

$shadowedCount = @($shadowResults | Where-Object { $_.is_shadowed }).Count
$deadPathTotal = $machinePathInfo.dead_count + $userPathInfo.dead_count

$osCaption = if ($osInfo) { [string]$osInfo.Caption } else { 'Windows' }
$osBuild   = if ($osInfo) { [string]$osInfo.BuildNumber } else { 'unknown' }
$pyUtf8Eff = if ($pyUtf8User -eq '1' -or $pyUtf8Machine -eq '1') { 1 } else { 0 }
$gitQpFalse = if ($gitAudit.core_quotepath -eq 'false') { 1 } else { 0 }

$report = [ordered]@{
    schema_version = 1
    tool_version   = $script:EnvOpsVersion
    timestamp      = $ts
    host           = [ordered]@{
        is_admin         = $isAdmin
        os_caption       = $osCaption
        os_build         = $osBuild
        system_locale    = $sysLocale
        ui_locale        = $uiLocale
        system_acp       = $systemAcp
        system_oemcp     = $systemOemcp
        ps_default_cp    = $psDefaultCp
        ps5_version      = $PSVersionTable.PSVersion.ToString()
        ps5_exec_user    = $ps5ExecUser
        ps5_exec_machine = $ps5ExecMach
        ps5_exec_eff     = $ps5ExecEff
        ps5_profile_exists = (Test-Path -LiteralPath $ps5Profile)
        ps7_profile_exists = (Test-Path -LiteralPath $ps7Profile)
    }
    switches = [ordered]@{
        long_paths_enabled = $longPathsEnabled
        dev_mode_enabled   = $devModeEnabled
        pythonutf8_user    = $pyUtf8User
        pythonutf8_machine = $pyUtf8Machine
        pythonioencoding   = $pyIoEncUser
        lang_user          = $langUser
    }
    git = $gitAudit
    path_topology = [ordered]@{
        machine          = $machinePathInfo
        user             = $userPathInfo
        cross_plane_dups = @($crossPlaneDups)
    }
    shadow_audit = $shadowResults.ToArray()
    store_stubs = [ordered]@{
        primary   = $storeStubPrimary.ToArray()
        secondary = $storeStubSecondary.ToArray()
    }
    machine_overrides_user = $machineOverridesUser.ToArray()
    toolchains = $toolchains
    broken_toolchains = $brokenToolchains.ToArray()
    env_hygiene = [ordered]@{
        dead_env_vars      = $deadEnvVars.ToArray()
        malformed_env_vars = $malformedEnvVars.ToArray()
        redacted_secret_counts = $redactedCounts
        sanitized_vars     = $sanitizedEnvMap
    }
    metrics = [ordered]@{
        broken_toolchains_count  = $brokenToolchains.Count
        store_stub_primary_count = $storeStubPrimary.Count
        store_stub_total_count   = ($storeStubPrimary.Count + $storeStubSecondary.Count)
        shadowed_commands_count  = $shadowedCount
        machine_shadows_user_count = $machineOverridesUser.Count
        dead_path_entries_count  = $deadPathTotal
        dead_env_vars_count      = $deadEnvVars.Count
        long_paths_enabled       = $longPathsEnabled
        dev_mode_enabled         = $devModeEnabled
        pythonutf8_effective     = $pyUtf8Eff
        git_quotepath_false      = $gitQpFalse
        findings_p0              = @($findings | Where-Object { $_.severity -eq 'P0' }).Count
        findings_p1              = @($findings | Where-Object { $_.severity -eq 'P1' }).Count
        findings_p2              = @($findings | Where-Object { $_.severity -eq 'P2' }).Count
    }
    findings = $findings.ToArray()
}

if ($OutJson) {
    $json = $report | ConvertTo-Json -Depth 8
    Write-Utf8NoBom -Path $OutJson -Text $json
}

if (-not $Quiet) {
    Write-Output "============================================================"
    Write-Output " Windows Env Ops - Zero-Admin Read-Only Audit (v$($script:EnvOpsVersion))"
    Write-Output "============================================================"
    Write-Output ("Host     : {0} (Build {1}) | IsAdmin={2} | SystemACP={3} | Locale={4}/{5}" -f $report.host.os_caption, $report.host.os_build, $isAdmin, $systemAcp, $sysLocale, $uiLocale)
    Write-Output ("Switches : LongPaths={0} | DevMode={1} | PYTHONUTF8={2} | Git quotepath={3}" -f $longPathsEnabled, $devModeEnabled, $report.metrics.pythonutf8_effective, $(if ($gitAudit.core_quotepath) { $gitAudit.core_quotepath } else { '<unset>' }))
    Write-Output ("PATH     : Machine={0} ({1}, {2} chars, dead={3}) | User={4} ({5}, {6} chars, dead={7})" -f `
        $machinePathInfo.entry_count, $machinePathInfo.registry_kind, $machinePathInfo.raw_length, $machinePathInfo.dead_count, `
        $userPathInfo.entry_count, $userPathInfo.registry_kind, $userPathInfo.raw_length, $userPathInfo.dead_count)
    Write-Output ("Secrets  : Redacted Machine={0}, User={1} (zero secret values stored)" -f $redactedCounts.Machine, $redactedCounts.User)
    Write-Output ("Findings : P0={0} | P1={1} | P2={2}" -f $report.metrics.findings_p0, $report.metrics.findings_p1, $report.metrics.findings_p2)
    Write-Output ""
    foreach ($f in $findings) {
        Write-Output ("  [{0}] {1}: {2}" -f $f.severity, $f.code, $f.title)
        Write-Output ("       -> {0}" -f $f.detail)
    }
    if ($OutJson) {
        Write-Output ""
        Write-Output "Saved JSON snapshot: $OutJson"
    }
}
