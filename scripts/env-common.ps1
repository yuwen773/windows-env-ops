#requires -Version 5.1
<#
.SYNOPSIS
    Shared primitives for windows-env-ops: UTF-8 I/O, Console QuickEdit disabler,
    zero-admin IO_REPARSE_TAG_APPEXECLINK reader (separates real MSIX apps from
    Microsoft Store PythonRedirector stubs), REG_EXPAND_SZ-preserving environment
    registry helpers, WM_SETTINGCHANGE broadcaster, fail-closed secret redaction,
    and hard-refused safety guards.
#>

$script:EnvOpsVersion = '1.0.0'

# Hard-refused dangerous actions that violate Windows workstation safety
$script:BlockedActionTypes = @(
    'force_system_beta_utf8',
    'set_system_acp_utf8',
    'remove_windowsapps_path',
    'remove_system32_path',
    'clear_all_path',
    'export_unredacted_secrets'
)

# Protected PATH segments that must never be removed programmatically
$script:ProtectedPathRegexes = @(
    '(?i)^(%SystemRoot%|[A-Za-z]:\\Windows)(\\System32)?\\?$',
    '(?i)^(%SystemRoot%|[A-Za-z]:\\Windows)\\System32\\Wbem\\?$',
    '(?i)^(%SystemRoot%|[A-Za-z]:\\Windows)\\System32\\WindowsPowerShell\\v1\.0\\?$',
    '(?i)\\Microsoft\\WindowsApps\\?$'
)

# Word/delimiter-bounded secret & credential-identity env var regex (never false-positives on PATH/PATHEXT/PSModulePath)
$script:SecretNameRegex = '(?i)((^|[_-])(KEY|APIKEY|TOKEN|SECRET|PASS|PASSWORD|PWD|CRED|CREDENTIAL|AUTH|COOKIE|BEARER|PAT|PRIVATE|CERT|SAS|DSN|CONNSTR|CONNECTIONSTRING)($|[_-])|[_-](USERNAME|LOGIN|ACCOUNT|EMAIL)$)'

# High-confidence secret value patterns (fail-closed value-level scan)
$script:SecretValueRegex = '(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.)'

function Test-IsAdministrator {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Write-Utf8Bom {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Text
    )
    $parent = Split-Path -Path $Path -Parent
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $enc = New-Object System.Text.UTF8Encoding($true)
    [System.IO.File]::WriteAllText($Path, $Text, $enc)
}

function Write-Utf8NoBom {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Text
    )
    $parent = Split-Path -Path $Path -Parent
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Text, $enc)
}

function Read-JsonFile {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        throw "JSON file not found: $Path"
    }
    $raw = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
    return ($raw | ConvertFrom-Json)
}

function Get-EnvRunsRoot {
    param([string]$OverrideRoot)
    if ($OverrideRoot) {
        if (-not (Test-Path -LiteralPath $OverrideRoot)) {
            New-Item -ItemType Directory -Path $OverrideRoot -Force | Out-Null
        }
        return $OverrideRoot
    }
    $root = Join-Path $env:LOCALAPPDATA 'windows-env-ops\runs'
    if (-not (Test-Path -LiteralPath $root)) {
        New-Item -ItemType Directory -Path $root -Force | Out-Null
    }
    return $root
}

function Test-IsSecretEnvName {
    param([string]$Name)
    if (-not $Name) { return $false }
    if ($Name -match '^(?i)(PATH|PATHEXT|PSModulePath|HOMEPATH|TEMP|TMP|PYTHONPATH|NODE_PATH|GOPATH|CLASSPATH|LD_LIBRARY_PATH)$') {
        return $false
    }
    return ($Name -match $script:SecretNameRegex)
}

function Test-LooksLikeSecretValue {
    param([string]$Value)
    if (-not $Value) { return $false }
    return ($Value -match $script:SecretValueRegex)
}

function Test-IsProtectedPathEntry {
    param([string]$Entry)
    if (-not $Entry) { return $false }
    $norm = $Entry.Trim()
    foreach ($rx in $script:ProtectedPathRegexes) {
        if ($norm -match $rx) { return $true }
    }
    return $false
}

function Normalize-PathEntry {
    param([string]$Entry)
    if (-not $Entry) { return '' }
    $t = $Entry.Trim().Trim('"')
    if ($t.Length -gt 3) {
        $t = $t.TrimEnd('\')
    }
    return $t.ToLowerInvariant()
}

function Initialize-WinEnvNativeTypes {
    if (-not ('WinEnvOpsNative' -as [type])) {
        $code = @"
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

public static class WinEnvOpsNative {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(
        SafeFileHandle hDevice,
        uint dwIoControlCode,
        IntPtr lpInBuffer,
        uint nInBufferSize,
        byte[] lpOutBuffer,
        uint nOutBufferSize,
        out uint lpBytesReturned,
        IntPtr lpOverlapped);

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr SendMessageTimeout(
        IntPtr hWnd,
        uint Msg,
        UIntPtr wParam,
        string lParam,
        uint fuFlags,
        uint uTimeout,
        out UIntPtr lpdwResult);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GetStdHandle(int nStdHandle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetConsoleMode(IntPtr hConsoleHandle, out uint lpMode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetConsoleMode(IntPtr hConsoleHandle, uint dwMode);

    public static bool DisableQuickEdit() {
        try {
            IntPtr handle = GetStdHandle(-10);
            if (handle == IntPtr.Zero || handle == new IntPtr(-1)) return false;
            uint mode;
            if (!GetConsoleMode(handle, out mode)) return false;
            mode &= ~0x0040u; // ENABLE_QUICK_EDIT_MODE
            mode |= 0x0080u;  // ENABLE_EXTENDED_FLAGS
            return SetConsoleMode(handle, mode);
        } catch {
            return false;
        }
    }

    public static bool BroadcastEnvironmentChange() {
        try {
            UIntPtr res;
            IntPtr h = SendMessageTimeout(
                new IntPtr(0xffff), // HWND_BROADCAST
                0x001Au,            // WM_SETTINGCHANGE
                UIntPtr.Zero,
                "Environment",
                0x0002u,            // SMTO_ABORTIFHUNG
                3000u,
                out res);
            return h != IntPtr.Zero;
        } catch {
            return false;
        }
    }

    public static string ReadAppExecLinkInfo(string path) {
        // Zero-admin read of IO_REPARSE_TAG_APPEXECLINK (0x8000001B)
        // FILE_FLAG_OPEN_REPARSE_POINT (0x00200000) | FILE_FLAG_BACKUP_SEMANTICS (0x02000000)
        using (SafeFileHandle h = CreateFile(path, 0u, 7u, IntPtr.Zero, 3u, 0x02200000u, IntPtr.Zero)) {
            if (h.IsInvalid) return "";
            byte[] buf = new byte[16384];
            uint ret;
            // FSCTL_GET_REPARSE_POINT = 0x000900A8
            if (!DeviceIoControl(h, 0x000900A8u, IntPtr.Zero, 0u, buf, (uint)buf.Length, out ret, IntPtr.Zero)) {
                return "";
            }
            if (ret < 12u) return "";
            uint tag = BitConverter.ToUInt32(buf, 0);
            if (tag != 0x8000001Bu) {
                return "REPARSE:0x" + tag.ToString("X8");
            }
            int dataLen = BitConverter.ToUInt16(buf, 4);
            int strBytes = Math.Max(0, Math.Min(dataLen - 4, buf.Length - 12));
            string payload = Encoding.Unicode.GetString(buf, 12, strBytes);
            string[] parts = payload.Split(new char[] { '\0' }, StringSplitOptions.RemoveEmptyEntries);
            return "APPEXECLINK|" + string.Join("|", parts);
        }
    }
}
"@
        Add-Type -TypeDefinition $code -ErrorAction Stop
    }
}

function Disable-ConsoleQuickEdit {
    try {
        Initialize-WinEnvNativeTypes
        [void][WinEnvOpsNative]::DisableQuickEdit()
    } catch {}
}

function Publish-EnvironmentChange {
    try {
        Initialize-WinEnvNativeTypes
        return [WinEnvOpsNative]::BroadcastEnvironmentChange()
    } catch {
        return $false
    }
}

function Get-AppExecLinkInfo {
    param([Parameter(Mandatory = $true)][string]$Path)
    Initialize-WinEnvNativeTypes
    $raw = [WinEnvOpsNative]::ReadAppExecLinkInfo($Path)
    if (-not $raw) {
        return [PSCustomObject]@{
            IsReparse        = $false
            IsAppExecLink    = $false
            IsStoreStub      = $false
            PackageFamily    = $null
            EntryPoint       = $null
            TargetExe        = $null
            Classification   = 'REGULAR_FILE'
        }
    }
    if ($raw -like 'APPEXECLINK|*') {
        $segs = $raw.Split('|')
        $pkg = if ($segs.Count -gt 1) { $segs[1] } else { '' }
        $ep = if ($segs.Count -gt 2) { $segs[2] } else { '' }
        $tgt = if ($segs.Count -gt 3) { $segs[3] } else { '' }
        $isStub = ($tgt -match '(?i)AppInstallerPythonRedirector\.exe$') -or ($ep -match '(?i)!PythonRedirector$')
        return [PSCustomObject]@{
            IsReparse        = $true
            IsAppExecLink    = $true
            IsStoreStub      = $isStub
            PackageFamily    = $pkg
            EntryPoint       = $ep
            TargetExe        = $tgt
            Classification   = if ($isStub) { 'STORE_REDIRECTOR_STUB' } else { 'REAL_MSIX_APP' }
        }
    }
    return [PSCustomObject]@{
        IsReparse        = $true
        IsAppExecLink    = $false
        IsStoreStub      = $false
        PackageFamily    = $null
        EntryPoint       = $null
        TargetExe        = $raw
        Classification   = 'OTHER_REPARSE'
    }
}

function Resolve-EnvRegistryLocation {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('User', 'Machine')][string]$Scope,
        [string]$OverrideRegistryRoot
    )
    if ($OverrideRegistryRoot) {
        if ($OverrideRegistryRoot -match '^HKCU:\\(.+)$') {
            return @{ Hive = [Microsoft.Win32.Registry]::CurrentUser; SubKey = $Matches[1]; PsPath = $OverrideRegistryRoot }
        }
        if ($OverrideRegistryRoot -match '^HKLM:\\(.+)$') {
            return @{ Hive = [Microsoft.Win32.Registry]::LocalMachine; SubKey = $Matches[1]; PsPath = $OverrideRegistryRoot }
        }
        throw "Unsupported OverrideRegistryRoot '$OverrideRegistryRoot'. Must start with HKCU:\ or HKLM:\."
    }
    if ($Scope -eq 'Machine') {
        return @{
            Hive   = [Microsoft.Win32.Registry]::LocalMachine
            SubKey = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
            PsPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
        }
    }
    return @{
        Hive   = [Microsoft.Win32.Registry]::CurrentUser
        SubKey = 'Environment'
        PsPath = 'HKCU:\Environment'
    }
}

function Get-RegistryEnvEntry {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('User', 'Machine')][string]$Scope,
        [Parameter(Mandatory = $true)][string]$Name,
        [string]$OverrideRegistryRoot
    )
    $loc = Resolve-EnvRegistryLocation -Scope $Scope -OverrideRegistryRoot $OverrideRegistryRoot
    $rk = $loc.Hive.OpenSubKey($loc.SubKey, $false)
    if (-not $rk) {
        return [PSCustomObject]@{ Exists = $false; Name = $Name; RawValue = $null; ExpandedValue = $null; Kind = $null }
    }
    try {
        $names = @($rk.GetValueNames())
        $matched = $names | Where-Object { $_.Equals($Name, [System.StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1
        if (-not $matched) {
            return [PSCustomObject]@{ Exists = $false; Name = $Name; RawValue = $null; ExpandedValue = $null; Kind = $null }
        }
        $rawVal = $rk.GetValue($matched, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $expVal = $rk.GetValue($matched, $null)
        $kind = $rk.GetValueKind($matched).ToString()
        return [PSCustomObject]@{
            Exists        = $true
            Name          = $matched
            RawValue      = [string]$rawVal
            ExpandedValue = [string]$expVal
            Kind          = $kind
        }
    } finally {
        $rk.Close()
    }
}

function Set-RegistryEnvEntry {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('User', 'Machine')][string]$Scope,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value,
        [ValidateSet('String', 'ExpandString')][string]$Kind = 'String',
        [string]$OverrideRegistryRoot
    )
    $loc = Resolve-EnvRegistryLocation -Scope $Scope -OverrideRegistryRoot $OverrideRegistryRoot
    $rk = $loc.Hive.CreateSubKey($loc.SubKey)
    try {
        $regKind = if ($Kind -eq 'ExpandString') {
            [Microsoft.Win32.RegistryValueKind]::ExpandString
        } else {
            [Microsoft.Win32.RegistryValueKind]::String
        }
        $rk.SetValue($Name, $Value, $regKind)
    } finally {
        $rk.Close()
    }
}

function Remove-RegistryEnvEntry {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('User', 'Machine')][string]$Scope,
        [Parameter(Mandatory = $true)][string]$Name,
        [string]$OverrideRegistryRoot
    )
    $loc = Resolve-EnvRegistryLocation -Scope $Scope -OverrideRegistryRoot $OverrideRegistryRoot
    $rk = $loc.Hive.OpenSubKey($loc.SubKey, $true)
    if (-not $rk) { return $false }
    try {
        $names = @($rk.GetValueNames())
        $matched = $names | Where-Object { $_.Equals($Name, [System.StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1
        if (-not $matched) { return $false }
        $rk.DeleteValue($matched, $false)
        return $true
    } finally {
        $rk.Close()
    }
}

function Sync-ProcessEnv {
    # Refresh current process env from Machine + User Registry (safe post-mutation verification)
    $mPath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $uPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $parts = @()
    if ($mPath) { $parts += $mPath.TrimEnd(';') }
    if ($uPath) { $parts += $uPath.TrimEnd(';') }
    $env:Path = $parts -join ';'
    foreach ($scope in @('Machine', 'User')) {
        $vars = [Environment]::GetEnvironmentVariables($scope)
        foreach ($k in $vars.Keys) {
            if ($k -ieq 'Path') { continue }
            [Environment]::SetEnvironmentVariable($k, [string]$vars[$k], 'Process')
        }
    }
}

function Invoke-NativeCapture {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string[]]$Arguments = @(),
        [int]$TimeoutMs = 4000
    )
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $FilePath
        $psi.Arguments = ($Arguments -join ' ')
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.CreateNoWindow = $true
        $p = New-Object System.Diagnostics.Process
        $p.StartInfo = $psi
        [void]$p.Start()
        $outTask = $p.StandardOutput.ReadToEndAsync()
        $errTask = $p.StandardError.ReadToEndAsync()
        $exited = $p.WaitForExit($TimeoutMs)
        if (-not $exited) {
            try { $p.Kill() } catch {}
            return [PSCustomObject]@{ ExitCode = -999; StdOut = ''; StdErr = 'TIMEOUT'; TimedOut = $true }
        }
        $p.WaitForExit()
        return [PSCustomObject]@{
            ExitCode = $p.ExitCode
            StdOut   = $outTask.Result.Trim()
            StdErr   = $errTask.Result.Trim()
            TimedOut = $false
        }
    } catch {
        return [PSCustomObject]@{ ExitCode = -998; StdOut = ''; StdErr = $_.Exception.Message; TimedOut = $false }
    }
}
