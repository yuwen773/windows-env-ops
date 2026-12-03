#requires -Version 5.1
<#
.SYNOPSIS
    Exports a strictly redacted, zero-secret Windows developer environment baseline
    bundle (audit JSON, portable env topology, toolchain versions, optional winget
    package list, and a human-auditable guided restore checklist) with fail-closed
    post-export secret verification.
#>
param(
    [Parameter(Mandatory = $true)][string]$OutDir,
    [switch]$SkipWinget,
    [int]$WingetTimeoutSec = 90
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
. (Join-Path $PSScriptRoot 'env-common.ps1')

if (-not (Test-Path -LiteralPath $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
}

function Normalize-PortablePath([string]$raw) {
    if (-not $raw) { return '' }
    $out = $raw
    if ($env:LOCALAPPDATA) { $out = $out -replace [regex]::Escape($env:LOCALAPPDATA), '%LOCALAPPDATA%' }
    if ($env:APPDATA)      { $out = $out -replace [regex]::Escape($env:APPDATA), '%APPDATA%' }
    if ($env:USERPROFILE)  { $out = $out -replace [regex]::Escape($env:USERPROFILE), '%USERPROFILE%' }
    return $out
}

# 1. Run full read-only audit into bundle
$auditJsonPath = Join-Path $OutDir 'env-audit-baseline.json'
& (Join-Path $PSScriptRoot 'env-audit.ps1') -OutJson $auditJsonPath -Quiet
$audit = Read-JsonFile -Path $auditJsonPath

# 2. Build portable, redacted environment topology
$portableMachinePath = @($audit.path_topology.machine.entries | ForEach-Object { Normalize-PortablePath $_.raw })
$portableUserPath    = @($audit.path_topology.user.entries    | ForEach-Object { Normalize-PortablePath $_.raw })

$portableVars = [ordered]@{ Machine = [ordered]@{}; User = [ordered]@{} }
$secretPlaceholders = New-Object System.Collections.Generic.List[string]
foreach ($scope in @('Machine', 'User')) {
    if ($audit.env_hygiene.sanitized_vars.$scope) {
        foreach ($prop in $audit.env_hygiene.sanitized_vars.$scope.PSObject.Properties) {
            $k = $prop.Name
            $v = [string]$prop.Value
            if ($v -eq '<REDACTED>' -or (Test-IsSecretEnvName $k) -or (Test-LooksLikeSecretValue $v)) {
                $portableVars[$scope][$k] = '<TODO_SET_SECRET>'
                $secretPlaceholders.Add("${scope}:$k")
            } else {
                $portableVars[$scope][$k] = Normalize-PortablePath $v
            }
        }
    }
}

$topology = [ordered]@{
    schema_version      = 1
    exported_at         = (Get-Date).ToString('o')
    switches            = $audit.switches
    git                 = [ordered]@{
        core_autocrlf   = $audit.git.core_autocrlf
        core_longpaths  = $audit.git.core_longpaths
        core_quotepath  = $audit.git.core_quotepath
        http_sslbackend = $audit.git.http_sslbackend
    }
    path_portable       = [ordered]@{
        machine = $portableMachinePath
        user    = $portableUserPath
    }
    env_vars_sanitized  = $portableVars
    redacted_keys       = $secretPlaceholders.ToArray()
}
$topologyPath = Join-Path $OutDir 'env-topology.json'
Write-Utf8NoBom -Path $topologyPath -Text ($topology | ConvertTo-Json -Depth 6)

# 3. Export toolchains summary
$toolchainsPath = Join-Path $OutDir 'toolchains.json'
Write-Utf8NoBom -Path $toolchainsPath -Text ($audit.toolchains | ConvertTo-Json -Depth 5)

# 4. Optional winget export
$wingetStatus = 'skipped'
$wingetJsonPath = Join-Path $OutDir 'winget-packages.json'
if (-not $SkipWinget) {
    $wg = Get-Command winget.exe -ErrorAction SilentlyContinue
    if ($wg) {
        $wgRes = Invoke-NativeCapture -FilePath $wg.Source -Arguments @('export', '-o', "`"$wingetJsonPath`"", '--include-versions', '--accept-source-agreements', '--disable-interactivity') -TimeoutMs ($WingetTimeoutSec * 1000)
        if ($wgRes.ExitCode -eq 0 -and (Test-Path -LiteralPath $wingetJsonPath)) {
            $wingetStatus = 'exported'
        } else {
            $wingetStatus = "failed(exit=$($wgRes.ExitCode))"
        }
    } else {
        $wingetStatus = 'winget_not_found'
    }
}

# 5. Generate human-auditable guided restore checklist (NEVER blind overwrite!)
$guideLines = @(
    '# Windows Developer Workstation Guided Restore Checklist',
    '',
    "- **Exported At**: $($topology.exported_at)",
    "- **Winget Manifest**: $wingetStatus",
    "- **Redacted Secret Keys** ($($secretPlaceholders.Count)): $(if ($secretPlaceholders.Count -gt 0) { ($secretPlaceholders -join ', ') } else { 'none' })",
    '',
    '## Step 1: Enable Core Windows Developer Switches (Admin)',
    '```powershell',
    '# Win32 Long Paths (260-char MAX_PATH unlock)',
    "Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name LongPathsEnabled -Type DWord -Value 1",
    '# Windows Developer Mode (non-admin symlinks)',
    "New-Item 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' -Force | Out-Null",
    "Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' -Name AllowDevelopmentWithoutDevLicense -Type DWord -Value 1",
    '```',
    '',
    '## Step 2: Encoding & Git Baseline (User)',
    '```powershell',
    '[Environment]::SetEnvironmentVariable("PYTHONUTF8", "1", "User")',
    'git config --global core.longpaths true',
    'git config --global core.quotepath false',
    '```',
    '',
    '## Step 3: Install Packages (Review `winget-packages.json` First)',
    '```powershell',
    '# Always inspect winget-packages.json before importing on a new PC',
    'winget import -i .\winget-packages.json --ignore-unavailable --accept-package-agreements --accept-source-agreements',
    '```',
    '',
    '## Step 4: Restore Custom Env Vars & Secrets Manually',
    '- Review `env-topology.json` and restore only paths that exist on the target machine.',
    '- Re-enter redacted secret keys from your password manager (never committed to Git).',
    '- After setup, run `env-audit.ps1` and `compare-env.ps1` against `env-audit-baseline.json` to verify zero drift.'
)
$guidePath = Join-Path $OutDir 'restore-guide.md'
Write-Utf8NoBom -Path $guidePath -Text ($guideLines -join "`r`n")

# 6. Post-Export Fail-Closed Secret Self-Check
$exportedFiles = @($auditJsonPath, $topologyPath, $toolchainsPath, $guidePath)
foreach ($ef in $exportedFiles) {
    $txt = [System.IO.File]::ReadAllText($ef, [System.Text.Encoding]::UTF8)
    if ($txt -match $script:SecretValueRegex) {
        Remove-Item -LiteralPath $ef -Force -ErrorAction SilentlyContinue
        throw "FAIL-CLOSED SECRET GUARD: Potential secret pattern detected in '$ef' (matched token prefix). File deleted!"
    }
}

Write-Output "============================================================"
Write-Output " Windows Env Ops - Sanitized Baseline Exported"
Write-Output "============================================================"
Write-Output "Output Dir       : $OutDir"
Write-Output "Audit Baseline   : env-audit-baseline.json"
Write-Output "Env Topology     : env-topology.json (redacted keys: $($secretPlaceholders.Count))"
Write-Output "Toolchains       : toolchains.json"
Write-Output "Winget Packages  : $wingetStatus"
Write-Output "Restore Guide    : restore-guide.md"
Write-Output "Secret Self-Check: PASSED (0 secret patterns leaked)"
