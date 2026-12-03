#requires -Version 5.1
<#
.SYNOPSIS
    Generates a clean, zero-nested-quote UAC .cmd launcher + UTF-8 BOM runner .ps1
    for any elevated PowerShell step. Disables Console QuickEdit automatically.
#>
param(
    [Parameter(Mandatory = $true)][string]$TargetScript,
    [string[]]$ScriptArguments = @(),
    [Parameter(Mandatory = $true)][string]$OutputCmdPath,
    [string]$WindowTitle = "Windows Env Ops (Administrator)"
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'env-common.ps1')

if (-not (Test-Path -LiteralPath $TargetScript)) {
    throw "Target script not found: $TargetScript"
}

$outDir = Split-Path -Path $OutputCmdPath -Parent
if ($outDir -and -not (Test-Path -LiteralPath $outDir)) {
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null
}

$wrapperPs1 = [System.IO.Path]::ChangeExtension($OutputCmdPath, '.runner.ps1')
$argLine = ($ScriptArguments | ForEach-Object {
    if ($_ -match '^-') { $_ } else { "`"$_`"" }
}) -join ' '

$commonPath = Join-Path $PSScriptRoot 'env-common.ps1'
$wrapperContent = @(
    '#requires -Version 5.1',
    ('. "' + $commonPath + '"'),
    'Disable-ConsoleQuickEdit',
    ('& "' + $TargetScript + '" ' + $argLine).TrimEnd()
) -join "`r`n"

Write-Utf8Bom -Path $wrapperPs1 -Text $wrapperContent

$cmdContent = @(
    '@echo off',
    ("title $WindowTitle"),
    ('powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Start-Process powershell.exe -Verb RunAs -ArgumentList ''-NoProfile'',''-ExecutionPolicy'',''Bypass'',''-NoExit'',''-File'',''' + $wrapperPs1 + '''"')
) -join "`r`n"

[System.IO.File]::WriteAllText($OutputCmdPath, $cmdContent, [System.Text.Encoding]::ASCII)

Write-Host "Created UAC launcher: $OutputCmdPath" -ForegroundColor Green
Write-Host "Wrapper script      : $wrapperPs1" -ForegroundColor Cyan
