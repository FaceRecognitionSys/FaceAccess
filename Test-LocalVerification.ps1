#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$ReviewedCommit,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$BaseCommit,
    [switch]$PairBuilds
)
$ErrorActionPreference = 'Stop'
if (!$IsWindows -or $env:CI -or $env:GITHUB_ACTIONS) { throw 'Local Windows verification only.' }
$python = Join-Path $env:LOCALAPPDATA 'FaceAccess/vision/cpython311-win64/Scripts/python.exe'
$lock = [Threading.Mutex]::new($false, 'Local\FaceAccessOfflineVerification')
try {
    if (!$lock.WaitOne(0)) { throw 'Verification busy.' }
    try {
        & $python -I -B (Join-Path $PSScriptRoot 'tests/database/local_verification.py') $ReviewedCommit $BaseCommit ([int]$PairBuilds.IsPresent)
        if ($LASTEXITCODE) { throw 'Verification refused. No handoff.' }
    } finally { $lock.ReleaseMutex() }
} finally { $lock.Dispose() }
