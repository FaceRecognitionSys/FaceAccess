#Requires -Version 7.0
[CmdletBinding()]
param(
    [switch]$Integration,
    [ValidateSet(139,140,141,142,143)][int]$LoadStep,
    [string]$OutputDirectory,
    [string]$Tools,
    [string]$BuildToolsRoot,
    [string]$PostgresBin = 'C:\Program Files\PostgreSQL\17\bin',
    [string]$Python = (Join-Path $env:LOCALAPPDATA 'FaceAccess\vision\cpython311-win64\Scripts\python.exe')
)

$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'The bench harness requires Windows and MSVC x64 Build Tools.' }
if (-not $BuildToolsRoot) {
    $locator = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path -LiteralPath $locator -PathType Leaf) {
        $BuildToolsRoot = & $locator -latest -products '*' `
            -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    }
}
if (-not $BuildToolsRoot) { throw 'MSVC x64 Build Tools are missing. Install the C++ workload or set -BuildToolsRoot.' }
$vcvars = Join-Path $BuildToolsRoot 'VC\Auxiliary\Build\vcvars64.bat'
if (-not (Test-Path -LiteralPath $vcvars -PathType Leaf)) { throw 'MSVC x64 Build Tools were not found at -BuildToolsRoot.' }
$vcvars = (Resolve-Path -LiteralPath $vcvars).Path
if ($Integration) {
    if (-not (Test-Path -LiteralPath $Python -PathType Leaf)) { throw 'The pinned activation Python environment is missing.' }
    $Python = (Resolve-Path -LiteralPath $Python).Path
    $PostgresBin = (Resolve-Path -LiteralPath $PostgresBin).Path
    $version = & (Join-Path $PostgresBin 'postgres.exe') --version
    if ($LASTEXITCODE -ne 0 -or $version -notmatch '\b17\.12\b') { throw 'PostgreSQL 17.12 is required for the disposable integration.' }
}

$revision = & git -C $PSScriptRoot rev-parse --short HEAD
if ($LASTEXITCODE -ne 0) { throw 'Run the bench harness from a FaceAccess Git checkout.' }
$changes = & git -C $PSScriptRoot status --porcelain
if ($LASTEXITCODE -ne 0) { throw 'Could not check the worktree for test provenance.' }
$profile = if ($Integration) { 'native fault matrix and loopback mutual TLS integration' } else { 'native fault matrix' }
Write-Host "FaceAccess software-only bench | $profile | revision $revision | clean worktree: $(-not $changes)"

function Build-Host([string]$Source, [string]$Executable, [string]$Options = '') {
    $compile = 'call "{0}" >nul && cl /nologo /std:c17 /W4 /WX /I"{1}\firmware" "{1}\firmware\gate_controller.c" "{1}\firmware\gate_platform.c" "{1}\firmware\gate_monitor.c" "{1}\tests\firmware\{2}" /Fe{3} {4}' -f $vcvars, $PSScriptRoot, $Source, $Executable, $Options
    & cmd.exe /d /v:off /c $compile
    if ($LASTEXITCODE -ne 0) { throw 'Native controller compilation failed.' }
}

$tempRoot = [IO.Path]::TrimEndingDirectorySeparator((Resolve-Path -LiteralPath ([IO.Path]::GetTempPath())).Path)
$build = Join-Path $tempRoot ('faceaccess-bench-' + [guid]::NewGuid().ToString('N'))
if (@($vcvars, $PSScriptRoot, $build) -match '[%"\r\n]') { throw 'The MSVC build paths contain unsupported command characters.' }
[IO.Directory]::CreateDirectory($build) | Out-Null
try {
    Push-Location -LiteralPath $build
    try {
        if ($LoadStep) {
            if ($Integration -or !$OutputDirectory -or !$Tools) { throw 'Select only the QEMU load profile with absolute build and tool directories.' }
            Build-Host 'gate_actuator_test.c' 'gate-load.dll' '/LD /DFACEACCESS_EXTERNAL_CYCLE'
            $prior = $env:FACEACCESS_QEMU_LOAD
            try {
                $env:FACEACCESS_QEMU_LOAD = Join-Path $build 'gate-load.dll'
                & "$PSScriptRoot/firmware/esp32/Test-ControllerIntegration.ps1" -Step $LoadStep `
                    -OutputDirectory $OutputDirectory -Tools $Tools -Python $Python -PostgresBin $PostgresBin
            } finally {
                $env:FACEACCESS_QEMU_LOAD = $prior
            }
            return
        }
        Build-Host 'gate_controller_test.c' 'gate-test.exe'
        & (Join-Path $build 'gate-test.exe')
        if ($LASTEXITCODE -ne 0) { throw 'The native controller fault matrix failed.' }
        foreach ($target in @('ESP32', 'ESP32C3')) {
            Build-Host 'gate_platform_test.c' 'gate-platform-test.exe' "/DCONFIG_IDF_TARGET_$target"
            & (Join-Path $build 'gate-platform-test.exe')
            if ($LASTEXITCODE -ne 0) { throw "The $target host profile failed." }
        }
        Build-Host 'gate_monitor_test.c' 'gate-monitor-test.exe'
        & (Join-Path $build 'gate-monitor-test.exe')
        if ($LASTEXITCODE -ne 0) { throw 'The sensor monitoring fault matrix failed.' }
        Build-Host 'gate_actuator_test.c' 'gate-actuator-test.exe'
        & (Join-Path $build 'gate-actuator-test.exe')
        if ($LASTEXITCODE -ne 0) { throw 'The simulated actuator matrix failed.' }
        if ($Integration) { Build-Host 'gate_host.c' 'gate-host.exe' }
    }
    finally { Pop-Location }

    if ($Integration) {
        & (Join-Path $PSScriptRoot 'tests\database\Invoke-TenantIdentityIntegration.ps1') `
            -PostgresBin $PostgresBin -ThroughMigration 28 -AdministratorLoginOnly -RoleAdministrationOnly `
            -BiometricAuthorizationOnly -GateOutcomeOnly -ActivationPython $Python `
            -SoftwareControllerExecutable (Join-Path $build 'gate-host.exe')
    }
}
finally {
    $target = Get-Item -LiteralPath $build
    if ($target.FullName -ne $build -or $target.Parent.FullName -ne $tempRoot -or
        $target.Name -cnotmatch '^faceaccess-bench-[a-f0-9]{32}$' -or $target.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) {
        throw 'Refusing to remove an unexpected build directory.'
    }
    Remove-Item -LiteralPath $target.FullName -Recurse -Force
    Write-Host 'Removed disposable native build outputs.'
}
Write-Host 'FaceAccess software-only bench passed.'
