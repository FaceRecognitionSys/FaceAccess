#Requires -Version 7.2
# Consume only local outputs of Test-PinnedBuild.ps1 -SensorRegression.
param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    [Parameter(Mandatory)][string]$Tools,
    [ValidateSet(137,138,139,140,141,142,143)][int]$Step = 137,
    [ValidateSet('esp32','esp32c3')][string[]]$Targets = @('esp32','esp32c3'),
    [string]$Python = (Join-Path $env:LOCALAPPDATA 'FaceAccess/vision/cpython311-win64/Scripts/python.exe'),
    [string]$PostgresBin = 'C:\Program Files\PostgreSQL\17\bin'
)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path "$PSScriptRoot/../..").Path
$priorBuild = $env:FACEACCESS_QEMU_BUILD
$priorProfile = $env:FACEACCESS_TEST_PROFILE
Push-Location $repo
try {
    $env:FACEACCESS_TEST_PROFILE = [string]$Step
    foreach ($target in $Targets) {
        $arch = if ($target -eq 'esp32') { 'xtensa' } else { 'riscv32' }
        $exe = (Resolve-Path -LiteralPath "$Tools/tools/qemu-$arch/esp_develop_9.2.2_20260417/qemu/bin/qemu-system-$arch.exe").Path
        $env:FACEACCESS_QEMU_BUILD = (Resolve-Path -LiteralPath "$OutputDirectory/$target").Path
        if (-not (Test-Path -LiteralPath "$env:FACEACCESS_QEMU_BUILD/cycle.json" -PathType Leaf)) {
            throw 'Run the pinned sensor regression before controller integration.'
        }
        Write-Host "Emulated $target | profile $env:FACEACCESS_TEST_PROFILE | private stdio"
        if ($Step -in 140,142) {
            & $Python -B tests/database/integrated_load.py $exe
            if ($LASTEXITCODE) { throw "Offline load check failed for $target" }
            continue
        }
        # Use the harness process exit code. Its final native command verifies pg_ctl status 3 (stopped).
        & pwsh -NoProfile -File ./tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin $PostgresBin -ThroughMigration 28 `
            -AdministratorLoginOnly -RoleAdministrationOnly -BiometricAuthorizationOnly -GateOutcomeOnly `
            -ActivationPython $Python -SoftwareControllerExecutable $exe
        if ($LASTEXITCODE) { throw "Controller check failed for $target" }
    }
} finally {
    $env:FACEACCESS_QEMU_BUILD = $priorBuild
    $env:FACEACCESS_TEST_PROFILE = $priorProfile
    Pop-Location
}
