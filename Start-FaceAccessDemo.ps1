#Requires -Version 7.0
[CmdletBinding()]
param(
    [switch]$IsolatedSimulation,
    [switch]$PhysicalPilot,
    [string]$PilotApprovalFile,
    [string]$PostgresBin = 'C:\Program Files\PostgreSQL\17\bin',
    [string]$Python = (Join-Path $env:LOCALAPPDATA 'FaceAccess\vision\cpython311-win64\Scripts\python.exe'),
    [string]$Models = (Join-Path $env:LOCALAPPDATA 'FaceAccess\vision\models\48b10fa505aeb51fbd127fc60a5c660040e823b7'),
    [ValidateRange(0,65535)][int]$AdministratorPort = 0,
    [switch]$Smoke,
    [switch]$Verify
)

$ErrorActionPreference = 'Stop'
if ([bool]$IsolatedSimulation -eq [bool]$PhysicalPilot) { throw 'Select exactly one disposable profile.' }
if ($PhysicalPilot -and (-not $PilotApprovalFile -or $Smoke -or $Verify -or $AdministratorPort)) {
    throw 'The physical pilot needs a private approved protocol file and its attended console.'
}
if ($PilotApprovalFile -and -not $PhysicalPilot) { throw 'Approval files are exclusive to the physical pilot.' }
if ($PhysicalPilot) { $PilotApprovalFile = (Resolve-Path -LiteralPath $PilotApprovalFile).Path }
if ($Smoke -and $Verify) { throw 'Select either basic startup smoke or integrated verification.' }
$Python = (Resolve-Path -LiteralPath $Python).Path
$PostgresBin = (Resolve-Path -LiteralPath $PostgresBin).Path
$Models = (Resolve-Path -LiteralPath $Models).Path
$settings = @('FACEACCESS_VISION_MODELS','OPENBLAS_NUM_THREADS','OMP_NUM_THREADS')
$previous = @{}
foreach ($name in $settings) { $previous[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }
Push-Location $PSScriptRoot
try {
    $env:FACEACCESS_VISION_MODELS = $Models
    $env:OPENBLAS_NUM_THREADS = '1'
    $env:OMP_NUM_THREADS = '1'
    $version = & (Join-Path $PostgresBin 'postgres.exe') --version
    if ($LASTEXITCODE -ne 0 -or $version -notmatch '\b17\.12\b') { throw 'PostgreSQL 17.12 is required for this profile.' }
    & $Python -B tests/database/local_demo.py --check
    if ($LASTEXITCODE -ne 0) { throw 'Pinned Python dependencies or vision models failed verification.' }
    & $Python -m pip check
    if ($LASTEXITCODE -ne 0) { throw 'The local Python environment has incompatible dependencies.' }
    if ($IsolatedSimulation) {
        & npm.cmd ci --prefix frontend
        if ($LASTEXITCODE -ne 0) { throw 'Frontend dependency installation failed.' }
        & npm.cmd run build --prefix frontend
        if ($LASTEXITCODE -ne 0) { throw 'Frontend build failed.' }
    }
    $migration = if ($IsolatedSimulation) { 34 } else { 31 }
    & tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin $PostgresBin -ThroughMigration $migration `
        -AdministratorLoginOnly -RoleAdministrationOnly -BiometricAuthorizationOnly -GateHistoryOnly `
        -ActivationPython $Python -LocalDemo -DemoSmoke:$Smoke -DemoVerify:$Verify -DemoAdministratorPort $AdministratorPort `
        -PilotApprovalFile $PilotApprovalFile
}
finally {
    Pop-Location
    foreach ($name in $settings) { [Environment]::SetEnvironmentVariable($name, $previous[$name], 'Process') }
}
