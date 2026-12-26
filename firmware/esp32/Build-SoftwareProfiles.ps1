#Requires -Version 7.0
param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$SourceDirectory = $PSScriptRoot,
    [switch]$SensorRegression
)

$ErrorActionPreference = 'Stop'
if (-not $env:IDF_PATH) { throw 'Activate the pinned ESP-IDF v5.5.7 environment first.' }
$idf = Join-Path $env:IDF_PATH 'tools/idf.py'
$version = & python $idf --version
if ($LASTEXITCODE -ne 0 -or $version -notmatch '^ESP-IDF v5\.5\.7$') {
    throw 'The firmware profiles require ESP-IDF v5.5.7.'
}
& python (Join-Path $env:IDF_PATH 'tools/idf_tools.py') check-python-dependencies
if ($LASTEXITCODE -ne 0) { throw 'The ESP-IDF Python dependencies are incompatible.' }
$source = (Resolve-Path -LiteralPath $SourceDirectory).Path
$output = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $output) { throw 'Select a fresh output directory.' }
New-Item -ItemType Directory -Path $output | Out-Null

Write-Host $version
python --version
cmake --version | Select-Object -First 1
ninja --version
foreach ($target in @('esp32', 'esp32c3')) {
    $build = Join-Path $output $target
    $sdkconfig = Join-Path $build 'sdkconfig'
    $regression = if ($SensorRegression) { 'ON' } else { 'OFF' }
    & python $idf -C $source -B $build -D "IDF_TARGET=$target" -D "SDKCONFIG=$sdkconfig" -D "FACEACCESS_SENSOR_REGRESSION=$regression" build
    if ($LASTEXITCODE -ne 0) { throw "Build failed for $target." }
    if (-not (Select-String -LiteralPath $sdkconfig -Pattern ('^CONFIG_IDF_TARGET="{0}"$' -f $target) -Quiet) -or
        -not (Select-String -LiteralPath $sdkconfig -Pattern '^CONFIG_APP_REPRODUCIBLE_BUILD=y$' -Quiet)) {
        throw "Unexpected target or reproducibility configuration for $target."
    }
    $compilerRecords = Get-ChildItem -LiteralPath (Join-Path $build 'CMakeFiles') -Recurse -File -Filter 'CMakeCCompiler.cmake'
    $compiler = $compilerRecords | Select-String -Pattern '^set\(CMAKE_C_COMPILER "([^"]+)"\)$' |
        Select-Object -First 1
    if (-not $compiler) { throw "Missing compiler provenance for $target." }
    $compilerPath = $compiler.Matches[0].Groups[1].Value
    & $compilerPath --version | Select-Object -First 1
    if ($LASTEXITCODE -ne 0) { throw "Could not verify compiler for $target." }
    $image = Get-Item -LiteralPath (Join-Path $build 'faceaccess_controller.bin')
    [pscustomobject]@{
        Target = $target
        Bytes = $image.Length
        ImageSHA256 = (Get-FileHash -LiteralPath $image.FullName).Hash
        ConfigSHA256 = (Get-FileHash -LiteralPath $sdkconfig).Hash
    }
}
