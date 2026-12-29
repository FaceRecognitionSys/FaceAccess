#Requires -Version 7.0
# Run in a fresh -NoProfile child. Never calls a serial or flash command.
param(
    [Parameter(Mandatory)][string]$Sdk,
    [Parameter(Mandatory)][string]$ReleaseZip,
    [Parameter(Mandatory)][string]$Tools,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$ShortRiscvRoot,
    [switch]$SensorRegression
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if (-not $IsWindows -or $env:IDF_PATH -or $env:IDF_TARGET -or $env:PYTHONPATH -or $env:VIRTUAL_ENV) {
    throw 'Use a clean Windows shell without SDK or Python overrides.'
}
$Sdk = (Resolve-Path -LiteralPath $Sdk).Path
$Tools = (Resolve-Path -LiteralPath $Tools).Path
$repo = (Resolve-Path "$PSScriptRoot/../..").Path
$output = [IO.Path]::GetFullPath($OutputDirectory)
foreach ($location in @($output,$Tools,$Sdk,(Resolve-Path -LiteralPath $ReleaseZip).Path)) {
    if ($location -eq $repo -or $location.StartsWith("$repo\",[StringComparison]::OrdinalIgnoreCase)) {
        throw 'Use SDK and output paths outside the repository.'
    }
}
if (Test-Path -LiteralPath $output) { throw 'Require a fresh build directory.' }
function Confirm-PinnedFile([string]$File,[string]$Digest) {
    if (-not $Digest -or (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash -ne $Digest) {
        throw "Digest mismatch for $([IO.Path]::GetFileName($File))"
    }
}
Confirm-PinnedFile $ReleaseZip '78d691644a0033ccf36e4e4e5efd59466afe5a5a91af6435939d72654b2d6709'
$manifest = Join-Path $Sdk 'tools/tools.json'
Confirm-PinnedFile $manifest 'bc8c34b116e0769279aaba3f3fc5478f0e2bc70da5b40bf3f29509fbce18c4fe'
if ((git -C $Sdk rev-parse HEAD) -ne '90072eb93770b5edeea9fe97456a240fc71645fd' -or
    (git -C $Sdk status --porcelain --untracked-files=no --ignore-submodules=all)) {
    throw 'Unexpected SDK revision or modified tracked source.'
}
# ZIP extraction on Windows can change Git mode bits in submodules.
# Compare the actual file bytes against the pinned release before SDK execution.
$archive = [IO.Compression.ZipFile]::OpenRead($ReleaseZip)
try {
    foreach ($item in $archive.Entries) {
        $relative = $item.FullName.Substring('esp-idf-v5.5.7/'.Length)
        if (!$item.Name -or $relative -match '(^|/)\.git(/|$)') { continue }
        $stream = $item.Open()
        try { $expected = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)) }
        finally { $stream.Dispose() }
        $local = [IO.File]::OpenRead((Join-Path $Sdk $relative))
        try { $actual = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($local)) }
        finally { $local.Dispose() }
        if ($actual -ne $expected) { throw "SDK source mismatch at $relative" }
    }
} finally { $archive.Dispose() }
$env:IDF_PATH = $Sdk
$env:IDF_TOOLS_PATH = $Tools
$env:IDF_PYTHON_ENV_PATH = Join-Path $Tools 'python_env/idf5.5_py3.11_env'
$env:PYTHONNOUSERSITE = '1'
$env:IDF_CCACHE_ENABLE = '0'
$pythonBin = Join-Path $env:IDF_PYTHON_ENV_PATH 'Scripts'
$bins = @{}
foreach ($tool in (Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json).tools) {
    if ($tool.name -in 'esp-clang','esp-clang-libs','dfu-util') { continue }
    $version = $tool.versions | Where-Object status -eq 'recommended'
    $package = $version.win64 ?? $version.any
    $file = Join-Path "$Tools/dist" ($package.url.Split('/')[-1])
    Confirm-PinnedFile $file $package.sha256
    $directory = Join-Path "$Tools/tools/$($tool.name)" $version.name
    $bins[$tool.name] = (Resolve-Path -LiteralPath (Join-Path $directory ($tool.export_paths[0] -join '\'))).Path
    if ($tool.name -eq 'esp-rom-elfs') { $env:ESP_ROM_ELF_DIR = $directory }
}
if ($ShortRiscvRoot) {
    $shortBin = (Resolve-Path -LiteralPath "$ShortRiscvRoot/bin").Path
    foreach ($driver in 'riscv32-esp-elf-gcc.exe','riscv32-esp-elf-g++.exe') {
        Confirm-PinnedFile "$shortBin/$driver" (Get-FileHash (Join-Path $bins['riscv32-esp-elf'] $driver)).Hash
    }
    $bins['riscv32-esp-elf'] = $shortBin
}
Write-Host "Verified SDK, manifest and $($bins.Count) Windows packages"
$env:Path = (@($pythonBin) + @($bins.Values | Sort-Object) + @("$Sdk/tools",$env:Path)) -join ';'
$commands = @{
    python=$pythonBin
    cmake=$bins.cmake
    ninja=$bins.ninja
    'xtensa-esp-elf-gcc'=$bins['xtensa-esp-elf']
    'riscv32-esp-elf-gcc'=$bins['riscv32-esp-elf']
    'qemu-system-xtensa'=$bins['qemu-xtensa']
    'qemu-system-riscv32'=$bins['qemu-riscv32']
}
foreach ($name in $commands.Keys) {
    $exe = (Get-Command "$name.exe" -CommandType Application | Select-Object -First 1).Source
    if ($exe -ne (Join-Path $commands[$name] "$name.exe")) { throw "Unexpected origin for $name" }
    $versionText = (& $exe --version | Select-Object -First 1)
    Write-Host "$exe $versionText"
    $pattern = switch -Wildcard ($name) {
        'python' { '^Python 3\.11\.' }
        'cmake' { '3\.30\.2$' }
        'ninja' { '^1\.12\.1$' }
        '*gcc' { 'esp-14\.4\.0_20261030.*14\.4\.0' }
        'qemu*' { '9\.2\.2' }
    }
    if ($versionText -notmatch $pattern) { throw "Wrong version for $name" }
}
python "$Sdk/tools/idf_tools.py" check
python "$Sdk/tools/idf_tools.py" check-python-dependencies
python -m pip check
# Compare sources first. ESP-IDF embeds the Git description of its source
# checkout even when an unrelated documentation commit changes HEAD.
$reference = '7cfa71fd4ad3d6b2b4054960774f3c7c3e74aa67'
$inputs = @('firmware/esp32/main','firmware/esp32/CMakeLists.txt','firmware/esp32/sdkconfig.defaults',
            ':(glob)firmware/*.c',':(glob)firmware/*.h')
# Only two test-only hooks may differ from the pinned entry. Default builds
# still compile the unmodified reference and verify the original image hashes.
$entry = 'firmware/esp32/main/main.c'
$base = (git -C $repo show "${reference}:$entry") -join "`n"
$expected = $base.Replace('void gate_monitor_verify', "#include `"simulation/gate_console.h`"`nvoid gate_monitor_verify").Replace(
    '    puts("FACEACCESS SENSOR PASS");', "    puts(`"FACEACCESS SENSOR PASS`");`n    gate_console();")
if (((Get-Content -LiteralPath "$repo/$entry") -join "`n") -cne $expected) {
    throw 'Unexpected firmware entry changes.'
}
git -C $repo diff --exit-code $reference -- @inputs ":(exclude)$entry"
if ($LASTEXITCODE -or (git -C $repo ls-files --others --exclude-standard -- @inputs)) {
    throw 'Firmware inputs changed. Review source and update reproducibility baseline before use.'
}
$snapshot = "$output-src"
if (Test-Path -LiteralPath $snapshot) { throw 'Require a fresh source snapshot.' }
git clone --local --no-hardlinks --no-checkout --quiet $repo $snapshot
git -C $snapshot sparse-checkout set firmware tests/firmware
git -C $snapshot checkout --quiet --detach $reference
if ((git -C $snapshot rev-parse HEAD) -ne $reference) { throw 'Wrong source snapshot.' }
# Only the regression executable consumes the current injected tests.
# Never replace the released firmware sources or reference image hashes.
if ($SensorRegression) {
    Copy-Item -LiteralPath "$repo/$entry" -Destination "$snapshot/$entry"
    Copy-Item -LiteralPath "$repo/tests/firmware/gate_monitor_test.c" -Destination "$snapshot/tests/firmware/gate_monitor_test.c"
    Copy-Item -LiteralPath "$repo/firmware/simulation" -Destination "$snapshot/firmware/simulation" -Recurse
}
& "$PSScriptRoot/Build-SoftwareProfiles.ps1" -SourceDirectory "$snapshot/firmware/esp32" -OutputDirectory $output -SensorRegression:$SensorRegression
if (!$SensorRegression) {
    Confirm-PinnedFile "$output/esp32/faceaccess_controller.bin" '6e7fedc939d0b31bfaf1299428650cf2a90513ca93bdf4b6e51ccbfc1d14f0d1'
    Confirm-PinnedFile "$output/esp32c3/faceaccess_controller.bin" 'f6ac1fd90ae959f0cf91dc96cc08c4a918dcee8a949899e06285ecbedc44e886'
    Confirm-PinnedFile "$output/esp32/sdkconfig" '397121f005f52f1c53448c0d2164c5624e58d333ab498fe48199f062e72f1e09'
    Confirm-PinnedFile "$output/esp32c3/sdkconfig" '03c29fd5b5666b07a0ee31610e9a171fed7e441f409681e6fb684755c2fe41b5'
}
$options = @()
if ($SensorRegression) { $options += '--sensor-regression' }
python "$PSScriptRoot/Verify-SoftwareProfiles.py" $output @options
