# Portable gate controller

## Step 87 ESP-IDF build profiles

The software image uses ESP-IDF v5.5.7 and the tool and Python constraint versions selected by its installer. Use the exported IDF environment to run `pwsh -NoProfile -File firmware/esp32/Build-SoftwareProfiles.ps1 -OutputDirectory <fresh-directory>`. The command builds both targets and reports tool versions, image sizes and SHA-256 digests for images and effective configurations. Run it from two clean, distinct checkout paths to compare image hashes. Retain the exact exported environment and dependency inventory with the build evidence. [Pinned ESP-IDF release](https://github.com/espressif/esp-idf/releases/tag/v5.5.7)

The WROOM DevKitC profile retains the five Step 83 sensor signal reservations. The C3 DevKitM-1 reference profile reserves separate signals and retains the board's USB-to-UART interface. The C3 proof-test reservation shares an external JTAG function, so independent use of that JTAG interface would require a map revision. The compiled profiles reserve signal names only. The adapter reads a monotonic clock and holds its output in memory. Actual board variants, signal levels and pin measurements remain commissioning checks. [Board comparison](../docs/DECISIONS.md#step-87--esp32-firmware-platform)

The Windows host bench passed the existing controller matrix and startup inhibition checks for both profile definitions. Disposable compiler probes rejected an unsupported target and overlapping signal reservations. The build script's missing-SDK preflight rejected an unconfigured shell before creating an output directory.

The official v5.5.7 release archive is 284,700,372 bytes with SHA-256 `78d691644a0033ccf36e4e4e5efd59466afe5a5a91af6435939d72654b2d6709`. GitHub reports release commit `90072eb93770b5edeea9fe97456a240fc71645fd`. Initial full downloads, a tagged Git transfer and the first mirror attempts stalled. [Official release and digest](https://api.github.com/repos/espressif/esp-idf/releases/tags/v5.5.7)

The mirror supports byte-range resumption. Preserve the partial file, resume it with a client that checks range responses, and verify the full published SHA-256 before extracting. An alternative is the official ESP-IDF Installation Manager (EIM) on Windows with an intact offline bundle for the exact SDK version, when available. Verify the installer and bundle against Espressif's release metadata before use. The offline mode avoids partial SDK and tool transfers during installation. Record the installed ESP-IDF, compiler, CMake, Ninja and Python package versions from the exported environment. [Windows installer and offline downloads](https://dl.espressif.com/dl/eim/index.html?tab=offline), [offline installation documentation](https://docs.espressif.com/projects/idf-im-ui/en/latest/offline_installation.html)

Resuming the official mirror ZIP across timeout and DNS failures recovered the full 284,700,372-byte SDK. Its SHA-256 matched the published digest above. The Windows CMake, Ninja and ULP archives matched the release tool manifest. Their executables reported CMake 3.30.2, Ninja 1.12.1 and ULP assembler 2.38_20240113. Subsequent resumptions recovered both compiler archives. [Release tool manifest](https://github.com/espressif/esp-idf/blob/90072eb93770b5edeea9fe97456a240fc71645fd/tools/tools.json)

Windows ZIP extraction verified the SDK Git revision and matched its tool manifest to the upstream revision. Use a short local `IDF_TOOLS_PATH` and an explicit Windows Python 3.11 executable to run the release's `tools/idf_tools.py install '--targets=esp32,esp32c3'` and `tools/idf_tools.py install-python-env` from the extracted SDK. Export the isolated SDK environment and run `idf_tools.py check` and `idf_tools.py check-python-dependencies` before the build. Keep tool archives outside the checkout.

The resumed compiler downloads are now complete and matched the release manifest. Both GNU 14.4.0 toolchains reported Espressif build `esp-14.4.0_20261030` in the exported Windows environment. Espressif's Windows QEMU packages verified and reported 9.2.2 (`esp_develop_9.2.2_20260417`). Python 3.11.9 passed the SDK dependency check and `pip check`. Windows ZIP extraction caused Git file-mode and submodule worktree metadata differences in the verified SDK. With the archive hash and SDK revision checked, local SDK-only Git settings for file mode, symlinks and submodule worktree metadata restored the exact `ESP-IDF v5.5.7` version string. The FaceAccess checkout was outside those settings.

| Windows compiler archive | Bytes | SHA-256 |
| --- | ---: | --- |
| Xtensa | 197,533,142 | `48648c23193fd6c6789ca6ee3eac0ab525c5c27d91b09074e56a001a2c53f31e` |
| RISC-V | 225,006,670 | `58abef7272bc54e1572cb46d903c796b0bb8745972165f0284163cf8bb58ce9d` |

The original Windows RISC-V install path prevented GCC from opening its installed `bits/c++config.h` through the expanded multilib include path. A junction still resolved to the long path. The same direct C++ preprocessing check passed after copying the verified compiler tree to a shorter temporary path and confirming the compiler executable hash. Prepending that location for the build preserved the SDK's target and C++ flags.

Two preliminary WROOM images at `68091eb` were both 137,328 bytes. Their 65 differing bytes were confined to the embedded ELF digest and the trailing checksum and image digest. The ELF files included absolute checkout paths for the portable sources outside the ESP-IDF project directory. The firmware component now maps the repository root to `/FACEACCESS` at compile time. Use the same tool locations for both acceptance builds and set `$env:IDF_CCACHE_ENABLE = '0'` so a compiler cache cannot supply results from another checkout.

For software boot verification, install the release-pinned `qemu-xtensa` and `qemu-riscv32` tools through `idf_tools.py` and use the same exported environment.

```powershell
pwsh -NoProfile -File firmware/esp32/Build-SoftwareProfiles.ps1 -OutputDirectory <new-build-directory>
python firmware/esp32/Verify-SoftwareProfiles.py <new-build-directory>
```

The verifier starts QEMU with disposable flash and eFuse files, networking disabled and no physical serial connection. It requires the startup inhibition and exact board-map marker from each virtual target. It stops the emulator after the marker or timeout. Runtime proof uses injected data and leaves all electrical and hardware acceptance pending. [Espressif Windows QEMU support](https://docs.espressif.com/projects/esp-idf/en/v5.5.5/esp32c3/api-guides/tools/qemu.html)

Two clean, detached Windows checkouts of `7cfa71f` at distinct paths produced identical firmware, bootloader, partition table and effective configuration files for each target. The application ELFs contained no temporary checkout paths. Both release-profile QEMU boots reported startup in HOLD followed by fault/HOLD with missing feedback. Both reported the expected pins in open endpoint, closed endpoint, obstacle, cutoff and proof order.

| Target | App bytes | Application SHA-256 in both builds | Effective configuration SHA-256 in both builds | QEMU pins |
| --- | ---: | --- | --- | --- |
| ESP32-WROOM (`esp32`) | 137,328 | `6e7fedc939d0b31bfaf1299428650cf2a90513ca93bdf4b6e51ccbfc1d14f0d1` | `397121f005f52f1c53448c0d2164c5624e58d333ab498fe48199f062e72f1e09` | 32, 33, 25, 26, 27 |
| ESP32-C3 (`esp32c3`) | 140,256 | `f6ac1fd90ae959f0cf91dc96cc08c4a918dcee8a949899e06285ecbedc44e886` | `03c29fd5b5666b07a0ee31610e9a171fed7e441f409681e6fb684755c2fe41b5` | 0, 1, 3, 10, 4 |

Both configurations had `CONFIG_APP_REPRODUCIBLE_BUILD=y` and the expected `CONFIG_IDF_TARGET`. The verified SDK Python environment included esptool 4.14.0, esp-idf-kconfig 2.6.0 and idf-component-manager 2.5.3. These results cover the pinned Windows build environment and the two simulated target profiles. They leave physical board identity and electrical compatibility for commissioning.

The C17 controller receives caller-supplied monotonic milliseconds, a timestamped sensor snapshot and one normalized command. It emits only a state, an in-memory movement intent, a separate independent release indication and bounded results. It has no clock, network, database, GPIO, driver, or physical output dependency.

- Startup is inhibited. A deliberate local reset needs one proved endpoint, fresh sensors, valid cutoff and proved clearance. A reset consumes that update without admitting movement. Faults stay latched until the same local checks pass. Clock regression, future or stale samples, invalid inputs, contradictory or disappearing endpoints, cutoff loss, and unexpected return to a departed endpoint inhibit motion.
- A sample age of 100 ms is accepted. Motion must reach a proved target strictly before 1,000 ms. STOP and the independent release request take precedence over completion. Closure stops when clearance becomes blocked or unknown. A fresh passage observation can initiate a local close from proved open with clear sensors even while disconnected. Remote movement stops on connection loss. Reconnection does not restart it.
- Compared with the Step 64 simulator, the portable core requires explicit startup reset and endpoint feedback. Time alone never proves a completed movement. The independent release indication never authorizes a powered movement. Actual force, timing and egress are later bench checks. The limits here are software test values.

## Step 84 verification

From a Visual Studio x64 Developer Command Prompt, compile in a temporary directory with `cl /nologo /std:c17 /W4 /WX` using the repository's `firmware` include path, `firmware/gate_controller.c` and `tests/firmware/gate_controller_test.c`, then run the resulting host executable. The suite passed on the installed Windows Visual Studio Build Tools. It exercised the exact timing boundaries, startup/reset, sensor and cutoff faults, normal passage, STOP priority, offline entry denial and independent release. Temporary build outputs were removed. No device, toolchain for physical flashing or actuator was used.

## Step 85 software controller profile

The disposable integration harness starts a native host process with the Step 84 controller. The host receives synthetic sensor samples and accepts a network command only with a fresh, matching start receipt. The transport process uses a disposable client certificate over TLS 1.3 and receives no PostgreSQL connection settings. In-memory intents never reach a driver.

The opt-in loopback device listener adds typed `POST /device/simulation/start` and `POST /device/simulation/finish` operations. The device identity comes from the verified transport. The database verifies the enrolled controller, tenant, point, live authorization and command deadline. The serial worker reuses one scoped database connection. It holds the existing tenant advisory lock across acknowledgement and start, in separate transactions with fresh tenant contexts, then releases the lock before returning. It discards the connection on errors and releases an intent receipt only after a new acknowledgement and a committed start. The ephemeral worker login combines the existing simulator service roles, with no table grants, owner membership or schema changes.

The start receipt contains the operation, its correlation ID and a deadline on the shared host monotonic clock. The adapter projects the database time budget conservatively from before the start query, and the host checks the deadline again before sending a command to the core. This clock contract is for loopback testing on the same host. An uncertain start is never retried as a grant. An exact, previously committed outcome may be reconciled through the existing bounded outcome contract. Lifetimes, expiry and terminal states follow Steps 62–64. All resulting gate history is marked `SIMULATED`. The standard device listener and decision-only password flow keep their approved behavior.

## Step 86 software bench

Run from a FaceAccess checkout on Windows with PowerShell 7 and Visual Studio x64 Build Tools with the C++ workload. The base command builds the native fault matrix and removes its temporary output on exit. Use `-Integration` to also run the authenticated software controller with disposable PostgreSQL 17.12, available project extensions and the pinned activation Python environment. The defaults match the [Windows vision setup](../tests/vision/README.md). `-BuildToolsRoot`, `-PostgresBin` and `-Python` override local tool paths.

```powershell
pwsh -NoProfile -File ./Test-FaceAccessBench.ps1
pwsh -NoProfile -File ./Test-FaceAccessBench.ps1 -Integration
```

The console identifies the revision, worktree state and selected profile. The tests cover startup inhibition, position, sensor and cutoff faults, timing, STOP and local release in both connected and disconnected cases. The integrated profile adds TLS controller binding, a worker outage, replay rejection and recovery. Temporary database and build directories are removed on exit. See the [commissioning checklist](../docs/MiniatureGateCommissioning.md) for measurements and approvals still required for hardware.

## Step 88 sensor monitoring

The software adapter accepts an injected timestamped feedback snapshot. It maps a proved beam to clear or blocked, and maps unknown inputs, missing power, failed proof, contradictory endpoints and cutoff loss to an invalid snapshot. Missing, future, regressing and stale timestamps fail closed. A sample exactly 100 ms old is within the existing core limit. A sampling gap beyond that limit faults the controller. A distinct valid clear reading starts a 20 ms settling interval. Obstruction and sensor faults bypass that filter. A fault stays latched until fresh proved clearance and one endpoint are present and the operator makes a new local reset press. A held reset cannot clear a fault later. STOP and independent release remain available even if all feedback is missing.

`pwsh -NoProfile -File ./Test-FaceAccessBench.ps1` previously passed the sensor matrix, portable controller regression and both native target-profile checks with strict MSVC warnings. The software-only ESP-IDF startup calls the same monitor with no sample. The settling interval is a software test setting.

For the separate target regression images, add `-SensorRegression` to `Build-SoftwareProfiles.ps1` and pass `--sensor-regression` to `Verify-SoftwareProfiles.py`. Both firmware profiles link the existing deterministic sensor matrix in this mode. The verifier requires the boot and sensor markers. Tests use injected feedback and leave physical sensor timing, cutoff and egress performance for commissioning.

At `7cfa71f`, both regression builds succeeded with assertions enabled. Espressif QEMU reported `FACEACCESS BOOT PASS` and `FACEACCESS SENSOR PASS` for each image. The injected cases covered valid, stale, future and regressing timestamps, exact sample-age boundaries, missing and contradictory endpoint feedback, obstruction and unsettled clearance, cutoff or sensor power loss, STOP priority, independent release indication during an outage and deliberate reset after fresh proof. The existing native evidence was reused. The regression images were 140,640 bytes (WROOM) and 144,224 bytes (C3). Physical sensor, cutoff and emergency release measurements remain commissioning prerequisites.

## Step 89 private controller diagnostics

The isolated composition binds one diagnostics reporter to a transport-verified controller. The communications pump probes the existing mutual TLS device identity endpoint and checks the exact enrolled tenant, controller, point and device type before attempting a report. The health snapshot contains only bounded link status and queue depth. The sensor path only offers events to an in-memory buffer. The communications workload owns network and database work.

The buffer holds up to eight pending observations and remembers up to sixteen recent IDs within their five-second lifetime. Future and expired observations are discarded. Connection failures use a 250 ms backoff that grows to one second, and a report gets at most three delivery attempts. An uncertain report keeps its event ID. The private worker rejects stale observations on the shared host clock and invokes the existing database routine for simulated passage, obstacle and emergency release observations. Tenant and controller verification and event deduplication remain in that routine. Controller health stays local and exposes no authentication material. Diagnostics do not enter the command authorization path. The standard device routes do not change.

### Step 134 — Select hardware components

Compared the five logical inputs/proof reservations in the sheet to board_profile.h with PowerShell and verified uniqueness for both maps (32/33/25/26/27 and 0/1/3/10/4). Recomputed historical range in cents, $36.79–46.79 before delivery. WROOM 23/22 remain proposals. No new quotes or measured currents. Component revisions, interface protection, clearance and all physical limits require separate review.

## Step 135 fresh Windows shell

Use PowerShell 7.4 or later with Git for Windows and the official full release ZIP. Use a private short local root outside Git, for example `$HOME\fa`. Install the pinned SDK and Python environment directly at their final paths using the Step 87 instructions above. Avoid moving virtual environments. Retain the release ZIP, the downloaded tool archives and the SDK constraints file. Install the manifest versions of qemu-xtensa, qemu-riscv32 and ccache in the same tools root. The build disables ccache. Extract the manifest-verified RISC-V compiler ZIP at a short path with its original directory structure if Windows cannot open the expanded C++ multilib headers. Use a real directory, not a junction.

From the repository root in a shell without Python or SDK overrides, use the following layout or substitute equivalent absolute paths.

```powershell
$base = Join-Path $HOME 'fa'
$build = Join-Path $env:TEMP ('fa-' + [guid]::NewGuid().ToString('N').Substring(0,8))
pwsh -NoProfile -File firmware/esp32/Test-PinnedBuild.ps1 `
    -Sdk "$base/esp-idf-v5.5.7" -ReleaseZip "$base/esp-idf-v5.5.7.zip" `
    -Tools "$base/tools557" -ShortRiscvRoot "$base/riscv32-esp-elf" -OutputDirectory $build
```

The child constructs its own PATH from recommended manifest directories. It checks SDK commit, ZIP and source bytes including submodules, manifest SHA-256 `bc8c34b116e0769279aaba3f3fc5478f0e2bc70da5b40bf3f29509fbce18c4fe`, package hashes, Python dependencies and resolved compiler, CMake, Ninja and emulator versions. Use a trusted local installation. An archive check alone cannot attest the entire host. The optional short compiler path must come from the same verified release. Keep the tool locations stable across comparisons.

The wrapper rejects drift in firmware inputs before taking a separate sparse local clone at the exact Step 87 firmware revision. This fixes the embedded Git description without editing the user's checkout. It leaves the output directory and sibling `-src` snapshot outside Git. Preserve only redacted results. Default verification requires both reference image and configuration hashes above before running network-disabled QEMU. Use a new output path and add `-SensorRegression` to exercise the separate injected fault matrix if firmware inputs or dependencies change after baseline review. No USB, physical serial or programmer access is needed.

### Step 135 — ESP32 development environment

Windows PowerShell 7 child with -NoProfile, Test-PinnedBuild.ps1 and -ShortRiscvRoot passed in 305.4 s. Rejected incomplete ZIP. Verified SDK 5.5.7 at 90072eb9, release source bytes including submodules despite Git status differences, manifest, 13 packages, driver archive matches, Python 3.11.9, IDF checks and pip check. CMake 3.30.2, Ninja 1.12.1, Xtensa and RISC-V GCC esp-14.4.0_20261030, QEMU 9.2.2 esp_develop_9.2.2_20260417. Initial working tree build embedded c4ff718-dirty and changed WROOM hash. Long RISC-V path failed on bits/c++config.h. Clean 7cfa71f snapshot and verified short RISC-V directory restored both reference images and sdkconfig hashes. esp32 137328 bytes, 32/33/25/26/27. esp32c3 140256 bytes, 0/1/3/10/4. Both network-disabled QEMU boot markers passed inhibited startup and missing-sensor hold. Reused Steps 84–88 native and injected sensor evidence because compiler releases and controller inputs matched. No physical or serial tests.

### Step 136 — ESP32 firmware

Use the Step 135 command with -SensorRegression and fresh output. Only that profile overlays the current monitor test and simulation headers on verified 7cfa71f controller inputs. Default image pins remain unchanged. The 20 ms schedule checks 99/100/101 ms heartbeat age, stalls and late returns, regressing time, startup and reset in both directions, offline release, disconnect, exact 999/1000 ms travel and STOP. QEMU hardware watchdog remains disabled.

Test-FaceAccessBench.ps1 passed native MSVC x64 C17 /W4 /WX (12.7 s). Test-PinnedBuild.ps1 -SensorRegression with the verified short RISC-V root passed in 517.2 s on Windows, IDF 5.5.7, Python 3.11.9, Espressif GCC 14.4.0 esp-14.4.0_20261030 and network-disabled QEMU 9.2.2. Both targets reported BOOT PASS and SENSOR PASS with the prior maps. esp32 144464 bytes SHA-256 `283ed8c39132a6c72c51c7adc93f3c20c15317d1bd9e8bf751648c7c98304211`, esp32c3 148656 bytes `a7cb97c7b3fa591e45a3924c6a58336c3b6ca1d2bad2aba1b5428f3eb76a9906`. Snapshot test and supervisor files matched the checkout.

### Step 139 — Gate actuator integration

`simulation/gate_actuator.h` records one requested and applied direction, endpoint and cutoff readings, inhibition and independent release per tick. The native fixture advances a four-position-interval fake load only on a valid drive intent. A malformed request latches inhibition until simulation reinitialization. Ordinary controller stops require position proof and deliberate reset before another remote command. Step 134 component qualification and all electrical, mechanical and guarded bench checks remain pending.

`pwsh -NoProfile -File ./Test-FaceAccessBench.ps1` passed in 10.27 s on Windows MSVC x64 C17 /W4 /WX. Both host profiles, controller, monitor and supervisor passed. The load reconciled starts and results for both directions, 999 ms success, 1,000 ms arrival and jam failures, and nine interruptions including bounce, contradictory endpoints, unproved cutoff, obstruction, STOP, power loss, link loss, independent release and reset. Invalid intent, conflicting direction and missing start were inhibited. Temporary build removed.

### Step 140 — Obstacle detection

Run the load fixture without a network process. The controller stops before any diagnostic delivery can occur. Use the separate authenticated observation check for event-ID deduplication. Injected power, beam proof and position cannot establish real sensor coverage, distance, force or independent release performance.

`pwsh -NoProfile -File ./Test-FaceAccessBench.ps1` passed in 10.17 s on Windows MSVC x64 C17 /W4 /WX. Nine hazards × before/during closure × connected/disconnected with passage gave 36 cases. Eight sample age/gap boundary checks isolated 100/101 ms from heartbeat timeout. Clear at 19 ms and a repeated timestamp at 20 ms stayed inhibited until a distinct 20 ms reading. Unpowered and unproved inputs, STOP, release, renewed proof, one endpoint and a new reset edge were checked. Temporary outputs removed.

### Steps 136–140 — Final affected regression

The approved scope ends with software simulation. Device credentials and real clocks, independent watchdog and release, transport across hosts, electrical cutoff, travel and obstruction performance still require separate qualification. No equipment purchased or connected, physical boards flashed, actuators enabled or production changes made.

Clean `3cacff2` on Windows, `pwsh -NoProfile -File ./Test-FaceAccessBench.ps1 -Integration` passed in 65.56 s. MSVC x64 C17 controller, two host profiles, monitor, supervisor and fake load passed alongside loopback mutual TLS 1.3, disposable PostgreSQL 17.12 through migration 0028, synthetic password and face decisions, manual control, one-use starts, outcomes, outage recovery and deduplicated observations. Cluster, credentials and native outputs removed. Git comparisons confirmed unchanged target inputs since 136 and unchanged TLS helper and enrollment test since 137. Reused those focused results. No repeated emulator or standalone enrollment run. Diff and sensitive pattern checks passed.

### Step 141 — Safe gate closing

The host load fixture correlates each start with one terminal result. Offline local closure remains independent of remote authorization. No controller or emulator input changed.

Windows MSVC x64 C17 /W4 /WX, `pwsh -NoProfile -File ./Test-FaceAccessBench.ps1` passed in 10.75 s. Held passage across reset, blocked edge then clear and repeated high produced no start. STOP, release, reset, obstruction and cutoff at three stages gave 15 inhibited updates without false completion. Endpoint at 1,000 ms failed and recovery required renewed clearance and deliberate reset. Prior native checks passed.

### Step 142 — Emergency exit and override

Remote direction requests cannot override local release or a latched fault. The local fixture has no API, database or diagnostic dependency. Power loss is modeled by discarding volatile state without recording completion. Remote STOP delivery is never assumed during an outage.

`pwsh -NoProfile -File ./Test-FaceAccessBench.ps1` passed in 10.51 s on Windows MSVC x64 C17 /W4 /WX. 336 combinations of state, link, feedback, reset, progress and STOP/release inputs plus seven inhibited reboots. Stalled cases use the independent observer without sampling. Each interruption matched its start, preserved release while asserted and prevented automatic restart. Reused Steps 63, 99, 131 and 138 for authenticated manual authority, protected STOP history and diagnostic isolation.

### Step 144 — Physical prototype

[Assembly register](../docs/GateAssemblyPlan.md) is a logical schedule only. Both profiles leave J7/J8 on hold. Require qualified revisions, rated protection, segregated returns, reviewed drawings and independent staged approvals.

Windows Python 3.11 `python -B tests/firmware/check_assembly.py` passed two offline checks. Matched both board reservations, unique assignments, held outputs, returns, observation points and all seven line items. Historical $36.79–46.79 range remains provisional against $50 delivered ceiling. No procurement decision.

### Step 145 — Hardware safety testing

Only the synthetic review path was exercised. Passing mock data has no release authority. Actual configuration, instrumentation, calibration, uncertainty, signature verification, independent disposition and staged approvals remain mandatory. Simulation deadlines cannot qualify hardware.

Windows Python 3.11 `python -B tests/firmware/check_safety_review.py` passed three offline tests. Verified the empty held index, one complete synthetic dossier of 38 examples and 646 adverse variants covering missing, duplicate, failed, unsigned, uncalibrated, mismatched, unresolved and out-of-bound evidence. All adverse variants returned HOLD.

### Steps 141–145 — Final affected regression

No physical qualification, installation, procurement, flashing, powered tests, real biometric operations or deployment. The offline dossier is a review aid only.

Clean `b16764d` on Windows. `python -B -m unittest discover -s tests/firmware -p "check_*.py" -v` passed all five offline tests. `pwsh -NoProfile -File ./Test-FaceAccessBench.ps1 -Integration` passed in 82.45 s with MSVC x64 C17, loopback TLS 1.3, disposable PostgreSQL 17.12 through 0028, native safety traces, simulated movements, receipt reconciliation, synthetic password and face workflows and diagnostic isolation. Temporary credentials, database and builds removed. Verified unchanged target inputs against `3ccfdcd`, retaining Step 136 emulator evidence. Corrected three relative paths in the decision register and verified 19 added local links.

### Step 157 reliability protocol and physical holds

Run the native `Test-FaceAccessBench.ps1` and the Step 135 pinned wrapper with `-SensorRegression` and fresh output. The injected monitor test initializes once per run, then executes 6,000 ordered samples with no reset between cycles. Each cycle checks remote opening, departure, arrival, the passage edge, closing travel and the closed endpoint. Odd-numbered loop indices take the link offline for local closure. The rolling 32-bit FNV-style checksum mixes explicit state, intent, command and motion fields at each sample. It is a trace comparison aid only. Assertions check each field independently. The supervisor and one sample are fixed-size, with no allocated queue, heap trace or accumulating history. Simulated time is 120,020 ms per run including startup.

Each of link loss, volatile reset, stale feedback, blocked beam, cutoff loss and stalled task is injected into both remote directions after zero, four and eight travel samples. One additional travel sample would normally lead to endpoint confirmation in the last case. A blocked closing path must stop. Opening follows the existing direction rule and then receives STOP. Verify offline release with STOP, no false completion, no restart on fresh samples or reset, then one new command and endpoint. Retain Steps 136 and 140–143 for contradictory inputs, exact limits, priority and offline passage. The dedicated emulator profile requires matching native trace digests and the 36-fault marker as well as boot and sensor success.

| Remaining [FA-145](../docs/GateSafetyMatrix.md) evidence | Physical disposition |
|---|---|
| A1–A3, B1–B2 | Hold for qualified parts and [FA-144](../docs/GateAssemblyPlan.md) stage review, calibrated boot, reset, rail and independent watchdog observations. |
| C1–C2, D1–D2 | Hold for real controller identity, outage, drift, interruption and receipt correlation under separately authorized transport. |
| E1–E3, F1–F4 | Hold for preapproved load, repetition count, duty cycle, temperature, current, travel, endpoint, stopping and independent cutoff measurements on a guarded fixture. |
| G1–G2, H1 | Hold for local STOP, independent exit, worst-case uncertainty, signed independent witnesses and retest closure. Missing or failed evidence prevents release. |

No simulator schedule, digest or iteration count qualifies a physical limit.

### Step 157 — Hardware reliability testing

The injected profile requires explicit trace evidence from both targets. Half the cycles close offline. Preserve direction-specific obstacle handling, STOP and release priority, settled feedback and deliberate recovery. Emulator watchdog hardware remains disabled. No physical reliability or timing qualification.

Windows native Test-FaceAccessBench.ps1, MSVC x64 C17 /W4 /WX, passed in 15.36 s after the initial test requested reset before renewed clear proof following stall. Corrected the trace to sample through recovery. No controller change. Test-PinnedBuild.ps1 -SensorRegression passed in 558.38 s on Windows with ESP-IDF 5.5.7, Python 3.11.9, CMake 3.30.2, Ninja 1.12.1, Xtensa and RISC-V esp-14.4.0_20261030, network-disabled QEMU 9.2.2 esp_develop_9.2.2_20260417. Each of native, esp32 and esp32c3 completed two 1,000-cycle runs (both digests 793197d5), 36 fault traces and 36 fresh controls with zero failed cycles, zero queued entries and supervisor size 104/96/96 bytes respectively. Both BOOT and SENSOR markers passed.

Injected esp32 image 147,952 bytes SHA-256 `74c1c3744f779a37f15251c2128909a152c5c38c17f099eb02bedc219e1506eb`. Injected esp32c3 image 152,544 bytes SHA-256 `90abe0b2b1aa1e8c55d3bad474f7c3ddd6a3d81c75bc0afd5405f380f96bd62c`. Source snapshot test matched the working file.

### 2026-12-29 — Package C · 136 · Firmware control cycle

Windows x64, `Test-FaceAccessBench.ps1` and Step 135 `Test-PinnedBuild.ps1 -SensorRegression`, ESP-IDF v5.5.7 at `90072eb9`, Python 3.11.9, GCC 14.4.0 esp-14.4.0_20261030, Espressif QEMU 9.2.2. Native MSVC x64 C17 passed. Both ESP32 WROOM and ESP32-C3 replayed two 1,000-cycle passes with digest `793197d5` and 36 faults. Each image answered eight samples covering inhibited startup, qualified reset, travel, endpoint, obstacle, offline STOP with release and stalled cycle. Invalid command framing retired the stream. Only the regression overlay changes `app_main` to enter `gate_console()` after the sensor checks. The existing gate_host stream carries two simulated millisecond timestamps, clearance, validity, open and closed feedback, cutoff, passage, egress, command, link and reset. The reply contains state, intent, motion and command results and release request. The monitor treats invalid feedback as unproved. Clock time advances only on supplied samples. No motion hardware, board watchdog, network interface, credentials or safety timing qualification. Keep the generated images and local integrity record outside Git. They are test outputs, not trusted release artifacts.

Regression application images (SHA-256)

```
esp32 149088 bytes BAA300EFB2F3EC7284C60EA0AC03CC3E5A3D69D7E93A76C2F554B24C9954E983
esp32c3 153840 bytes D68723434D0BDB9724431ECF9FCAD71F92D9E615F8CB2EF45276D1C44C54C08C
```

### 2026-12-29 — Package C · 137 · Controller authentication

The focused authentication profile on Windows with disposable PostgreSQL 17.12 through 0028 and both Step 136 QEMU images passed. Enrolled identity and fresh reconnect matched tenant, controller, type and point. Expired leaf, substituted fingerprint, foreign tenant and wrong point could not start the pending OPEN. Retirement cancelled it and denied identity on the retained socket and reconnect. Zero gate events. The core remained inhibited. Corrected the wrapper to use the harness process exit code because the final pg_ctl probe returns 3 on successful shutdown. From the repository root after the Step 136 build, run `pwsh -NoProfile -File firmware/esp32/Test-ControllerIntegration.ps1 -Tools "$base/tools557" -OutputDirectory $build` with the actual verified tool and output directories. Local hashes check accidental image changes only. Keep the SDK, tools and outputs in a trusted local directory. The software boundary reuses the Step 137 device enrollment evidence. Board TLS, trusted device time, physical provisioning and protected key custody are pending.

### 2026-12-29 — Package C · 138 · Command and feedback integration

Step 138 passed on ESP32 WROOM and ESP32-C3 with the Step 136 builds and separate disposable PostgreSQL 17.12 runs. Each verified automatic password and synthetic face OPEN, manual OPEN/CLOSE/STOP, blocked closure, interrupted travel both ways, restart, reconnect, expiry, substitution, duplicate rejection, rollback, lost replies and fresh recovery. Per run 16 start and 15 outcome receipts matched the expected SIMULATED history. The final revoked peer could not finish its outstanding start. Reused the bounded diagnostics checks with no extra decisions or commands. Add `-Step 138` to the Step 137 command. Each new virtual boot begins with a fresh clock and an inhibited sample. Clear proof precedes deliberate reset by 20 simulated ms. The host receives the harness-supplied command ID and calls the existing `/device/simulation/start` over mTLS. Only the twelve decimal sample fields cross the local QEMU stdin boundary. Five decimal results return via stdout. The host maps the returned motion and command codes to the original IDs for `/device/simulation/finish`. A lost or rejected dispatch can only contribute a host fault. No HTTP, TLS, acknowledgement IDs, certificate material or host deadlines cross this boundary. No automatic network dispatch, board transport, physical movement or watchdog timing is demonstrated.

### 2026-12-29 — Package C · Final affected regression

Final serial regression at `0adef3e` passed 4/4 from 09:04:04 to 09:10:17 Beirut (6 min 13 s). Reverified both existing images with `Verify-SoftwareProfiles.py --sensor-regression` (7 s), both `Test-ControllerIntegration.ps1` authentication runs (115 s), both `-Step 138` runs (154 s) and `Test-FaceAccessBench.ps1 -Integration` (96 s). All five disposable PostgreSQL runs reported credential and cluster cleanup. No QEMU process remained. Reviewed package scope, whitespace and sensitive file exclusions. Reused the verified Step 136 binaries for regression. This validates a host-authenticated software controller with a private QEMU simulation link. Physical authentication, networking, actuator and sensor tests, safety qualification and external assurance remain pending. All seven production release switches and ordinary lifecycle writes remain disabled. No hardware connection, procurement, deployment or physical dispatch.

### 2026-12-29 — Package D · 139 · Gate movement

Step 139 passed on ESP32 and ESP32-C3. Each traversed four positions in both directions, completed only after endpoint feedback and halted halfway on cutoff loss without restart. Three ordered SIMULATED events per target matched the ack, start, result, command status and event correlations in disposable PostgreSQL 17.12. Use `pwsh -NoProfile -File Test-FaceAccessBench.ps1 -LoadStep 139 -Tools $tools -OutputDirectory $build` with absolute paths to the trusted Step 136 tool root and verified regression build. Reused Windows x64, MSVC C17 /W4 /WX, ESP-IDF 5.5.7, Xtensa and RISC-V GCC 14.4.0 esp-14.4.0_20261030 and Espressif QEMU 9.2.2 from Package C. The temporary test DLL exposes the native load only. QEMU owns the simulated controller cycle. TLS, command IDs and receipt checks stay on the host. No physical drivers or motion. Timing limits remain simulation parameters.

### 2026-12-29 — Package D · 140 · Obstacle detection

`Test-FaceAccessBench.ps1 -LoadStep 140` passed five hazards per target. Blocked beam stopped movement. Unknown beam, absent validity proof, contradictory endpoints and a 101 ms old observation latched faults. All ten traces held position on the same sample and through clear samples, repeated passage and restored link. Use Step 139 tool and output arguments. Direct private QEMU samples only. The backend and its credentials are absent. The stale sample is also out of order. Reuse Step 140 native threshold evidence. The test repositions the inhibited synthetic load between trials and requires a clear endpoint and reset. No physical stopping-distance claim.

### 2026-12-29 — Package D · 141 · Safe closing

`-LoadStep 141` passed on both targets. The second CLOSE remained ACKNOWLEDGED with no start or event after reconnect. The first stopped on simultaneous obstruction and link loss. Confirmed exact receipt order, replay denial, a lost finish reply reconciled by the original IDs, no restart after clearance or mid-travel reset and successful closure only on fresh authority after explicit recovery. The test interrupts the worker response at the database routine boundary. It checks the actual host TLS exchange and both protected transactions. The rig is deliberately returned to its open endpoint before reset. No automatic homing or physical safety credit.

### 2026-12-29 — Package D · 142 · Emergency exit

`-LoadStep 142` passed boot release and four offline midpoint cases per target. STOP alone, release alone and both together took priority over obstruction. With invalid proof the controller latched a fault while preserving STOP and release. All eight subsequent OPEN/CLOSE intents per target were denied with no change in load position. The offline test injects the existing command enum and release bit directly at the simulated input boundary. No TLS receipt bypass was added. A release flag cannot demonstrate independent physical egress. The native seven-state matrix remains separate evidence.

### 2026-12-29 — Package D · 143 · Connection and power failure

`-LoadStep 143` passed on ESP32 and ESP32-C3. Mid-OPEN disconnection stopped travel. Mid-CLOSE simulated power and proof loss faulted. Verified inhibited reboot, stale command and receipt rejection, premature and held reset denial, fresh clearance and deliberate reset before a new CLOSE. Zero unintended restarts and three correlated simulated outcomes per target. This combines power loss with invalid beam proof using the existing validity field. Orderly process replacement follows the simulated fault. No physical brownout, electrical or safety qualification.

### 2026-12-29 — Package D · Final affected regression

Serial regression at `2d351fd` passed 09:34:04–09:39:27 Beirut (5 min 23 s). `Test-FaceAccessBench.ps1 -LoadStep` 139–143 ran on ESP32 and ESP32-C3 (93, 11, 94, 11 and 95 seconds respectively across both targets). All 10 target runs passed with zero unintended restarts. The three authenticated profiles reconciled eight ordered SIMULATED events per target (3 + 2 + 3) and one additional acknowledged CLOSE with no start per target. All six disposable PostgreSQL runs reported cluster and credential cleanup. Native `Test-FaceAccessBench.ps1` passed (15 s) including 36 hazards and 336 STOP/release combinations. No QEMU process remained. Offline `release_holds.check_holds()` passed. All seven production release switches and ordinary lifecycle writes remain disabled. TLS, authentication, SQL and receipt correlation run on the host. Only 12 numeric sample fields and five result fields cross the QEMU boundary. Both images remain output inhibited. Board communication, power interruption, physical movement, sensor timing and independent egress still require physical acceptance.
