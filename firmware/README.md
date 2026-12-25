# Portable gate controller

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
