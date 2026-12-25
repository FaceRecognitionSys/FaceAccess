# Portable gate controller

The C17 controller receives caller-supplied monotonic milliseconds, a timestamped sensor snapshot and one normalized command. It emits only a state, an in-memory movement intent, a separate independent release indication and bounded results. It has no clock, network, database, GPIO, driver, or physical output dependency.

- Startup is inhibited. A deliberate local reset needs one proved endpoint, fresh sensors, valid cutoff and proved clearance. A reset consumes that update without admitting movement. Faults stay latched until the same local checks pass. Clock regression, future or stale samples, invalid inputs, contradictory or disappearing endpoints, cutoff loss, and unexpected return to a departed endpoint inhibit motion.
- A sample age of 100 ms is accepted. Motion must reach a proved target strictly before 1,000 ms. STOP and the independent release request take precedence over completion. Closure stops when clearance becomes blocked or unknown. A fresh passage observation can initiate a local close from proved open with clear sensors even while disconnected. Remote movement stops on connection loss. Reconnection does not restart it.
- Compared with the Step 64 simulator, the portable core requires explicit startup reset and endpoint feedback. Time alone never proves a completed movement. The independent release indication never authorizes a powered movement. Actual force, timing and egress are later bench checks. The limits here are software test values.

## Step 84 verification

From a Visual Studio x64 Developer Command Prompt, compile in a temporary directory with `cl /nologo /std:c17 /W4 /WX` using the repository's `firmware` include path, `firmware/gate_controller.c` and `tests/firmware/gate_controller_test.c`, then run the resulting host executable. The suite passed on the installed Windows Visual Studio Build Tools. It exercised the exact timing boundaries, startup/reset, sensor and cutoff faults, normal passage, STOP priority, offline entry denial and independent release. Temporary build outputs were removed. No device, toolchain for physical flashing or actuator was used.
