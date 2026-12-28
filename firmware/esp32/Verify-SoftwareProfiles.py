"""Verify boot and sensor markers using Espressif QEMU and disposable images."""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from time import monotonic, sleep


PROFILES = {"esp32": "32,33,25,26,27", "esp32c3": "0,1,3,10,4"}


def verify(build, target, pins, emulator, sensor_regression):
    description = json.loads((build / "project_description.json").read_text(encoding="utf-8"))
    if description["target"] != target:
        raise SystemExit(f"Unexpected image target in {target} build.")
    config = Path(description["config_file"]).read_text(encoding="utf-8").splitlines()
    size = next(line.split('"')[1] for line in config if line.startswith('CONFIG_ESPTOOLPY_FLASHSIZE="'))
    markers = [f"FACEACCESS BOOT PASS {target} pins {pins}"]
    if sensor_regression:
        markers.append("FACEACCESS SENSOR PASS")

    with tempfile.TemporaryDirectory(prefix="faceaccess-emu-") as directory:
        working = Path(directory)
        flash, efuse, log = (working / name for name in ("flash.bin", "efuse.bin", "serial.log"))
        subprocess.run([sys.executable, "-m", "esptool", f"--chip={target}", "merge_bin",
                        f"--output={flash}", f"--fill-flash-size={size}", "@flash_args"],
                       cwd=build, check=True, timeout=30)
        efuse.write_bytes(emulator.default_efuse)
        args = [emulator.qemu_prog, *emulator.qemu_args.split(),
                "-drive", f"file={flash},if=mtd,format=raw",
                "-drive", f"file={efuse},if=none,format=raw,id=efuse",
                "-global", f"driver=nvram.{target}.efuse,property=drive,value=efuse",
                "-global", f"driver=timer.{target}.timg,property=wdt_disable,value=true",
                "-nic", "none", "-nographic", "-monitor", "none", "-serial", "stdio"]
        passed = False
        with log.open("wb") as output, subprocess.Popen(args, cwd=working, stdin=subprocess.DEVNULL,
                                                         stdout=output, stderr=subprocess.STDOUT) as process:
            try:
                deadline = monotonic() + 30
                while monotonic() < deadline:
                    with log.open("rb") as recording:
                        lines = recording.read(131072).decode(errors="replace").splitlines()
                    if all(marker in lines for marker in markers):
                        if sensor_regression:
                            # Verify the injected run itself, not just successful boot.
                            expected = "157 passed: 2x1000 cycles digest 793197d5 793197d5, 36 faults, supervisor "
                            evidence = [line for line in lines if line.startswith(expected)
                                        and line.endswith(" bytes, queue 0")]
                            if len(evidence) != 1:
                                raise SystemExit(f"Missing or inconsistent {target} reliability evidence.")
                            print(f"{target}: {evidence[0]}")
                        passed = True
                        break
                    if process.poll() is not None:
                        break
                    sleep(0.1)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)
        if not passed:
            with log.open(encoding="utf-8", errors="replace") as recording:
                print("\n".join(recording.read(131072).splitlines()[-20:]), file=sys.stderr)
            raise SystemExit(f"Missing expected {target} software verification markers.")
    for marker in markers:
        print(f"{target}: {marker}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output_directory", type=Path, help="Output from Build-SoftwareProfiles.ps1")
    parser.add_argument("--sensor-regression", action="store_true")
    args = parser.parse_args()
    idf_path = os.environ.get("IDF_PATH")
    if not idf_path:
        parser.error("Activate the pinned ESP-IDF v5.5.7 environment first.")
    sys.path.insert(0, str(Path(idf_path) / "tools"))
    from idf_py_actions.qemu_ext import QEMU_TARGETS

    for target, pins in PROFILES.items():
        verify(args.output_directory.resolve() / target, target, pins,
               QEMU_TARGETS[target], args.sensor_regression)


if __name__ == "__main__":
    main()
