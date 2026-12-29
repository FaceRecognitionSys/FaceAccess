"""Verify boot and sensor markers using Espressif QEMU and disposable images."""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from time import monotonic


from qemu_cycle import PROFILES, emulated, inventory


def verify(build, target, pins, emulator, sensor_regression):
    description = json.loads((build / "project_description.json").read_text(encoding="utf-8"))
    if description["target"] != target:
        raise SystemExit(f"Unexpected image target in {target} build.")
    config = Path(description["config_file"]).read_text(encoding="utf-8").splitlines()
    size = next(line.split('"')[1] for line in config if line.startswith('CONFIG_ESPTOOLPY_FLASHSIZE="'))
    record = build / "cycle.json"
    if record.exists():
        record.unlink()
    flash = build/"cycle-flash.bin"
    subprocess.run([sys.executable, "-m", "esptool", f"--chip={target}", "merge_bin",
                    f"--output={flash}", f"--fill-flash-size={size}", "@flash_args"],
                   cwd=build, check=True, timeout=30)
    (build/"cycle-efuse.bin").write_bytes(emulator.default_efuse)
    with emulated(build, emulator.qemu_prog, regression=sensor_regression, verifying=True) as cycle:
        if sensor_regression:
            verify_cycles(cycle)
            record.write_text(json.dumps(inventory(build),sort_keys=True))
            print(f"{target}: {cycle.samples} cycle exchanges, bad frame inhibited",flush=True)


def verify_cycles(cycle):
    def check(ms, expected, *, close=1, opened=0, cmd=0, reset=0, link=1, release=0, clear=2):
        reply = cycle.sample([ms,ms,clear,1,opened,close,1,0,release,cmd,link,reset])
        if reply != expected:
            raise AssertionError((ms,reply,expected))
    check(0, [0,0,0,8,0],cmd=1)
    check(20,[1,0,0,0,0],reset=1)
    check(40,[3,1,0,1,0],cmd=1)
    check(60,[2,0,2,0,0],close=0,opened=1)
    check(80,[4,2,0,1,0],close=0,opened=1,cmd=2)
    check(100,[5,0,5,0,0],close=0,clear=1)
    check(120,[5,0,0,4,1],close=0,link=0,release=1,cmd=3)
    check(240,[6,0,0,0,0])
    cycle.process.stdin.write(b"0 0 2 1 0 1 1 0 0 9 1 0\n")
    cycle.process.stdin.flush()
    if cycle.line(monotonic()+1) != "FACEACCESS CYCLE INHIBITED":
        raise AssertionError("Malformed command accepted")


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
