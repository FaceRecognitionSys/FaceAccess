"""Host end of the private gate_host sample stream. No listener or physical port."""
import hashlib
import json
import os
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path
from time import monotonic, sleep


PROFILES = {"esp32": "32,33,25,26,27", "esp32c3": "0,1,3,10,4"}
PROGRAM = {"esp32": "qemu-system-xtensa", "esp32c3": "qemu-system-riscv32"}


def inventory(build):
    return {name: hashlib.sha256((build/name).read_bytes()).hexdigest()
            for name in ("cycle-flash.bin", "cycle-efuse.bin", "faceaccess_controller.bin")}


class Console:
    def __init__(self, process, log):
        self.process = process
        self.log = log
        self.offset = 0
        self.failed = False
        self.samples = 0

    def line(self, deadline):
        while monotonic() < deadline and self.process.poll() is None:
            self.log.seek(self.offset)
            raw = self.log.readline(1025)
            if len(raw) > 1024 or self.offset + len(raw) > 131072:
                raise ValueError("Oversized emulator output")
            if raw.endswith(b"\n"):
                self.offset += len(raw)
                return raw.decode("ascii", errors="replace").rstrip("\r\n")
            sleep(.005)
        raise TimeoutError("Missing emulator reply")

    def boot(self, target, regression):
        deadline = monotonic() + 30
        expected = f"FACEACCESS BOOT PASS {target} pins {PROFILES[target]}"
        evidence = None
        boot = sensor = False
        while True:
            line = self.line(deadline)
            if line == expected:
                if boot:
                    raise ValueError("Unexpected reboot")
                boot = True
                if not regression:
                    return [line]
            if line.startswith("157 passed: 2x1000 cycles digest 793197d5 793197d5, 36 faults, supervisor ") and line.endswith(" bytes, queue 0"):
                if not boot or evidence:
                    raise ValueError("Unexpected regression trace")
                evidence = line
            if line == "FACEACCESS SENSOR PASS":
                sensor = True
            if line == "FACEACCESS CYCLE READY":
                if not (boot and evidence and sensor):
                    raise ValueError("Missing regression evidence")
                return [expected, evidence, "FACEACCESS SENSOR PASS", line]

    def sample(self, ticks):
        if self.failed or len(ticks) != 12 or any(type(t) is not int or not 0 <= t < 2**64 for t in ticks):
            raise ValueError("Invalid or retired sample channel")
        self.failed = True
        line = " ".join(map(str, ticks)) + "\n"
        self.process.stdin.write(line.encode("ascii"))
        self.process.stdin.flush()
        result = self.line(monotonic()+1).split()
        if len(result) != 5 or any(len(t)!=1 or not t.isdigit() or int(t)>limit
                                   for t,limit in zip(result,(6,2,8,8,1))):
            raise ValueError("Malformed emulator response")
        self.samples += 1
        self.failed = False
        return list(map(int,result))


@contextmanager
def emulated(build, executable, *, regression=True, verifying=False):
    target = build.name
    if target not in PROFILES or Path(executable).stem != PROGRAM[target]:
        raise ValueError("Wrong emulator target")
    if not verifying and json.loads((build/"cycle.json").read_text()) != inventory(build):
        raise ValueError("Unverified cycle image")
    with tempfile.TemporaryDirectory(prefix="faceaccess-emu-") as directory:
        work = Path(directory)
        for name in ("flash.bin","efuse.bin"):
            (work/name).write_bytes((build/("cycle-"+name)).read_bytes())
        args = [str(executable), "-M", target, *(["-m","4M"] if target=="esp32" else []),
                "-drive", "file=flash.bin,if=mtd,format=raw",
                "-drive", "file=efuse.bin,if=none,format=raw,id=efuse",
                "-global", f"driver=nvram.{target}.efuse,property=drive,value=efuse",
                "-global", f"driver=timer.{target}.timg,property=wdt_disable,value=true",
                "-nic", "none", "-nographic", "-monitor", "none", "-serial", "stdio"]
        env = {k:v for k,v in os.environ.items() if k.upper() in ("TEMP","TMP","SYSTEMROOT","WINDIR","PATH")}
        with (open(work/"serial.log","wb") as output, open(work/"serial.log","rb",buffering=0) as log,
              subprocess.Popen(args,cwd=work,env=env,stdin=subprocess.PIPE,stdout=output,
                               stderr=subprocess.STDOUT) as process):
            try:
                console = Console(process,log)
                for marker in console.boot(target,regression):
                    print(f"{target}: {marker}",flush=True)
                yield console
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)
