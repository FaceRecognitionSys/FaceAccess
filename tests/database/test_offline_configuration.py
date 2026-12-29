"""Step 160 offline evidence only. No supplied secrets, environment files or services."""
import io
import json
import re
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from backend.offline_configuration import SWITCHES, _baseline, review

ROOT = Path(__file__).resolve().parents[2]


class Offline(unittest.TestCase):
    def setUp(self):
        self.valid = _baseline()
        stack = ExitStack()
        self.addCleanup(stack.close)
        for target in ("socket.socket", "socket.create_connection", "socket.getaddrinfo",
                       "psycopg.connect", "subprocess.Popen", "os.system",
                       "pathlib.Path.write_text", "pathlib.Path.write_bytes"):
            stack.enter_context(patch(target, side_effect=AssertionError("Offline operation only")))

    def check(self, descriptor, expected):
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            result = review(descriptor)
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(result.error, expected)
        self.assertEqual(result.release, "BLOCKED")
        self.assertEqual(result.enabled, ())
        self.assertNotIn("canary", repr(result))

    def test_pins_and_scopes(self):
        fixture = self.valid
        db = fixture["database"]
        self.assertEqual(db["head"], json.loads((ROOT/"database/migrations/manifest.json").read_text())[-1])
        self.assertEqual(fixture["runtime"]["react"], json.loads(
            (ROOT/"frontend/package.json").read_text())["dependencies"]["react"])
        self.assertEqual(fixture["runtime"]["packages"]["fastapi"], "0.168.3")
        for model in ("yunet", "sface"):
            self.assertIn(fixture["runtime"][model], (ROOT/"backend/face_alignment.py").read_text())
        self.assertEqual(len(set(fixture["references"].values())), 10)
        roles = db["workers"]
        identities = [db["owner"], db["bootstrap"], db["migration"], *(v["identity"] for v in roles.values())]
        self.assertEqual(len(identities), len(set(identities)))
        self.assertEqual(roles["gate_simulator"]["execute"], ["acknowledge_simulated_open"])
        self.assertEqual(roles["manual_gate_simulator"]["execute"], ["acknowledge_simulated_manual"])
        expected = set()
        folder = ROOT/"database/migrations"
        manifest = json.loads((folder/"manifest.json").read_text())
        self.assertEqual(len(manifest), 34)
        for filename in manifest:
            migration = folder/filename
            expected.update(re.findall(r"(?i)CREATE (?:OR REPLACE )?FUNCTION faceaccess_api\.(\w+)",
                                       migration.read_text(encoding="utf-8")))
        self.assertEqual(expected, {routine for v in roles.values() for routine in v["execute"]})
        print("160 catalog", len(roles), "worker scopes,", len(expected), "routines")

    def test_ordinary_release(self):
        pins = self.valid["runtime"]["packages"]
        wheels = {}
        for line in Path(__file__).with_name("backend-wheels-win64.lock").read_text().splitlines():
            name, version, _ = line.split("-", 2)
            wheels[name] = version
        for package, version in pins.items():
            name = package.split("[")[0].lower().replace("-", "_")
            self.assertEqual(wheels[name], version)
        self.assertEqual(wheels["psycopg_binary"], pins["psycopg[binary]"])
        self.assertEqual(len(wheels), 30)
        transport = self.valid["transport"]
        self.assertEqual(len({transport[k] for k in ("web_trust", "device_trust",
                                                    "database_trust", "client_trust")}), 4)
        for role in ("transition", "gateway", "supervisor", "reader"):
            d = deepcopy(self.valid)
            d["database"]["workers"]["fa121_"+role] = {"execute": ["pin"]}
            self.check(d, "database")
        for purpose in self.valid["references"]:
            d = deepcopy(self.valid)
            del d["references"][purpose]
            self.check(d, "references")
        print("160 ordinary", len(pins), "pins, 30 wheels, 4 trust scopes, 10 purposes")

    def test_switches(self):
        self.assertEqual(len(SWITCHES), 7)
        self.check(self.valid, None)
        self.check(dict(self.valid, switches=dict.fromkeys(SWITCHES, False)), None)
        for switch in SWITCHES:
            self.check(dict(self.valid, switches={switch: False}), None)
            for unsafe in (True, 0, 1, None, "false"):
                self.check(dict(self.valid, switches={switch: unsafe}), "switches")
        self.check(dict(self.valid, switches={"canary": False}), "switches")

    def test_each_field(self):
        cases = 0
        def mutations(record):
            nonlocal cases
            for key, value in record.items():
                if type(value) is dict:
                    mutations(value)
                else:
                    record[key] = "canary"
                    self.check(fixture, section)
                    record[key] = value
                    cases += 1
        for section in self.valid:
            fixture = deepcopy(self.valid)
            del fixture[section]
            self.check(fixture, section)
            fixture = deepcopy(self.valid)
            if isinstance(fixture[section], dict):
                mutations(fixture[section])
                fixture[section]["canary"] = True
                self.check(fixture, section)
        print("160 independently rejected fields", cases)

    def test_unsafe_descriptors(self):
        self.check(None, "shape")
        self.check(dict(self.valid, demo=True), "shape")
        self.check(dict(self.valid, profile="production"), "profile")
        for path, invalid in (
            ("runtime.python", "3.10.0"), ("origins.subject", "https://*.invalid"),
            ("origins.administrator", "http://administrator.invalid"),
            ("transport.device_trust", "synthetic-web"), ("transport.verify_client", False),
            ("identity.privileged_mfa", False), ("identity.trusted_clock", False),
            ("identity.source_limit", 31), ("transport.device_tls", "1.2"),
            ("references.signing", "inline-canary"), ("references.contact", "synthetic-ref/mfa/v1"),
            ("references.biometric", "synthetic-ref/signing/v1"), ("recovery.restore", "ready"),
            ("database.head", "0035_isolated_lifecycle.sql"), ("database.isolated_cohort", True),
            ("database.lifecycle_writes", True), ("transport.client_trust", "synthetic-devices"),
            ("database.tls", "prefer"), ("database.forced_rls_tables", 22),
            ("database.bypass_rls", True), ("database.pool_max_per_worker", 0),
            ("database.pool_max_per_worker", True), ("database.pool_max_per_worker", 100),
            ("database.workers.history_reader.identity", "fixture-bootstrap"),
            ("database.workers.gate_simulator.execute", ["acknowledge_simulated_open","acknowledge_simulated_manual"]),
            ("observability.audit", "canary-vector"), ("observability.readiness", "canary@example.invalid"),
        ):
            d = deepcopy(self.valid)
            parts = path.split(".")
            target = d
            for part in parts[:-1]:
                target = target[part]
            target[parts[-1]] = invalid
            self.check(d, parts[0])
        del self.valid["observability"]["alerts"]["safety"]
        self.check(self.valid, "observability")
        with patch("pathlib.Path.read_text", side_effect=OSError("canary")):
            self.check(self.valid, "pins")
