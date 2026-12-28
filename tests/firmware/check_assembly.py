"""Offline consistency only. No installed wiring or cost approval."""
from decimal import Decimal
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
PLAN = (ROOT / "docs/GateAssemblyPlan.md").read_text(encoding="utf-8")


def rows(pattern):
    return [[cell.strip() for cell in line.strip("|").split("|")]
            for line in PLAN.splitlines() if re.match(pattern, line)]


class AssemblyReview(unittest.TestCase):
    def test_parts_and_budget(self):
        parts = rows(r"^\| [A-G] \|")
        self.assertEqual([item[0] for item in parts], list("ABCDEFG"))
        totals = [Decimal(0), Decimal(0)]
        for _, qty, part, cost, status in parts:
            self.assertTrue(qty and part and status.startswith("HOLD"))
            bounds = cost.split("–")
            totals[0] += Decimal(bounds[0])
            totals[1] += Decimal(bounds[-1])
        self.assertEqual(totals, [Decimal("36.79"), Decimal("46.79")])
        self.assertLessEqual(totals[1], Decimal(50))

    def test_connector_register(self):
        pins = (ROOT / "firmware/esp32/main/board_profile.h").read_text(encoding="utf-8")
        profiles = re.findall(r"enum \{ (BOARD_OPEN[^}]+)", pins)
        self.assertEqual(len(profiles), 2)
        plugs = rows(r"^\| J\d+ \|")
        self.assertEqual([p[0] for p in plugs], [f"J{i}" for i in range(1, 10)])
        for index, profile in enumerate(profiles, 1):
            pins_by_name = dict(re.findall(r"BOARD_(\w+) = (\d+)", profile))
            expected = [pins_by_name[k] for k in ("OPEN", "CLOSED", "OBSTACLE", "CUTOFF", "PROOF")]
            self.assertEqual(len(set(expected)), 5)
            self.assertEqual([p[index] for p in plugs], ["USB", *expected, "HOLD", "HOLD", "DC"])
        for i, (_, _, _, path, ground, protection) in enumerate(plugs, 1):
            self.assertTrue(path and f"TP{i} " in protection)
            self.assertEqual(ground, "L" if i < 7 else "P" if i == 9 else "L/P isolated")


if __name__ == "__main__":
    unittest.main()
