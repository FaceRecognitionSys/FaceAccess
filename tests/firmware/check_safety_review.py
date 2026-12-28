"""Offline dry run. No physical evidence input or authority to grant release."""
import csv
from dataclasses import dataclass, replace
from math import isfinite
from pathlib import Path
import re
import unittest

DOCS = Path(__file__).resolve().parents[2] / "docs"
EXPECTED = {f"{group}{i}" for group, count in zip("ABCDEFGH", (3, 2, 2, 2, 3, 4, 2, 1))
            for i in range(1, count + 1)}
MATRIX = [line.strip("|").split(" | ") for line in
          (DOCS / "GateSafetyMatrix.md").read_text(encoding="utf-8").splitlines()
          if re.match(r"^\| [A-H]\d+ \|", line)]
WITNESSES = {row[0].strip(): tuple(row[-1].strip().split("+")) for row in MATRIX}
# Two dimensionless synthetic review samples per row. No hardware limits.
MANIFEST = {(key, repetition) for key in EXPECTED for repetition in (1, 2)}


@dataclass(frozen=True)
class Sample:
    key: tuple
    witnesses: tuple
    trace: str
    origin: str = "SYNTHETIC"
    configuration: str = "MOCK-R1"
    operator: str = "fixture"
    calibrated: bool = True
    passed: bool = True
    unresolved: bool = False
    reading: float = 0.5
    uncertainty: float = 0.1
    unit: str = "ratio"


def dry_run(records):
    if len(records) != len(MANIFEST) or {r.key for r in records} != MANIFEST:
        return "HOLD"
    if len({r.trace for r in records}) != len(records):
        return "HOLD"
    for r in records:
        if (r.origin != "SYNTHETIC" or r.configuration != "MOCK-R1"
                or r.operator != "fixture" or r.witnesses != WITNESSES[r.key[0]]
                or not r.trace or not r.trace.strip() or r.unit != "ratio"
                or r.calibrated is not True or r.passed is not True or r.unresolved is not False):
            return "HOLD"
        if not all(type(value) in (int, float) and isfinite(value) for value in (r.reading, r.uncertainty)):
            return "HOLD"
        if r.uncertainty < 0 or r.reading - r.uncertainty < 0 or r.reading + r.uncertainty > 1:
            return "HOLD"
    return "SYNTHETIC REVIEW ONLY"


class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.samples = [Sample(k, WITNESSES[k[0]], f"mock-{k[0]}-{k[1]}") for k in sorted(MANIFEST)]

    def test_index_is_blank_and_held(self):
        self.assertEqual(len(MATRIX), 19)
        self.assertEqual(set(WITNESSES), EXPECTED)
        for row in MATRIX:
            self.assertEqual(len(row), 6)
            self.assertTrue(all(value.strip() for value in row))
            self.assertTrue(set(WITNESSES[row[0].strip()]) <= {"E", "M", "S"})
        with (DOCS / "GateMeasurementRecord.csv").open(encoding="utf-8", newline="") as source:
            rows = list(csv.DictReader(source))
        self.assertEqual(len(rows), 19)
        self.assertEqual({row["row_id"] for row in rows}, EXPECTED)
        for row in rows:
            self.assertEqual({k: v for k, v in row.items() if v != ""},
                             dict(matrix_revision="FA-145-R1", row_id=row["row_id"], origin="NONE", status="HOLD"))

    def test_complete_synthetic_set_never_grants_release(self):
        self.assertEqual(dry_run(self.samples), "SYNTHETIC REVIEW ONLY")

    def test_each_required_record(self):
        for i, record in enumerate(self.samples):
            with self.subTest(key=record.key):
                rest = self.samples[:i] + self.samples[i+1:]
                self.assertEqual(dry_run(rest), "HOLD")
                self.assertEqual(dry_run(rest + [rest[0]]), "HOLD")
                for change in (dict(passed=False), dict(operator=""), dict(witnesses=record.witnesses[:-1]),
                               dict(calibrated=False), dict(unresolved=True), dict(trace=""),
                               dict(trace=rest[0].trace), dict(configuration="MOCK-R2"), dict(unit="ms"),
                               dict(origin="PHYSICAL"), dict(reading=None), dict(reading=float("nan")),
                               dict(uncertainty=-1), dict(reading=0.95), dict(reading=0.05)):
                    self.assertEqual(dry_run(rest + [replace(record, **change)]), "HOLD", change)


if __name__ == "__main__":
    unittest.main()
