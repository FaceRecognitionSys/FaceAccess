"""Frozen score interactions and invented outcomes only, with no camera or user data."""
import math
import unittest

from backend.face_matching import MatchOutcome, _rank
from backend.physical_pilot import PilotMeasurements


class Accounting(unittest.TestCase):
    def test_joint_boundaries(self):
        below = math.nextafter(.363, 0.)
        for best, second, expected in (
            (below, below, MatchOutcome.UNKNOWN),
            (.363, .363, MatchOutcome.AMBIGUOUS),
            (.363, .313, MatchOutcome.MATCH),
            (.363, math.nextafter(.313, 1.), MatchOutcome.AMBIGUOUS),
            (.363, math.nextafter(.313, 0.), MatchOutcome.MATCH),
        ):
            with self.subTest(best=best, second=second):
                result = _rank({7: (best, 3), 9: (second, 4)})
                self.assertEqual(result.outcome, expected)
                self.assertEqual((result.subject_id, result.template_id),
                                 (7, 3) if expected is MatchOutcome.MATCH else (None, None))

    def test_cohorts(self):
        # Setup failures are outside the evaluation cohort. The second MATCH is a wrong identity.
        enrolled = [("ENROLLED", outcome, index == 0, ms) for index, (outcome, ms) in enumerate((
            ("MATCH", 300), ("MATCH", 600), ("UNKNOWN", 100), ("AMBIGUOUS", 400),
            ("INCONCLUSIVE", 200), ("TIMED_OUT", 5000)))]
        unknown = [("UNKNOWN", outcome, False, ms) for outcome, ms in (
            ("UNKNOWN", 150), ("MATCH", 350), ("INCONCLUSIVE", 450), ("AMBIGUOUS", 250))]
        # Explicit ground truth in sorted timing order, independent of the implementation.
        for trials, counts, rate, median, tail in (
            ([], (0, 0, None, None, 0, 0, 0), None, None, None),
            (enrolled, (6, 0, 5, None, 1, 1, 0), .1667, 300, 5000),
            (unknown, (0, 4, None, 1, 0, 0, 1), .25, 250, 450),
            (unknown + enrolled, (6, 4, 5, 1, 1, 1, 1), .2, 300, 5000),
            (unknown + enrolled + unknown + enrolled[:-1] + [("ENROLLED", "TIMED_OUT", False, 5001)],
             (12, 8, 10, 2, 2, 2, 2), .2, 300, 5000),
        ):
            with self.subTest(size=len(trials)):
                meter = PilotMeasurements()
                histogram = {}
                for trial in trials:
                    meter.record(*trial)
                    label = ":".join(trial[:2])
                    histogram[label] = histogram.get(label, 0) + 1
                report = meter.report()
                self.assertEqual(report["outcomes"], histogram)
                self.assertEqual(tuple(report[key] for key in ("enrolled_trials", "unknown_trials",
                    "false_rejects", "false_accepts", "wrong_identity_matches", "correct_matches",
                    "correct_unknowns")), counts)
                self.assertEqual((report["correct_rate"], report["p50_ms"], report["p95_ms"]), (rate, median, tail))
