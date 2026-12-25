import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from backend.frame_capture import WindowsCamera
from backend.physical_pilot import LocalHeadTurn, PilotApproval, PilotMeasurements, PilotParticipant


class PilotTests(unittest.TestCase):
    def test_requires_a_current_approval_and_distinct_cohorts(self):
        enrolled = PilotParticipant(alias="pilot-a", password_hash="$argon2id$"+"a"*45,
            consent_reference="fixture-one", enroll=True, validate_recognition=True)
        unknown = enrolled.model_copy(update={"alias": "pilot-b", "consent_reference": "fixture-two", "enroll": False})
        now = datetime.now(timezone.utc)
        approved = PilotApproval(scope="ISOLATED_REAL_FACE_PILOT", management_reference="fixture-mgmt",
            institutional_reference="fixture-inst", camera_verification_reference="fixture-cam",
            expires_at=now+timedelta(minutes=5), selection="a"*64, participants=[enrolled, unknown])
        approved.check()
        for changes in ({"expires_at": now}, {"expires_at": now+timedelta(hours=5)},
                        {"participants": [enrolled, enrolled]}, {"participants": [enrolled, unknown.model_copy(update={"enroll": True})]}):
            with self.subTest(changes=tuple(changes)):
                with self.assertRaises(ValueError):
                    approved.model_copy(update=changes).check()
        self.assertNotIn("fixture-mgmt", repr(approved))

    def test_local_prompt_sequences_neutral_turn_and_return(self):
        camera = WindowsCamera(0, "fixture", "a"*64)
        with (patch("backend.physical_pilot.PilotCamera.read", return_value="fixture frame") as read,
              patch("backend.physical_pilot.sleep") as pause, patch("builtins.print") as show):
            source = LocalHeadTurn(camera, datetime.now(timezone.utc)+timedelta(minutes=1))
            source.read()
            with self.assertRaises(OSError):
                source.read()
            source.prompt("RIGHT")
            with self.assertRaises(OSError):
                source.prompt("LEFT")
            source.read()
            source.read()
            self.assertEqual(read.call_count, 3)
            self.assertEqual(pause.call_count, 2)
            self.assertEqual([item.args[0] for item in show.call_args_list],
                             ["Turn toward your right now.", "Face the camera again."])

    def test_reports_denominators_and_records_inconclusive_attempts(self):
        counts = PilotMeasurements()
        self.assertIsNone(counts.report()["false_accepts"])
        for trial in (("ENROLLED", "MATCH", True, 800), ("ENROLLED", "MATCH", False, 900),
                      ("ENROLLED", "INCONCLUSIVE", False, 1100), ("UNKNOWN", "MATCH", False, 1500),
                      ("UNKNOWN", "UNKNOWN", False, 550)):
            counts.record(*trial)
        report = counts.report()
        self.assertEqual((report["enrolled_trials"], report["false_rejects"], report["unknown_trials"],
                          report["false_accepts"], report["wrong_identity_matches"]), (3, 2, 2, 1, 1))
        self.assertEqual((report["p50_ms"], report["p95_ms"]), (900, 1500))
