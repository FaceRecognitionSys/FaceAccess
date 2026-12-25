"""Focused Step 60.1 challenge geometry and private reply binding."""

import base64
import os
import unittest
from dataclasses import replace
from math import nextafter
from pathlib import Path
from time import monotonic
from unittest.mock import Mock, patch
from uuid import uuid4

from backend.biometric_custody import synthetic_vector
from backend.capture_supervisor import CaptureOutcome, _capture_attempt, _capture_challenge
from backend.face_alignment import AlignmentResult, EmbeddingResult, FaceAlignment, FaceOutcome
from backend.head_turn import HeadObservation, has_neutral_return, turn_status
from backend.recognition_pipeline import _PreinitializedCapture
from synthetic_faces import portrait, turned_portrait


class HeadTurnTests(unittest.TestCase):
    def test_exact_capture_deadline_and_monotonic_observation_order(self):
        def capture(times, expected):
            clock = [1.0]
            source, engine = Mock(), Mock()
            neutral = (100, 100, 120, 120, 130, 130, 180, 130, 155, 155, 135, 175, 175, 175)
            right = (*neutral[:8], 166, *neutral[9:])
            frames = iter(zip(times, (neutral, right, neutral)))

            def sample():
                clock[0], geometry = next(frames)
                return geometry

            source.read.side_effect = sample
            engine.align_frame.side_effect = lambda geometry, **_: AlignmentResult(FaceOutcome.ALIGNED, geometry=geometry)
            engine.embed.return_value = EmbeddingResult(FaceOutcome.EMBEDDED, synthetic_vector("basis-0"))
            with (
                patch("backend.capture_supervisor.monotonic", lambda: clock[0]),
                patch("backend.capture_supervisor.choice", return_value="RIGHT"),
            ):
                result = _capture_attempt(lambda: source, lambda: engine, 5.0, _capture_challenge)
            self.assertIs(result.outcome, expected)
            source.prompt.assert_called_once_with("RIGHT")
            source.close.assert_called_once()
            self.assertEqual(engine.embed.call_count, int(expected is CaptureOutcome.CHALLENGE_PASSED))

        capture((2.0, 3.0, nextafter(5.0, 0.0)), CaptureOutcome.CHALLENGE_PASSED)
        capture((2.0, 3.0, 5.0), CaptureOutcome.TIMED_OUT)
        capture((2.0, 2.0, 4.0), CaptureOutcome.INCONCLUSIVE)

    def test_provisional_boundaries_and_track_continuity(self):
        neutral = HeadObservation((100, 100, 120, 120), 45, 0.0)
        right = replace(neutral, pose=.14)
        self.assertTrue(replace(neutral, pose=.10).neutral)
        self.assertFalse(replace(neutral, pose=nextafter(.10, 1)).neutral)
        self.assertEqual(turn_status(neutral, right, "RIGHT"), "DIRECTED")
        self.assertEqual(turn_status(neutral, replace(right, pose=nextafter(.14, 0)), "RIGHT"), "INCONCLUSIVE")
        self.assertEqual(turn_status(neutral, right, "LEFT"), "SUSPECTED_PRESENTATION_ATTACK")
        self.assertEqual(turn_status(neutral, replace(right, box=(180, 100, 120, 120)), "RIGHT"), "INCONCLUSIVE")
        self.assertTrue(has_neutral_return(neutral, right, neutral))
        self.assertFalse(has_neutral_return(neutral, right, right))

    def test_pinned_yunet_observes_both_procedural_directions(self):
        model = FaceAlignment.from_directory(Path(os.environ["FACEACCESS_VISION_MODELS"]))
        baseline = HeadObservation.from_face(model.align_frame(portrait(), include_geometry=True).geometry)
        self.assertTrue(baseline.neutral)
        for direction in ("LEFT", "RIGHT"):
            observed = model.align_frame(turned_portrait(direction), include_geometry=True)
            self.assertEqual(turn_status(baseline, HeadObservation.from_face(observed.geometry), direction), "DIRECTED")
        self.assertIsNone(model.align_frame(portrait()).geometry)

    def test_previous_or_substituted_reply_cannot_release_a_payload(self):
        capture = _PreinitializedCapture(None, None)
        capture.worker = Mock()
        actual_attempt = uuid4().hex
        good = {"outcome": "CHALLENGE_PASSED", "attempt": actual_attempt, "binding": "1"*64,
                "embedding": base64.b64encode(synthetic_vector("basis-0")).decode("ascii")}
        capture.worker.call.return_value = good
        actual = capture.capture(None, deadline=monotonic()+5, attempt=actual_attempt, binding="1"*64)
        self.assertIs(actual.outcome, CaptureOutcome.CHALLENGE_PASSED)
        for attempt, binding, reply in ((uuid4().hex, "1"*64, good),
                                        (actual_attempt, "2"*64, good),
                                        (actual_attempt, "1"*64, good | {"outcome": "INCONCLUSIVE"})):
            capture.worker.call.return_value = reply
            rejected = capture.capture(None, deadline=monotonic()+5, attempt=attempt, binding=binding)
            self.assertIs(rejected.outcome, CaptureOutcome.UNAVAILABLE)
            self.assertIsNone(rejected.payload)
        self.assertEqual(capture.worker.close.call_count, 3)
