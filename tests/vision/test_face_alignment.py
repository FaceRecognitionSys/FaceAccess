"""Focused Step 57.1 checks. No fixture is captured from a person."""

import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from struct import pack_into
from tempfile import TemporaryDirectory
from threading import Event

from backend.face_alignment import FaceAlignment, FaceOutcome, _letterbox, _restore

import cv2
import numpy as np

from synthetic_faces import portrait


def detector_face() -> np.ndarray:
    return np.array([[190, 155, 260, 375, 273, 314, 366, 314, 320, 351,
                      293, 395, 348, 395, .99]], dtype=np.float32)


class FixtureDetector:
    def __init__(self, faces):
        self.faces = faces

    def detect(self, frame):
        assert frame.shape == (640, 640, 3)
        return 1, self.faces


class FixtureAligner:
    def __init__(self, crop):
        self.crop = crop

    def alignCrop(self, frame, face):
        return self.crop


def png(frame):
    success, encoded = cv2.imencode(".png", frame)
    if not success:
        raise AssertionError("Could not encode synthetic PNG")
    return encoded.tobytes()


class ValidationTests(unittest.TestCase):
    def setUp(self):
        self.frame = portrait()
        self.pipeline = FaceAlignment(FixtureDetector(None), FixtureAligner(None))

    def test_bounded_bgr_and_png_validation(self):
        invalid_frames = (
            None, np.zeros((63, 64, 3), np.uint8), np.zeros((1281, 64, 3), np.uint8),
            np.zeros((1000, 1000, 3), np.uint8), np.zeros((64, 64, 4), np.uint8),
            np.zeros((64, 64), np.uint8), np.zeros((64, 64, 3), np.float32),
        )
        for frame in invalid_frames:
            self.assertIs(self.pipeline.align_frame(frame).outcome, FaceOutcome.INVALID_INPUT)
        good_png = png(self.frame)
        oversized_header = bytearray(good_png)
        pack_into(">II", oversized_header, 16, 4000, 4000)
        for encoded in (b"", b"\xff\xd8\xff", good_png[:-7], bytes(oversized_header), bytes(2 * 1024 * 1024 + 1)):
            self.assertIs(self.pipeline.align_png(encoded).outcome, FaceOutcome.INVALID_INPUT)
        native_probe = png(np.zeros((960, 1000, 3), np.uint8))
        with self.assertRaises(cv2.error):
            cv2.imdecode(np.frombuffer(native_probe, dtype=np.uint8), cv2.IMREAD_COLOR)
        self.assertIs(self.pipeline.align_png(good_png).outcome, FaceOutcome.NO_FACE)
        self.assertIs(self.pipeline.align_frame(self.frame[:, ::-1]).outcome, FaceOutcome.NO_FACE)

    def test_exact_letterbox_restoration_for_wide_and_tall_frames(self):
        for width, height in ((731, 373), (373, 731)):
            with self.subTest(width=width, height=height):
                canvas, padding, scale = _letterbox(np.full((height, width, 3), 128, dtype=np.uint8))
                self.assertEqual(canvas.shape, (640, 640, 3))
                self.assertTrue(np.all(canvas[0, 0] == 0))
                original = detector_face()[0]
                detector_space = original.copy()
                coordinates = detector_space[:14].reshape(7, 2)
                coordinates *= scale
                coordinates[0] += padding
                coordinates[2:] += padding
                np.testing.assert_allclose(_restore(detector_space, padding, scale), original, rtol=0, atol=0.0001)

    def test_multiple_faces_poor_geometry_and_blur(self):
        row = detector_face()
        multiple = FaceAlignment(FixtureDetector(np.repeat(row, 2, axis=0)), FixtureAligner(None))
        self.assertIs(multiple.align_frame(self.frame).outcome, FaceOutcome.MULTIPLE_FACES)
        mutations = ((0, -1), (2, 63), (4, np.nan), (5, 0))
        for index, value in mutations:
            damaged = row.copy()
            damaged[0, index] = value
            pipeline = FaceAlignment(FixtureDetector(damaged), FixtureAligner(None))
            self.assertIs(pipeline.align_frame(self.frame).outcome, FaceOutcome.POOR_QUALITY)
        duplicate = row.copy()
        duplicate[0, 6:8] = duplicate[0, 4:6]
        pipeline = FaceAlignment(FixtureDetector(duplicate), FixtureAligner(None))
        self.assertIs(pipeline.align_frame(self.frame).outcome, FaceOutcome.POOR_QUALITY)

        blank = np.full((112, 112, 3), 125, np.uint8)
        pipeline = FaceAlignment(FixtureDetector(row), FixtureAligner(blank))
        result = pipeline.align_frame(self.frame)
        self.assertIs(result.outcome, FaceOutcome.POOR_QUALITY)
        self.assertIsNone(result.crop)

    def test_unavailable_models_and_native_error(self):
        with TemporaryDirectory() as directory:
            directory = Path(directory)
            self.assertIs(FaceAlignment.from_directory(directory).align_frame(self.frame).outcome, FaceOutcome.UNAVAILABLE)
            # The correct size alone does not authorize unverified model bytes.
            (directory / "face_detection_yunet_2023mar.onnx").write_bytes(bytes(232_589))
            self.assertIs(FaceAlignment.from_directory(directory).align_frame(self.frame).outcome, FaceOutcome.UNAVAILABLE)

        class BrokenDetector:
            def detect(self, frame):
                raise cv2.error("synthetic native failure")

        pipeline = FaceAlignment(BrokenDetector(), FixtureAligner(None))
        result = pipeline.align_frame(self.frame)
        self.assertIs(result.outcome, FaceOutcome.UNAVAILABLE)
        self.assertIsNone(result.crop)
        self.assertIs(self.pipeline.align_frame(self.frame).outcome, FaceOutcome.NO_FACE)

    def test_cpu_slot_is_shared_without_waiting(self):
        entered, release = Event(), Event()

        class HeldDetector:
            def detect(self, frame):
                entered.set()
                if not release.wait(timeout=5):
                    raise AssertionError("Held detector was not released")
                return 1, None

        first = FaceAlignment(HeldDetector(), FixtureAligner(None))
        encoded = png(self.frame)
        with ThreadPoolExecutor(max_workers=2) as executor:
            pending = executor.submit(first.align_frame, self.frame)
            try:
                self.assertTrue(entered.wait(timeout=2))
                rejected = executor.submit(self.pipeline.align_png, encoded)
                self.assertIs(rejected.result(timeout=1).outcome, FaceOutcome.UNAVAILABLE)
                self.assertFalse(pending.done())
            finally:
                release.set()
            self.assertIs(pending.result(timeout=2).outcome, FaceOutcome.NO_FACE)
        self.assertIs(self.pipeline.align_png(encoded).outcome, FaceOutcome.NO_FACE)


class PinnedModelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = Path(os.environ["FACEACCESS_VISION_MODELS"])
        cls.pipeline = FaceAlignment.from_directory(directory)

    def test_real_cpu_models_detect_and_align_procedural_portrait(self):
        frame = portrait()
        result = self.pipeline.align_png(png(frame))
        self.assertIs(result.outcome, FaceOutcome.ALIGNED)
        self.assertEqual(result.crop.shape, (112, 112, 3))
        self.assertEqual(result.crop.dtype, np.uint8)
        self.assertNotIn("array", repr(result))
        self.assertIs(self.pipeline.align_frame(frame).outcome, FaceOutcome.ALIGNED)
        blank = np.full_like(frame, 140)
        self.assertIs(self.pipeline.align_frame(blank).outcome, FaceOutcome.NO_FACE)
        double = np.concatenate((frame, frame[:, ::-1]), axis=1)
        self.assertIs(self.pipeline.align_frame(double).outcome, FaceOutcome.MULTIPLE_FACES)
