"""Focused Step 58.1 checks using synthetic sources and actual spawn supervision."""

import os
import struct
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from functools import partial
from math import hypot
from multiprocessing import active_children, get_context
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock, patch
from uuid import uuid4

from backend.activation_crypto import VerificationUnavailable
from backend.camera_check import sample
from backend.capture_supervisor import CaptureOutcome, CaptureSupervisor
from backend.frame_capture import LocalCameraSource, SyntheticChallengeSource, SyntheticFrameSource, WindowsCamera, windows_cameras
from backend.recognition_pipeline import _PreinitializedCapture

import cv2
import numpy as np

from synthetic_faces import portrait, turned_portrait


def blank():
    return np.full((480, 640, 3), 140, dtype=np.uint8)


def blurred():
    return cv2.GaussianBlur(portrait(), (0, 0), sigmaX=3.0)


def paired():
    frame = portrait()
    return np.concatenate((frame, frame[:, ::-1]), axis=1)


def invalid():
    return np.zeros((32, 32, 3), dtype=np.uint8)


def failure():
    raise OSError("Synthetic frame unavailable")


@dataclass(frozen=True)
class SourceFactory:
    frames: tuple = ()
    stall: str | None = None
    entered: object = None
    resume: object = None
    closed: object = None
    reads: object = None

    def __call__(self):
        config = self

        class ObservedSource(SyntheticFrameSource):
            def open(self):
                if config.stall == "open":
                    config.entered.set()
                    config.resume.wait()
                super().open()

            def read(self):
                if config.reads is not None:
                    with config.reads.get_lock():
                        config.reads.value += 1
                if config.stall == "read":
                    config.entered.set()
                    config.resume.wait()
                return super().read()

            def close(self):
                super().close()
                if config.closed is not None:
                    config.closed.set()

        return ObservedSource(self.frames)


@dataclass(frozen=True)
class ObservedChallengeFactory:
    closed: object
    reads: object

    def __call__(self):
        fixture = self

        class ObservedChallenge(SyntheticChallengeSource):
            def read(self):
                with fixture.reads.get_lock():
                    fixture.reads.value += 1
                return super().read()

            def close(self):
                super().close()
                fixture.closed.set()

        return ObservedChallenge(portrait, turned_portrait, portrait)


class CameraAdapterTests(unittest.TestCase):
    def test_pinned_build_can_select_directshow_and_bind_it_to_the_handle(self):
        enumeration = Mock(return_value=[SimpleNamespace(index=0, name="fixture", path="fixture path")])
        module = SimpleNamespace(enumerate_cameras=enumeration)
        with (patch.dict("sys.modules", {"cv2_enumerate_cameras": module}),
              patch("backend.frame_capture.cv2.videoio_registry.hasBackend", side_effect=lambda backend: backend == cv2.CAP_DSHOW),
              patch("backend.frame_capture.cv2.VideoCapture") as camera):
            selected, = windows_cameras()
            self.assertEqual(selected.backend, cv2.CAP_DSHOW)
            self.assertTrue(all(call.args == (cv2.CAP_DSHOW,) for call in enumeration.call_args_list))
            handle = camera.return_value
            handle.getBackendName.return_value = "DSHOW"
            handle.get.side_effect = (640.0, 480.0)
            source = LocalCameraSource(selected, enabled=True)
            try:
                source.open()
            finally:
                source.close()
            handle.open.assert_called_once_with(0, cv2.CAP_DSHOW)
            handle.release.assert_called_once()

    def test_physical_probe_reports_only_timings_and_dimensions(self):
        metrics = [-1.0]*7
        frame = blank()
        reads = []
        source = SimpleNamespace(dimensions=(640, 480), open_ms=25.0, read_ms=3.5,
                                 open=lambda: None, read=lambda: reads.append(True) or frame)
        with patch("backend.camera_check.monotonic", return_value=1):
            result = sample(metrics, source, None, 2)
        self.assertIs(result.outcome, CaptureOutcome.PROBED)
        self.assertIsNone(result.payload)
        self.assertEqual(len(reads), 3)
        self.assertEqual(metrics, [640, 480, 25.0, 3.5, 3.5, 3.5, 4])

    def test_physical_camera_is_disabled_by_default(self):
        with patch("backend.frame_capture.cv2.VideoCapture") as camera:
            with self.assertRaises(OSError):
                LocalCameraSource().open()
            camera.assert_not_called()

    def test_local_adapter_uses_one_handle_and_releases_it(self):
        selected = WindowsCamera(1, "Synthetic camera", "a"*64)
        with (patch("backend.frame_capture.cv2.VideoCapture") as camera,
              patch("backend.frame_capture.windows_cameras", return_value=(selected,))):
            handle = camera.return_value
            handle.open.return_value = True
            handle.getBackendName.return_value = "MSMF"
            handle.get.side_effect = (640.0, 480.0)
            handle.read.return_value = (True, blank())
            source = LocalCameraSource(selected, enabled=True)
            try:
                source.open()
                self.assertEqual(source.read().shape, (480, 640, 3))
            finally:
                source.close()
            source.close()
            handle.open.assert_called_once_with(1, cv2.CAP_MSMF)
            handle.release.assert_called_once()

    def test_camera_changes_and_additional_sources_fail_closed(self):
        selected = WindowsCamera(0, "Synthetic camera", "a"*64)
        changed = WindowsCamera(0, "Replacement camera", "b"*64)
        for cameras in ((), (changed,), (selected, changed)):
            with (patch("backend.frame_capture.windows_cameras", return_value=cameras),
                  patch("backend.frame_capture.cv2.VideoCapture") as camera):
                with self.assertRaises(OSError):
                    LocalCameraSource(selected, enabled=True).open()
                camera.assert_not_called()

    def test_invalid_negotiation_releases_camera(self):
        selected = WindowsCamera(0, "Synthetic camera", "a"*64)
        with (patch("backend.frame_capture.windows_cameras", return_value=(selected,)),
              patch("backend.frame_capture.cv2.VideoCapture") as camera):
            handle = camera.return_value
            handle.getBackendName.return_value = "MSMF"
            handle.get.side_effect = (float("nan"), 480.0)
            with self.assertRaises(OSError):
                LocalCameraSource(selected, enabled=True).open()
            handle.release.assert_called_once()

    def test_replaced_camera_cannot_release_a_frame(self):
        selected = WindowsCamera(0, "Synthetic camera", "a"*64)
        with (patch("backend.frame_capture.windows_cameras", side_effect=[(selected,)]*3 + [()]),
              patch("backend.frame_capture.cv2.VideoCapture") as camera):
            handle = camera.return_value
            handle.getBackendName.return_value = "MSMF"
            handle.get.side_effect = (640.0, 480.0)
            handle.read.return_value = (True, blank())
            source = LocalCameraSource(selected, enabled=True)
            try:
                source.open()
                with self.assertRaises(OSError):
                    source.read()
            finally:
                source.close()
            handle.release.assert_called_once()


class CaptureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.models = Path(os.environ["FACEACCESS_VISION_MODELS"])
        cls.context = get_context("spawn")

    def check_capture(self, frames, expected, expected_reads):
        closed, reads = self.context.Event(), self.context.Value("i", 0)
        source = SourceFactory(frames, closed=closed, reads=reads)
        result = CaptureSupervisor(source, self.models).capture()
        self.assertIs(result.outcome, expected)
        self.assertTrue(closed.is_set())
        self.assertEqual(reads.value, expected_reads)
        if expected is not CaptureOutcome.CAPTURED:
            self.assertIsNone(result.payload)
        return result

    def test_retries_then_hands_off_only_the_normalized_embedding(self):
        result = self.check_capture((blank, blurred, portrait), CaptureOutcome.CAPTURED, 3)
        self.assertEqual(len(result.payload), 512)
        self.assertAlmostEqual(hypot(*struct.unpack("<128f", result.payload)), 1.0, places=6)
        self.assertNotIn("payload", repr(result))

    def test_preinitialized_capture_uses_a_fresh_source_and_frame_budget_each_time(self):
        closed, reads = self.context.Event(), self.context.Value("i", 0)
        source = ObservedChallengeFactory(closed, reads)
        capture = _PreinitializedCapture(source, self.models)
        self.addCleanup(capture.worker.close)
        self.assertEqual(capture.worker.call("ready", time.monotonic()+8, None), {"ready": True})
        self.assertFalse(closed.is_set())
        self.assertEqual(reads.value, 0)
        pid = capture.worker._process.pid
        for attempt in range(1, 3):
            closed.clear()
            result = capture.capture(None, deadline=time.monotonic()+5, attempt=uuid4().hex, binding="1"*64)
            self.assertIs(result.outcome, CaptureOutcome.CHALLENGE_PASSED)
            self.assertEqual(len(result.payload), 512)
            self.assertTrue(closed.is_set())
            self.assertEqual(reads.value, 3*attempt)
            self.assertEqual(capture.worker._process.pid, pid)

    def test_preinitialized_capture_rejects_unverified_artifacts_before_opening_source(self):
        closed, reads = self.context.Event(), self.context.Value("i", 0)
        with TemporaryDirectory() as directory:
            models = Path(directory)
            (models / "face_detection_yunet_2023mar.onnx").write_bytes(bytes(232_589))
            capture = _PreinitializedCapture(SourceFactory((portrait,), closed=closed, reads=reads), models)
            try:
                with self.assertRaises(VerificationUnavailable):
                    capture.worker.call("ready", time.monotonic()+8, None)
            finally:
                capture.worker.close()
            self.assertFalse(closed.is_set())
            self.assertEqual(reads.value, 0)

    def test_third_frame_exhausts_budget_without_reading_a_fourth(self):
        self.check_capture((blank, blurred, blank, portrait), CaptureOutcome.NO_FACE, 3)

    def test_multiple_faces_stop_before_second_read(self):
        self.check_capture((paired, portrait), CaptureOutcome.MULTIPLE_FACES, 1)

    def test_invalid_empty_and_failed_sources_close(self):
        for frames, expected, count in (
            ((invalid, portrait), CaptureOutcome.INVALID_INPUT, 1),
            ((), CaptureOutcome.NO_FRAME, 1),
            ((failure, portrait), CaptureOutcome.UNAVAILABLE, 1),
        ):
            with self.subTest(outcome=expected):
                self.check_capture(frames, expected, count)

    def test_open_and_read_stalls_time_out_and_reap_the_child(self):
        initial = {child.pid for child in active_children()}
        for stall in ("open", "read"):
            with self.subTest(stall=stall):
                entered, resume = self.context.Event(), self.context.Event()
                source = SourceFactory((portrait,), stall, entered, resume)
                start = time.monotonic()
                result = CaptureSupervisor(source, self.models).capture()
                elapsed = time.monotonic() - start
                self.assertTrue(entered.is_set())
                self.assertIs(result.outcome, CaptureOutcome.TIMED_OUT)
                self.assertIsNone(result.payload)
                self.assertGreaterEqual(elapsed, 5.0)
                self.assertLess(elapsed, 7.0)
                self.assertEqual({child.pid for child in active_children()}, initial)
        self.check_capture((portrait,), CaptureOutcome.CAPTURED, 1)

    def test_cancel_discards_inflight_result_and_second_attempt_is_busy(self):
        entered, resume = self.context.Event(), self.context.Event()
        source = SourceFactory((portrait,), "read", entered, resume)
        supervisor = CaptureSupervisor(source, self.models)
        other = CaptureSupervisor(partial(SyntheticFrameSource, (portrait,)), self.models)
        cancel = Event()
        initial = {child.pid for child in active_children()}
        with ThreadPoolExecutor(max_workers=1) as executor:
            pending = executor.submit(supervisor.capture, cancel)
            try:
                self.assertTrue(entered.wait(timeout=4))
                self.assertIs(other.capture().outcome, CaptureOutcome.BUSY)
                cancel.set()
                resume.set()
                result = pending.result(timeout=2)
                self.assertIs(result.outcome, CaptureOutcome.CANCELLED)
                self.assertIsNone(result.payload)
            finally:
                cancel.set()
                resume.set()
        self.assertEqual({child.pid for child in active_children()}, initial)
        self.assertIs(other.capture(cancel).outcome, CaptureOutcome.CANCELLED)
        self.assertIs(other.capture().outcome, CaptureOutcome.CAPTURED)
