"""Local frame sources. Physical capture requires trusted explicit configuration."""

from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from hashlib import sha256
from math import isfinite
from time import monotonic
from typing import Protocol

from .face_alignment import _bounded_size, _valid_frame

import cv2
import numpy as np


class FrameSource(Protocol):
    def open(self) -> None: ...
    def read(self) -> np.ndarray | None: ...
    def close(self) -> None: ...


@dataclass(frozen=True)
class WindowsCamera:
    index: int
    name: str
    selection: str = field(repr=False)
    backend: int = cv2.CAP_MSMF


def windows_cameras():
    from cv2_enumerate_cameras import enumerate_cameras

    backend = next((candidate for candidate in (cv2.CAP_MSMF, cv2.CAP_DSHOW)
                    if cv2.videoio_registry.hasBackend(candidate)), None)
    if backend is None:
        return ()
    return tuple(WindowsCamera(item.index, item.name,
                 sha256(f"{backend}:{item.path.casefold()}".encode()).hexdigest() if item.path else "", backend)
                 for item in enumerate_cameras(backend))


def select_windows_camera(selection):
    cameras = windows_cameras()
    if len(cameras) != 1 or not cameras[0].selection or cameras[0].selection != selection:
        raise OSError("Exactly one selected Windows camera is required")
    return cameras[0]


class LocalCameraSource:
    """Own a single local OpenCV handle inside the supervised capture child."""

    def __init__(self, selection: WindowsCamera | None = None, *, enabled: bool = False):
        self._selection = selection
        self._enabled = enabled
        self._camera: cv2.VideoCapture | None = None
        self.dimensions = None
        self.open_ms = self.read_ms = 0.0

    def _verify_device(self):
        if select_windows_camera(self._selection.selection) != self._selection:
            raise OSError("Local camera selection changed")

    def open(self) -> None:
        if (self._enabled is not True or not isinstance(self._selection, WindowsCamera)
                or self._camera is not None):
            raise OSError("Local camera unavailable")
        self._verify_device()
        started = monotonic()
        self._camera = cv2.VideoCapture()
        try:
            backend = self._selection.backend
            if (not self._camera.open(self._selection.index, backend)
                    or self._camera.getBackendName() != cv2.videoio_registry.getBackendName(backend)):
                raise OSError("Local camera unavailable")
            self._camera.set(cv2.CAP_PROP_FRAME_WIDTH, 640)
            self._camera.set(cv2.CAP_PROP_FRAME_HEIGHT, 480)
            size = (self._camera.get(cv2.CAP_PROP_FRAME_WIDTH), self._camera.get(cv2.CAP_PROP_FRAME_HEIGHT))
            if not (all(isfinite(value) and int(value) == value for value in size)
                    and _bounded_size(*(int(value) for value in size))):
                raise OSError("Local camera dimensions unavailable")
            self._verify_device()
            self.dimensions = tuple(map(int, size))
            self.open_ms = (monotonic()-started)*1000
        except Exception:
            self.close()
            raise

    def read(self) -> np.ndarray:
        if self._camera is None:
            raise OSError("Local camera unavailable")
        self._verify_device()
        started = monotonic()
        ready, frame = self._camera.read()
        self.read_ms = (monotonic()-started)*1000
        if not ready or not _valid_frame(frame) or frame.shape[:2] != self.dimensions[::-1]:
            raise OSError("Local camera frame unavailable")
        self._verify_device()
        return frame

    def close(self) -> None:
        if self._camera is not None:
            try:
                self._camera.release()
            finally:
                self._camera = None
                self.dimensions = None


class SyntheticFrameSource:
    """Generate one deterministic fixture per read, inside the capture child."""

    def __init__(self, frames: tuple[Callable[[], np.ndarray], ...]):
        self._frames = frames
        self._pending: Iterator[Callable[[], np.ndarray]] | None = None

    def open(self) -> None:
        self._pending = iter(self._frames)

    def read(self) -> np.ndarray | None:
        if self._pending is None:
            raise OSError("Synthetic source unavailable")
        make_frame = next(self._pending, None)
        return make_frame() if make_frame is not None else None

    def close(self) -> None:
        self._pending = None


class SyntheticChallengeSource(SyntheticFrameSource):
    """Deliver an isolated prompt only to the trusted procedural turn fixture."""

    def __init__(self, baseline, turn, recenter):
        super().__init__((baseline, self._turn_frame, recenter))
        self._respond = turn
        self._direction = None

    def prompt(self, direction: str) -> None:
        if self._direction is not None or direction not in {"LEFT", "RIGHT"}:
            raise ValueError("Invalid synthetic challenge prompt")
        self._direction = direction

    def _turn_frame(self) -> np.ndarray:
        if self._direction is None:
            raise OSError("Synthetic challenge prompt unavailable")
        return self._respond(self._direction)

    def close(self) -> None:
        self._direction = None
        super().close()
