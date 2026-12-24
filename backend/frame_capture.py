"""Local frame sources. Physical capture requires trusted explicit configuration."""

from collections.abc import Callable, Iterator
from typing import Protocol

from .face_alignment import _bounded_size

import cv2
import numpy as np


class FrameSource(Protocol):
    def open(self) -> None: ...
    def read(self) -> np.ndarray | None: ...
    def close(self) -> None: ...


class LocalCameraSource:
    """Own a single local OpenCV handle inside the supervised capture child."""

    def __init__(self, camera_index: int = 0, *, enabled: bool = False):
        self._index = camera_index
        self._enabled = enabled
        self._camera: cv2.VideoCapture | None = None

    def open(self) -> None:
        if (self._enabled is not True or type(self._index) is not int or self._index < 0
                or self._camera is not None):
            raise OSError("Local camera unavailable")
        self._camera = cv2.VideoCapture()
        if not self._camera.open(self._index):
            raise OSError("Local camera unavailable")
        self._camera.set(cv2.CAP_PROP_FRAME_WIDTH, 640)
        self._camera.set(cv2.CAP_PROP_FRAME_HEIGHT, 480)
        width = self._camera.get(cv2.CAP_PROP_FRAME_WIDTH)
        height = self._camera.get(cv2.CAP_PROP_FRAME_HEIGHT)
        if not (width.is_integer() and height.is_integer() and _bounded_size(int(width), int(height))):
            raise OSError("Local camera dimensions unavailable")

    def read(self) -> np.ndarray:
        if self._camera is None:
            raise OSError("Local camera unavailable")
        ready, frame = self._camera.read()
        if not ready or frame is None:
            raise OSError("Local camera frame unavailable")
        return frame

    def close(self) -> None:
        if self._camera is not None:
            try:
                self._camera.release()
            finally:
                self._camera = None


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
