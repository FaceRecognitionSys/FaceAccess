"""Offline CPU face detection, alignment and feature extraction on synthetic fixtures."""

import os
from dataclasses import dataclass, field
from enum import Enum
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
from threading import Lock

# OpenCV reads its decoder limits when its image codecs are initialized.
_MAX_PIXELS = 921_600
os.environ["OPENCV_IO_MAX_IMAGE_PIXELS"] = str(_MAX_PIXELS)

import cv2
import numpy as np

from .face_matching import encode_embedding

_MAX_PNG_BYTES = 2 * 1024 * 1024
_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_PNG_END = b"\x00\x00\x00\x00IEND\xaeB\x60\x82"
_INPUT_SIZE = 640
_CROP_SIZE = 112
_CPU_SLOT = Lock()
_YUNET = (
    "face_detection_yunet_2023mar.onnx", 232_589,
    "8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4",
)
_SFACE = (
    "face_recognition_sface_2021dec.onnx", 38_696_353,
    "0ba9fbfa01b5270c96627c4ef784da859931e02f04419c829e83484087c34e79",
)


class FaceOutcome(str, Enum):
    ALIGNED = "ALIGNED"
    EMBEDDED = "EMBEDDED"
    INVALID_INPUT = "INVALID_INPUT"
    UNAVAILABLE = "UNAVAILABLE"
    NO_FACE = "NO_FACE"
    MULTIPLE_FACES = "MULTIPLE_FACES"
    POOR_QUALITY = "POOR_QUALITY"


@dataclass(frozen=True)
class AlignmentResult:
    outcome: FaceOutcome
    crop: np.ndarray | None = field(default=None, repr=False, compare=False)
    geometry: np.ndarray | None = field(default=None, repr=False, compare=False)


@dataclass(frozen=True)
class EmbeddingResult:
    outcome: FaceOutcome
    payload: bytes | None = field(default=None, repr=False, compare=False)


def _verified_model(directory: Path, artifact: tuple[str, int, str]) -> np.ndarray:
    filename, size, digest = artifact
    with (directory / filename).open("rb") as file:
        payload = file.read(size + 1)
    if len(payload) != size or sha256(payload).hexdigest() != digest:
        raise ValueError("Vision artifact failed integrity verification")
    return np.frombuffer(payload, dtype=np.uint8)


def _verified_models(directory: Path) -> tuple[np.ndarray, np.ndarray]:
    return _verified_model(directory, _YUNET), _verified_model(directory, _SFACE)


def _bounded_size(width: int, height: int) -> bool:
    return 64 <= width <= 1280 and 64 <= height <= 1280 and width * height <= _MAX_PIXELS


def _png_size(encoded: bytes) -> tuple[int, int] | None:
    if (not isinstance(encoded, bytes) or not 45 <= len(encoded) <= _MAX_PNG_BYTES
            or not encoded.startswith(_PNG_SIGNATURE + b"\x00\x00\x00\x0dIHDR")
            or not encoded.endswith(_PNG_END)):
        return None
    width, height = unpack_from(">II", encoded, 16)
    return (width, height) if _bounded_size(width, height) else None


def _valid_frame(frame: np.ndarray) -> bool:
    return (isinstance(frame, np.ndarray) and frame.dtype == np.uint8 and frame.ndim == 3
            and frame.shape[2] == 3 and _bounded_size(frame.shape[1], frame.shape[0]))


def _letterbox(frame: np.ndarray) -> tuple[np.ndarray, tuple[int, int], tuple[float, float]]:
    height, width = frame.shape[:2]
    ratio = _INPUT_SIZE / max(width, height)
    size = (round(width * ratio), round(height * ratio))
    left, top = ((_INPUT_SIZE - dimension) // 2 for dimension in size)
    resized = cv2.resize(frame, size, interpolation=cv2.INTER_AREA if ratio < 1 else cv2.INTER_LINEAR)
    canvas = np.zeros((_INPUT_SIZE, _INPUT_SIZE, 3), dtype=np.uint8)
    canvas[top:top + size[1], left:left + size[0]] = resized
    return canvas, (left, top), (size[0] / width, size[1] / height)


def _restore(face: np.ndarray, padding: tuple[int, int], scale: tuple[float, float]) -> np.ndarray:
    restored = face.astype(np.float32, copy=True)
    coordinates = restored[:14].reshape(7, 2)
    coordinates[0] -= padding
    coordinates[2:] -= padding
    coordinates /= scale
    return restored


def _usable_face(face: np.ndarray, width: int, height: int) -> bool:
    x, y, box_width, box_height = face[:4]
    if not (0 <= x and 0 <= y and box_width >= 64 and box_height >= 64
            and x + box_width <= width and y + box_height <= height):
        return False
    points = face[4:14].reshape(5, 2)
    return (bool(np.all(points >= 0) and np.all(points < (width, height)))
            and len(np.unique(points, axis=0)) == 5
            and cv2.contourArea(cv2.convexHull(points)) >= 1.0)


class FaceAlignment:
    """Owns the verified CPU models and returns biometric material only to local callers."""

    def __init__(self, detector: cv2.FaceDetectorYN | None, aligner: cv2.FaceRecognizerSF | None):
        self._detector = detector
        self._aligner = aligner

    @classmethod
    def from_directory(cls, directory: Path) -> "FaceAlignment":
        if not _CPU_SLOT.acquire(blocking=False):
            return cls(None, None)
        try:
            return cls._from_verified_models(*_verified_models(directory))
        except (OSError, ValueError, cv2.error):
            return cls(None, None)
        finally:
            _CPU_SLOT.release()

    @classmethod
    def _from_verified_models(cls, detector_model: np.ndarray, aligner_model: np.ndarray) -> "FaceAlignment":
        cv2.setNumThreads(1)
        backend, target = cv2.dnn.DNN_BACKEND_OPENCV, cv2.dnn.DNN_TARGET_CPU
        config = np.empty(0, dtype=np.uint8)
        detector = cv2.FaceDetectorYN.create(
            "onnx", detector_model, config, (_INPUT_SIZE, _INPUT_SIZE), 0.90, 0.30, 5000, backend, target,
        )
        aligner = cv2.FaceRecognizerSF.create("onnx", aligner_model, config, backend, target)
        return cls(detector, aligner)

    def align_png(self, encoded: bytes) -> AlignmentResult:
        size = _png_size(encoded)
        if size is None:
            return AlignmentResult(FaceOutcome.INVALID_INPUT)
        return self._align(encoded, size)

    def align_frame(self, frame: np.ndarray, *, include_geometry: bool = False) -> AlignmentResult:
        if not _valid_frame(frame):
            return AlignmentResult(FaceOutcome.INVALID_INPUT)
        return self._align(frame, include_geometry=include_geometry)

    def embed(self, alignment: AlignmentResult) -> EmbeddingResult:
        if (not isinstance(alignment, AlignmentResult) or not isinstance(alignment.outcome, FaceOutcome)
                or alignment.outcome is FaceOutcome.EMBEDDED):
            return EmbeddingResult(FaceOutcome.INVALID_INPUT)
        if alignment.outcome is not FaceOutcome.ALIGNED:
            return EmbeddingResult(alignment.outcome)
        crop = alignment.crop
        if not _valid_frame(crop) or crop.shape[:2] != (_CROP_SIZE, _CROP_SIZE):
            return EmbeddingResult(FaceOutcome.INVALID_INPUT)
        if self._aligner is None or not _CPU_SLOT.acquire(blocking=False):
            return EmbeddingResult(FaceOutcome.UNAVAILABLE)
        try:
            feature = self._aligner.feature(np.ascontiguousarray(crop))
            return EmbeddingResult(FaceOutcome.EMBEDDED, encode_embedding(feature))
        except (cv2.error, ValueError):
            return EmbeddingResult(FaceOutcome.UNAVAILABLE)
        finally:
            _CPU_SLOT.release()

    def _align(self, source: bytes | np.ndarray, png_size: tuple[int, int] | None = None, *,
               include_geometry: bool = False) -> AlignmentResult:
        if self._detector is None or self._aligner is None or not _CPU_SLOT.acquire(blocking=False):
            return AlignmentResult(FaceOutcome.UNAVAILABLE)
        try:
            if png_size is not None:
                try:
                    frame = cv2.imdecode(np.frombuffer(source, dtype=np.uint8),
                                         cv2.IMREAD_COLOR | cv2.IMREAD_IGNORE_ORIENTATION)
                except cv2.error:
                    return AlignmentResult(FaceOutcome.INVALID_INPUT)
                if not _valid_frame(frame) or (frame.shape[1], frame.shape[0]) != png_size:
                    return AlignmentResult(FaceOutcome.INVALID_INPUT)
            else:
                frame = np.ascontiguousarray(source)

            canvas, padding, scale = _letterbox(frame)
            _, faces = self._detector.detect(canvas)
            if faces is None or faces.size == 0:
                return AlignmentResult(FaceOutcome.NO_FACE)
            if faces.ndim != 2 or faces.shape[1] != 15:
                return AlignmentResult(FaceOutcome.UNAVAILABLE)
            if len(faces) > 1:
                return AlignmentResult(FaceOutcome.MULTIPLE_FACES)
            if not np.isfinite(faces[0]).all():
                return AlignmentResult(FaceOutcome.POOR_QUALITY)

            face = _restore(faces[0], padding, scale)
            if not _usable_face(face, frame.shape[1], frame.shape[0]):
                return AlignmentResult(FaceOutcome.POOR_QUALITY)
            crop = self._aligner.alignCrop(frame, face)
            if not isinstance(crop, np.ndarray) or crop.shape != (_CROP_SIZE, _CROP_SIZE, 3) or crop.dtype != np.uint8:
                return AlignmentResult(FaceOutcome.UNAVAILABLE)
            gray = cv2.cvtColor(crop, cv2.COLOR_BGR2GRAY)
            if cv2.Laplacian(gray, cv2.CV_64F).var() < 50:
                return AlignmentResult(FaceOutcome.POOR_QUALITY)
            return AlignmentResult(FaceOutcome.ALIGNED, crop, face[:14] if include_geometry else None)
        except cv2.error:
            return AlignmentResult(FaceOutcome.UNAVAILABLE)
        finally:
            _CPU_SLOT.release()
