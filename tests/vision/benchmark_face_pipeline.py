"""Serial CPU benchmark for the isolated synthetic Step 57 pipeline."""

import os
import platform
from importlib.metadata import version
from pathlib import Path
from time import perf_counter_ns
from unittest.mock import patch

# Constrain NumPy's native worker pool before loading it.
os.environ["OPENBLAS_NUM_THREADS"] = "1"
os.environ["OMP_NUM_THREADS"] = "1"

from backend import face_alignment
from backend.face_alignment import FaceAlignment, FaceOutcome
from backend.face_matching import MatchOutcome, TemplateCandidate, encode_embedding, match_templates

import cv2
import numpy as np

from .synthetic_faces import portrait

_COUNTS = (1, 100, 1000)
_WARMUPS = 10
_RUNS = 100
_STAGES = ("decode", "detect", "align", "embed", "match", "end_to_end")


def main() -> None:
    directory = Path(os.environ["FACEACCESS_VISION_MODELS"])
    start = perf_counter_ns()
    pipeline = FaceAlignment.from_directory(directory)
    cold_load_ms = (perf_counter_ns() - start) / 1_000_000
    if cv2.getNumThreads() != 1:
        raise RuntimeError("Benchmark requires one OpenCV thread")

    image = portrait()
    encoded_ok, buffer = cv2.imencode(".png", image)
    if not encoded_ok:
        raise RuntimeError("Could not encode the synthetic benchmark frame")
    encoded = buffer.tobytes()
    reference = pipeline.embed(pipeline.align_frame(image))
    if reference.outcome is not FaceOutcome.EMBEDDED:
        raise RuntimeError("Verified models did not process the synthetic reference")
    rng = np.random.default_rng(57)
    candidates = (TemplateCandidate(1, 1, reference.payload),) + tuple(
        TemplateCandidate(1, subject, encode_embedding(rng.standard_normal(128, dtype=np.float32)))
        for subject in range(2, max(_COUNTS)+1)
    )

    # Mark boundaries around the real calls without including setup in the timed samples.
    stamps: list[int] = []
    letterbox = face_alignment._letterbox
    native_aligner = pipeline._aligner

    def mark_detection(frame):
        stamps.append(perf_counter_ns())
        return letterbox(frame)

    class TimedAligner:
        def alignCrop(self, frame, face):
            stamps.append(perf_counter_ns())
            return native_aligner.alignCrop(frame, face)

        def feature(self, crop):
            return native_aligner.feature(crop)

    def sample(pool):
        stamps.clear()
        stamps.append(perf_counter_ns())
        aligned = pipeline.align_png(encoded)
        stamps.append(perf_counter_ns())
        if aligned.outcome is not FaceOutcome.ALIGNED:
            raise RuntimeError("Timed synthetic alignment failed")
        embedded = pipeline.embed(aligned)
        stamps.append(perf_counter_ns())
        if embedded.outcome is not FaceOutcome.EMBEDDED:
            raise RuntimeError("Timed synthetic extraction failed")
        match = match_templates(1, embedded.payload, pool)
        stamps.append(perf_counter_ns())
        if match.outcome is not MatchOutcome.MATCH or match.subject_id != 1:
            raise RuntimeError("Timed synthetic match failed")
        return np.diff(stamps) / 1_000_000

    timings = {}
    with patch.object(face_alignment, "_letterbox", new=mark_detection), \
            patch.object(pipeline, "_aligner", new=TimedAligner()):
        for count in _COUNTS:
            pool = candidates[:count]
            for _ in range(_WARMUPS):
                sample(pool)
            samples = np.array([sample(pool) for _ in range(_RUNS)])
            totals = samples.sum(axis=1)
            timings[count] = np.percentile(np.column_stack((samples, totals)), (50, 95), axis=0)

    print(f"Python {platform.python_version()} | OpenCV {cv2.__version__} "
          f"(headless {version('opencv-python-headless')}) | NumPy {np.__version__}")
    print(f"YuNet 2023mar | SFace 2021dec | frame {image.shape[1]}x{image.shape[0]} | PNG {len(encoded)} bytes")
    print(f"Serial CPU slot | OpenCV threads {cv2.getNumThreads()} | {_WARMUPS} warm-ups and {_RUNS} timed runs per size")
    print(f"Cold model verification and loading: {cold_load_ms:.3f} ms")
    print("templates stage p50_ms p95_ms")
    for count, (p50, p95) in timings.items():
        for stage, median, upper in zip(_STAGES, p50, p95, strict=True):
            print(f"{count} {stage} {median:.3f} {upper:.3f}")


if __name__ == "__main__":
    main()
