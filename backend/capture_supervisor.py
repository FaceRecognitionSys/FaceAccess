"""Run bounded, process-isolated capture for enrollment and recognition."""

import base64
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from multiprocessing import get_context
from multiprocessing.connection import Connection, wait
from pathlib import Path
from threading import Event, Lock
from time import monotonic

from .activation_runtime import serve
from .face_alignment import FaceAlignment, FaceOutcome, _verified_models
from .frame_capture import FrameSource

_CAPTURE_SECONDS = 5.0
_FRAME_LIMIT = 3
_PAYLOAD_BYTES = 512
_MESSAGE_BYTES = _PAYLOAD_BYTES + 32
_CAPTURE_SLOT = Lock()


class CaptureOutcome(str, Enum):
    CAPTURED = "CAPTURED"
    INVALID_INPUT = "INVALID_INPUT"
    UNAVAILABLE = "UNAVAILABLE"
    NO_FRAME = "NO_FRAME"
    NO_FACE = "NO_FACE"
    MULTIPLE_FACES = "MULTIPLE_FACES"
    POOR_QUALITY = "POOR_QUALITY"
    BUSY = "BUSY"
    TIMED_OUT = "TIMED_OUT"
    CANCELLED = "CANCELLED"


@dataclass(frozen=True)
class CaptureResult:
    outcome: CaptureOutcome
    payload: bytes | None = field(default=None, repr=False, compare=False)


def _capture(source: FrameSource, load_pipeline: Callable[[], FaceAlignment], deadline: float) -> CaptureResult:
    if monotonic() >= deadline:
        return CaptureResult(CaptureOutcome.TIMED_OUT)
    source.open()
    if monotonic() >= deadline:
        return CaptureResult(CaptureOutcome.TIMED_OUT)
    pipeline = load_pipeline()
    last = CaptureOutcome.NO_FRAME
    for _ in range(_FRAME_LIMIT):
        if monotonic() >= deadline:
            return CaptureResult(CaptureOutcome.TIMED_OUT)
        frame = source.read()
        if monotonic() >= deadline:
            return CaptureResult(CaptureOutcome.TIMED_OUT)
        if frame is None:
            return CaptureResult(last)

        alignment = pipeline.align_frame(frame)
        del frame
        if monotonic() >= deadline:
            return CaptureResult(CaptureOutcome.TIMED_OUT)
        if alignment.outcome in (FaceOutcome.NO_FACE, FaceOutcome.POOR_QUALITY):
            last = CaptureOutcome(alignment.outcome.value)
            del alignment
            continue
        if alignment.outcome is not FaceOutcome.ALIGNED:
            return CaptureResult(CaptureOutcome(alignment.outcome.value))

        embedding = pipeline.embed(alignment)
        del alignment
        if monotonic() >= deadline:
            return CaptureResult(CaptureOutcome.TIMED_OUT)
        if embedding.outcome is FaceOutcome.EMBEDDED:
            return CaptureResult(CaptureOutcome.CAPTURED, embedding.payload)
        return CaptureResult(CaptureOutcome(embedding.outcome.value))
    return CaptureResult(last)


def _capture_attempt(source_factory, load_pipeline, deadline):
    try:
        source = source_factory()
        try:
            result = _capture(source, load_pipeline, deadline)
        finally:
            source.close()
    except Exception:
        result = CaptureResult(CaptureOutcome.UNAVAILABLE)
    return CaptureResult(CaptureOutcome.TIMED_OUT) if monotonic() >= deadline else result


def _capture_child(source_factory: Callable[[], FrameSource], models: Path, deadline: float,
                   sender: Connection) -> None:
    with sender:
        result = _capture_attempt(source_factory, lambda: FaceAlignment.from_directory(models), deadline)
        try:
            sender.send_bytes(result.outcome.value.encode("ascii") + b"\0" + (result.payload or b""))
        except OSError:
            # The supervisor may already have closed its end of the attempt.
            pass


def run_preinitialized_capture(connection, options):
    """Retain verified model bytes only. Never reuse a native graph after it sees a frame."""
    source_factory, models = options
    try:
        artifacts = _verified_models(models)
        first = FaceAlignment._from_verified_models(*artifacts)
    except Exception:
        connection.close()
        return

    def load_pipeline():
        nonlocal first
        if first is not None:
            pipeline, first = first, None
            return pipeline
        return FaceAlignment._from_verified_models(*artifacts)

    def dispatch(operation, *, deadline=None):
        if operation == "ready" and deadline is None:
            return {"ready": True}
        if operation != "capture" or deadline is None:
            return None
        result = _capture_attempt(source_factory, load_pipeline, deadline)
        response = {"outcome": result.outcome.value}
        if result.payload is not None:
            response["embedding"] = base64.b64encode(result.payload).decode("ascii")
        return response

    serve(connection, dispatch, request_limit=256, response_limit=1024)


def _receive_result(receiver: Connection) -> CaptureResult:
    status, separator, payload = receiver.recv_bytes(_MESSAGE_BYTES).partition(b"\0")
    outcome = CaptureOutcome(status.decode("ascii"))
    if not separator or (len(payload) != (_PAYLOAD_BYTES if outcome is CaptureOutcome.CAPTURED else 0)):
        return CaptureResult(CaptureOutcome.UNAVAILABLE)
    return CaptureResult(outcome, payload or None)


def _stop_reason(deadline: float, cancel: Event | None) -> CaptureOutcome | None:
    if cancel is not None and cancel.is_set():
        return CaptureOutcome.CANCELLED
    if monotonic() >= deadline:
        return CaptureOutcome.TIMED_OUT
    return None


class CaptureSupervisor:
    """Take a trusted source factory and return a single result over a private pipe."""

    def __init__(self, source_factory: Callable[[], FrameSource], model_directory: Path):
        self._source_factory = source_factory
        self._models = model_directory

    def capture(self, cancel: Event | None = None, *, deadline: float | None = None) -> CaptureResult:
        if not _CAPTURE_SLOT.acquire(blocking=False):
            return CaptureResult(CaptureOutcome.BUSY)
        capture_deadline = monotonic() + _CAPTURE_SECONDS
        deadline = capture_deadline if deadline is None else min(deadline, capture_deadline)
        child = None
        try:
            if (reason := _stop_reason(deadline, cancel)) is not None:
                return CaptureResult(reason)

            context = get_context("spawn")
            receiver, sender = context.Pipe(duplex=False)
            with receiver, sender:
                child = context.Process(target=_capture_child, args=(self._source_factory, self._models, deadline, sender))
                child.start()
                sender.close()

                while (reason := _stop_reason(deadline, cancel)) is None:
                    # The bounded response fits in the pipe. Wait for exit before reading, so
                    # even an incomplete response cannot block the supervisor.
                    remaining = max(0.0, deadline - monotonic())
                    if wait([child.sentinel], min(remaining, 0.025) if cancel is not None else remaining):
                        child.join()
                        reason = _stop_reason(deadline, cancel)
                        if reason is not None:
                            return CaptureResult(reason)
                        if child.exitcode != 0:
                            return CaptureResult(CaptureOutcome.UNAVAILABLE)
                        result = _receive_result(receiver)
                        reason = _stop_reason(deadline, cancel)
                        return CaptureResult(reason) if reason is not None else result
                return CaptureResult(reason)
        except (OSError, EOFError, ValueError, TypeError, AttributeError):
            return CaptureResult(_stop_reason(deadline, cancel) or CaptureOutcome.UNAVAILABLE)
        finally:
            if child is not None and child.pid is not None:
                if child.is_alive():
                    try:
                        child.kill()
                    except ProcessLookupError:
                        pass
                child.join()
            if child is not None:
                child.close()
            _CAPTURE_SLOT.release()
