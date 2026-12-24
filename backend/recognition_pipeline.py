"""Private synthetic recognition composition with a single attempt deadline."""

import base64
import json
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, field
from functools import partial
from hashlib import sha256
from multiprocessing import get_context
from threading import Lock
from time import monotonic
from uuid import uuid4

from .activation_crypto import VerificationUnavailable
from .activation_runtime import PrivateClient
from .capture_supervisor import CaptureOutcome, CaptureResult, run_preinitialized_capture
from .device_tls import DevicePeer
from .frame_capture import SyntheticChallengeSource
from .head_turn import HEAD_TURN_POLICY
from .recognition_custody import RECOGNITION_REQUEST_LIMIT, recognition_custody_provider
from .recognition_reader import RECOGNITION_SNAPSHOT_LIMIT, run_recognition_reader

_ATTEMPT_SECONDS = 5.0
_POLL_SECONDS = 0.025
_RECOGNITION_SLOT = Lock()


@dataclass(frozen=True)
class RecognitionResult:
    outcome: str
    subject: tuple[int, int] | None = field(default=None, repr=False)


class _Stopped(Exception):
    pass


def _remaining(deadline, cancel):
    if cancel is not None and cancel.is_set():
        raise _Stopped("CANCELLED")
    seconds = deadline-monotonic()
    if seconds <= 0:
        raise _Stopped("TIMED_OUT")
    return seconds


def _run_worker(target, connection, options, started):
    started.set()
    target(connection, options)


class _RecognitionWorker:
    """Own an isolated subprocess and discard its pipe if an in-flight call stops."""

    def __init__(self, target, options, **limits):
        self._target, self._options, self._limits = target, options, limits
        self._process = self._connection = self._client = self._started = None

    def start(self):
        spawn = get_context("spawn")
        connection, peer = spawn.Pipe()
        started = spawn.Event()
        process = spawn.Process(target=_run_worker, args=(self._target, peer, self._options, started))
        try:
            process.start()
        except BaseException:
            connection.close()
            process.close()
            raise
        finally:
            peer.close()
        self._process, self._connection, self._started = process, connection, started
        self._client = PrivateClient(connection, **self._limits)

    def wait_started(self, deadline):
        if not self._started.wait(max(0, deadline-monotonic())) or not self._process.is_alive():
            raise VerificationUnavailable("Recognition worker startup failed")

    def close(self):
        process, connection = self._process, self._connection
        self._process = self._connection = self._client = self._started = None
        if process is None:
            return
        try:
            self._stop(process)
        finally:
            try:
                process.close()
            finally:
                connection.close()

    @staticmethod
    def _stop(process):
        if process.is_alive():
            try:
                process.kill()
            except ProcessLookupError:
                pass
        process.join()

    def call(self, operation, attempt_deadline, cancel, **parameters):
        _remaining(attempt_deadline, cancel)
        if self._process is None or not self._process.is_alive():
            self.close()
            self.start()
        _remaining(attempt_deadline, cancel)
        # Sending a large pipe message can block too. Supervise the complete IPC exchange.
        with ThreadPoolExecutor(max_workers=1) as executor:
            pending = executor.submit(self._client.call, operation, **parameters)
            try:
                while True:
                    try:
                        result = pending.result(timeout=min(_remaining(attempt_deadline, cancel), _POLL_SECONDS))
                    except TimeoutError:
                        continue
                    _remaining(attempt_deadline, cancel)
                    return result
            except _Stopped:
                # Let the killed peer unblock the exchange before closing its local pipe handle.
                self._stop(self._process)
                executor.shutdown(wait=True)
                self.close()
                raise
            except VerificationUnavailable:
                if self._connection.closed:
                    self.close()
                raise


class _RecognitionPipeline:
    def __init__(self, reader, capture, custody):
        self._reader, self._capture, self._custody = reader, capture, custody

    def recognize(self, peer, cancel=None):
        if not _RECOGNITION_SLOT.acquire(blocking=False):
            return RecognitionResult("BUSY")
        deadline = monotonic()+_ATTEMPT_SECONDS
        try:
            if not isinstance(peer, DevicePeer):
                return RecognitionResult("UNAVAILABLE")
            return self._recognize(peer, deadline, cancel)
        except _Stopped as error:
            return RecognitionResult(error.args[0])
        except Exception:
            return RecognitionResult("UNAVAILABLE")
        finally:
            _RECOGNITION_SLOT.release()

    def _recognize(self, peer, deadline, cancel):
        verified = dict(organization=peer.organization, device=peer.device, fingerprint=peer.fingerprint,
                        not_before=peer.not_before.isoformat(), expires=peer.expires.isoformat())
        snapshot = self._reader.call("snapshot", deadline, cancel, peer=verified, deadline=deadline)
        if snapshot is None or snapshot["status"] != "READY":
            return RecognitionResult("UNAVAILABLE")

        attempt = uuid4().hex
        binding = sha256(json.dumps((attempt, verified, snapshot["point_id"], snapshot["snapshot"],
                                     HEAD_TURN_POLICY, deadline), separators=(",", ":")).encode()).hexdigest()
        captured = self._capture.capture(cancel, deadline=deadline, attempt=attempt, binding=binding)
        if captured.outcome is not CaptureOutcome.CHALLENGE_PASSED:
            return RecognitionResult(captured.outcome.value)
        try:
            matched = self._custody.call("match", deadline, cancel, org=peer.organization,
                query_embedding=base64.b64encode(captured.payload).decode("ascii"), templates=snapshot["templates"])
        finally:
            del captured

        outcome, subject = matched["outcome"], matched["subject_id"]
        if outcome == "MATCH":
            if type(subject) is not int or not any(row["subject"] == subject for row in snapshot["templates"]):
                return RecognitionResult("UNAVAILABLE")
        elif outcome not in {"UNKNOWN", "AMBIGUOUS"} or subject is not None:
            return RecognitionResult("UNAVAILABLE")

        if self._reader.call("revalidate", deadline, cancel, peer=verified, deadline=deadline,
                             snapshot=snapshot["snapshot"]) is not True:
            return RecognitionResult("UNAVAILABLE")
        _remaining(deadline, cancel)
        return RecognitionResult(outcome, (peer.organization, subject) if outcome == "MATCH" else None)


class _PreinitializedCapture:
    def __init__(self, source_factory, models):
        self.worker = _RecognitionWorker(run_preinitialized_capture, (source_factory, models),
                                         request_limit=256, response_limit=1024)

    def capture(self, cancel, *, deadline, attempt, binding):
        result = self.worker.call("challenge", deadline, cancel, deadline=deadline, attempt=attempt, binding=binding)
        try:
            if result["attempt"] != attempt or result["binding"] != binding:
                raise ValueError("Unbound capture reply")
            outcome = CaptureOutcome(result["outcome"])
            if outcome is CaptureOutcome.CHALLENGE_PASSED:
                payload = base64.b64decode(result["embedding"], validate=True)
                if len(payload) != 512 or set(result) != {"outcome", "attempt", "binding", "embedding"}:
                    raise ValueError("Invalid challenge output")
                return CaptureResult(outcome, payload)
            if (outcome not in {CaptureOutcome.INCONCLUSIVE, CaptureOutcome.SUSPECTED_PRESENTATION_ATTACK,
                                CaptureOutcome.UNAVAILABLE, CaptureOutcome.TIMED_OUT}
                    or set(result) != {"outcome", "attempt", "binding"}):
                raise ValueError("Invalid challenge outcome")
        except (KeyError, TypeError, ValueError):
            outcome = CaptureOutcome.UNAVAILABLE
        if outcome in {CaptureOutcome.UNAVAILABLE, CaptureOutcome.TIMED_OUT}:
            self.worker.close()
        return CaptureResult(outcome)


@contextmanager
def isolated_recognition(models, frames, *, db_options, keys):
    """Run trusted synthetic sources with separate reader and custody processes."""
    reader = _RecognitionWorker(run_recognition_reader, db_options, response_limit=RECOGNITION_SNAPSHOT_LIMIT)
    custody = _RecognitionWorker(recognition_custody_provider, keys, request_limit=RECOGNITION_REQUEST_LIMIT)
    capture = _PreinitializedCapture(partial(SyntheticChallengeSource, *frames), models)
    try:
        startup_deadline = monotonic()+8
        reader.start()
        custody.start()
        capture.worker.start()
        reader.wait_started(startup_deadline)
        custody.wait_started(startup_deadline)
        if capture.worker.call("ready", startup_deadline, None) != {"ready": True}:
            raise VerificationUnavailable("Recognition capture startup failed")
        yield _RecognitionPipeline(reader, capture, custody)
    finally:
        try:
            reader.close()
        finally:
            try:
                custody.close()
            finally:
                capture.worker.close()
