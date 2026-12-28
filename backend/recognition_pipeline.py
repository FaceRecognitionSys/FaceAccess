"""Private synthetic recognition composition with a single attempt deadline."""

import base64
import json
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from functools import partial
from hashlib import sha256
from multiprocessing import get_context
from threading import Lock
from time import monotonic
from uuid import UUID, uuid4

from .activation_crypto import VerificationUnavailable
from .activation_runtime import PrivateClient
from .biometric_authorization import authorization_binding, run_biometric_authorization
from .lifecycle_authority import revision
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
    decision_id: str | None = None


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
    def __init__(self, reader, capture, custody, authorization):
        self._reader, self._capture, self._custody = reader, capture, custody
        self._authorization = authorization

    def recognize(self, peer, cancel=None, *, attempt_id=None):
        if not _RECOGNITION_SLOT.acquire(blocking=False):
            return RecognitionResult("BUSY")
        expires_at = datetime.now(timezone.utc)+timedelta(seconds=_ATTEMPT_SECONDS)
        deadline = monotonic()+_ATTEMPT_SECONDS
        try:
            if not isinstance(peer, DevicePeer):
                return RecognitionResult("UNAVAILABLE")
            return self._recognize(peer, deadline, expires_at, cancel, attempt_id or uuid4())
        except _Stopped as error:
            return RecognitionResult(error.args[0])
        except Exception:
            return RecognitionResult("UNAVAILABLE")
        finally:
            _RECOGNITION_SLOT.release()

    def _recognize(self, peer, deadline, expires_at, cancel, attempt_id):
        verified = dict(organization=peer.organization, device=peer.device, fingerprint=peer.fingerprint,
                        not_before=peer.not_before.isoformat(), expires=peer.expires.isoformat())
        snapshot = self._reader.call("snapshot", deadline, cancel, peer=verified, deadline=deadline)
        if snapshot is None or snapshot["status"] != "READY":
            return RecognitionResult("UNAVAILABLE")

        attempt = attempt_id.hex
        binding = sha256(json.dumps((attempt, verified, snapshot["point_id"], snapshot["snapshot"],
                                     HEAD_TURN_POLICY, deadline, expires_at.isoformat(), revision(peer.organization)),
                                    separators=(",", ":")).encode()).hexdigest()
        captured = self._capture.capture(cancel, deadline=deadline, attempt=attempt, binding=binding)
        if captured.outcome is not CaptureOutcome.CHALLENGE_PASSED:
            return RecognitionResult(captured.outcome.value)
        try:
            operation = "match_for_authorization" if self._authorization else "match"
            matched = self._custody.call(operation, deadline, cancel, org=peer.organization,
                query_embedding=base64.b64encode(captured.payload).decode("ascii"), templates=snapshot["templates"])
        finally:
            del captured

        outcome, subject = matched["outcome"], matched["subject_id"]
        if outcome == "MATCH":
            if type(subject) is not int or not any(row["subject"] == subject for row in snapshot["templates"]):
                return RecognitionResult("UNAVAILABLE")
            if self._authorization:
                return self._authorize(verified, snapshot, matched, attempt, deadline, expires_at, cancel)
        elif outcome not in {"UNKNOWN", "AMBIGUOUS"} or subject is not None:
            return RecognitionResult("UNAVAILABLE")

        if self._reader.call("revalidate", deadline, cancel, peer=verified, deadline=deadline,
                             snapshot=snapshot["snapshot"]) is not True:
            return RecognitionResult("UNAVAILABLE")
        _remaining(deadline, cancel)
        return RecognitionResult(outcome, (peer.organization, subject) if outcome == "MATCH" else None)

    def _authorize(self, peer, snapshot, match, attempt_id, deadline, expires_at, cancel):
        winner = next((row for row in snapshot["templates"]
                       if row["template_id"] == match["template_id"] and row["subject"] == match["subject_id"]), None)
        if winner is None:
            return RecognitionResult("UNAVAILABLE")
        attempt = dict(id=attempt_id, peer=peer, point=snapshot["point_id"], snapshot=snapshot["snapshot"],
                       subject=winner["subject"], template=winner["template_id"], revision=winner["revision"],
                       consent=winner["consent"], policy=HEAD_TURN_POLICY, liveness="CHALLENGE_PASSED",
                       deadline=deadline, expires_at=expires_at.isoformat())
        if revision(peer["organization"]) is not None:
            attempt["epoch"] = revision(peer["organization"])
        result = self._authorization.call("authorize", deadline, cancel, attempt=attempt,
                                          binding=authorization_binding(attempt))
        if result is None or set(result) != {"result", "decision_id"} or result["result"] not in {"GRANTED", "DENIED"}:
            return RecognitionResult("UNAVAILABLE")
        decision = str(UUID(result["decision_id"]))
        _remaining(deadline, cancel)
        return RecognitionResult(result["result"], decision_id=decision)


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


def isolated_recognition(models, frames, *, db_options, keys, authorization_db_options=None, simulated_commands=False):
    return _recognition_composition(models, partial(SyntheticChallengeSource, *frames), db_options=db_options,
                                   keys=keys, authorization_db_options=authorization_db_options,
                                   simulated_commands=simulated_commands)


def pilot_recognition(models, source_factory, *, db_options, keys):
    """Return an internal match only. The pilot has no access decision or dispatch worker."""
    return _recognition_composition(models, source_factory, db_options=db_options, keys=keys)


@contextmanager
def _recognition_composition(models, source_factory, *, db_options, keys, authorization_db_options=None,
                             simulated_commands=False):
    reader = _RecognitionWorker(run_recognition_reader, db_options, response_limit=RECOGNITION_SNAPSHOT_LIMIT)
    custody = _RecognitionWorker(recognition_custody_provider, keys, request_limit=RECOGNITION_REQUEST_LIMIT)
    capture = _PreinitializedCapture(source_factory, models)
    authorization = (_RecognitionWorker(partial(run_biometric_authorization, simulated_commands=simulated_commands), authorization_db_options,
                                         request_limit=2048, response_limit=256)
                     if authorization_db_options is not None else None)
    try:
        startup_deadline = monotonic()+8
        reader.start()
        custody.start()
        capture.worker.start()
        if authorization:
            authorization.start()
        reader.wait_started(startup_deadline)
        custody.wait_started(startup_deadline)
        if capture.worker.call("ready", startup_deadline, None) != {"ready": True}:
            raise VerificationUnavailable("Recognition capture startup failed")
        if authorization:
            authorization.wait_started(startup_deadline)
        yield _RecognitionPipeline(reader, capture, custody, authorization)
    finally:
        try:
            reader.close()
        finally:
            try:
                custody.close()
            finally:
                try:
                    capture.worker.close()
                finally:
                    if authorization:
                        authorization.close()
