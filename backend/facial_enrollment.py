"""Isolated, subject-authorized enrollment from a trusted synthetic frame source."""

import base64
import hashlib
from datetime import datetime, timedelta, timezone
from functools import partial
from threading import Lock
from uuid import UUID, uuid4

from fastapi.responses import JSONResponse
from psycopg_pool import ConnectionPool

from .activation_browser import _denied
from .activation_runtime import PrivateClient, serve
from .biometric_management_api import SubjectConsentAction, TemplateRecord
from .biometric_subject import (
    Confirmation, SubjectProvider, _POLICY, _POLICY_VERSION, _SUBJECT_SESSION_SECONDS, create_protected_subject_app,
)
from .capture_supervisor import CaptureOutcome, CaptureSupervisor
from .frame_capture import SyntheticFrameSource
from .initial_admin_activation import ActivationDatabase

_CAPTURE_REJECTIONS = frozenset({"INVALID_INPUT", "NO_FRAME", "NO_FACE", "MULTIPLE_FACES", "POOR_QUALITY"})


class EnrollmentSubjectProvider(SubjectProvider):
    """Independently authenticate synthetic subjects and record exact enrollment intent."""

    @staticmethod
    def intent(operation, consent_id, policy_version):
        if (operation == "enroll" and type(consent_id) is int and 0 < consent_id < 2**63
                and policy_version is None):
            return Confirmation(operation, consent_id, _POLICY_VERSION)
        return None

    def presentation(self, intent):
        return {
            "purpose": "FACE_ENTRY", "operation": "enroll", "consent_id": intent.consent_id,
            "policy_version": intent.policy_version, "policy": _POLICY,
            "authorization": "Authorize capture for one encrypted facial template.",
        }

    def _authenticate(self, account, password, now):
        deadline = datetime.now(timezone.utc) + timedelta(seconds=_SUBJECT_SESSION_SECONDS)
        verified = super()._authenticate(account, password, now)
        if verified is not None:
            session = self.sessions[verified["token"]]
            session["binding"] = str(uuid4())
            session["deadline"] = deadline
        return verified

    def issue_evidence(self, org, user, evidence, intent, session):
        request = uuid4()
        recorded = self.db.call(
            "record_facial_enrollment_evidence", org, user, UUID(session["binding"]), session["deadline"],
            intent.consent_id, intent.policy_version, hashlib.sha256(_POLICY.encode()).digest(), request, evidence,
        )
        if recorded != {"recorded": True}:
            return None
        session["request_id"] = str(request)
        return {"evidence_id": str(evidence), "request_id": str(request)}

    def resolve_identity(self, session, request_id):
        if request_id is not None and session.get("request_id") == request_id:
            org, user = session["identity"]
            return {"org": org, "user": user, "session": session["binding"]}
        return None


class FacialEnrollment:
    def __init__(self, database, provider, capture, custody):
        self._db = database
        self._provider = provider
        self._capture = capture
        self._custody = custody

    def __call__(self, operation, *, token, request_id, evidence_id, consent_id):
        if operation != "enroll":
            return None
        proof = dict(token=token, action=operation, request_id=request_id, evidence_id=evidence_id, consent_id=consent_id)
        subject = self._provider.call("resolve", **proof)
        if subject is None:
            return None
        org, user = subject["org"], subject["user"]
        binding = (org, user, UUID(subject["session"]), consent_id, UUID(request_id), UUID(evidence_id))
        if self._db.call("preflight_facial_enrollment", *binding) != {"eligible": True}:
            return None
        captured = self._capture.capture()
        if captured.outcome is not CaptureOutcome.CAPTURED:
            return {"capture": captured.outcome.value}

        template = uuid4()
        try:
            sealed = self._custody.call("seal_capture", org=org, user=user, consent=consent_id, binding=str(template),
                                        embedding=base64.b64encode(captured.payload).decode("ascii"))
        finally:
            del captured
        if self._provider.call("resolve", **proof) != subject:
            return None
        return self._db.call("persist_facial_enrollment", *binding, template,
                             base64.b64decode(sealed["envelope"], validate=True), sealed["key_ref"])


def run_facial_enrollment(connection, subject_channel, custody_channel, db_options, models, frames, *, source_factory=None):
    """Use the default synthetic source or a trusted local pilot source selected at startup."""
    factory = partial(SyntheticFrameSource, tuple(frames)) if source_factory is None else source_factory
    capture = CaptureSupervisor(factory, models)
    with subject_channel, custody_channel, ConnectionPool(
        kwargs=db_options, min_size=0, max_size=1, timeout=2, num_workers=1, open=True,
        check=ConnectionPool.check_connection,
    ) as pool:
        database = ActivationDatabase(pool.connection, "face_enrollment", scalar=True)
        serve(connection, FacialEnrollment(database, PrivateClient(subject_channel), capture, PrivateClient(custody_channel)))


def create_subject_enrollment_app(origin, enrollment):
    slot = Lock()

    def consume(operation, token, parameters):
        if not slot.acquire(blocking=False):
            return {"admitted": False}
        try:
            return enrollment.call(operation, token=token, **parameters)
        finally:
            slot.release()

    def capture_failure(result):
        outcome = result["capture"]
        if outcome in _CAPTURE_REJECTIONS:
            return JSONResponse({"status": "denied", "capture": outcome}, status_code=422)
        return _denied(429 if outcome == "BUSY" else 503)

    return create_protected_subject_app(origin, "/biometrics/templates/",
                                        (("enroll", SubjectConsentAction, 201),), TemplateRecord, consume,
                                        failure=capture_failure)
