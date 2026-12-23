"""Isolated ordinary-user password setup, verification and proof consumption."""

import time
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID, uuid4

from pydantic import AfterValidator, AwareDatetime, BaseModel, ConfigDict, Field

from .activation_crypto import VerificationUnavailable, create_password_hash, dummy_password_hash, password_bytes, verify_password
from .biometric_subject import SubjectProvider, create_subject_action_app, run_subject_provider
from .user_management_api import Correlation, UserText

_PROFILE = "UTF8_NFC_V1"


def _bounded_password(value):
    password_bytes(value, _PROFILE)
    return value


class TerminalRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)
    request_id: Correlation


class TerminalSetupRequest(TerminalRequest):
    evidence_id: Correlation


class TerminalEnrollRequest(TerminalSetupRequest):
    password: Annotated[str, Field(min_length=15, max_length=128, repr=False), AfterValidator(_bounded_password)]


class TerminalVerifyRequest(TerminalRequest):
    username: UserText
    password: Annotated[str, Field(min_length=1, max_length=128, repr=False), AfterValidator(_bounded_password)]


class TerminalProofRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    status: Literal["verified"]
    attempt_id: Correlation
    expires_at: AwareDatetime


class TerminalSubjectProvider(SubjectProvider):
    """A local provider instance with a separate operation and credential boundary."""

    @staticmethod
    def intent(operation, consent_id, policy_version):
        if consent_id is None and policy_version is None and operation in ("enroll", "revoke"):
            return operation
        return None

    def presentation(self, intent):
        purpose = "TERMINAL_PASSWORD_ENROLL" if intent == "enroll" else "TERMINAL_PASSWORD_REVOKE"
        return {"purpose": purpose}

    def record_evidence(self, org, user, evidence, intent, session_until):
        remaining = session_until-time.monotonic()
        if remaining <= 0:
            return None
        return self.db.call("record_terminal_password_evidence", org, user, evidence, intent, time.time()+remaining)


def run_terminal_subject_provider(browser, control, db_options, accounts):
    run_subject_provider(browser, control, db_options, accounts, provider_type=TerminalSubjectProvider, authority="terminal_evidence")


def create_terminal_subject_app(origin, provider, lifecycle):
    routes = (("enroll", TerminalEnrollRequest, 204), ("revoke", TerminalSetupRequest, 204))
    return create_subject_action_app(origin, provider, lifecycle, "/subjects/terminal-password/", routes, None)


class TerminalCredentialSetup:
    def __init__(self, db, admission, source):
        self.db, self.admission, self.source = db, admission, source

    def __call__(self, operation, *, org, user, request_id, evidence_id, password=None):
        if operation not in ("enroll", "revoke") or (operation == "enroll") != (password is not None):
            raise VerificationUnavailable("Terminal setup operation denied")
        stage = "terminal_enrollment" if operation == "enroll" else "terminal_revocation"
        with self.admission.reserve(stage, self.source, org, report_unavailable=True) as admitted:
            if not admitted:
                return {"admitted": False}
            verifier = create_password_hash(password) if password is not None else None
            return self.db.call("apply_terminal_password", org, user, UUID(request_id), UUID(evidence_id), operation, verifier)


class TerminalPasswordVerifier:
    def __init__(self, db, admission, source):
        self.db, self.admission, self.source = db, admission, source
        self.dummy = dummy_password_hash()

    def __call__(self, operation, *, org, device, fingerprint, certificate_expiry, request_id, username, password):
        if operation != "terminal_password":
            raise VerificationUnavailable("Terminal verification operation denied")
        with self.admission.reserve("terminal_password", self.source, org, report_unavailable=True) as admitted:
            if not admitted:
                return {"admitted": False}
            attempt = uuid4()
            binding = org, device, bytes.fromhex(fingerprint), datetime.fromisoformat(certificate_expiry)
            candidate = self.db.call("begin_terminal_password", *binding, UUID(request_id), attempt, username)
            if candidate is None:
                verify_password(self.dummy, password, _PROFILE)
                return None
            passed = verify_password(candidate["verifier"], password, _PROFILE)
            return self.db.call("finish_terminal_password", *binding, attempt, passed)


class TerminalProofConsumer:
    """Private backend peer only. The SQL routine rechecks the verified terminal binding."""

    def __init__(self, db):
        self.db = db

    def __call__(self, operation, *, org, device, fingerprint, certificate_expiry, attempt_id, point, request_id):
        if operation != "consume":
            raise VerificationUnavailable("Terminal proof operation denied")
        return self.db.call("consume_terminal_password", org, device, bytes.fromhex(fingerprint),
                            datetime.fromisoformat(certificate_expiry), UUID(attempt_id), point, UUID(request_id))
