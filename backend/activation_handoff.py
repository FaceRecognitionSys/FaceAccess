"""Trusted approval and initial enrollment boundaries for isolated activation."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from threading import Lock
from typing import Protocol
from uuid import UUID

from .activation_crypto import VerificationUnavailable, create_password_hash, new_token, token_digest
from .initial_admin_activation import ActivationDatabase, Admission, ApprovedSubject
from .lifecycle_authority import revision

_FRESHNESS = timedelta(minutes=5)
_ENROLLMENT_PURPOSE = b"FA_ENROLL_HANDOFF_V1"


@dataclass(frozen=True)
class Appointment:
    """A verified external record and its established delivery reference."""

    reference: UUID
    applicant: UUID
    recipient: UUID
    organization_id: int
    user_id: int
    provisioning_id: UUID
    enrollment_id: UUID
    legacy_ref: UUID | None = None
    legacy_profile: str | None = None


@dataclass(frozen=True)
class OperatorApproval:
    operator: UUID
    appointment: Appointment
    purpose: str
    permission: str
    mfa_at: datetime


@dataclass(frozen=True)
class ApprovalRequest:
    appointment: UUID
    proof: UUID
    approval: UUID


class IdentityEvidence(Protocol):
    def appointment(self, reference: UUID) -> Appointment:
        """Resolve a current sponsor, appointment, applicant and verified contact."""

    def operator_approval(self, reference: UUID) -> OperatorApproval:
        """Resolve a currently authorized operator's authenticated, purpose-bound decision."""

    def consume_approvals(self, proof: UUID, approval: UUID, appointment: Appointment) -> None:
        """Atomically consume both current decisions or deny. Never recycle references."""


class ProtectedDelivery(Protocol):
    def send(self, recipient: UUID, purpose: str, org: int, correlation: UUID, value: str) -> None:
        """Send a one-time value only to an independently established recipient."""


class IndependentApproval:
    def __init__(self, evidence: IdentityEvidence, delivery: ProtectedDelivery):
        self._evidence = evidence
        self._delivery = delivery

    def verify(self, purpose: str, evidence: object) -> ApprovedSubject:
        if not isinstance(evidence, ApprovalRequest):
            raise VerificationUnavailable("Independent approval required")
        appointment = self._evidence.appointment(evidence.appointment)
        if revision(appointment.organization_id) is not None:
            raise VerificationUnavailable("Activation approval transport is offline")
        proof = self._evidence.operator_approval(evidence.proof)
        approval = self._evidence.operator_approval(evidence.approval)
        now = datetime.now(timezone.utc)
        if (
            appointment.reference != evidence.appointment
            or not appointment.recipient.int
            or len({proof.operator, approval.operator, appointment.applicant}) != 3
            or any(
                not decision.operator.int
                or decision.appointment != appointment
                or decision.purpose != purpose
                or decision.permission != permission
                or decision.mfa_at.tzinfo is None
                or not timedelta(0) <= now - decision.mfa_at <= _FRESHNESS
                for decision, permission in ((proof, "proof"), (approval, "approve"))
            )
            or (appointment.legacy_ref is None) != (appointment.legacy_profile is None)
            or appointment.legacy_profile not in (None, "UTF8_NFC_V1", "UTF8_EXACT_V1")
        ):
            raise VerificationUnavailable("Independent approval required")
        self._evidence.consume_approvals(evidence.proof, evidence.approval, appointment)
        return ApprovedSubject(
            appointment.organization_id, appointment.user_id, appointment.provisioning_id,
            appointment.enrollment_id, appointment.reference, proof.operator, approval.operator,
            appointment.legacy_ref, appointment.legacy_profile, appointment.recipient, appointment.applicant,
        )

    def current_recipient(self, subject: ApprovedSubject) -> UUID:
        appointment = self._evidence.appointment(subject.evidence)
        current = (
            appointment.reference, appointment.organization_id, appointment.user_id, appointment.provisioning_id,
            appointment.enrollment_id, appointment.legacy_ref, appointment.legacy_profile,
            appointment.recipient, appointment.applicant,
        )
        approved = (
            subject.evidence, subject.organization_id, subject.user_id, subject.provisioning_id,
            subject.enrollment_id, subject.legacy_ref, subject.legacy_profile,
            subject.delivery_recipient, subject.applicant,
        )
        if current != approved:
            raise VerificationUnavailable("Delivery binding changed")
        return appointment.recipient

    def send(self, subject: ApprovedSubject, purpose: str, correlation: UUID, value: str) -> None:
        if revision(subject.organization_id) is not None:
            raise VerificationUnavailable("Protected activation transport is offline")
        recipient = self.current_recipient(subject)
        self._delivery.send(recipient, purpose, subject.organization_id, correlation, value)

    def deliver(self, subject: ApprovedSubject, flow: UUID, challenge: str) -> None:
        self.send(subject, "activation", flow, challenge)


class EnrollmentReceiver:
    """Consume a bound handoff in the credential-writing workload."""

    def __init__(self, enrollment_db: ActivationDatabase, identity: IndependentApproval, admission: Admission):
        if enrollment_db.authority != "enrollment":
            raise ValueError("Initial enrollment authority required")
        self._enrollment_db = enrollment_db
        self._identity = identity
        self._admission = admission
        self._grants: dict[bytes, tuple[datetime, ApprovedSubject]] = {}
        self._lock = Lock()

    def install(self, digest: bytes, subject: ApprovedSubject) -> None:
        if revision(subject.organization_id) is not None:
            raise VerificationUnavailable("Initial handoff disabled")
        with self._lock:
            now = datetime.now(timezone.utc)
            self._grants = {k: grant for k, grant in self._grants.items() if grant[0] > now}
            if len(self._grants) >= 128 or digest in self._grants:
                raise VerificationUnavailable("Enrollment handoff unavailable")
            self._grants[digest] = (now + _FRESHNESS, subject)

    def discard(self, digest: bytes) -> None:
        with self._lock:
            self._grants.pop(digest, None)

    def enroll(self, source: object, org: int, enrollment: UUID, token: str, password: str) -> bool:
        with self._admission.reserve("initial_enrollment", source, org) as admitted:
            if not admitted:
                return False
            digest = token_digest(_ENROLLMENT_PURPOSE, org, enrollment, token)
            with self._lock:
                grant = self._grants.pop(digest, None)
            if grant is None or grant[0] <= datetime.now(timezone.utc):
                return False
            subject = grant[1]
            self._identity.current_recipient(subject)
            verifier = create_password_hash(password)
            self._enrollment_db.call(
                "enroll_initial_admin_password", org, subject.user_id, subject.provisioning_id, enrollment, verifier,
            )
            return True


class EnrollmentGrantTarget(Protocol):
    def install(self, digest: bytes, subject: ApprovedSubject) -> None: ...
    def discard(self, digest: bytes) -> None: ...


class EnrollmentIssuer:
    """Authorize 0008 and deliver only after the receiver installs the digest."""

    def __init__(self, approval_db: ActivationDatabase, identity: IndependentApproval, receiver: EnrollmentGrantTarget):
        if approval_db.authority != "enrollment_approval":
            raise ValueError("Initial enrollment approval authority required")
        self._approval_db = approval_db
        self._identity = identity
        self._receiver = receiver

    def authorize(self, evidence: ApprovalRequest) -> None:
        subject = self._identity.verify("initial_enrollment", evidence)
        token = new_token()
        digest = token_digest(_ENROLLMENT_PURPOSE, subject.organization_id, subject.enrollment_id, token)
        self._approval_db.call(
            "authorize_initial_admin_enrollment", subject.organization_id, subject.user_id,
            subject.provisioning_id, subject.enrollment_id,
        )
        self._receiver.install(digest, subject)
        try:
            self._identity.send(subject, "enrollment", subject.enrollment_id, token)
        except Exception:
            self._receiver.discard(digest)
            raise VerificationUnavailable("Enrollment handoff failed") from None


class EnrollmentHandoff(EnrollmentIssuer):
    """Single-process composition for the earlier isolated browser fixture."""

    def __init__(self, approval_db: ActivationDatabase, enrollment_db: ActivationDatabase,
                 identity: IndependentApproval, admission: Admission):
        receiver = EnrollmentReceiver(enrollment_db, identity, admission)
        super().__init__(approval_db, identity, receiver)
        self.enroll = receiver.enroll
